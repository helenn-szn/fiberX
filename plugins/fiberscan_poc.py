# Proof of concept: recover Windows x64 fibers from a memory image (Volatility 3).
# Reports evidence, not verdicts: a flagged fiber is not proof of malware.
# Layout reference: public Black Hat USA 2023 fiber research (J. Jary), Windows 10 19044 x64.
import struct
from volatility3.framework import interfaces, renderers, exceptions
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import pslist, threads

SIZE = 0x530
O_BASE, O_LIMIT, O_CTX, O_COOKIE = 0x10, 0x18, 0x30, 0x520
O_RSP, O_RIP = O_CTX + 0x98, O_CTX + 0xF8
TEB_STACKBASE, TEB_STACKLIMIT = 0x08, 0x10
TEB_FIBERDATA, TEB_SAMEFLAGS, HAS_FIBER = 0x20, 0x17EE, 1 << 2
USER_MAX = 0x7FFFFFFFFFFF


def q(buf, off):
    return struct.unpack_from("<Q", buf, off)[0]


def cookie_base(addr, raw):
    """Per-process secret: stored cookie ^ StackBase ^ address of the fiber."""
    return q(raw, O_COOKIE) ^ q(raw, O_BASE) ^ addr


def plausible(raw, active=False):
    """Structural check. An active fiber's saved registers are stale and may never
    have been written, so they are only checked for fibers that are not running."""
    base, limit, rsp, rip = (q(raw, o) for o in (O_BASE, O_LIMIT, O_RSP, O_RIP))
    if not 0x10000 < limit < base < USER_MAX or base & 0xFFF:
        return False
    return active or (rip < USER_MAX and (rsp == 0 or limit <= rsp <= base))


def scan(buf, start, secret):
    """Yield (address, raw) of every 16-byte aligned block whose cookie matches."""
    for off in range(-start % 16, len(buf) - SIZE + 1, 16):
        cookie = q(buf, off + O_COOKIE)
        if cookie and cookie ^ q(buf, off + O_BASE) ^ (start + off) == secret:
            raw = buf[off:off + SIZE]
            if plausible(raw):
                yield start + off, raw


def return_slot(code):
    """Follow a function ending (add rsp / pop / ret) and return how far above the
    saved RSP the return address is. None if the bytes are anything else."""
    i, up = 0, 0
    while i < len(code):
        b = code[i:]
        if b[0] == 0xC3 or b[:2] == b"\xf3\xc3":
            return up
        if b[:3] == b"\x48\x83\xc4" and len(b) > 3 and b[3] < 0x80:
            up, i = up + b[3], i + 4
        elif b[:3] == b"\x48\x81\xc4" and len(b) > 6:
            up, i = up + struct.unpack_from("<I", b, 3)[0], i + 7
        elif 0x58 <= b[0] <= 0x5F and b[0] != 0x5C:
            up, i = up + 8, i + 1
        elif b[0] == 0x41 and len(b) > 1 and 0x58 <= b[1] <= 0x5F:
            up, i = up + 8, i + 2
        else:
            return None
    return None


def entry_executable(entry):
    """Permission held in a page-table entry: True, False, or None if it is neither
    a hardware nor a transition entry."""
    if entry & 1:
        return not entry >> 63 & 1          # hardware page: NX is bit 63
    if entry & 1 << 11 and not entry & 1 << 10:
        return bool(entry >> 5 & 2)         # transition page: Windows protection, bits 5-9
    return None


def page_entry(layer, addr):
    """The process's own entry for a page, or what is left of it if it is not present.
    _translate_entry returns (entry, position), although its type hint says int."""
    try:
        return layer._translate_entry(addr & layer.page_mask)[0]
    except exceptions.PagedInvalidAddressException as e:
        return e.entry
    except exceptions.InvalidAddressException:
        return 0


def is_executable(layer, addr):
    return entry_executable(page_entry(layer, addr))


class ProcessMemory:
    """Reads a process, falling back to Windows' prototype entries for shared pages
    (such as DLL code) that are in RAM but trimmed from this process's own page table."""

    def __init__(self, context, layer, vads):
        self.context, self.layer, self.vads = context, layer, vads
        self.physical = context.layers[layer.config["memory_layer"]]

    def vad(self, addr):
        return next((v for v in self.vads if v[0] <= addr <= v[1]), None)

    def shared_entry(self, addr):
        v = self.vad(addr)
        if not v:
            return None
        try:
            first = int(v[3].FirstPrototypePte)
            raw = self.layer.read(first + 8 * ((addr >> 12) - (v[0] >> 12)), 8)
            return q(raw, 0)
        except (exceptions.InvalidAddressException, AttributeError):
            return None

    def read(self, addr, size):
        try:
            return self.layer.read(addr, size)
        except exceptions.InvalidAddressException:
            pass
        out = b""
        while len(out) < size:
            a = addr + len(out)
            n = min(size - len(out), 0x1000 - (a & 0xFFF))
            try:
                out += self.layer.read(a, n)
                continue
            except exceptions.InvalidAddressException:
                entry = self.shared_entry(a)
            if entry is None or entry_executable(entry) is None:
                return None
            try:
                out += self.physical.read((entry & 0xFFFFFFFFF000) | (a & 0xFFF), n)
            except exceptions.InvalidAddressException:
                return None
        return out

    def executable(self, addr):
        own = is_executable(self.layer, addr)
        if own is None:
            shared = self.shared_entry(addr)
            own = entry_executable(shared) if shared is not None else None
        return own


def resume_address(raw, read):
    """Return (state, code address) for a fiber that is not running.
    SwitchToFiber saves RIP as its own ending and leaves RSP pointing at that same
    address, so the ending really runs from RSP + 8 and returns to the caller."""
    rip, rsp = q(raw, O_RIP), q(raw, O_RSP)
    if rip == 0:
        return "NEVER_RUN", None
    code = read(rip, 32) or read(rip, 8)
    up = return_slot(code) if code else None
    if up is None:
        return "UNKNOWN_RIP", None          # report it; never guess
    top = read(rsp, 8)
    if top and q(top, 0) == rip:
        up += 8
    ret = read(rsp + up, 8)
    return "SWITCHED_OUT", q(ret, 0) if ret else None


def after_call(addr, read):
    """True if the bytes before addr look like a CALL (addr is a return address)."""
    b = read(addr - 7, 7)
    if not b:
        return False
    return b[2] == 0xE8 or any(
        b[7 - n] == 0xFF and (b[8 - n] >> 3) & 7 == 2 for n in (2, 3, 4, 6, 7))


class FiberScanPoC(interfaces.plugins.PluginInterface):
    """Recovers fibers and reports which ones lead to private executable memory."""

    _required_framework_version = (2, 4, 0)
    _version = (0, 1, 0)

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(name="kernel", description="Windows kernel",
                                           architectures=["Intel64"]),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(3, 0, 0)),
            requirements.VersionRequirement(name="threads", component=threads.Threads, version=(3, 0, 0)),
            requirements.ListRequirement(name="pid", description="Process IDs to include",
                                         element_type=int, optional=True),
        ]

    def _generator(self):
        kernel = self.config["kernel"]
        for proc in pslist.PsList.list_processes(
                self.context, kernel,
                filter_func=pslist.PsList.create_pid_filter(self.config.get("pid"))):
            try:
                yield from self._process(kernel, proc)
            except exceptions.InvalidAddressException:
                continue

    def _process(self, kernel, proc):
        layer = self.context.layers[proc.add_process_layer()]
        name, pid = utility.array_to_string(proc.ImageFileName), int(proc.UniqueProcessId)

        vads = [(int(v.get_start()), int(v.get_end()), v.get_file_name(), v)
                for v in proc.get_vad_root().traverse()]
        memory = ProcessMemory(self.context, layer, vads)
        read = memory.read

        current, secrets, trap = {}, set(), {}
        for t in threads.Threads.list_threads(self.context, kernel, proc):
            try:
                teb, tid = int(t.Tcb.Teb), int(t.Cid.UniqueThread)
            except exceptions.InvalidAddressException:
                continue
            flags, fd = read(teb + TEB_SAMEFLAGS, 2), read(teb + TEB_FIBERDATA, 8)
            if not teb or not flags or not fd or not struct.unpack("<H", flags)[0] & HAS_FIBER:
                continue
            addr = q(fd, 0)
            raw = read(addr, SIZE)
            if not raw or not plausible(raw, active=True):
                yield 0, (name, pid, tid, format_hints.Hex(addr), "CURRENT", format_hints.Hex(0),
                          format_hints.Hex(0), "-",
                          "Thread is a fiber, but its object is " + ("unrecognised" if raw else
                          f"not in RAM (page entry {page_entry(layer, addr):#x})"))
                continue
            current[addr] = (tid, raw)
            secrets.add(cookie_base(addr, raw))
            try:
                bounds = read(teb + TEB_STACKBASE, 16)  # live limits; the fiber object's copy is old
                if bounds:
                    trap[addr] = (int(t.Tcb.TrapFrame.dereference().Rsp), q(bounds, 0), q(bounds, 8))
            except (exceptions.InvalidAddressException, AttributeError):
                pass
        if not current:
            return

        def where(addr):
            v = memory.vad(addr)
            if not v:
                return None, None
            # the page table shows the protection now; the VAD only the original one
            return v[2] if isinstance(v[2], str) and v[2] else None, memory.executable(addr)

        found = dict((a, r) for a, (_, r) in current.items())
        for s, e, f, _ in vads:
            if (isinstance(f, str) and f) or e - s > 0x10000000:
                continue
            run_start, run = None, b""
            for page in range(s, e, 0x1000):
                data = read(page, 0x1000)
                if data:
                    run_start = page if run_start is None else run_start
                    run += data
                if run and (not data or page + 0x1000 > e):
                    for secret in secrets:
                        found.update(scan(run, run_start, secret))
                    run_start, run = None, b""

        for addr, raw in sorted(found.items()):
            tid = current[addr][0] if addr in current else 0
            if addr in current:
                state, code = "CURRENT", None  # saved context is stale: search the live stack
                rsp, base, limit = trap.get(addr, (0, 0, 0))
                if limit <= rsp < base:
                    for p in range(rsp & ~7, min(base, rsp + 0x4000), 8):
                        v = read(p, 8)
                        if not v or not 0x10000 < q(v, 0) < USER_MAX:
                            continue
                        path, execute = where(q(v, 0))
                        if path is None and execute and after_call(q(v, 0), read):
                            code = q(v, 0)
                            break
            else:
                rsp = q(raw, O_RSP)
                state, code = resume_address(raw, read)
            path, execute = where(code) if code else (None, None)
            if state == "NEVER_RUN":
                note = "Created but never switched to"
            elif state == "UNKNOWN_RIP":
                rip = q(raw, O_RIP)
                note = f"Saved RIP {rip:#x} " + ("is not a recognised switch routine" if read(rip, 8) else
                    f"is not in RAM (page entry {page_entry(layer, rip):#x}, shared entry {memory.shared_entry(rip) or 0:#x})")
            elif code is None:
                note = "No private executable code found on the stack"
            elif path:
                note = "Code belongs to a mapped file"
            elif execute:
                note = "SUSPICIOUS: resumes in private executable memory (not proof of malware)"
            else:
                note = "Code address could not be confirmed as executable"
            yield 0, (name, pid, tid, format_hints.Hex(addr), state,
                      format_hints.Hex(rsp), format_hints.Hex(code or 0), path or "-", note)

    def run(self):
        return renderers.TreeGrid(
            [("Process", str), ("PID", int), ("TID", int), ("Fiber", format_hints.Hex),
             ("State", str), ("RSP", format_hints.Hex), ("Code", format_hints.Hex), ("File", str), ("Evidence", str)],
            self._generator())

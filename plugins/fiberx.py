"""Fiber-X: recover Windows fibers from a memory image and show the code they lead to.

Fibers are scheduled inside a program, so Windows keeps no kernel record of them. A thread
that started normally can switch to a fiber running code that belongs to no file.
Fiber-X reports evidence to investigate. A flagged fiber is not proof of malware.

x64 only. Fiber layout and cookie rule: Black Hat USA 2023 research by J. Jary (Weetabix),
checked here against Windows Server 2022 and 2025.
"""
import logging
import struct
from typing import Dict, Iterator, List, NamedTuple, Optional, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import pslist, threads, vadinfo

vollog = logging.getLogger(__name__)

# FIBER object (x64). The register CONTEXT starts at 0x30.
SIZE = 0x530
O_BASE, O_LIMIT, O_DEALLOC, O_FLAGS, O_COOKIE = 0x10, 0x18, 0x20, 0x60, 0x520
O_RAX, O_RCX, O_RSP, O_RIP = 0x30 + 0x78, 0x30 + 0x80, 0x30 + 0x98, 0x30 + 0xF8
CONTEXT_FLAGS = (struct.pack("<I", 0x10000B), struct.pack("<I", 0x10000F))
# TEB (x64)
TEB_STACK, TEB_FIBERDATA, TEB_SELF, TEB_SAMEFLAGS, HAS_FIBER = 0x08, 0x20, 0x30, 0x17EE, 1 << 2

USER_MAX = 0x7FFFFFFFFFFF
VAD_IMAGE = 2
PAGE = 0x1000
MAX_STACK_SCAN = 0x8000
MAX_REGION = 0x40000000
MAX_DUMP = 0x4000000
LEFTOVER = "; {:#x} on the stack points to code with no file, but no function in the call chain returns there"

ACTIVE, SWITCHED_OUT, NEVER_RUN, STALE, UNKNOWN = "ACTIVE", "SWITCHED_OUT", "NEVER_RUN", "STALE", "UNKNOWN"


def q(buf: bytes, off: int) -> int:
    return struct.unpack_from("<Q", buf, off)[0]


def cookie_base(addr: int, raw: bytes) -> int:
    """Per-process secret: stored cookie ^ StackBase ^ address of the fiber."""
    return q(raw, O_COOKIE) ^ q(raw, O_BASE) ^ addr


def plausible(raw: bytes, active: bool = False) -> bool:
    """Structural check. An active fiber's saved registers are stale and may never have
    been written, so they are only checked for fibers that are not running."""
    base, limit, rsp, rip = (q(raw, o) for o in (O_BASE, O_LIMIT, O_RSP, O_RIP))
    if not 0x10000 < limit < base < USER_MAX or base & 0xFFF:
        return False
    return active or (rip < USER_MAX and (rsp == 0 or limit <= rsp <= base))


def candidates(buf: bytes, start: int) -> Iterator[Tuple[int, bytes]]:
    """Yield blocks shaped like a fiber, located by their context flags."""
    for flags in CONTEXT_FLAGS:
        pos = buf.find(flags, O_FLAGS)
        while pos != -1:
            off = pos - O_FLAGS
            if (start + off) % 16 == 0 and off + SIZE <= len(buf):
                raw = buf[off:off + SIZE]
                if q(raw, O_COOKIE) and plausible(raw):
                    yield start + off, raw
            pos = buf.find(flags, pos + 1)


def current_fiber(flags: Optional[bytes], addr: int, stack_base: int, read) -> Tuple[int, Optional[bytes]]:
    """(address, contents or None) of the fiber a thread is running, or (0, None) if it is not a fiber.
    The HasFiberData flag and the pointer are on different pages of the TEB, so in an image of a running
    computer one can be right and the other junk. An ordinary thread holds 0x1E00 instead of a pointer. Without the flag, the fiber must have the same stack as the thread."""
    if not 0x10000 <= addr < USER_MAX:
        return 0, None
    raw = read(addr, SIZE)
    if raw and not plausible(raw, active=True):
        raw = None
    if flags and struct.unpack("<H", flags)[0] & HAS_FIBER or raw and q(raw, O_BASE) == stack_base:
        return addr, raw
    return 0, None


def return_slot(code: bytes) -> Optional[int]:
    """Follow a function ending (add rsp / pop / ret) and return how far up the stack the
    return address is. None if the bytes are anything else."""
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


def resume_address(raw: bytes, read, no_file=lambda a: False) -> Tuple[str, Optional[int], int]:
    """(state, code address, stack position to continue from) for a fiber that is not running.
    RSP is left pointing at a copy of RIP, and Windows resumes the fiber through that stack slot,
    so it continues at RIP with the stack at RSP + 8. On newer Windows RIP is the ending of
    SwitchToFiber, which then returns to the caller. On older Windows (seen on Server 2019) RIP
    is the caller itself. If the slot holds anything else the fiber cannot be resumed there: it was
    deleted, and its old record is still in RAM while its stack has been used again."""
    rip, rsp = q(raw, O_RIP), q(raw, O_RSP)
    if rip == 0:
        return NEVER_RUN, q(raw, O_RCX) or None, 0
    top = read(rsp, 8)
    if not top:
        return UNKNOWN, None, 0
    if q(top, 0) != rip:
        return STALE, None, 0
    code = read(rip, 32) or read(rip, 8)
    up = return_slot(code) if code and not no_file(rip) else None
    if up is None and (no_file(rip) or code and after_call(rip, read)):
        return SWITCHED_OUT, rip, rsp + 8
    if up is None:
        return UNKNOWN, None, rsp + 8
    up += 8
    ret = read(rsp + up, 8)
    return SWITCHED_OUT, q(ret, 0) if ret else None, rsp + up + 8


def after_call(addr: int, read) -> bool:
    """True if the bytes before addr look like a CALL, so addr is a return address."""
    b = read(addr - 7, 7)
    if not b:
        return False
    return b[2] == 0xE8 or any(
        b[7 - n] == 0xFF and (b[8 - n] >> 3) & 7 == 2 for n in (2, 3, 4, 6, 7))


def entry_executable(entry: int) -> Optional[bool]:
    """Permission in a page-table entry: True, False, or None if the page is not in RAM."""
    if entry & 1:
        return not entry >> 63 & 1          # hardware page: NX is bit 63
    if entry & 1 << 11 and not entry & 1 << 10:
        return bool(entry >> 5 & 2)         # transition page: Windows protection, bits 5-9
    return None


def page_entry(layer, addr: int) -> int:
    """The process's own entry for a page, or what is left of it if it is not present.
    _translate_entry returns (entry, position), although its type hint says int."""
    try:
        return layer._translate_entry(addr & layer.page_mask)[0]
    except exceptions.PagedInvalidAddressException as e:
        return e.entry
    except exceptions.InvalidAddressException:
        return 0


class Region(NamedTuple):
    start: int
    end: int
    file: Optional[str]
    vad: object


def region_file(vad) -> Optional[str]:
    """The file behind a region, or None if there is none. A program or DLL whose name is
    missing from RAM still counts as a file, otherwise it would be reported as hidden code."""
    name = vad.get_file_name()
    if isinstance(name, str) and name:
        return name
    owner = vad.Core if vad.has_member("Core") else vad
    try:
        if int(owner.u.VadFlags.VadType) == VAD_IMAGE:
            return "(program file, name not in RAM)"
    except (exceptions.InvalidAddressException, AttributeError):
        pass
    return None


class ProcessMemory:
    """Reads a process, falling back to Windows' prototype entries for shared pages (such as
    DLL code) that are in RAM but trimmed from this process's own page table."""

    def __init__(self, context, layer, regions: List[Region]):
        self.layer, self.regions = layer, regions
        self.physical = context.layers[layer.config["memory_layer"]]

    def region(self, addr: int) -> Optional[Region]:
        return next((r for r in self.regions if r.start <= addr <= r.end), None)

    def shared_entry(self, addr: int) -> Optional[int]:
        r = self.region(addr)
        if not r:
            return None
        try:
            first = int(r.vad.FirstPrototypePte)
            return q(self.layer.read(first + 8 * ((addr >> 12) - (r.start >> 12)), 8), 0)
        except (exceptions.InvalidAddressException, AttributeError):
            return None

    def read(self, addr: int, size: int) -> Optional[bytes]:
        try:
            return self.layer.read(addr, size)
        except exceptions.InvalidAddressException:
            pass
        out = b""
        while len(out) < size:
            a = addr + len(out)
            n = min(size - len(out), PAGE - (a & 0xFFF))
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

    def executable(self, addr: int) -> Optional[bool]:
        own = entry_executable(page_entry(self.layer, addr))
        if own is None:
            shared = self.shared_entry(addr)
            own = entry_executable(shared) if shared is not None else None
        return own

    def no_file(self, addr: int) -> bool:
        r = self.region(addr)
        return bool(r and not r.file)

    def unbacked_code(self, addr: int) -> bool:
        """Executable right now, and no file behind it."""
        r = self.region(addr)
        return bool(r and not r.file and self.executable(addr))

    def runs(self, r: Region) -> Iterator[Tuple[int, bytes]]:
        """Consecutive readable stretches of a region."""
        start, parts = 0, []
        for page in range(r.start, r.end, PAGE):
            try:
                data = self.layer.read(page, PAGE)
            except exceptions.InvalidAddressException:
                data = None
            if data:
                start = start if parts else page
                parts.append(data)
            elif parts:
                yield start, b"".join(parts)
                parts = []
        if parts:
            yield start, b"".join(parts)


def function_entry(memory: ProcessMemory, base: int, rva: int) -> Optional[Tuple[int, int, int]]:
    """The unwind record of the function holding rva: (begin, end, unwind info), zeros if the
    function has none, or None if the tables are not in RAM."""
    head = memory.read(base, 0x40)
    if not head or head[:2] != b"MZ":
        return None
    pe = memory.read(base + struct.unpack_from("<I", head, 0x3C)[0], 0xB0)
    if not pe or pe[:4] != b"PE\0\0" or pe[0x18:0x1A] != b"\x0b\x02":
        return None
    table, size = struct.unpack_from("<II", pe, 0x18 + 0x70 + 3 * 8)
    low, high = 0, size // 12
    while low < high:
        mid = (low + high) // 2
        record = memory.read(base + table + mid * 12, 12)
        if not record:
            return None
        begin, end, info = struct.unpack("<III", record)
        if rva < begin:
            high = mid
        elif rva >= end:
            low = mid + 1
        else:
            return begin, end, info
    return 0, 0, 0


def unwind(memory: ProcessMemory, rip: int, regs: List[Optional[int]], leaf: bool) -> Optional[int]:
    """Undo one function using the unwind table stored in its own program file, the way Windows
    does. Updates regs (numbered as in x64 code, 4 = RSP) and returns the caller's address."""
    def load(addr):
        data = memory.read(addr, 8)
        return q(data, 0) if data else None

    r = memory.region(rip)
    entry = function_entry(memory, r.start, rip - r.start) if r and r.file else None
    if entry is None or not entry[1] and not leaf:
        return None  # only the last function called can do without a record
    begin, _, info = entry
    offset = rip - r.start - begin
    while info:
        head = memory.read(r.start + info, 4)
        codes = memory.read(r.start + info + 4, head[2] * 2 + 16) if head else None
        if not codes or head[0] & 7 not in (1, 2):
            return None
        count, i, frame = head[2], 0, head[3] & 15
        fp = None
        if frame:
            if regs[frame] is None:
                return None
            fp = regs[frame] - (head[3] >> 4) * 16
        while i < count:
            at, op, arg = codes[i * 2], codes[i * 2 + 1] & 15, codes[i * 2 + 1] >> 4
            small = struct.unpack_from("<H", codes, i * 2 + 2)[0]
            large = struct.unpack_from("<I", codes, i * 2 + 2)[0]
            size = {0: 1, 1: 3 if arg else 2, 2: 1, 3: 1, 4: 2, 5: 3, 6: 2, 7: 3, 8: 2, 9: 3}.get(op)
            if size is None:
                return None  # interrupt frames do not appear in a paused fiber
            if at <= offset:
                if op == 0:
                    regs[arg] = load(regs[4])
                    regs[4] += 8
                elif op == 1:
                    regs[4] += large if arg else small * 8
                elif op == 2:
                    regs[4] += arg * 8 + 8
                elif op == 3:
                    regs[4] = fp
                elif op in (4, 5):
                    regs[arg] = load((fp if frame else regs[4]) + (small * 8 if op == 4 else large))
                if regs[4] is None:
                    return None
            i += size
        if not head[0] >> 3 & 4:
            break
        info, offset = struct.unpack_from("<I", codes, ((count + 1) & ~1) * 2 + 8)[0], 1 << 32
    caller = load(regs[4])
    regs[4] += 8
    return caller


def walk_stack(memory: ProcessMemory, rip: int, regs: List[Optional[int]], base: int, live: bool = False) -> Tuple[Optional[int], bool]:
    """(first caller that is executable with no file, True if the walk is conclusive)."""
    for depth in range(256):
        if memory.unbacked_code(rip):
            return rip, True
        before = regs[4]
        caller = unwind(memory, rip, regs, live and depth == 0)
        if caller == 0:
            return None, True  # the bottom of the stack
        if caller is None or not before < regs[4] <= base:
            r = memory.region(rip)
            vollog.info(f"Stack walk stopped after {depth} functions at {rip:#x} ({r.file if r else 'no region'})")
            return None, False
        rip = caller
    return None, False


def find_unbacked_frame(memory: ProcessMemory, start: int, base: int) -> Optional[int]:
    """First return address on the stack that leads to executable memory with no file."""
    for page in range(start & ~0xFFF, min(base, start + MAX_STACK_SCAN), PAGE):
        data = memory.read(page, PAGE)
        if not data:
            continue
        first = (max(start, page) - page + 7) & ~7
        for off in range(first, PAGE, 8):
            if page + off >= base:
                break
            v = q(data, off)
            if 0x10000 < v < USER_MAX and memory.unbacked_code(v) and after_call(v, memory.read):
                return v
    return None


class FiberX(interfaces.plugins.PluginInterface):
    """Recovers Windows fibers and flags those that lead to code with no file behind it."""

    _required_framework_version = (2, 4, 0)
    _version = (1, 3, 1)

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(name="kernel", description="Windows kernel",
                                           architectures=["Intel64"]),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(3, 0, 0)),
            requirements.VersionRequirement(name="threads", component=threads.Threads, version=(3, 0, 0)),
            requirements.VersionRequirement(name="vadinfo", component=vadinfo.VadInfo, version=(2, 0, 0)),
            requirements.ListRequirement(name="pid", description="Process IDs to include",
                                         element_type=int, optional=True),
            requirements.BooleanRequirement(name="suspicious", default=False, optional=True,
                                            description="Show only fibers that lead to code with no file behind it"),
            requirements.BooleanRequirement(name="orphans", default=False, optional=True,
                                            description="Also search processes with no active fiber (slower)"),
            requirements.BooleanRequirement(name="code", default=False, optional=True,
                                            description="Show the first bytes and instructions of each flagged fiber's code"),
            requirements.BooleanRequirement(name="dump", default=False, optional=True,
                                            description="Save the memory region holding each flagged fiber's code"),
        ]

    def _generator(self):
        kernel = self.config["kernel"]
        protections = vadinfo.VadInfo.protect_values(
            self.context, self.context.modules[kernel].layer_name,
            self.context.modules[kernel].symbol_table_name)
        for proc in pslist.PsList.list_processes(
                self.context, kernel,
                filter_func=pslist.PsList.create_pid_filter(self.config.get("pid"))):
            try:
                pid = int(proc.UniqueProcessId)
                yield from self._process(kernel, proc, pid, protections)
            except exceptions.InvalidAddressException as e:
                vollog.warning(f"Process at {proc.vol.offset:#x} could not be fully read: {e}")

    def _active_fibers(self, kernel, proc, memory):
        """Threads that are fibers: {fiber address: (tid, raw or None, (rip, registers, base, limit))}."""
        found = {}
        for t in threads.Threads.list_threads(self.context, kernel, proc):
            try:
                teb, tid = int(t.Tcb.Teb), int(t.Cid.UniqueThread)
            except exceptions.InvalidAddressException:
                continue
            if not teb:
                continue
            flags, data = memory.read(teb + TEB_SAMEFLAGS, 2), memory.read(teb + TEB_STACK, 0x30)
            if not data:
                vollog.info(f"TEB of thread {tid} is not in RAM")
                continue
            if q(data, TEB_SELF - TEB_STACK) != teb:  # a healthy TEB holds its own address
                vollog.warning(f"TEB {teb:#x} of thread {tid} holds {q(data, TEB_SELF - TEB_STACK):#x} instead of its own address, thread skipped"
                               f" (exit time {t.get_exit_time()}, page entry {page_entry(memory.layer, teb):#x})")
                continue
            addr, raw = current_fiber(flags, q(data, TEB_FIBERDATA - TEB_STACK), q(data, 0), memory.read)
            if not addr:
                continue
            try:  # live limits come from the TEB; the fiber object's copy is old
                trap = t.Tcb.TrapFrame.dereference()
                regs = [None] * 16
                regs[3:8] = [int(getattr(trap, n)) for n in ("Rbx", "Rsp", "Rbp", "Rsi", "Rdi")]
                live = (int(trap.Rip), regs, q(data, 0), q(data, 8))
            except (exceptions.InvalidAddressException, AttributeError):
                live = (0, [None] * 4 + [0], 0, 0)
            found[addr] = (tid, raw, live)
        return found

    @staticmethod
    def _dormant_fibers(memory, secrets):
        """Fibers that are not running. The cookie proves they belong to this process. If no
        active fiber gives us the cookie secret, a fiber is accepted only when the return
        address at its saved stack pointer matches its saved RIP."""
        hits: Dict[int, bytes] = {}
        for r in memory.regions:
            if r.file or r.end - r.start > MAX_REGION:
                continue
            for start, buf in memory.runs(r):
                hits.update(candidates(buf, start))
        if secrets:
            return {a: raw for a, raw in hits.items() if cookie_base(a, raw) in secrets}, True
        proven = set()
        for a, raw in hits.items():
            top = memory.read(q(raw, O_RSP), 8)
            if q(raw, O_RIP) and top and q(top, 0) == q(raw, O_RIP) and q(raw, O_DEALLOC) < q(raw, O_LIMIT):
                proven.add(cookie_base(a, raw))
        return {a: raw for a, raw in hits.items() if cookie_base(a, raw) in proven}, False

    def _process(self, kernel, proc, pid, protections):
        layer = self.context.layers[proc.add_process_layer()]
        name = utility.array_to_string(proc.ImageFileName)
        regions = []
        for v in proc.get_vad_root().traverse():
            regions.append(Region(int(v.get_start()), int(v.get_end()), region_file(v), v))
        memory = ProcessMemory(self.context, layer, regions)

        active = self._active_fibers(kernel, proc, memory)
        if not active and not self.config.get("orphans"):
            return
        secrets = {cookie_base(a, raw) for a, (_, raw, _) in active.items() if raw}
        dormant, confirmed = self._dormant_fibers(memory, secrets)

        for addr in sorted(set(active) | set(dormant)):
            tid, note, recovery, frame, walked = 0, "", "-", None, False
            if addr in active:
                tid, raw, (rip, regs, base, limit) = active[addr]
                rsp = regs[4]
                state, code = ACTIVE, None
                if limit <= rsp < base:
                    frame, walked = walk_stack(memory, rip, regs, base, live=True)
                    old = None if frame else find_unbacked_frame(memory, rsp, base)
                    frame = frame if walked else old
                    note = "No code without a file found on the live stack"
                    if walked and old:
                        note += LEFTOVER.format(old)
                else:
                    note = "Live stack could not be read"
                if raw is None:
                    note += f"; fiber object not in RAM (page entry {page_entry(layer, addr):#x})"
            else:
                raw = dormant[addr]
                rsp, base = q(raw, O_RSP), q(raw, O_BASE)
                state, code, above = resume_address(raw, memory.read, memory.no_file)
                if state == UNKNOWN and not above and not memory.region(rsp):
                    state, gone = STALE, "its stack was freed"  # DeleteFiber frees the stack
                else:
                    gone = "its stack has been used again"
                if state == STALE:
                    note = f"Left over from a deleted fiber, {gone}"
                    top = memory.read(rsp, 8)
                    if top and memory.unbacked_code(q(top, 0)):
                        note += "; WARNING: its resume slot points to code with no file behind it"
                elif state == UNKNOWN:
                    note = f"Saved RIP {q(raw, O_RIP):#x} could not be followed" if above else "Its saved stack is not in RAM"
                elif code is None:
                    note = "Code address is not in RAM"
                elif memory.unbacked_code(code):
                    frame, recovery = code, "saved state"
                elif not memory.region(code):
                    note = "WARNING: no memory region found for this code, the image may be damaged"
                elif not memory.region(code).file:
                    note = "WARNING: code has no file behind it, but its page is not in RAM or not executable"
                elif state == SWITCHED_OUT:
                    note = "Code belongs to files"
                else:
                    note = "Never run; its code belongs to a file"
                if state == UNKNOWN and above:
                    frame = find_unbacked_frame(memory, above, base)
                elif frame is None and code and above and after_call(code, memory.read):
                    regs = [q(raw, O_RAX + 8 * n) for n in range(16)]
                    regs[4] = above
                    frame, walked = walk_stack(memory, code, regs, base)
                    old = None if frame else find_unbacked_frame(memory, above, base)
                    if not walked:
                        frame = old
                    elif old:
                        note += LEFTOVER.format(old)
            if frame is not None:
                code = frame
                recovery = "saved state" if recovery == "saved state" else "stack walk" if walked else "stack search"
                note = {NEVER_RUN: "Created but never run; its start address has no file behind it",
                        ACTIVE: "Running code with no file behind it",
                        SWITCHED_OUT: "Paused in code with no file behind it",
                        UNKNOWN: "Stack leads to code with no file behind it"}[state]
                page = memory.read(code & ~0xFFF, PAGE)
                if page is None:
                    note += "; WARNING: this code page is not in RAM"
                elif not any(page):
                    note += "; WARNING: this code page is empty, it may have been lost during capture"
                elif state == NEVER_RUN:
                    note += "; the code itself cannot be checked"
                elif not after_call(code, memory.read):
                    note += "; WARNING: no call instruction before this address, the page may have changed during capture"
            elif self.config.get("suspicious"):
                continue
            if not confirmed and addr in dormant and addr not in active:
                note += "; cookie could not be checked against an active fiber"

            region = memory.region(code) if code else None
            protection = region.vad.get_protection(protections, vadinfo.winnt_protections) if region else "-"
            dumped = "-"
            if frame is not None and self.config.get("dump") and region:
                dumped, missing = self._dump(memory, region, pid, addr)
                if missing:
                    note += f"; {missing} pages of the saved region were not in RAM and are filled with zeros"
            shown = ()
            if self.config.get("code"):
                shown = self._show(memory, code) if frame is not None else (
                    renderers.NotApplicableValue(), renderers.NotApplicableValue())
            yield 0, (pid, name, tid, format_hints.Hex(addr), state, format_hints.Hex(rsp),
                      format_hints.Hex(code or 0), format_hints.Hex(region.start if region else 0),
                      protection, region.file if region and region.file else "-",
                      frame is not None, recovery, note, dumped, *shown)

    @staticmethod
    def _show(memory, code):
        """The bytes and instructions at the address where the fiber continues."""
        data = memory.read(code, min(64, PAGE - (code & 0xFFF)))
        if data is None:
            return renderers.UnreadableValue(), renderers.UnreadableValue()
        data = data[:max(16, len(data.rstrip(b"\0")))]  # leave out a long empty tail
        return format_hints.HexBytes(data), renderers.Disassembly(data, code, "intel64")

    def _dump(self, memory, region, pid, fiber) -> Tuple[str, int]:
        """Save the region. Returns the file name and how many pages were missing."""
        missing = 0
        size = min(region.end - region.start + 1, MAX_DUMP)
        try:
            with self.open(f"pid.{pid}.fiber.{fiber:#x}.region.{region.start:#x}.dmp") as f:
                for page in range(region.start, region.start + size, PAGE):
                    data = memory.read(page, PAGE)
                    missing += data is None
                    f.write(data or b"\0" * PAGE)
                return f.preferred_filename, missing
        except OSError as e:
            vollog.error(f"Could not save region {region.start:#x}: {e}")
            return "Error, see log", 0

    def run(self):
        extra = [("Hexdump", format_hints.HexBytes), ("Disasm", renderers.Disassembly)] if self.config.get("code") else []
        return renderers.TreeGrid(
            [("PID", int), ("Process", str), ("TID", int), ("Fiber", format_hints.Hex), ("State", str),
             ("RSP", format_hints.Hex), ("Code", format_hints.Hex), ("Region", format_hints.Hex),
             ("Protection", str), ("File", str), ("Suspicious", bool), ("Recovery", str),
             ("Evidence", str), ("File output", str)] + extra, self._generator())

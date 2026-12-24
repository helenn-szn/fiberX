"""Compiles a real Windows program, runs it in a CPU emulator, and checks at every function that the
stack walk finds exactly the callers that really made the calls. Needs mingw-w64 and unicorn."""
import os, struct, subprocess, sys, tempfile
sys.path.insert(0, "plugins")
import fiberx as f
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
from unicorn import x86_const as x

SOURCE = r"""
#define N __attribute__((noinline))
volatile long long sink;
N long long leaf(long long a) { return a * 3 + sink; }
N long long small(long long a) { return leaf(a) + a; }
N long long saves(long long a, long long b, long long c, long long d) {
    long long e = small(a), g = small(b + e), h = small(c + g), i = small(d + h);
    return e + g + h + i + a * b * c * d + small(e * g * h * i); }
N long long large(long long a) { volatile char buf[3000]; buf[a & 1023] = a; return saves(a, 2, 3, 4) + buf[5]; }
N long long moving(long long a) { volatile char *p = __builtin_alloca((a & 63) + 100); p[3] = a; return large(a) + p[3] + saves(a, 1, 1, 1); }
N double floats(double a, long long b) { double c = a * 1.5; c += moving(b); return c * a + moving(b + 1); }
N long long again(long long n) { return n ? again(n - 1) * 2 + (long long)floats(n, n) : 1; }
__declspec(dllexport) long long start(long long a) { return again(3) + a; }
"""
BASE, STACK, STOP = 0x180000000, 0x7F0000000, 0x111000
REGS = [getattr(x, "UC_X86_REG_" + n) for n in "RAX RCX RDX RBX RSP RBP RSI RDI R8 R9 R10 R11 R12 R13 R14 R15".split()]

def run(level):
    with tempfile.TemporaryDirectory() as d:
        src, dll = os.path.join(d, "a.c"), os.path.join(d, "a.dll")
        with open(src, "w") as h: h.write(SOURCE)
        subprocess.run(["x86_64-w64-mingw32-gcc", level, "-fno-inline", "-shared", "-nostdlib", "-Wl,-e,start", "-o", dll, src, "-lgcc"], check=True)
        with open(dll, "rb") as h: data = h.read()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    count, optional = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(BASE, 0x100000); uc.mem_map(STACK, 0x100000); uc.mem_map(STOP, 0x1000)
    uc.mem_write(BASE, data[:0x400])
    for i in range(count):
        va, size, off = struct.unpack_from("<III", data, pe + 24 + optional + i * 40 + 12)
        uc.mem_write(BASE + va, data[off:off + size])

    class Memory:
        def region(self, a): return f.Region(BASE, BASE + 0xFFFFF, "a.dll", None) if BASE <= a < BASE + 0x100000 else None
        def unbacked_code(self, a): return False
        def read(self, a, n): return bytes(uc.mem_read(a, n))
    memory, calls, seen = Memory(), [], [0, 0]
    top = STACK + 0xFF000                    # the caller's address there is 0: the bottom of the stack

    def step(_, rip, size, __):
        code = bytes(uc.mem_read(rip, size))
        if calls and calls[-1] == rip: calls.pop()
        elif not code.startswith(b"\xe8"): return
        # Check at every call, and at every return address, where a paused fiber can be.
        regs = [uc.reg_read(r) for r in REGS]
        where, found = rip, []
        while where:
            where = f.unwind(memory, where, regs, leaf=False)
            assert where is not None, f"{level}: walk stopped after {len(found)} of {len(calls)} callers at {rip:#x}"
            if where: found.append(where)
        assert found == calls[::-1], f"{level}: at {rip:#x} found {[hex(a) for a in found]}, real {[hex(a) for a in calls[::-1]]}"
        seen[0] += 1; seen[1] = max(seen[1], len(calls))
        if code.startswith(b"\xe8"): calls.append(rip + size)
    uc.hook_add(UC_HOOK_CODE, step)
    uc.reg_write(x.UC_X86_REG_RSP, top); uc.reg_write(x.UC_X86_REG_RCX, 7)
    entry = BASE + struct.unpack_from("<I", data, pe + 24 + 16)[0]
    run_until_zero(uc, entry)
    return seen

def run_until_zero(uc, entry):
    try: uc.emu_start(entry, 0)
    except Exception as e:
        if uc.reg_read(x.UC_X86_REG_RIP): raise e

for level in ("-O0", "-O1", "-O2", "-Os"):
    n, depth = run(level)
    assert n > 100 and depth >= 7
    print(f"{level}: {n} places checked, up to {depth} callers deep, all correct")

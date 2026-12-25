"""Synthetic tests: prove the parsing logic, NOT that it works on real Windows memory."""
import sys, struct, random
sys.path.insert(0, "plugins")
import fiberx as f
SECRET, HEAP, SW, CODE = 0x1122334455667788, 0x20000000000, 0x7FFACA24B463, 0x1A0000000E
def fiber(addr, base, rip, rsp, secret=SECRET, flags=0x10000B, rcx=0):
    r = bytearray(f.SIZE)
    for o, v in ((f.O_BASE, base), (f.O_LIMIT, base-0x3000), (f.O_DEALLOC, base-0x10000), (f.O_RIP, rip), (f.O_RSP, rsp),
                 (f.O_RCX, rcx), (f.O_COOKIE, secret ^ base ^ addr)): struct.pack_into("<Q", r, o, v)
    struct.pack_into("<I", r, f.O_FLAGS, flags)
    return bytes(r)
random.seed(1); heap = bytearray(random.randbytes(0x400000))
want = {HEAP+0x1230: (0, 0x50000F00, 0x10000B), HEAP+0x9A40: (SW, 0x50000E00, 0x10000B), HEAP+0x15000: (SW, 0x50000E00, 0x10000F)}
for a, (rip, rsp, fl) in want.items(): heap[a-HEAP:a-HEAP+f.SIZE] = fiber(a, 0x50001000, rip, rsp, flags=fl, rcx=CODE-14)
bad = HEAP+0x20000; heap[0x20000:0x20000+f.SIZE] = fiber(bad, 0x50001000, SW, 0x50000E00, 99)
got = {a: r for a, r in f.candidates(bytes(heap), HEAP) if f.cookie_base(a, r) == SECRET}
assert set(got) == set(want), "finds every real fiber, rejects a wrong cookie and random data"
for rsp, ok in ((0x4FFFDFFF, False), (0x4FFFE000, True), (0x50001000, True), (0x50001008, False)):
    assert f.plausible(fiber(HEAP, 0x50001000, SW, rsp)) == ok, hex(rsp)
junk = fiber(HEAP, 0x50001000, 0xABABABABABABABAB, 0xABABABABABABABAB)
assert f.plausible(junk, active=True) and not f.plausible(junk), "stale registers only excused when active"
stub = bytes.fromhex("534883ec20488bd9488b4b08ff13ebf8")
mem = {(SW, 32): bytes.fromhex("4883c428c3").ljust(32, b"\xcc"), (0x50000E00, 8): struct.pack("<Q", SW),
       (0x50000E30, 8): struct.pack("<Q", CODE), (CODE-7, 7): stub[7:14]}
read = lambda x, n: mem.get((x, n))
a = HEAP+0x9A40
assert f.resume_address(got[a], read) == (f.SWITCHED_OUT, CODE, 0x50000E38)
assert f.resume_address(got[HEAP+0x1230], read) == (f.NEVER_RUN, CODE-14, 0)
for code, up in (("c3", 0), ("4883c428c3", 0x28), ("4881c400010000c3", 0x100), ("4883c4205b5f415ec3", 0x38),
                 ("4889c8c3", None), ("4883c4", None)): assert f.return_slot(bytes.fromhex(code)) == up, code
assert f.resume_address(got[a], lambda x, n: read(x, n) if x == 0x50000E00 else b"\x90" * n) == (f.UNKNOWN, None, 0x50000E08), "never guesses"
assert f.after_call(CODE, read)
# Older Windows saves the caller itself instead of the ending of SwitchToFiber
old = fiber(HEAP, 0x50001000, CODE, 0x50000E00)
slot = {(0x50000E00, 8): struct.pack("<Q", CODE), (CODE - 7, 7): stub[7:14]}
assert f.resume_address(old, lambda x, n: slot.get((x, n)), lambda x: True) == (f.SWITCHED_OUT, CODE, 0x50000E08)
slot[(CODE, 32)] = bytes.fromhex("8b0560d600004883c428c3").ljust(32, b"\xcc")
assert f.resume_address(old, lambda x, n: slot.get((x, n))) == (f.SWITCHED_OUT, CODE, 0x50000E08), "a caller that belongs to a file"
slot[(CODE, 32)] = bytes.fromhex("4883c428c3").ljust(32, b"\xcc")
assert f.resume_address(old, lambda x, n: slot.get((x, n)), lambda x: True)[1] == CODE, "hidden code cannot pass itself off as the ending"
reused = dict(mem); reused[(0x50000E00, 8)] = struct.pack("<Q", 0x1DCF9CA0D52)
assert f.resume_address(got[a], lambda x, n: reused.get((x, n))) == (f.STALE, None, 0), "a deleted fiber is not followed"
del reused[(0x50000E00, 8)]
assert f.resume_address(got[a], lambda x, n: reused.get((x, n))) == (f.UNKNOWN, None, 0), "never guesses"

class FakeMemory:                      # a private code page and a file-backed one
    pages = {}
    def read(self, a, n): return read(a, n) or self.pages.get(a)
    def unbacked_code(self, a): return a & ~0xFFF == CODE & ~0xFFF
m = FakeMemory(); page = bytearray(0x1000)
struct.pack_into("<Q", page, 0x808, 0x7FF700001234); struct.pack_into("<Q", page, 0x900, CODE)
m.pages = {0x50000000: bytes(page)}
assert f.find_unbacked_frame(m, 0x50000800, 0x50001000) == CODE
assert f.find_unbacked_frame(m, 0x50000908, 0x50001000) is None, "ignores stack below the start"
struct.pack_into("<Q", page, 0x900, CODE + 1); m.pages = {0x50000000: bytes(page)}
assert f.find_unbacked_frame(m, 0x50000800, 0x50001000) is None, "needs a real return address"
# The flag and the pointer are on different pages, so either can be junk in an image of a running computer
yes, no = b"\x04\x00", b"\x20\x04"; live = got[a]; there = lambda x, n: live if x == a else None
assert f.current_fiber(yes, a, 0x50001000, there) == (a, live)
assert f.current_fiber(yes, 0x1E00, 0x50001000, there) == (0, None), "an ordinary thread, seen on a real Windows 11 laptop"
assert f.current_fiber(yes, 0, 0x50001000, there) == (0, None), "converted back to a thread"
assert f.current_fiber(no, a, 0x50001000, there) == (a, live) and f.current_fiber(None, a, 0x50001000, there) == (a, live), "junk or missing flag"
assert f.current_fiber(yes, HEAP, 0x50001000, there) == (HEAP, None), "a fiber whose page is not in RAM"
assert f.current_fiber(no, HEAP, 0x50001000, there) == (0, None) == f.current_fiber(None, HEAP, 0x50001000, there)
assert f.current_fiber(no, HEAP, 0x50001000, lambda x, n: b"\xAB" * n) == (0, None), "a pointer to something else"
assert f.current_fiber(no, a, 0x70001000, there) == (0, None), "no flag and another stack"
print("all synthetic tests passed")

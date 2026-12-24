"""Synthetic tests: prove the parsing logic, NOT that it works on real Windows memory."""
import sys, struct, random
sys.path.insert(0, "plugins")
import fiberscan_poc as f
SECRET, HEAP, SW, CODE = 0x1122334455667788, 0x20000000000, 0x7FFACA24B463, 0x1A0000000E
def fiber(addr, base, rip, rsp, secret=SECRET):
    r = bytearray(f.SIZE)
    for o, v in ((f.O_BASE, base), (f.O_LIMIT, base-0x3000), (f.O_RIP, rip), (f.O_RSP, rsp),
                 (f.O_COOKIE, secret ^ base ^ addr)): struct.pack_into("<Q", r, o, v)
    return bytes(r)
random.seed(1); heap = bytearray(random.randbytes(0x400000))
want = {HEAP+0x1230: (0, 0x50000F00), HEAP+0x9A40: (SW, 0x50000E00)}
for a, (rip, rsp) in want.items(): heap[a-HEAP:a-HEAP+f.SIZE] = fiber(a, 0x50001000, rip, rsp)
bad = HEAP+0x20000; heap[0x20000:0x20000+f.SIZE] = fiber(bad, 0x50001000, SW, 0x50000E00, 99)
for rsp, ok in ((0x4FFFDFFF, False), (0x4FFFE000, True), (0x50001000, True), (0x50001008, False)):
    assert f.plausible(fiber(HEAP, 0x50001000, SW, rsp)) == ok, hex(rsp)
junk = fiber(HEAP, 0x50001000, 0xABABABABABABABAB, 0xABABABABABABABAB)
assert f.plausible(junk, active=True) and not f.plausible(junk), "stale registers only excused when active"
got = dict(f.scan(bytes(heap), HEAP, SECRET))
assert set(got) == set(want), "finds both real fibers, rejects wrong cookie and random data"
a = HEAP+0x9A40; assert f.cookie_base(a, got[a]) == SECRET
stub = bytes.fromhex("534883ec20488bd9488b4b08ff13ebf8")
mem = {(SW, 32): bytes.fromhex("4883c428c3").ljust(32, b"\xcc"), (0x50000E00, 8): struct.pack("<Q", SW), (0x50000E30, 8): struct.pack("<Q", CODE), (CODE-7, 7): stub[7:14]}
read = lambda x, n: mem.get((x, n))
assert f.resume_address(got[a], read) == ("SWITCHED_OUT", CODE)
assert f.resume_address(got[HEAP+0x1230], read) == ("NEVER_RUN", None)
for code, up in (("c3", 0), ("4883c428c3", 0x28), ("4881c400010000c3", 0x100), ("4883c4205b5f415ec3", 0x38),
                 ("4889c8c3", None), ("4883c4", None)): assert f.return_slot(bytes.fromhex(code)) == up, code
assert f.resume_address(got[a], lambda x, n: b"\x90" * n) == ("UNKNOWN_RIP", None), "never guesses"
assert f.after_call(CODE, read)
print("all synthetic tests passed")

"""Runs the script's page check against Volatility's own x64 memory layer and a tiny fake RAM image."""
import sys, struct
sys.path.insert(0, "plugins")
from volatility3.framework import contexts
from volatility3.framework.layers import intel, physical

def build():
    ram = bytearray(0x9000)
    def put(table, index, value): struct.pack_into("<Q", ram, table + index * 8, value)
    for a, b in ((0x1000, 0x2000), (0x2000, 0x3000), (0x3000, 0x4000)): put(a, 0, b | 7)
    put(0x4000, 0x10, 0x5000 | 7)              # 0x10000: executable
    put(0x4000, 0x11, 0x6000 | 7 | 1 << 63)    # 0x11000: not executable
    put(0x4000, 0x13, 0x7000 | 1 << 11 | 3 << 5)  # 0x13000: transition page, execute-read
    put(0x4000, 0x14, 0x8000 | 1 << 11 | 4 << 5)  # 0x14000: transition page, read-write
    put(0x4000, 0x15, 1 << 10)                 # 0x15000: trimmed; shared entry lives at 0x10800
    struct.pack_into("<Q", ram, 0x5800, 0x7000 | 1)
    ram[0x7123:0x712B] = b"SHAREDPG"
    ctx = contexts.Context()
    ctx.add_layer(physical.BufferDataLayer(ctx, "phys", "phys", bytes(ram)))
    ctx.config["l.memory_layer"] = "phys"; ctx.config["l.page_map_offset"] = 0x1000
    return ctx, intel.WindowsIntel32e(ctx, "l", "l")

if __name__ == "__main__":
    ctx, layer = build()
    print("raw return value:", type(layer._translate_entry(0x10000)).__name__, layer._translate_entry(0x10000))
    import fiberx as f
    got = [f.entry_executable(f.page_entry(layer, a)) for a in (0x10123, 0x11123, 0x12123, 0x13123, 0x14123)]
    assert got == [True, False, None, True, False], got
    class Vad: FirstPrototypePte = 0x10800
    mem = f.ProcessMemory(ctx, layer, [f.Region(0x15000, 0x15FFF, "x.dll", Vad()), f.Region(0x10000, 0x14FFF, None, None)])
    assert mem.read(0x15123, 8) == b"SHAREDPG" and mem.executable(0x15123) is True
    assert mem.read(0x14FFC, 0x12F)[-8:] == b"SHAREDPG", "reads across a normal and a trimmed page"
    assert mem.unbacked_code(0x10010) and not mem.unbacked_code(0x11010) and not mem.unbacked_code(0x15010)
    assert [(s, len(d)) for s, d in mem.runs(mem.regions[1])] == [(0x10000, 0x2000), (0x13000, 0x2000)]
    assert mem.read(0x16000, 8) is None

    class Flags:
        def __init__(self, kind, name=None): self.kind, self.name = kind, name
        u = property(lambda s: s); VadFlags = u; VadType = property(lambda s: s.kind)
        def has_member(self, m): return False
        def get_file_name(self): return self.name
    assert f.region_file(Flags(2, "a.dll")) == "a.dll" and f.region_file(Flags(2)) and f.region_file(Flags(0)) is None
    print("page permission and shared page tests passed")

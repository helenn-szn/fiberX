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
    ctx = contexts.Context()
    ctx.add_layer(physical.BufferDataLayer(ctx, "phys", "phys", bytes(ram)))
    ctx.config["l.memory_layer"] = "phys"; ctx.config["l.page_map_offset"] = 0x1000
    return intel.WindowsIntel32e(ctx, "l", "l")

if __name__ == "__main__":
    layer = build()
    print("raw return value:", type(layer._translate_entry(0x10000)).__name__, layer._translate_entry(0x10000))
    import fiberscan_poc as f
    if hasattr(f, "is_executable"):
        got = [f.is_executable(layer, a) for a in (0x10123, 0x11123, 0x12123, 0x13123, 0x14123)]
        assert got == [True, False, None, True, False], got
        print("page permission tests passed")

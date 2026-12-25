"""Temporary: explains what every fiber of the chosen programs is paused in."""
import capstone
from volatility3.framework import renderers
from volatility3.framework.objects import utility
from volatility3.plugins.windows import pslist, vadinfo
from volatility3.plugins import fiberx as f

class FiberDebug(f.FiberX):
    def _generator(self):
        kernel = self.config["kernel"]; module = self.context.modules[kernel]
        prot = vadinfo.VadInfo.protect_values(self.context, module.layer_name, module.symbol_table_name)
        for proc in pslist.PsList.list_processes(self.context, kernel):
            name = utility.array_to_string(proc.ImageFileName)
            if name.lower()[:9] not in ("smartscre", "nissrv.ex", "msmpeng.e"): continue
            try: self.look(kernel, proc, name, prot)
            except Exception as e: print("DBG error", name, repr(e))
        return; yield

    def look(self, kernel, proc, name, prot):
        layer = self.context.layers[proc.add_process_layer()]
        regions = [f.Region(int(v.get_start()), int(v.get_end()), f.region_file(v), v) for v in proc.get_vad_root().traverse()]
        m = f.ProcessMemory(self.context, layer, regions)
        def place(a):
            r = m.region(a)
            if not r: return f"{a:#x} nowhere"
            x = m.executable(a)
            return f"{a:#x} {(r.file or 'NOFILE ' + r.vad.get_protection(prot, vadinfo.winnt_protections)).split(chr(92))[-1]}+{a - r.start:#x} exec={x}"
        active = self._active_fibers(kernel, proc, m)
        secrets = {f.cookie_base(a, raw) for a, (_, raw, _) in active.items() if raw}
        dormant, _ = self._dormant_fibers(m, secrets)
        print(f"DBG === {name} pid {int(proc.UniqueProcessId)} active {len(active)} dormant {len(dormant)}")
        loose = [r for r in regions if not r.file and "EXECUTE" in r.vad.get_protection(prot, vadinfo.winnt_protections)]
        for r in loose: print(f"DBG region {r.start:#x}-{r.end:#x} {r.vad.get_protection(prot, vadinfo.winnt_protections)}")
        seen = {}
        for a, raw in sorted(dormant.items()):
            state, code, above = f.resume_address(raw, m.read)
            base = f.q(raw, f.O_BASE)
            head = None
            if code and m.region(code) and m.region(code).file:
                r = m.region(code); head = f.function_entry(m, r.start, code - r.start)
            hits, frames = [], []
            for page in range(above & ~0xFFF, min(base, above + 0x8000), 0x1000) if above else ():
                data = m.read(page, 0x1000)
                if not data: hits.append("(page missing)"); continue
                for o in range(max(0, above - page + 7 & ~7), 0x1000, 8):
                    v = f.q(data, o)
                    if 0x10000 < v < f.USER_MAX and m.executable(v) and f.after_call(v, m.read):
                        line = f"+{page + o - above:#x}: {place(v)}"
                        frames.append(line)
                        if m.unbacked_code(v): hits.append(line); seen[v] = 1
            regs = [f.q(raw, f.O_RAX + 8 * n) for n in range(16)]; regs[4] = above; chain, rip = [], code
            for _ in range(40):
                if not rip: break
                chain.append(place(rip))
                rip = f.unwind(m, rip, regs, False)
            print(f"DBG fiber {a:#x} {state} base {base:#x} limit {f.q(raw, f.O_LIMIT):#x} above {above:#x} code {place(code) if code else code} record {head}")
            print(f"DBG   chain ({'bottom' if rip == 0 else 'stopped'}): " + " | ".join(chain[:14]))
            if hits: print("DBG   HITS " + " ; ".join(hits[:10])); print("DBG   STACK " + " | ".join(frames[:45]))
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        for v in list(seen)[:6]:
            data = m.read(v - 64, 128) or m.read(v, 64)
            print(f"DBG CODE at {v:#x}: {(m.read(v & ~0xFFF, 64) or b'').hex()}")
            for i in md.disasm(m.read(v, 64) or b"", v): print("DBG    ", hex(i.address), i.mnemonic, i.op_str)
            print("DBG   before:", data[:64].hex() if data else None)
        for r in loose[:8]:
            for page in range(r.start, min(r.end, r.start + 0x40000), 0x1000):
                d = m.read(page, 0x1000)
                if d and any(d): print(f"DBG loose {page:#x} {d[:96].hex()} | strings", [s.decode() for s in __import__('re').findall(rb'[ -~]{8,}', d)][:6]); break

    def run(self):
        return renderers.TreeGrid([("x", int)], self._generator())

"""Runs Volatility's own malware plugins on a demo sample and shows which of our nine test programs each one points at.
Also measures how long Fiber-X takes and how much memory it uses. Usage: compare_plugins.py demo.elf"""
import collections, json, os, re, resource, subprocess, sys, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODES = ("dormant", "running", "never", "rwx", "nested", "orphan", "benign", "many", "jit")
PLUGINS = {  # plugin: which of its rows count as a finding (these list only suspicious items unless a test is given)
    "windows.malware.malfind": None, "windows.malware.suspicious_threads": None, "windows.malware.hollowprocesses": None,
    "windows.malware.processghosting": None,
    "windows.malware.pebmasquerade": lambda r: r["PEB_ImageFilePath_Spoofed"] or r["PEB_CommandLine_Spoofed"], "windows.malware.direct_system_calls": None,
    "windows.malware.indirect_system_calls": None, "windows.suspended_threads": None,
    "windows.malware.ldrmodules": lambda r: r["InLoad"] is False and r["InMem"] is False,
    "windows.malware.psxview": lambda r: r["pslist"] is False or r["psscan"] is False}

def vol(image, plugin, *options):
    start, before = time.time(), resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    p = subprocess.run(["vol", "-q", "-r", "json", "-p", os.path.join(ROOT, "plugins"), "-f", image, plugin, *options], capture_output=True, text=True, timeout=1200)
    return p, time.time() - start, max(before, resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)

def main():
    image = sys.argv[1]; vol(image, "windows.info")  # prepares the symbols, so they do not count in the times
    for options in (("--suspicious",), ("--suspicious", "--orphans")):
        p, seconds, peak = vol(image, "fiberx.FiberX", *options)
        print(f"TIME {' '.join(options)}: {seconds:.0f} s, highest memory so far {peak / 1024:.0f} MB, {len(json.loads(p.stdout))} rows", flush=True)
    pids = {r["PID"]: re.search(r"fiber_demo\.exe\"?\s+(\w+)", r["Args"] or "")[1] for r in json.loads(vol(image, "windows.cmdline")[0].stdout) if r["Process"].startswith("fiber_demo") and r["Args"]}
    assert sorted(pids.values()) == sorted(MODES), pids
    one = next(str(p) for p, m in pids.items() if m == "dormant")
    print(f"TIME one program with --pid: {vol(image, 'fiberx.FiberX', '--pid', one)[1]:.0f} s", flush=True)
    for plugin, test in {"fiberx.FiberX": lambda r: r["Suspicious"], **PLUGINS}.items():
        p, seconds, _ = vol(image, plugin, *(["--orphans"] if plugin.startswith("fiberx") else []))
        if p.returncode: print(f"COMPARE {plugin}: DID NOT RUN {p.stderr.strip()[-600:]}", flush=True); continue
        rows = json.loads(p.stdout)
        if rows and not any(k.lower() in ("pid", "process id") for k in rows[0]): print(f"COMPARE {plugin}: no PID column {list(rows[0])}"); continue
        key = next((k for k in (rows[0] if rows else {}) if k.lower() in ("pid", "process id")), None)
        hits = collections.Counter(pids[r[key]] for r in rows if r[key] in pids and (test is None or test(r)))
        other = sum(1 for r in rows if r[key] not in pids and (test is None or test(r)))
        print(f"COMPARE {plugin}: hides code {[m for m in MODES[:6] if hits[m]]}, normal {[m for m in MODES[6:] if hits[m]]}, rows for other programs {other}, {seconds:.0f} s", flush=True)

if __name__ == "__main__": main()

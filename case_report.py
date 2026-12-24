"""Tells the story behind a flagged fiber: what was typed or pasted, what it started, and the hidden code.
Usage: python case_report.py memory.raw [--json report.json]
Joins existing Volatility plugins (printkey, pslist, cmdline) with Fiber-X. Every line shows its evidence."""
import argparse, datetime, json, mmap, subprocess, sys

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"
WINDOW = datetime.timedelta(seconds=15)

def when(text):
    try: return datetime.datetime.fromisoformat(str(text))
    except ValueError: return None

def words(text):
    return " ".join(str(text).replace('"', " ").lower().split())

def run_commands(rows):
    """Commands typed or pasted into Win+R: [(text, time the list last changed, is it the newest)]."""
    keys = {}
    for r in rows:
        if str(r.get("Key", "")).lower().endswith("runmru") and r.get("Name"):
            keys.setdefault((r.get("Hive Offset"), r["Key"]), (when(r.get("Last Write Time")), {}))[1][str(r["Name"])] = str(r.get("Data", "")).strip('"')
    out = []
    for changed, values in keys.values():
        order = values.pop("MRUList", "")
        for name, text in values.items():
            if len(name) == 1: out.append((text[:-2] if text.endswith("\\1") else text, changed, order[:1] == name))
    return out

def ancestors(pid, procs):
    """The process and its parents. A parent must be older than its child, because Windows reuses numbers."""
    chain, seen = [], set()
    while pid in procs and pid not in seen:
        p = procs[pid]
        if chain and p["start"] and chain[-1]["start"] and p["start"] > chain[-1]["start"]: break
        chain.append(p); seen.add(pid); pid = p["parent"]
    return chain[::-1]

def link(command, chain):
    """How well a Win+R command explains a process: (strength, process, reason)."""
    text, changed, newest = command
    for p in chain:
        same = len(words(text)) > 3 and words(p["command"]).endswith(words(text).split(" ", 1)[-1])
        near = newest and changed and p["start"] and abs(p["start"] - changed) <= WINDOW
        started_by_desktop = any(a["name"].lower() == "explorer.exe" and a["pid"] == p["parent"] for a in chain)
        if same and near and started_by_desktop: return "STRONG", p, "same text, same moment, started by the desktop"
        if same: return "MEDIUM", p, "same text"
        if near and started_by_desktop: return "WEAK", p, "same moment only"
    return None

def leftover(image, p):
    """If the registry key cannot be read, look for a copy of its record elsewhere in the image.
    Windows ends every Win+R entry with \\1, which a normal command line does not have."""
    text = p["command"].split('" ', 1)[-1] if p["command"].startswith('"') else p["command"].partition(" ")[2]
    if len(text) < 12: return False
    with open(image, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
        return m.find((text + "\\1").encode("utf-16-le")) != -1

def build(fibers, processes, commands, runs, image=None):
    lines = {int(r["PID"]): str(r.get("Args") or "") for r in commands}
    procs = {int(r["PID"]): {"pid": int(r["PID"]), "parent": int(r["PPID"]), "name": str(r["ImageFileName"]),
                             "start": when(r["CreateTime"]), "command": lines.get(int(r["PID"]), "")} for r in processes}
    cases = []
    for pid in sorted({int(f["PID"]) for f in fibers if f["Suspicious"]}):
        chain = ancestors(pid, procs)
        links = [(l, c) for c in run_commands(runs) for l in [link(c, chain)] if l]
        links.sort(key=lambda x: ("STRONG", "MEDIUM", "WEAK").index(x[0][0]))
        if not links and image:
            for parent, p in zip(chain, chain[1:]):
                if parent["name"].lower() == "explorer.exe" and leftover(image, p):
                    links = [(("MEDIUM", p, "same text with the Run box's own ending, found outside the registry; time unknown"), (p["command"], None, False))]
        cases.append({"chain": chain, "paste": links[0] if links else None, "fibers": [f for f in fibers if int(f["PID"]) == pid and f["Suspicious"]]})
    return cases

def tell(case):
    out, n = [], 0
    def step(text, *evidence):
        nonlocal n
        n += 1; out.append(f"{n}. {text}"); out.extend(f"     {e}" for e in evidence)
    chain = case["chain"]
    if case["paste"]:
        (strength, p, why), (text, changed, _) = case["paste"]
        step("A command was entered in the Windows Run box (Win+R)", f"command:  {text}", f"evidence: RunMRU registry key, last changed {changed}" if changed else "evidence: a leftover copy of the Run box record in RAM", f"link:     {strength} ({why})")
        chain = chain[next(i for i, x in enumerate(chain) if x["pid"] == p["pid"]):]
    else:
        out.append("No matching Win+R command was found. It may have started another way, or the record is not in RAM.")
        start = next((i for i, p in enumerate(chain) if p["name"].lower() == "explorer.exe"), None)
        if start is not None and chain[start + 1:]:
            out.append(f"{chain[start + 1]['name']} was started by the desktop (explorer.exe), which fits Win+R, a shortcut or a double-click.")
            chain = chain[start + 1:]
        else: chain = chain[-2:]
    for p in chain: step(f"{p['name']} started (process {p['pid']}, parent {p['parent']})", f"time:     {p['start']}", f"command:  {p['command'] or 'not in RAM'}")
    for f in case["fibers"]:
        step("Code with no file behind it was found in a fiber", f"fiber:    {int(f['Fiber']):#x}, {f['State']}", f"code:     {int(f['Code']):#x} in region {int(f['Region']):#x}", f"evidence: {f['Evidence']} ({f['Recovery']})")
    out.append("This shows what ran. It does not prove intent, and it cannot tell who typed or pasted the command.")
    return "\n".join(out)

def vol(args, plugin, *extra):
    p = subprocess.run([args.vol, "-q", "-r", "json", "-p", "plugins", "-f", args.image, plugin, *extra], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if p.returncode: sys.exit(f"{plugin} failed: {p.stderr[-800:]}")
    def flat(rows):
        for r in rows: yield r; yield from flat(r.get("__children") or [])
    return list(flat(json.loads(p.stdout)))

def main():
    a = argparse.ArgumentParser(description=__doc__.splitlines()[0]); a.add_argument("image"); a.add_argument("--json"); a.add_argument("--vol", default="vol"); args = a.parse_args()
    fibers = vol(args, "fiberx.FiberX", "--suspicious", "--orphans")
    cases = build(fibers, vol(args, "windows.pslist"), vol(args, "windows.cmdline"), vol(args, "windows.registry.printkey", "--key", RUN_KEY), args.image) if fibers else []
    if not cases: print("No fibers leading to code without a file were found.")
    for i, c in enumerate(cases, 1): print(f"=== Case {i}: {c['chain'][-1]['name'] if c['chain'] else 'unknown process'} ===\n{tell(c)}\n")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f: json.dump(cases, f, indent=1, default=str)

if __name__ == "__main__":
    main()

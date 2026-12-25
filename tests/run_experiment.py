"""Runs Fiber-X and the existing plugins on one image, then checks the answers against what
Windows itself reported. Exits with an error unless every check passes."""
import argparse, collections, json, os, re, subprocess, sys, time

# mode: (expected state, should be flagged, where the code address comes from)
MODES = {
    "dormant": ("SWITCHED_OUT", True, "saved state"), "running": ("ACTIVE", True, "stack search"),
    "never": ("NEVER_RUN", True, "saved state"), "rwx": ("SWITCHED_OUT", True, "saved state"),
    "nested": ("SWITCHED_OUT", True, "stack search"), "orphan": ("SWITCHED_OUT", True, "saved state"),
    "benign": ("SWITCHED_OUT", False, "-"), "many": ("SWITCHED_OUT", False, "-"), "jit": ("SWITCHED_OUT", False, "-"),
}
STUB = bytes.fromhex("534883ec20488bd9488b4b08ff13ebf8")
BASELINE = (("malfind", "windows.malware.malfind"), ("suspicious_threads", "windows.malware.suspicious_threads"),
            ("threads", "windows.threads"), ("vadinfo", "windows.vadinfo"))

def num(v):
    return int(v, 0) if isinstance(v, str) else int(v)

def check_truth(truth):
    """Is the test itself valid? Returns a list of problems."""
    bad = []
    for m in MODES:
        t = truth.get(m)
        if not t:
            bad.append(f"{m}: no ground truth"); continue
        if t["mode"] != m: bad.append(f"{m}: file is for {t['mode']}")
        if bool(t["same_teb_flags"] & 4) == (m == "orphan"): bad.append(f"{m}: HasFiberData is not as expected")
        if m != "orphan" and t["current_fiber"] != (t["test_fiber"] if m == "running" else t["main_fiber"]):
            bad.append(f"{m}: the wrong fiber was active")
        if m == "running" and t["live_return"] != t["stub_return"]:
            bad.append("running: the private code was not on the live stack")
        # a running fiber's saved RIP is stale, so it is recorded but not judged
        if m != "running" and (t["test_saved_rip"] == 0) != (m == "never"):
            bad.append(f"{m}: unexpected saved RIP {t['test_saved_rip']:#x}, bytes {t['rip_bytes'][:20]}")
    return bad

def check_rows(truth, rows):
    """Compare Fiber-X's rows with the truth. Returns a list of problems."""
    bad = []
    for m, (state, flagged, recovery) in MODES.items():
        t = truth[m]
        mine = {num(r["Fiber"]): r for r in rows if num(r["PID"]) == t["pid"]}
        extra = set(t.get("extra", []))
        real = {t["main_fiber"], t["test_fiber"]} - {0} | extra
        gone = mine.pop(t.get("deleted_fiber"), None)  # its record may still be in RAM, but only as a leftover
        if gone and (gone["State"] != "STALE" or gone["Suspicious"]): bad.append(f"{m}: deleted fiber shown as {gone['State']}, flagged={gone['Suspicious']}")
        if set(mine) - real: bad.append(f"{m}: reported fibers that do not exist: {[hex(x) for x in set(mine) - real]}")
        if real - set(mine): bad.append(f"{m}: missed {len(real - set(mine))} of {len(real)} fibers: {[hex(x) for x in sorted(real - set(mine))[:4]]}")
        for a in set(mine) & real - {t["test_fiber"]}:
            if mine[a]["Suspicious"]: bad.append(f"{m}: normal fiber {a:#x} wrongly flagged")
        r = mine.get(t["test_fiber"])
        if r:
            if r["State"] != state: bad.append(f"{m}: state {r['State']}, expected {state}")
            if r["Suspicious"] is not flagged: bad.append(f"{m}: flagged={r['Suspicious']} is wrong")
            if flagged:
                want = t["code"] if m == "never" else t["stub_return"]
                if num(r["Code"]) != want: bad.append(f"{m}: code {num(r['Code']):#x}, expected {want:#x}")
                if num(r["Region"]) != t["code"]: bad.append(f"{m}: region {num(r['Region']):#x}, expected {t['code']:#x}")
                if r["Recovery"] != recovery and (recovery, r["Recovery"]) != ("stack search", "stack walk"): bad.append(f"{m}: recovery {r['Recovery']}, expected {recovery}")
            elif not str(r["File"]).lower().endswith("fiber_demo.exe"):
                bad.append(f"{m}: file is {r['File']}")
            if state == "ACTIVE" and num(r["TID"]) != t["tid"]: bad.append(f"{m}: wrong thread ID")
        r = mine.get(t["main_fiber"])
        want = "SWITCHED_OUT" if m == "running" else "ACTIVE"
        if r and r["State"] != want: bad.append(f"{m}: main fiber state {r['State']}, expected {want}")
    return bad

def check_dumps(truth, rows, folder):
    """The saved code must be ours. If RAM itself was damaged during capture, the plugin must say so."""
    bad = []
    for m, (_, flagged, _) in MODES.items():
        r = next((r for r in rows if num(r["PID"]) == truth[m]["pid"] and num(r["Fiber"]) == truth[m]["test_fiber"]), None)
        if not flagged or not r: continue
        path = os.path.join(folder, str(r["File output"]))
        if not os.path.isfile(path): bad.append(f"{m}: no saved code"); continue
        with open(path, "rb") as f:
            got = f.read(len(STUB))
        if got != STUB:
            warned = "WARNING" in r["Evidence"] or "not in RAM" in r["Evidence"]
            print(f"CAPTURE DAMAGE {m}: saved code starts {got.hex()}, plugin warned: {warned}")
            if not warned: bad.append(f"{m}: the saved code is wrong and the plugin did not say so")
    return bad

def flatten(rows):
    for r in rows:
        yield r
        yield from flatten(r.get("__children") or [])

def vol(args, name, plugin, *extra):
    cmd = [args.vol, "-q", "-r", "json", "-o", args.dumps, "-p", "plugins", "-f", args.image, plugin, *extra]
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    for ext, data in (("json", p.stdout), ("stderr.txt", p.stderr)):
        with open(os.path.join(args.results, f"{name}.{ext}"), "w", encoding="utf-8") as f: f.write(data)
    if p.returncode:
        raise RuntimeError(f"{plugin} failed with exit code {p.returncode}: {p.stderr[-900:]}")
    try:
        return list(flatten(json.loads(p.stdout)))
    except ValueError:
        raise RuntimeError(f"{plugin} did not return valid JSON")

def show(truth, rows):
    """Put the evidence in the log, so a red run can be explained without other files."""
    for m, t in truth.items():
        print(f"TRUTH {m}: " + " ".join(f"{k}={v:#x}" for k, v in t.items() if isinstance(v, int)), "rip", t["rip_bytes"][:24])
    pids = {t["pid"]: m for m, t in truth.items()}
    for r in rows:
        if num(r["PID"]) in pids and not (pids[num(r["PID"])] == "many" and num(r["Fiber"]) in truth["many"]["extra"]):
            print(f"ROW {pids[num(r['PID'])]}", " ".join(f"{k}={num(r[k]):#x}" for k in ("TID", "Fiber", "RSP", "Code")),
                  r["State"], r["Protection"], r["File"], "| flagged", r["Suspicious"], "|", r["Recovery"], "|", r["Evidence"], "|", r["File output"])

def explain_unreadable(args):
    p = subprocess.run([args.vol, "-vvvv", "-f", args.image, "windows.info"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    keep = [x for x in p.stderr.splitlines() if any(w in x.lower() for w in ("dtb", "pdb", "stack", "download"))]
    print("DEBUG why the image was not readable:"); print("\n".join(x[:260] for x in keep[-50:]))

def main():
    a = argparse.ArgumentParser()
    a.add_argument("image"); a.add_argument("results"); a.add_argument("--build", type=int, required=True)
    a.add_argument("--vol", default="vol"); a.add_argument("--dumps", default="dumps"); args = a.parse_args()
    os.makedirs(args.dumps, exist_ok=True)
    bad, truth, rows = [], {}, []
    for m in MODES:
        path = os.path.join(args.results, f"truth_{m}.json")
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f: truth[m] = json.load(f)
    bad += ["TEST SETUP " + b for b in check_truth(truth)]
    if len(truth) == len(MODES):
        ours = {truth[m]["pid"]: m for m in MODES}
        pids = ["--pid", *map(str, ours)]
        try:
            info = {r["Variable"]: str(r["Value"]) for r in vol(args, "info", "windows.info")}
            build = info.get("Major/Minor", "").split(".")[-1]
            if build != str(args.build): bad.append(f"IMAGE build {build!r}, this machine is {args.build}")
            seen = {num(r["PID"]) for r in vol(args, "pslist", "windows.pslist")}
            bad += [f"IMAGE {m} process is missing" for p, m in ours.items() if p not in seen]
        except (RuntimeError, KeyError) as e:
            bad.append(f"IMAGE {e}"); explain_unreadable(args)
        try:
            rows = vol(args, "fiberx", "fiberx.FiberX", *pids, "--orphans", "--dump")
            bad += ["FIBER " + b for b in check_rows(truth, rows) + check_dumps(truth, rows, args.dumps)]
        except (RuntimeError, KeyError) as e: bad.append(f"FIBER {e}")
        try:  # every process on the machine, to look for false alarms
            began = time.time(); vol(args, "fiberx_quick", "fiberx.FiberX"); quick = time.time() - began
            began = time.time(); every = vol(args, "fiberx_all", "fiberx.FiberX", "--orphans")
            print(f"Whole machine: normal search {quick:.0f}s, with --orphans {time.time() - began:.0f}s")
            other = [r for r in every if num(r["PID"]) not in ours]
            print(f"Other programs: {len(other)} fibers in {len({num(r['PID']) for r in other})} processes, {sum(r['Suspicious'] for r in other)} flagged")
            for n in sorted({r["Process"] for r in other}):
                mine = [r for r in other if r["Process"] == n]
                print(f"  {n}: {len(mine)} fibers, {sum(r['Suspicious'] for r in mine)} flagged, states {sorted({r['State'] for r in mine})}")
            bad += [f"FALSE ALARM {r['Process']} {num(r['PID'])}: {r['Evidence']} at {num(r['Code']):#x} ({r['Protection']})" for r in other if r["Suspicious"]]
            err = open(os.path.join(args.results, "fiberx_all.stderr.txt"), encoding="utf-8").read()
            print("  warnings:", err.count("could not be fully read"), "processes unreadable,", err.count("thread skipped"), "threads skipped")
            skipped = re.findall(r"holds (0x[0-9a-f]+) instead.*exit time (.*?), page entry (0x[0-9a-f]+)", err)
            print("  skipped threads:", collections.Counter(("zero" if a == "0x0" else "other data", "ended" if e[:1].isdigit() else "alive",
                  "page present" if int(p, 0) & 1 else "page set aside" if int(p, 0) >> 11 & 1 else "shared page") for a, e, p in skipped))
            for line in [x for x in err.splitlines() if "thread skipped" in x][:4]: print("   ", line[-230:])
        except (RuntimeError, KeyError) as e: bad.append(f"FIBER whole machine: {e}")
        print("Baseline: does an existing plugin already point at these processes?")
        for name, plugin in BASELINE:
            try:
                found = vol(args, name, plugin, *([] if name == "threads" else pids))  # threads has no --pid
                print(f"  {name}: " + ", ".join(f"{m}={sum(num(r['PID']) == p for r in found)}" for p, m in ours.items()) + " rows")
                if name in ("threads", "vadinfo") and not found: bad.append(f"BASELINE {name} returned nothing")
            except (RuntimeError, KeyError) as e: bad.append(f"BASELINE {e}")
    show(truth, rows)
    verdict = "PASS: every fiber matched Windows' own record" if not bad else "FAIL:\n" + "\n".join("  - " + b for b in bad)
    print(verdict)
    with open(os.path.join(args.results, "verdict.txt"), "w", encoding="utf-8") as f: f.write(verdict + "\n")
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main())

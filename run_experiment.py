"""Runs the script and the existing plugins on one image, then checks the answers against
what Windows itself reported. Exits with an error unless every check passes."""
import argparse, json, os, subprocess, sys

MODES = ("dormant", "running", "never", "benign")
FLAG = "SUSPICIOUS"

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
        if not t["same_teb_flags"] & 4: bad.append(f"{m}: Windows did not set HasFiberData")
        want = t["test_fiber"] if m == "running" else t["main_fiber"]
        if t["current_fiber"] != want: bad.append(f"{m}: the wrong fiber was active")
        if m == "running" and t["live_return"] != t["stub_return"]:
            bad.append("running: the private code was not on the live stack")
        # a running fiber's saved RIP is stale, so it is recorded but not judged
        if m != "running" and (t["test_saved_rip"] == 0) != (m == "never"):
            bad.append(f"{m}: unexpected saved RIP {t['test_saved_rip']:#x}, bytes {t['rip_bytes'][:20]}")
    return bad

def check_rows(truth, rows):
    """Compare the script's rows with the truth. Returns a list of problems."""
    bad = []
    for m in MODES:
        t = truth[m]
        mine = {num(r["Fiber"]): r for r in rows if num(r["PID"]) == t["pid"]}
        extra = set(mine) - {t["main_fiber"], t["test_fiber"]}
        if extra: bad.append(f"{m}: reported fibers that do not exist: {[hex(x) for x in extra]}")
        want = {"dormant": "SWITCHED_OUT", "running": "CURRENT", "never": "NEVER_RUN", "benign": "SWITCHED_OUT"}[m]
        r = mine.get(t["test_fiber"])
        if not r:
            bad.append(f"{m}: test fiber {t['test_fiber']:#x} not found")
        else:
            if r["State"] != want: bad.append(f"{m}: state {r['State']}, expected {want}")
            flagged, code = FLAG in r["Evidence"], num(r["Code"])
            if flagged != (m in ("dormant", "running")): bad.append(f"{m}: flagged={flagged} is wrong")
            if m in ("dormant", "running") and code != t["stub_return"]:
                bad.append(f"{m}: code {code:#x}, expected {t['stub_return']:#x}")
            if m == "benign" and not str(r["File"]).lower().endswith("fiber_demo.exe"):
                bad.append(f"benign: file is {r['File']}")
        live = mine.get(t["test_fiber"] if m == "running" else t["main_fiber"])
        if live and "RSP" in live:  # shown for diagnosis; the recovered code address is what is judged
            print(f"  {m}: live RSP from RAM {num(live['RSP']):#x}, from Windows {t.get('live_rsp', 0):#x}")
        r = mine.get(t["main_fiber"])
        want = "SWITCHED_OUT" if m == "running" else "CURRENT"
        if not r: bad.append(f"{m}: main fiber not found")
        else:
            if r["State"] != want: bad.append(f"{m}: main fiber state {r['State']}, expected {want}")
            if FLAG in r["Evidence"]: bad.append(f"{m}: main fiber wrongly flagged")
        if m != "never" and mine.get(t["test_fiber"], {}).get("State") == "CURRENT" and \
                num(mine[t["test_fiber"]]["TID"]) != t["tid"]:
            bad.append(f"{m}: wrong thread ID")
    return bad

def flatten(rows):
    for r in rows:
        yield r
        yield from flatten(r.get("__children") or [])

def vol(args, name, plugin, *extra):
    cmd = [args.vol, "-q", "-r", "json", "-p", "plugins", "-f", args.image, plugin, *extra]
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    for ext, data in (("json", p.stdout), ("stderr.txt", p.stderr)):
        with open(os.path.join(args.results, f"{name}.{ext}"), "w", encoding="utf-8") as f: f.write(data)
    if p.returncode:
        raise RuntimeError(f"{plugin} failed with exit code {p.returncode}: {p.stderr[-600:]}")
    try:
        return list(flatten(json.loads(p.stdout)))
    except ValueError:
        raise RuntimeError(f"{plugin} did not return valid JSON")

def show(args, truth):
    """Put the evidence in the log, so a red run can be explained without other files."""
    for m, t in truth.items():
        raw = bytes.fromhex(t["test_raw"])
        print(f"TRUTH {m}: " + " ".join(f"{k}={v:#x}" for k, v in t.items() if isinstance(v, int)))
        print(f"  rip bytes {t['rip_bytes']} saved rsp {int.from_bytes(raw[0xC8:0xD0], 'little'):#x}"
              f" context flags {int.from_bytes(raw[0x60:0x64], 'little'):#x} stack {t.get('saved_stack', '')}")
    path = os.path.join(args.results, "fiberscan.json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f: text = f.read()
        try:
            for r in flatten(json.loads(text)):
                print("ROW", " ".join(f"{k}={num(r[k]):#x}" for k in ("PID", "TID", "Fiber", "RSP", "Code")), r["State"], r["File"], "|", r["Evidence"])
        except ValueError: pass

def explain_unreadable(args):
    p = subprocess.run([args.vol, "-vvvv", "-f", args.image, "windows.info"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    with open(os.path.join(args.results, "info_debug.txt"), "w", encoding="utf-8") as f: f.write(p.stderr)
    keep = [x for x in p.stderr.splitlines() if any(w in x.lower() for w in ("dtb", "pdb", "kernel", "symbol", "stack", "error", "exception", "download"))]
    print("DEBUG why the image was not readable:"); print("\n".join(x[:260] for x in keep[:40] + ["..."] + keep[-40:]))

def main():
    a = argparse.ArgumentParser()
    a.add_argument("image"); a.add_argument("results"); a.add_argument("--build", type=int, required=True)
    a.add_argument("--vol", default="vol"); args = a.parse_args()
    bad, truth = [], {}
    for m in MODES:
        path = os.path.join(args.results, f"truth_{m}.json")
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f: truth[m] = json.load(f)
    bad += ["TEST SETUP " + b for b in check_truth(truth)]
    if len(truth) == len(MODES):
        pids = ["--pid", *(str(truth[m]["pid"]) for m in MODES)]
        try:
            info = {r["Variable"]: str(r["Value"]) for r in vol(args, "info", "windows.info")}
            build = info.get("Major/Minor", "").split(".")[-1]
            if build != str(args.build): bad.append(f"IMAGE build {build!r}, this machine is {args.build}")
            seen = {num(r["PID"]) for r in vol(args, "pslist", "windows.pslist", *pids)}
            bad += [f"IMAGE {m} process is missing" for m in MODES if truth[m]["pid"] not in seen]
        except (RuntimeError, KeyError) as e:
            bad.append(f"IMAGE {e}"); explain_unreadable(args)
        try: bad += ["FIBER " + b for b in check_rows(truth, vol(args, "fiberscan", "fiberscan_poc.FiberScanPoC", *pids))]
        except (RuntimeError, KeyError) as e: bad.append(f"FIBER {e}")
        print("Baseline: does an existing plugin already point at these processes?")
        for name, plugin in (("malfind", "windows.malware.malfind"), ("suspicious_threads", "windows.malware.suspicious_threads"),
                             ("threads", "windows.threads"), ("vadinfo", "windows.vadinfo")):
            try:
                rows = vol(args, name, plugin, *([] if name == "threads" else pids))  # threads has no --pid
                rows = [r for r in rows if num(r["PID"]) in {t["pid"] for t in truth.values()}]
                print(f"  {name}: " + ", ".join(f"{m}={sum(num(r['PID']) == truth[m]['pid'] for r in rows)}" for m in MODES) + " rows")
                if name in ("threads", "vadinfo") and not rows: bad.append(f"BASELINE {name} returned nothing")
            except (RuntimeError, KeyError) as e: bad.append(f"BASELINE {e}")
    show(args, truth)
    verdict = "PASS: every fiber matched Windows' own record" if not bad else "FAIL:\n" + "\n".join("  - " + b for b in bad)
    print(verdict)
    with open(os.path.join(args.results, "verdict.txt"), "w", encoding="utf-8") as f: f.write(verdict + "\n")
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main())

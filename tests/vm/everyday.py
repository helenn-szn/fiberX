"""Counts false alarms on a computer in ordinary use. Installs Chrome, Firefox, VS Code, LibreOffice and Java on a
clean virtual machine, keeps them, Edge and PowerShell busy, and takes memory snapshots. None of these programs hides code.
Before the last snapshot our nine test programs are started among them, and Fiber-X must point at the right six."""
import argparse, collections, json, os, shutil, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE); import make_samples as s
sys.path.insert(0, os.path.dirname(HERE)); import run_experiment as x

def vol(image, plugin, *options, fmt="json"):
    start = time.time()
    p = subprocess.run(["vol", "-q", "-r", fmt, "-p", os.path.join(ROOT, "plugins"), "-f", image, plugin, *options], capture_output=True, text=True)
    if p.returncode: raise RuntimeError(f"{plugin}: {p.stderr[-1500:]}")
    return (json.loads(p.stdout) if fmt == "json" else p.stdout), time.time() - start

def main():
    a = argparse.ArgumentParser(); a.add_argument("version"); a.add_argument("work"); a.add_argument("--snapshots", type=int, default=8)
    args = a.parse_args(); work = os.path.abspath(args.work)
    oem, shared, storage = (os.path.join(work, d) for d in ("oem", "shared", "storage"))
    for d in (shared, storage): os.makedirs(d, exist_ok=True)
    os.chmod(shared, 0o777); shutil.copytree(os.path.join(HERE, "oem"), oem)
    with open(os.path.join(oem, "install.bat")) as f: bat = f.read().split('start "" notepad.exe')[0]
    with open(os.path.join(oem, "install.bat"), "w", newline="\r\n") as f:
        f.write(bat + "echo ready > %S%\\ready.txt\npowershell -NoProfile -ExecutionPolicy Bypass -File C:\\OEM\\everyday.ps1\n")
    subprocess.run(["x86_64-w64-mingw32-gcc", "-O1", "-o", os.path.join(oem, "fiber_demo.exe"), os.path.join(ROOT, "tests", "fiber_demo.c")], check=True)
    subprocess.run(["docker", "run", "-d", "--name", "fiberx-vm", "--device=/dev/kvm", "--device=/dev/net/tun", "--cap-add", "NET_ADMIN",
                    "-e", f"VERSION={args.version}", "-e", "RAM_SIZE=8G", "-e", "CPU_CORES=4", "-e", "DISK_SIZE=50G",
                    "-e", "MONITOR=unix:/storage/fiberx.sock,server=on,wait=off", "-v", oem + ":/oem", "-v", shared + ":/shared",
                    "-v", storage + ":/storage", "dockurr/windows"], check=True, capture_output=True)
    log = os.path.join(shared, "apps.txt")
    try:
        s.wait_for(os.path.join(shared, "ready.txt"), 75, "Windows to install"); s.wait_for(os.path.join(shared, "busy.txt"), 40, "the programs")
    finally:
        if os.path.exists(log):
            with open(log, encoding="utf-8", errors="replace") as f: print(f.read(), flush=True)
    with open(os.path.join(shared, "release.txt")) as f: print("RELEASE", f.read().strip(), flush=True)
    image, total, users, flagged, hidden = os.path.join(work, "x.elf"), 0, collections.Counter(), [], ["not checked"]
    for n in range(args.snapshots):
        time.sleep(20); last = n == args.snapshots - 1
        if last:
            with open(os.path.join(shared, "go.txt"), "w") as f: f.write("go")
            s.wait_for(os.path.join(shared, "done.txt"), 10, "the test programs")
        s.monitor(os.path.join(storage, "fiberx.sock"), "stop", "dump-guest-memory /storage/x.elf", "cont")
        os.replace(os.path.join(storage, "x.elf"), image)
        rows, seconds = vol(image, "fiberx.FiberX", "--orphans")
        processes = collections.Counter(r["ImageFileName"] for r in vol(image, "windows.pslist")[0] if not r["ExitTime"])
        if last:
            truth = {}
            for m in x.MODES:
                with open(os.path.join(shared, f"truth_{m}.json")) as f: truth[m] = json.load(f)
            ours = {t["pid"] for t in truth.values()}
            hidden = x.check_truth(truth) + x.check_rows(truth, rows)
            found = sum(1 for m, (_, flag, _) in x.MODES.items() if flag and any(r["PID"] == truth[m]["pid"] and r["Suspicious"] for r in rows))
            print(f"HIDDEN AMONG {sum(processes.values())} programs: found {found} of 6, " + ("every fiber matched Windows' own record" if not hidden else f"problems: {hidden}"), flush=True)
            rows = [r for r in rows if r["PID"] not in ours]
        bad = [r for r in rows if r["Suspicious"]]; total += len(rows); flagged += bad
        users.update(r["Process"] for r in rows)
        print(f"SNAPSHOT {n}: {sum(processes.values())} programs running, {len(rows)} fibers in {len({r['PID'] for r in rows})} of them, {len(bad)} flagged, {seconds:.0f}s", flush=True)
        if n == 0: print("RUNNING", dict(processes.most_common()), flush=True)
        print("  states", dict(collections.Counter((r["Process"] + " " + r["State"]) for r in rows)), flush=True)
        for r in rows:
            if r["Suspicious"] or "WARNING" in r["Evidence"]: print("ROW", {k: hex(v) if k in ("Fiber", "RSP", "Code", "Region") and isinstance(v, int) else v for k, v in r.items() if k != "__children"}, flush=True)
        if bad: print(vol(image, "fiberx.FiberX", "--orphans", "--suspicious", "--code", "--pid", *sorted({str(r["PID"]) for r in bad}), fmt="quick")[0][-6000:], flush=True)
        if n == 0 or last:
            try: print("MALFIND on the same image:", dict(collections.Counter(r["Process"] for r in vol(image, "windows.malware.malfind")[0])), flush=True)
            except RuntimeError as e: print("MALFIND", e)
    print(f"TOTAL {total} fiber records in {args.snapshots} snapshots, {len(flagged)} flagged. Programs with fibers: {dict(users)}")
    return 1 if flagged or hidden else 0

if __name__ == "__main__": sys.exit(main())

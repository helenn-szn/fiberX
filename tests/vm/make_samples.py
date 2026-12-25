"""Builds three memory samples from a clean Windows virtual machine: 'clean' (no test programs), 'clickfix'
(a harmless command pasted into Win+R, as in a ClickFix attack) and 'demo' (the nine harmless test programs). The machine is frozen while its RAM is copied, so
nothing can change halfway. Then checks Fiber-X on all of them. Linux with KVM and Docker."""
import argparse, collections, hashlib, json, os, re, shutil, socket, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))

def monitor(path, *commands, timeout=900):
    """Send commands to the QEMU monitor and wait for each one to finish."""
    s = socket.socket(socket.AF_UNIX); s.settimeout(timeout); s.connect(path)
    def answer():
        buf = b""
        while not buf.endswith(b"(qemu) "):
            data = s.recv(65536)
            if not data: raise RuntimeError("the virtual machine monitor closed")
            buf += data
        return buf.decode(errors="replace")
    answer()
    out = []
    for c in commands:
        s.sendall(c.encode() + b"\n"); out.append(answer())
    s.close()
    return out

def wait_for(path, minutes, what):
    print(f"waiting for {what}", flush=True)
    end, misses = time.time() + minutes * 60, 0
    while time.time() < end:
        if os.path.exists(path): return
        # one failed answer can be Docker being busy, so ask again before giving up
        p = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}} {{.State.ExitCode}}", "fiberx-vm"], capture_output=True, text=True)
        misses = 0 if p.stdout.startswith("true") else misses + 1
        if misses == 5: raise RuntimeError(f"the virtual machine stopped: {p.stdout.strip()} {p.stderr.strip()}")
        time.sleep(10)
    raise RuntimeError(f"gave up waiting for {what} after {minutes} minutes")

def start_windows(version, ram, disk, oem, shared, storage):
    """Installs a clean Windows and waits until it is ready. An installation sometimes stops or hangs for reasons that
    have nothing to do with Fiber-X, so it starts again from nothing up to twice. A test that has begun is never repeated."""
    for attempt in (1, 2, 3):
        subprocess.run(["docker", "run", "-d", "--name", "fiberx-vm", "--device=/dev/kvm", "--device=/dev/net/tun", "--cap-add", "NET_ADMIN",
                        "-e", f"VERSION={version}", "-e", f"RAM_SIZE={ram}", "-e", "CPU_CORES=4", "-e", f"DISK_SIZE={disk}",
                        "-e", "MONITOR=unix:/storage/fiberx.sock,server=on,wait=off", "-v", f"{oem}:/oem", "-v", f"{shared}:/shared",
                        "-v", f"{storage}:/storage", "dockurr/windows"], check=True, capture_output=True)
        try: return wait_for(os.path.join(shared, "ready.txt"), 65, f"Windows to install (attempt {attempt})")
        except RuntimeError as e:
            if attempt == 3: raise
            print(f"INSTALL PROBLEM: {e}. Starting again with a new machine", flush=True)
            subprocess.run(["docker", "rm", "-f", "fiberx-vm"], check=True, capture_output=True)
            for folder in (shared, storage):
                for name in os.listdir(folder):
                    path = os.path.join(folder, name)
                    shutil.rmtree(path) if os.path.isdir(path) and not os.path.islink(path) else os.remove(path)

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 22), b""): h.update(b)
    return h.hexdigest()

def story(image, truth, results):
    """The report must find the pasted command, follow it to our program and reach the hidden code."""
    print("== ClickFix sample", flush=True)
    top = ROOT; report = os.path.join(results, "clickfix.json")
    p = subprocess.run([sys.executable, "case_report.py", image, "--json", report], cwd=top, capture_output=True, text=True)
    print(p.stdout + p.stderr[-1500:], flush=True)
    if p.returncode: return False
    with open(os.path.join(results, "clickfix_report.txt"), "w") as f: f.write(p.stdout)
    with open(truth) as f: t = json.load(f)
    with open(report) as f: cases = json.load(f)
    with open(os.path.join(HERE, "oem", "command.txt")) as f: command = f.read().strip()
    ok = len(cases) == 1 and cases[0]["chain"][-1]["pid"] == t["pid"] and [x["name"].lower() for x in cases[0]["chain"][-3:]] == ["explorer.exe", "powershell.exe", "verify.exe"] \
        and (not cases[0]["paste"] or command.split(" ", 1)[1] in cases[0]["paste"][1][0]) \
        and [(int(f["Fiber"]), int(f["Code"])) for f in cases[0]["fibers"]] == [(t["test_fiber"], t["stub_return"])]
    # The registry record can be missing from RAM. The report must then say so, and never invent a link.
    level = cases[0]["paste"][0][0] if cases and cases[0]["paste"] else "not in RAM"
    ok = ok and (level in ("STRONG", "MEDIUM") or "No matching Win+R command was found" in p.stdout)
    print("STORY", f"PASS: programs and hidden code match, pasted command link: {level}" if ok else "FAIL")
    if level != "STRONG":
        q = subprocess.run(["vol", "-q", "-p", "plugins", "-f", image, "windows.registry.printkey", "--key", r"Software\Microsoft\Windows\CurrentVersion\Explorer"], cwd=top, capture_output=True, text=True)
        print("DEBUG Explorer key:\n" + "\n".join(x[:200] for x in (q.stdout + q.stderr[-800:]).splitlines()[:45]))
    v = subprocess.run(["vol", "-q", "-p", "plugins", "-f", image, "fiberx.FiberX", "--suspicious", "--code", "--pid", str(t["pid"])], cwd=top, capture_output=True, text=True)
    print(v.stdout[-3000:] + v.stderr[-500:])
    return ok and v.returncode == 0 and "eb f8" in v.stdout.lower()

def diagnose(out, flagged):
    """Show how far the stack walks got, and the code behind anything flagged by mistake."""
    p = subprocess.run(["vol", "-v", "-q", "-p", "plugins", "-f", os.path.join(out, "demo.elf"), "fiberx.FiberX", "--orphans"], cwd=ROOT, capture_output=True, text=True)
    stops = collections.Counter(re.sub(r" at 0x\w+", "", x[x.index("Stack walk stopped"):]) for x in p.stderr.splitlines() if "Stack walk stopped" in x)
    print(f"DIAG {len([x for x in p.stdout.splitlines() if x[:1].isdigit()])} fibers, walks that stopped early: {sum(stops.values())}")
    for text, n in stops.most_common(25): print("DIAG", n, text)
    for x in p.stdout.splitlines():
        if "no function in the call chain" in x: print("DIAG LEFTOVER", x[:400])
    for pid in {r["PID"] for r in flagged}:
        p = subprocess.run(["vol", "-v", "-q", "-p", "plugins", "-f", os.path.join(out, "clean.elf"), "fiberx.FiberX", "--orphans", "--suspicious", "--code", "--pid", str(pid)], cwd=ROOT, capture_output=True, text=True)
        print("DIAG CODE\n" + p.stdout[-5000:])

def main():
    a = argparse.ArgumentParser()
    a.add_argument("version", help="which Windows to install, for example 10e, 11e, 11l or 2022 (see dockur/windows)"); a.add_argument("work")
    args = a.parse_args(); work = os.path.abspath(args.work)
    oem, shared, storage, out = (os.path.join(work, d) for d in ("oem", "shared", "storage", "samples"))
    for d in (shared, storage, out): os.makedirs(d, exist_ok=True)
    os.chmod(shared, 0o777)
    shutil.copytree(os.path.join(HERE, "oem"), oem, dirs_exist_ok=True)
    subprocess.run(["x86_64-w64-mingw32-gcc", "-O1", "-Wall", "-Wextra", "-Werror", "-o", os.path.join(oem, "fiber_demo.exe"),
                    os.path.join(HERE, "..", "fiber_demo.c")], check=True)
    start_windows(args.version, "4G", "40G", oem, shared, storage)
    time.sleep(120)  # let Windows settle after the first start
    sock = os.path.join(storage, "fiberx.sock")
    def freeze_and_copy(name):
        print(f"freezing the machine and copying its RAM: {name}", flush=True)
        for text in monitor(sock, "stop", f"dump-guest-memory /storage/{name}.elf", "cont"):
            if "rror" in text: raise RuntimeError(text[-500:])
        os.replace(os.path.join(storage, name + ".elf"), os.path.join(out, name + ".elf"))
    freeze_and_copy("clean")
    open(os.path.join(shared, "story.txt"), "w").close()
    wait_for(os.path.join(shared, "pasteready.txt"), 15, "the clipboard"); time.sleep(5)
    for attempt in range(1, 4):
        print(f"pressing Win+R, Ctrl+V, Enter (attempt {attempt})", flush=True)
        for key, pause in (("esc", 1), ("meta_l-r", 4), ("ctrl-v", 2), ("ret", 0)): monitor(sock, f"sendkey {key}"); time.sleep(pause)
        for _ in range(12):
            if os.path.exists(os.path.join(shared, "clickfix_truth.json")): break
            time.sleep(5)
        else: continue
        break
    else: raise RuntimeError("the pasted command did not run")
    time.sleep(10)
    freeze_and_copy("clickfix")
    open(os.path.join(shared, "go.txt"), "w").close()
    wait_for(os.path.join(shared, "done.txt"), 10, "the test programs"); time.sleep(20)
    freeze_and_copy("demo")
    subprocess.run(["docker", "rm", "-f", "fiberx-vm"], check=True, capture_output=True)

    with open(os.path.join(shared, "build.txt")) as f: build = f.read().strip()
    # update releases keep the core of an earlier one: Windows 10 build 19045 runs kernel 19041
    with open(os.path.join(shared, "kernel.txt")) as f: kernel = f.read().strip()
    results = os.path.join(work, "results"); os.makedirs(results, exist_ok=True)
    for f in os.listdir(shared):
        if f.startswith("truth_"): shutil.copy(os.path.join(shared, f), results); shutil.copy(os.path.join(shared, f), out)
    info = {"windows": args.version, "build": build, "kernel": kernel, "sha256": {n: sha256(os.path.join(out, n)) for n in ("clean.elf", "clickfix.elf", "demo.elf")}}
    with open(os.path.join(out, "samples.json"), "w") as f: json.dump(info, f, indent=1)
    print(json.dumps(info), flush=True)
    with open(os.path.join(shared, "release.txt")) as f: print("RELEASE", f.read().strip(), flush=True)

    print("== demo sample", flush=True)
    failed = subprocess.run([sys.executable, os.path.join("tests", "run_experiment.py"), os.path.join(out, "demo.elf"), results, "--build", kernel], cwd=ROOT).returncode
    print("== clean sample", flush=True)
    p = subprocess.run(["vol", "-q", "-r", "json", "-p", "plugins", "-f", os.path.join(out, "clean.elf"), "fiberx.FiberX", "--orphans"],
                       cwd=ROOT, capture_output=True, text=True)
    if p.returncode: print(p.stderr[-1500:]); return 1
    rows = json.loads(p.stdout); flagged = [r for r in rows if r["Suspicious"]]
    print(f"{len(rows)} fibers in {len({r['PID'] for r in rows})} processes ({', '.join(sorted({r['Process'] for r in rows}))}), {len(flagged)} flagged, "
          f"{p.stderr.count('thread skipped')} threads skipped")
    for r in flagged: print("FALSE ALARM", r)
    diagnose(out, flagged)
    return 1 if failed or flagged or not story(os.path.join(out, "clickfix.elf"), os.path.join(shared, "clickfix_truth.json"), results) else 0

if __name__ == "__main__":
    sys.exit(main())

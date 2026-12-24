"""Builds two memory samples from a clean Windows virtual machine: 'clean' (no test programs) and
'demo' (the nine harmless test programs). The machine is frozen while its RAM is copied, so
nothing can change halfway. Then checks Fiber-X on both. Linux with KVM and Docker."""
import argparse, hashlib, json, os, shutil, socket, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))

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
    end = time.time() + minutes * 60
    while time.time() < end:
        if os.path.exists(path): return
        if subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", "fiberx-vm"], capture_output=True, text=True).stdout.strip() != "true":
            raise RuntimeError("the virtual machine stopped")
        time.sleep(10)
    raise RuntimeError(f"gave up waiting for {what} after {minutes} minutes")

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 22), b""): h.update(b)
    return h.hexdigest()

def main():
    a = argparse.ArgumentParser()
    a.add_argument("version", help="10e or 11e: Microsoft's evaluation editions"); a.add_argument("work")
    args = a.parse_args(); work = os.path.abspath(args.work)
    oem, shared, storage, out = (os.path.join(work, d) for d in ("oem", "shared", "storage", "samples"))
    for d in (shared, storage, out): os.makedirs(d, exist_ok=True)
    os.chmod(shared, 0o777)
    shutil.copytree(os.path.join(HERE, "oem"), oem, dirs_exist_ok=True)
    subprocess.run(["x86_64-w64-mingw32-gcc", "-O1", "-Wall", "-Wextra", "-Werror", "-o", os.path.join(oem, "fiber_demo.exe"),
                    os.path.join(HERE, "..", "fiber_demo.c")], check=True)
    subprocess.run(["docker", "run", "-d", "--name", "fiberx-vm", "--device=/dev/kvm", "--device=/dev/net/tun", "--cap-add", "NET_ADMIN",
                    "-e", f"VERSION={args.version}", "-e", "RAM_SIZE=4G", "-e", "CPU_CORES=4", "-e", "DISK_SIZE=40G",
                    "-e", "MONITOR=unix:/storage/fiberx.sock,server=on,wait=off", "-v", f"{oem}:/oem", "-v", f"{shared}:/shared",
                    "-v", f"{storage}:/storage", "dockurr/windows"], check=True)
    sock = os.path.join(storage, "fiberx.sock")
    def freeze_and_copy(name):
        print(f"freezing the machine and copying its RAM: {name}", flush=True)
        for text in monitor(sock, "stop", f"dump-guest-memory /storage/{name}.elf", "cont"):
            if "rror" in text: raise RuntimeError(text[-500:])
        os.replace(os.path.join(storage, name + ".elf"), os.path.join(out, name + ".elf"))
    wait_for(os.path.join(shared, "ready.txt"), 75, "Windows to install"); time.sleep(120)
    freeze_and_copy("clean")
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
    info = {"windows": args.version, "build": build, "kernel": kernel, "sha256": {n: sha256(os.path.join(out, n)) for n in ("clean.elf", "demo.elf")}}
    with open(os.path.join(out, "samples.json"), "w") as f: json.dump(info, f, indent=1)
    print(json.dumps(info), flush=True)

    print("== demo sample", flush=True)
    failed = subprocess.run([sys.executable, "run_experiment.py", os.path.join(out, "demo.elf"), results, "--build", kernel], cwd=os.path.join(HERE, "..")).returncode
    print("== clean sample", flush=True)
    p = subprocess.run(["vol", "-q", "-r", "json", "-p", "plugins", "-f", os.path.join(out, "clean.elf"), "fiberx.FiberX", "--orphans"],
                       cwd=os.path.join(HERE, ".."), capture_output=True, text=True)
    if p.returncode: print(p.stderr[-1500:]); return 1
    rows = json.loads(p.stdout); flagged = [r for r in rows if r["Suspicious"]]
    print(f"{len(rows)} fibers in {len({r['PID'] for r in rows})} processes ({', '.join(sorted({r['Process'] for r in rows}))}), {len(flagged)} flagged, "
          f"{p.stderr.count('thread skipped')} threads skipped")
    for r in flagged: print("FALSE ALARM", r)
    return 1 if failed or flagged else 0

if __name__ == "__main__":
    sys.exit(main())

import os, subprocess, sys, time, shutil
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.dirname(HERE)); import make_samples as s
work = sys.argv[1]; oem, shared, storage = (os.path.join(work, d) for d in ("oem", "shared", "storage"))
for d in (shared, storage): os.makedirs(d, exist_ok=True)
os.chmod(shared, 0o777); shutil.copytree(os.path.join(HERE, "..", "oem"), oem)
subprocess.run(["x86_64-w64-mingw32-gcc", "-O1", "-o", oem + "/fiber_demo.exe", ROOT + "/tests/fiber_demo.c"], check=True)
bat = open(oem + "/install.bat").read().split("echo ready >")[0]
bat += 'echo ready > %S%\\ready.txt\nfor /l %%i in (1,1,200) do (\n copy /y C:\\OEM\\fiber_demo.exe C:\\Users\\Public\\dl%%i.exe >nul\n powershell -NoProfile -Command "Set-Content C:\\Users\\Public\\dl%%i.exe -Stream Zone.Identifier -Value \'[ZoneTransfer]\',\'ZoneId=3\',\'HostUrl=http://example.com/a.exe\'; Start-Process C:\\Users\\Public\\dl%%i.exe; Start-Process msedge.exe https://example.com/%%i"\n ping -n 25 127.0.0.1 >nul\n)\n'
open(oem + "/install.bat", "w", newline="\r\n").write(bat)
subprocess.run(["docker", "run", "-d", "--name", "fiberx-vm", "--device=/dev/kvm", "--device=/dev/net/tun", "--cap-add", "NET_ADMIN", "-e", "VERSION=10e", "-e", "RAM_SIZE=4G", "-e", "CPU_CORES=4", "-e", "DISK_SIZE=40G",
    "-e", "MONITOR=unix:/storage/fiberx.sock,server=on,wait=off", "-v", oem + ":/oem", "-v", shared + ":/shared", "-v", storage + ":/storage", "dockurr/windows"], check=True, capture_output=True)
s.wait_for(shared + "/ready.txt", 75, "Windows")
for n in range(7):
    s.monitor(storage + "/fiberx.sock", "stop", "dump-guest-memory /storage/x.elf", "cont")
    os.replace(storage + "/x.elf", work + "/x.elf")
    print(f"DBG ######## snapshot {n} {time.strftime('%X')}", flush=True)
    p = subprocess.run(["vol", "-q", "-p", ROOT + "/plugins" + ";" + HERE + "/plugin", "-f", work + "/x.elf", "fiberdebug.FiberDebug"], capture_output=True, text=True)
    print(p.stdout[-60000:]); print("ERR", p.stderr[-1500:], flush=True)

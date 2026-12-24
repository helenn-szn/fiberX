"""Tests for the case report: it must link the right command and refuse weak or impossible links."""
import sys
sys.path.insert(0, ".")
import case_report as c
T = "2026-12-24T19:00:%02d+00:00"
CMD = r'powershell -Command "C:\x\verify.exe a b" # not a robot'
def data(cmd=CMD, change=T % 5, start=T % 6, parent=10):
    procs = [dict(PID=10, PPID=4, ImageFileName="explorer.exe", CreateTime=T % 1), dict(PID=20, PPID=parent, ImageFileName="powershell.exe", CreateTime=start),
             dict(PID=30, PPID=20, ImageFileName="verify.exe", CreateTime=T % 8)]
    lines = [dict(PID=20, Args=r'"C:\Windows\powershell.exe" -Command "C:\x\verify.exe a b" # not a robot'), dict(PID=30, Args=r'"C:\x\verify.exe" a b')]
    key = {"Key": r"ntuser.dat\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU", "Hive Offset": 1, "Last Write Time": change}
    runs = [dict(key, Name="a", Data='"notepad\\1"'), dict(key, Name="b", Data=f'"{cmd}\\1"'), dict(key, Name="MRUList", Data='"ba"')]
    fibers = [dict(PID=30, Fiber=1, State="SWITCHED_OUT", Code=2, Region=3, Evidence="e", Recovery="r", Suspicious=True)]
    return fibers, procs, lines, runs
def strength(*a, **k):
    case = c.build(*data(*a, **k))[0]; c.tell(case)
    return case["paste"][0][0] if case["paste"] else None
case = c.build(*data())[0]
assert [p["name"] for p in case["chain"]] == ["explorer.exe", "powershell.exe", "verify.exe"] and case["paste"][1][0] == CMD
assert strength() == "STRONG" and strength(change="2026-12-24T18:00:00+00:00") == "MEDIUM" and strength(cmd="calc something else") == "WEAK"
assert strength(cmd="calc something else", change="2026-12-24T18:00:00+00:00") is None
assert strength(cmd="calc something else", parent=99) is None, "not started by the desktop"
f, p, l, r = data(); p[1]["CreateTime"] = T % 9
assert [x["name"] for x in c.build(f, p, l, r)[0]["chain"]] == ["verify.exe"], "a parent cannot be younger than its child"
import os, tempfile
with tempfile.TemporaryDirectory() as d:
    img = os.path.join(d, "ram"); f, p, l, _ = data(); tail = l[0]["Args"].split('" ', 1)[1]
    open(img, "wb").write(b"\0" * 5000 + tail.encode("utf-16-le") + b"\0" * 5000)
    lost = c.build(f, p, l, [], img)[0]
    assert lost["paste"] is None and "started by the desktop" in c.tell(lost), "a plain command line is not a Run box record"
    open(img, "ab").write((tail + "\\1").encode("utf-16-le") + b"\0" * 99)
    found = c.build(f, p, l, [], img)[0]
    assert found["paste"][0][0] == "MEDIUM" and "leftover copy" in c.tell(found)
print("case report tests passed")

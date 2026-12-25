"""The checker must reject wrong answers, not just accept right ones."""
import copy, os, tempfile
import run_experiment as x
def t(m, pid):
    d = dict(mode=m, pid=pid, tid=pid+1, same_teb_flags=4, main_fiber=0x1000, test_fiber=0x2000, current_fiber=0x1000, code=0x9000,
             stub_return=0x900E, live_return=0, test_saved_rip=0x7FF0, rip_bytes="4883c428c3", extra=[])
    if m == "running": d.update(current_fiber=0x2000, live_return=0x900E, test_saved_rip=0)
    if m == "never": d["test_saved_rip"] = 0
    if m == "orphan": d.update(main_fiber=0, same_teb_flags=0, deleted_fiber=0x5000)
    if m == "many": d["extra"] = [0x3000, 0x4000]
    return d
truth = {m: t(m, 100*(i+1)) for i, m in enumerate(x.MODES)}
def row(m, f, s, bad=False, code=0, rec="-", file="-", tid=0):
    return dict(PID=truth[m]["pid"], Process="p", Fiber=f, State=s, Code=code, Region=0x9000 if bad else 0, File=file, Suspicious=bad, Recovery=rec, Evidence="", TID=tid, **{"File output": f"{m}.dmp"})
good = []
for m, (state, flagged, rec) in x.MODES.items():
    code = 0 if not flagged else 0x9000 if m == "never" else 0x900E
    good.append(row(m, 0x2000, state, flagged, code, rec, "-" if flagged else r"\fiber_demo.exe", truth[m]["tid"]))
    if m != "orphan": good.append(row(m, 0x1000, "SWITCHED_OUT" if m == "running" else "ACTIVE", file=r"\fiber_demo.exe"))
    good += [row(m, a, "SWITCHED_OUT", file=r"\fiber_demo.exe") for a in truth[m]["extra"]]
assert x.check_truth(truth) == [] and x.check_rows(truth, good) == [], x.check_rows(truth, good)
n = 0
def reject(rows, why):
    global n
    assert x.check_rows(truth, rows), why; n += 1
reject([], "empty")
for i, r in enumerate(good):
    reject(good[:i] + good[i+1:], f"missing row {i}")
    for k, v in (("Suspicious", not r["Suspicious"]), ("State", "UNKNOWN"), ("Fiber", 0x7777)):
        if k == "State" and r["Fiber"] in (0x3000, 0x4000): continue
        b = copy.deepcopy(good); b[i][k] = v; reject(b, (i, k))
    if r["Suspicious"]:
        for k in ("Code", "Region", "Recovery"):
            b = copy.deepcopy(good); b[i][k] = 1; reject(b, (i, k))
left = row("orphan", 0x5000, "STALE")            # a deleted fiber's record may still be there, but only as a leftover
assert x.check_rows(truth, good + [left]) == []
reject(good + [dict(left, State="SWITCHED_OUT")], "a deleted fiber shown as paused")
reject(good + [dict(left, Suspicious=True)], "a deleted fiber flagged")
for m, k, v in (("running","live_return",0),("never","test_saved_rip",1),("dormant","test_saved_rip",0),("benign","same_teb_flags",0),
                ("orphan","same_teb_flags",4),("running","current_fiber",0x1000)):
    b = copy.deepcopy(truth); b[m][k] = v
    assert x.check_truth(b), (m, k); n += 1
with tempfile.TemporaryDirectory() as d:
    for m in x.MODES: open(os.path.join(d, m + ".dmp"), "wb").write(x.STUB + b"\0" * 100)
    assert x.check_dumps(truth, good, d) == []
    open(os.path.join(d, "rwx.dmp"), "wb").write(b"\0" * 100); os.remove(os.path.join(d, "never.dmp"))
    assert len(x.check_dumps(truth, good, d)) == 2; n += 2
    b = copy.deepcopy(good)
    for r in b: r["Evidence"] = "Paused; WARNING: this code page is not in RAM"
    assert len(x.check_dumps(truth, b, d)) == 1, "a warned page is accepted, a missing file is not"
print(f"checker accepts the right answer and rejects {n} wrong ones")

"""The checker must reject wrong answers, not just accept right ones."""
import copy
import run_experiment as x
def t(m, pid):
    d = dict(mode=m, pid=pid, tid=pid+1, same_teb_flags=4, main_fiber=0x1000, test_fiber=0x2000, current_fiber=0x1000,
             stub_return=0x900E, live_return=0, test_saved_rip=0x7FF0, rip_bytes="4883c428c3")
    if m == "running": d.update(current_fiber=0x2000, live_return=0x900E, test_saved_rip=0)
    if m == "never": d["test_saved_rip"] = 0
    return d
truth = {m: t(m, 100*(i+1)) for i, m in enumerate(x.MODES)}
S = "SUSPICIOUS: private"
def row(p, f, s, code=0, file="-", ev="ok", tid=0): return dict(PID=p, Fiber=f, State=s, Code=code, File=file, Evidence=ev, TID=tid)
good = [row(100,0x1000,"CURRENT",tid=101), row(100,0x2000,"SWITCHED_OUT",0x900E,ev=S),
        row(200,0x1000,"SWITCHED_OUT",5,r"\fiber_demo.exe"), row(200,0x2000,"CURRENT",0x900E,ev=S,tid=201),
        row(300,0x1000,"CURRENT",tid=301), row(300,0x2000,"NEVER_RUN"),
        row(400,0x1000,"CURRENT",tid=401), row(400,0x2000,"SWITCHED_OUT",5,r"\fiber_demo.exe")]
assert x.check_truth(truth) == [] and x.check_rows(truth, good) == []
assert x.check_rows(truth, []), "an empty answer must fail"
n = 0
for i in range(len(good)):
    assert x.check_rows(truth, good[:i] + good[i+1:]), f"missing row {i} must fail"; n += 1
for i, k, v in ((1,"Code",0x900F),(3,"Code",0),(5,"Evidence",S),(7,"Evidence",S),(1,"Evidence","ok"),(3,"State","SWITCHED_OUT"),
                (5,"State","UNKNOWN_RIP"),(7,"File","-"),(3,"TID",9),(0,"Evidence",S),(1,"Fiber",0x3000)):
    b = copy.deepcopy(good); b[i][k] = v
    assert x.check_rows(truth, b), (i, k); n += 1
for m, k, v in (("running","live_return",0),("never","test_saved_rip",1),("dormant","test_saved_rip",0),("benign","same_teb_flags",0),("running","current_fiber",0x1000)):
    b = copy.deepcopy(truth); b[m][k] = v
    assert x.check_truth(b), (m, k); n += 1
print(f"checker accepts the right answer and rejects {n+1} wrong ones")

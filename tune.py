"""Chooses the alert score and the fuzzy limits from DATA instead of by hand.
Tune on one half of the data, report on the other half (so the numbers are not flattering).
  simulated windows: normal users + attackers (labelled)    real windows: attacker IPs from the Loghub SSH log (all attacks)
Rule: false alarms on simulated normal traffic must stay <= 2%; then maximise (simulated recall + real recall) / 2."""
import json, copy, itertools, numpy as np
from core import fuzzy_risk
from ml_model import make_data
from ml_real import build_windows

base = json.load(open("config.json"))
Xr, groups = build_windows("data/real/OpenSSH_2k.clean.log")
ips = sorted(set(groups)); A = {ip for i, ip in enumerate(ips) if i % 2 == 0}
real_A, real_B = Xr[[g in A for g in groups]], Xr[[g not in A for g in groups]]
Xs_tune, ys_tune = make_data(4000, 99); Xs_test, ys_test = make_data(4000, 123)

def risks(X, c):
    out = []
    for f, m, r, d, fo, n in X:
        s = fuzzy_risk(int(f), m, c)["score"] + (c["foreign_bonus"] if fo else 0) + (c["spray_bonus"] if d >= c["spray_min_accounts"] else 0)
        out.append(min(100.0, s))
    return np.array(out)

def evaluate(c, Xs, ys, Xreal):
    thr = c["alert_score"]; rs = risks(Xs, c); rr = risks(Xreal, c)
    fpr = float((rs[ys == 0] >= thr).mean()); rec_sim = float((rs[ys == 1] >= thr).mean())
    rec_real = float((rr >= thr).mean()); early = float((rr[Xreal[:, 0] <= 5] >= thr).mean())
    return fpr, rec_sim, rec_real, early

def make(alert, mhi, fhi, fb):
    c = copy.deepcopy(base); c["alert_score"] = alert; c["fuzzy"]["many"] = [4, mhi]; c["fuzzy"]["fast"] = [1, fhi]; c["foreign_bonus"] = fb
    return c
grid = list(itertools.product((50, 55, 60, 65, 70), (6, 8, 10), (3, 4, 6), (0, 10, 15)))
res = []
for g in grid:
    c = make(*g); fpr, rs, rr, e = evaluate(c, Xs_tune, ys_tune, real_A)
    if fpr <= 0.02: res.append(((rs + rr) / 2, g))
res.sort(reverse=True)
best = res[0][1]; default = (base["alert_score"], base["fuzzy"]["many"][1], base["fuzzy"]["fast"][1], base["foreign_bonus"])
print(f"Grid: {len(grid)} settings; {len(res)} keep false alarms <= 2% on the tuning half.\n")
print(f"{'setting (alert, many-limit, fast-limit, foreign bonus)':<56}{'false alarms':>13}{'sim recall':>11}{'real recall':>12}{'real early':>11}")
for label, g in (("hand-chosen (current default)", default), ("best found on tuning half", best)):
    for part, (Xs, ys, Xrl) in (("tuning half", (Xs_tune, ys_tune, real_A)), ("HELD-OUT half", (Xs_test, ys_test, real_B))):
        fpr, rs, rr, e = evaluate(make(*g), Xs, ys, Xrl)
        print(f"{label + ' ' + str(g) + ' [' + part + ']':<56}{fpr:>12.1%}{rs:>11.0%}{rr:>12.0%}{e:>11.0%}")
print("\nTop 5 settings on the tuning half:", [g for _, g in res[:5]])
json.dump({"alert_score": best[0], "fuzzy_many_hi": best[1], "fuzzy_fast_hi": best[2], "foreign_bonus": best[3]}, open("tuned_settings.json", "w"))

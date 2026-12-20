"""Prints the ML evaluation report (saved to ml_report.txt)."""
import json
from ml_model import get_model
cfg = json.load(open("config.json")); m = get_model()
rows, auc, imp = m.evaluate(cfg)
print("ML evaluation on 4000 NEW simulated windows (2000 normal, 2000 attack)\n")
print(f"{'Method':<28}{'Precision':>10}{'Recall':>8}{'F1':>7}   TN   FP   FN   TP")
for n, p, r, f, tn, fp, fn, tp in rows:
    print(f"{n:<28}{p:>10.2f}{r:>8.2f}{f:>7.2f}  {tn:>4} {fp:>4} {fn:>4} {tp:>4}")
print(f"\nRandomForest ROC-AUC: {auc:.3f}")
print("Feature importance:", ", ".join(f"{k}={v:.2f}" for k, v in imp))
print("\nExamples (probability of attack):")
for label, args in (("9 failures in 56 min, home, 1 account", (9, 56, 1, 0, 0)),
                    ("4 failures in 0.7 min, home", (4, .7, 1, 0, 0)),
                    ("5 failures in 0.7 min, home", (5, .7, 1, 0, 0)),
                    ("5 failures in 0.7 min, abroad, night", (5, .7, 1, 1, 1)),
                    ("12 failures in 2 min, abroad", (12, 2, 1, 1, 0)),
                    ("8 failures, 8 accounts, 1.5 min", (8, 1.5, 8, 1, 0)),
                    ("7 failures, 5 accounts, 50 min (office)", (7, 50, 5, 0, 0))):
    r = m.predict(*args); print(f"  {label:<42} p={r['p']:.2f} anomaly={'yes' if r['anomaly'] else 'no'}")

# ---- grey zone: fuzzy risk between 45 and 59 (not an alert yet). Should ML be allowed to escalate here?
import numpy as np
from core import fuzzy_risk
from ml_model import make_data
X, y = make_data(20000, seed=123)
p = m.rf.predict_proba(X)[:, 1]
risk = np.array([min(100, fuzzy_risk(int(f), mi, cfg)["score"] + (cfg["foreign_bonus"] if fo else 0)
                     + (cfg["spray_bonus"] if d >= cfg["spray_min_accounts"] else 0)) for f, mi, r_, d, fo, n in X])
grey = (risk >= 45) & (risk < cfg["alert_score"])
print(f"\nGrey zone (fuzzy risk 45-59): {grey.sum()} windows, {int(y[grey].sum())} attacks, {int((1 - y[grey]).sum())} normal")
print(f"{'ML threshold':>13} {'attacks caught early':>22} {'normal wrongly escalated':>26}")
for t in (0.5, 0.6, 0.65, 0.7, 0.8, 0.9):
    esc = grey & (p >= t)
    print(f"{t:>13} {int((esc & (y == 1)).sum()):>22} {int((esc & (y == 0)).sum()):>26}")

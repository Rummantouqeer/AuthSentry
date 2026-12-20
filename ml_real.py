"""Does REAL attacker data make the ML better? Grouped cross-validation by attacking IP (no IP is ever in train AND test).
Real side: every failed login of every attacker IP in the Loghub OpenSSH log becomes one 'attack window'.
Normal side: still simulated (the real log has no legitimate users who mistype passwords) - so false-positive numbers are simulated."""
import json, copy, collections, numpy as np
from datetime import timedelta
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupKFold
from adapters import parse_line, Resolver
from knowledge import Knowledge
from agent import Agent
from ml_model import make_data, _row

def build_windows(path):
    """One attack window per failed login of every attacker IP in a real SSH log (features as the agent computes them)."""
    cfg = json.load(open("config.json")); cfg["ip_country"] = {}
    ag = Agent(cfg, Knowledge("authsentry.owl"), quiet=True); R = Resolver(cfg)
    ev = []
    for l in open(path, errors="replace"): ev += parse_line(l.rstrip("\r\n"), cfg, R)
    fails = [e for e in ev if not e.ok]
    X, groups = [], []
    for ip in sorted({e.ip for e in fails}):
        es = [e for e in fails if e.ip == ip]
        for k, e in enumerate(es):
            ts = [x.ts for x in es[:k + 1]]; r = ag._best_window(ts, e.ts, False)
            d = len({x.account for x in es[:k + 1] if x.ts >= e.ts - timedelta(minutes=5)})
            X.append(_row(r["failures"], r["minutes"], d, 0, e.ts.hour < 6 or e.ts.hour >= 23)); groups.append(ip)
    return np.array(X, float), np.array(groups)

if __name__ == "__main__":
    X, groups = build_windows("data/real/OpenSSH_2k.clean.log")
    print(f"{len(X)} real attack windows from {len(set(groups))} attacker IPs\n")
    Xs, ys = make_data(6000, 1)
    def fit(Xr=None, w=5):
        Xt, yt, sw = Xs, ys, np.ones(len(ys))
        if Xr is not None: Xt, yt, sw = np.r_[Xs, Xr], np.r_[ys, np.ones(len(Xr))], np.r_[sw, np.full(len(Xr), w)]
        return RandomForestClassifier(n_estimators=150, max_depth=7, min_samples_leaf=5, class_weight="balanced", random_state=0).fit(Xt, yt, sample_weight=sw)
    res = collections.defaultdict(list)
    Xn, _ = make_data(4000, 77); Xn = Xn[:2000]                              # fresh simulated NORMAL windows for false positives
    early = X[:, 0] <= 5
    for tr, te in GroupKFold(n_splits=5).split(X, groups=groups):
        for name, m in (("simulated only", fit()), ("simulated + real attackers", fit(X[tr]))):
            p = m.predict_proba(X[te])[:, 1] >= .5
            res[name].append((p.mean(), p[early[te]].mean() if early[te].any() else np.nan, (m.predict_proba(Xn)[:, 1] >= .5).mean()))
    print(f"{'Training data':<30}{'attacks caught':>15}{'early (<=5 fails)':>19}{'false alarms (simulated normal)':>33}")
    for name, v in res.items():
        v = np.array(v); print(f"{name:<30}{np.nanmean(v[:, 0]):>14.0%}{np.nanmean(v[:, 1]):>19.0%}{np.nanmean(v[:, 2]):>33.1%}")
    print("\n(recall is measured only on attacker IPs the model never saw during training)")

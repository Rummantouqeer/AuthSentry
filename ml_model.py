"""ML component of AuthSentry.
Two models, trained at start-up on SIMULATED traffic from two independent generators (normal users vs attackers):
  - RandomForest  : probability that a window of failures is an attack (supervised)
  - IsolationForest: "does this look unlike normal traffic?" (unsupervised, learns normal only)
Honest note: the data is synthetic (no real login data was available), so metrics show the method works,
not how it would score on a real company's traffic."""
import numpy as np
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix

FEATURES = ["failures", "minutes", "rate", "distinct", "foreign", "night"]

def _row(f, span, distinct, foreign, night):
    span = max(span, 0.5)                                  # same minimum span as the agent
    return [f, span, f / span, distinct, int(foreign), int(night)]

def sim_normal(rng):
    kind = rng.choice(["typo", "forgot", "office", "traveller"], p=[.4, .3, .15, .15])
    if kind == "typo":      return _row(rng.integers(1, 5), rng.uniform(0.05, 2.0), 1, rng.random() < .1, rng.random() < .15)
    if kind == "forgot":    return _row(rng.integers(3, 10), rng.uniform(5, 60), 1, rng.random() < .1, rng.random() < .15)
    if kind == "office":    return _row(rng.integers(3, 11), rng.uniform(15, 60), rng.integers(3, 9), rng.random() < .05, rng.random() < .05)
    return _row(rng.integers(2, 7), rng.uniform(1, 25), 1, True, rng.random() < .2)           # traveller

def sim_attack(rng):
    kind = rng.choice(["bot", "slow", "spray"], p=[.5, .25, .25])
    if kind == "bot":
        f = rng.integers(3, 60); return _row(f, f / rng.uniform(3, 15), 1, rng.random() < .6, rng.random() < .4)
    if kind == "slow":      return _row(rng.integers(8, 40), rng.uniform(20, 60), 1, rng.random() < .7, rng.random() < .5)
    f = rng.integers(4, 40); return _row(f, rng.uniform(.3, 6), rng.integers(4, min(f, 30) + 1), rng.random() < .7, rng.random() < .4)

def make_data(n, seed):
    rng = np.random.default_rng(seed)
    X = [sim_normal(rng) for _ in range(n // 2)] + [sim_attack(rng) for _ in range(n // 2)]
    y = [0] * (n // 2) + [1] * (n // 2)
    return np.array(X, dtype=float), np.array(y)

class MLModel:
    def __init__(self, real_attacks=None, real_weight=5):
        """real_attacks: optional array of REAL attack windows (same 6 features), added to the simulated training data."""
        X, y = make_data(6000, seed=1)
        Xt, yt, sw = X, y, np.ones(len(y))
        if real_attacks is not None and len(real_attacks):
            Xt = np.r_[X, real_attacks]; yt = np.r_[y, np.ones(len(real_attacks), dtype=int)]
            sw = np.r_[sw, np.full(len(real_attacks), float(real_weight))]
        self.rf = RandomForestClassifier(n_estimators=150, max_depth=7, min_samples_leaf=5,
                                         class_weight="balanced", random_state=0).fit(Xt, yt, sample_weight=sw)
        self.iso = IsolationForest(n_estimators=150, contamination=0.02, random_state=0).fit(X[y == 0])
        self.mu, self.sd = X[y == 0].mean(0), X[y == 0].std(0) + 1e-9

    def predict(self, failures, minutes, distinct, foreign, night):
        x = np.array([_row(failures, minutes, distinct, foreign, night)], dtype=float)
        p = float(self.rf.predict_proba(x)[0][1])
        anomaly = bool(self.iso.predict(x)[0] == -1)
        z = np.abs((x[0] - self.mu) / self.sd)
        top = [f"{FEATURES[i]}={x[0][i]:.1f} (normal ~{self.mu[i]:.1f})" for i in np.argsort(-z)[:2]]
        return {"p": p, "anomaly": anomaly, "unusual": top}

    def evaluate(self, cfg):
        """Held-out test on NEW simulated traffic (different seed), compared with fuzzy logic alone."""
        from core import fuzzy_risk
        X, y = make_data(4000, seed=99)
        p = self.rf.predict_proba(X)[:, 1]; pred = (p >= .5).astype(int)
        fz = []
        for f, m, r, d, fo, n in X:
            s = fuzzy_risk(int(f), m, cfg)["score"] + (cfg["foreign_bonus"] if fo else 0) + (cfg["spray_bonus"] if d >= cfg["spray_min_accounts"] else 0)
            fz.append(int(min(100, s) >= cfg["alert_score"]))
        fz = np.array(fz)
        iso_flag = (self.iso.predict(X) == -1).astype(int)
        out = []
        for name, yp in (("RandomForest", pred), ("Fuzzy logic alone", fz), ("IsolationForest (anomaly)", iso_flag)):
            tn, fp, fn, tp = confusion_matrix(y, yp).ravel()
            out.append((name, precision_score(y, yp), recall_score(y, yp), f1_score(y, yp), tn, fp, fn, tp))
        auc = roc_auc_score(y, p)
        imp = sorted(zip(FEATURES, self.rf.feature_importances_), key=lambda x: -x[1])
        return out, auc, imp

_MODEL = None
def get_model(real_attacks=None):
    """Default = simulated data only (repeatable tests). Pass real attack windows to build the hybrid model."""
    global _MODEL
    if real_attacks is not None: return MLModel(real_attacks)
    if _MODEL is None: _MODEL = MLModel()
    return _MODEL

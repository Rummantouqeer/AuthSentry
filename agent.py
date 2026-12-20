"""AuthSentry v3 - live-capable agent.
Reads events one by one, keeps sliding time windows, detects brute force / password spraying /
account takeover, decides with rules, checks with the guard, then acts (or only reports in dry-run)."""
import argparse, copy, json, os, re, sys, time
from collections import defaultdict
from datetime import datetime, timedelta
from adapters import Resolver, parse_line, Event
from core import fuzzy_risk, forward_chain, type_check, policy_check, FALLBACK, template_message
from ml_model import get_model
from llm import LLMService, OfflineLLM, ClaudeClient

MIN = datetime.min

def safe_name(s):
    """Names in logs are written by attackers: never print or forward raw control characters."""
    return re.sub(r"[^\w.@-]", "?", str(s))[:40]

# ------------------------------------------------------------------ enforcers (the "hands")
class SimulatedEnforcer:
    """Changes the agent's own state. Replace this class to talk to a real system (firewall, app API...)."""
    def do(self, action, ctx, agent, now):
        if action == "lock_account":
            until = now + timedelta(minutes=agent.cfg["lock_minutes"][agent.registry[ctx["account"]]["type"]])
            agent.locks[ctx["account"]] = until
            return f"ACCOUNT {ctx['account']} LOCKED until {until:%H:%M:%S}"
        if action in ("require_mfa_reset", "force_password_reset"):
            agent.pending.setdefault(ctx["account"], []).append(action)
            return f"{action.upper()} set for {ctx['account']}"
        if action == "block_ip":
            until = now + timedelta(minutes=agent.cfg["ip_block_minutes"])
            agent.blocked[ctx["ip"]] = until
            return f"IP {ctx['ip']} BLOCKED until {until:%H:%M:%S}"

class DryRunEnforcer:
    """Safe mode: says what it WOULD do, changes nothing."""
    def do(self, action, ctx, agent, now):
        return f"DRY-RUN: would {action} on {ctx['account'] if action != 'block_ip' else ctx['ip']}"

# ------------------------------------------------------------------ the agent
class Agent:
    def __init__(self, cfg, knowledge, enforcer=None, state_path=None, verbose=False, quiet=False, llm=None, ml=None):
        self.cfg, self.kb = cfg, knowledge
        self.registry = copy.deepcopy(knowledge.registry)
        self.trusted = set(cfg["allowlist_ips"]) | set(getattr(knowledge, "trusted_ips", set()))
        self.enforcer = enforcer or (DryRunEnforcer() if cfg["dry_run"] else SimulatedEnforcer())
        self.resolver = Resolver(cfg)
        self.verbose, self.quiet, self.llm = verbose, quiet, llm
        self.ml = ml or get_model()
        self.ml_cfg, self.llm_cfg = cfg.get("ml", {}), cfg.get("llm", {})
        self.reviews, self.review_cd, self.llm_parsed, self.last_ts = [], {}, 0, None
        self.state_path = state_path
        self.locks, self.blocked, self.pending = {}, {}, {}
        self.hist_acct, self.hist_ip = defaultdict(list), defaultdict(list)
        self.acct_cd, self.ip_cd = {}, {}
        self.incidents, self.lines, self.max_risk = [], [], {}
        self.n_events = self.skipped = self.dropped = 0
        self.horizon = max(cfg["windows_minutes"] + [cfg["takeover_window_minutes"], cfg.get("long_window", {}).get("minutes", 0)]) + 1
        self.feat = {"guard": True, "fuzzy_mode": "fuzzy", "takeover": True, "spray": True, "foreign": True, **cfg.get("features", {})}
        self.approvals = []
        self.live, self.stream = {}, []                  # what the dashboard shows in real time
        self._load_state()

    # ---- small helpers
    def say(self, text=""):
        self.lines.append(text)
        if not self.quiet: print(text)
    def vsay(self, text):
        if self.verbose: self.say(text)
    def is_locked(self, acct, now):
        return self.registry[acct]["locked"] or self.locks.get(acct, MIN) > now
    def is_trusted(self, ip):
        return ip in self.trusted
    def is_ip_blocked(self, ip, now):
        return self.blocked.get(ip, MIN) > now
    def _expire(self, now):
        for d in (self.locks, self.blocked):
            for k in [k for k, v in d.items() if v <= now]: del d[k]
    def _register(self, acct):
        admin = any(re.search(p, acct) for p in self.cfg["admin_name_patterns"])
        self.registry[acct] = {"type": "admin" if admin else "normal", "mfa": False, "locked": False, "auto": True}
        if self.cfg.get("ontology_classify"): self.kb.add_account(acct, self.registry[acct]["type"])
        self.say(f"  (new account '{safe_name(acct)}' seen: registered as {self.registry[acct]['type']}, no MFA)")

    # ---- persistence
    def _load_state(self):
        if self.state_path and os.path.exists(self.state_path):
            s = json.load(open(self.state_path))
            self.locks = {k: datetime.fromisoformat(v) for k, v in s.get("locks", {}).items()}
            self.blocked = {k: datetime.fromisoformat(v) for k, v in s.get("blocked", {}).items()}
            self.pending = s.get("pending", {}); self.approvals = s.get("approvals", [])
    def _save_state(self):
        if self.state_path:
            json.dump({"locks": {k: v.isoformat() for k, v in self.locks.items()},
                       "blocked": {k: v.isoformat() for k, v in self.blocked.items()},
                       "pending": self.pending, "approvals": self.approvals, "reviews": self.reviews[-200:], "incidents": self.incidents[-200:]},
                      open(self.state_path, "w"), indent=1, default=str)

    # ---- risk from sliding windows
    def _best_window(self, times, now, foreign, extra=0, extra_text=""):
        best = None
        for w in ([self.feat.get("count_window", 10)] if self.feat["fuzzy_mode"] == "count" else self.cfg["windows_minutes"]):
            ts = [t for t in times if t >= now - timedelta(minutes=w)]
            if not ts: continue
            minutes = max((ts[-1] - ts[0]).total_seconds() / 60, self.cfg["min_span_minutes"])
            fz = fuzzy_risk(len(ts), minutes, self.cfg)
            fz.update(window=w, failures=len(ts), minutes=minutes)
            if self.feat["fuzzy_mode"] == "count": fz["score"] = 100.0 if len(ts) >= self.cfg["count_threshold"] else 0.0   # ablation: plain counter
            if best is None or fz["score"] > best["score"]: best = fz
        if best is None: return None
        best["fbonus"] = self.cfg["foreign_bonus"] if foreign else 0
        best["sbonus"] = extra
        best["risk"] = min(100.0, best["score"] + best["fbonus"] + best["sbonus"])
        return best

    # ---- main entry: one event
    def handle(self, ev):
        now = ev.ts
        self.last_ts = now
        self._expire(now)
        self.n_events += 1
        if ev.ip and self.is_ip_blocked(ev.ip, now):
            self.dropped += 1; self.vsay(f"  [{now:%H:%M:%S}] dropped: {ev.ip} is blocked"); return None
        acct = ev.account
        if ev.exists and acct and acct not in self.registry: self._register(acct)
        exists = bool(acct) and acct in self.registry
        foreign = self.feat["foreign"] and ev.country is not None and ev.country != self.cfg["home_country"]
        cutoff = now - timedelta(minutes=self.horizon)
        if acct:
            self.hist_acct[acct] = [x for x in self.hist_acct[acct] if x[0] >= cutoff] + [(now, ev.ip, ev.ok)]
        if ev.ip:
            self.hist_ip[ev.ip] = [x for x in self.hist_ip[ev.ip] if x[0] >= cutoff] + [(now, acct, ev.ok)]
        self.vsay(f"  [{now:%H:%M:%S}] {'OK  ' if ev.ok else 'FAIL'} {safe_name(acct)} from {ev.ip or '-'} ({ev.country or '?'})")
        self.stream = (self.stream + [{"ts": f"{now:%H:%M:%S}", "ok": ev.ok, "account": safe_name(acct), "ip": ev.ip, "country": ev.country}])[-30:]
        if ev.ok and acct: self.live.pop(("account", safe_name(acct)), None)       # a successful login clears the meter

        a_risk = ip_risk = None; compromised = False
        if ev.ok:
            w = now - timedelta(minutes=self.cfg["takeover_window_minutes"])
            n = sum(1 for t, ip, ok in self.hist_acct[acct] if not ok and ip == ev.ip and t >= w)
            compromised = self.feat["takeover"] and exists and ev.ip is not None and n >= self.cfg["takeover_min_failures"]
        else:
            if exists and now >= self.acct_cd.get(acct, MIN):
                a_risk = self._best_window([t for t, _, ok in self.hist_acct[acct] if not ok], now, foreign)
            if ev.ip and now >= self.ip_cd.get(ev.ip, MIN):
                fails = [(t, a) for t, a, ok in self.hist_ip[ev.ip] if not ok]
                sw = now - timedelta(minutes=self.cfg["spray_window_minutes"])
                distinct = len({a for t, a in fails if t >= sw})
                spray = self.cfg["spray_bonus"] if self.feat["spray"] and distinct >= self.cfg["spray_min_accounts"] else 0
                ip_risk = self._best_window([t for t, _ in fails], now, foreign, spray)
                if ip_risk: ip_risk["distinct"] = distinct
        for key, r in ((acct, a_risk), (ev.ip, ip_risk)):
            if r: self.max_risk[key] = max(self.max_risk.get(key, 0), r["risk"])
        if a_risk: self.live[("account", safe_name(acct))] = {"risk": a_risk["risk"], "failures": a_risk["failures"], "t": now}
        if ip_risk: self.live[("ip", ev.ip)] = {"risk": ip_risk["risk"], "failures": ip_risk["failures"], "t": now}
        thr = self.cfg["alert_score"]
        a_alert, ip_alert = bool(a_risk and a_risk["risk"] >= thr), bool(ip_risk and ip_risk["risk"] >= thr)
        if not (compromised or a_alert or ip_alert):
            cands = [(r, k) for r, k in ((a_risk, "a"), (ip_risk, "ip")) if r and r["risk"] >= self.ml_cfg["grey_min"]]
            if cands:                                   # risk is high-ish but below the alert score: ask ML
                r, which = max(cands, key=lambda x: x[0]["risk"])
                key = acct if which == "a" else ev.ip
                ml = self._ml(r, ev, foreign)
                if ml["p"] >= self.ml_cfg["escalate_prob"]:
                    if self.ml_cfg["escalate"]:
                        r["escalated"] = True
                        a_alert, ip_alert = (True, ip_alert) if which == "a" else (a_alert, True)
                    elif now >= self.review_cd.get(key, MIN):
                        self.review_cd[key] = now + timedelta(minutes=self.cfg["cooldown_minutes"])
                        self.reviews.append({"ts": now.isoformat(), "subject": key, "risk": r["risk"], "p": ml["p"]})
                        self.say(f"\n[ML REVIEW] {now:%H:%M:%S} {key}: fuzzy risk {r['risk']:.0f} is below the alert score, but ML says "
                                 f"{ml['p']:.0%} attack ({'; '.join(ml['unusual'])}). No action taken - please review.")
        if compromised or a_alert or ip_alert:
            return self._incident(ev, exists, a_risk, ip_risk, a_alert, ip_alert, compromised)
        lw = self.cfg.get("long_window")
        if lw and not ev.ok and ev.ip and now >= self.review_cd.get(("slow", ev.ip), MIN):
            f24 = [(t, a) for t, a, ok in self.hist_ip[ev.ip] if not ok and t >= now - timedelta(minutes=lw["minutes"])]
            names = {a for _, a in f24}
            if len(f24) >= lw["min_failures"] and len(names) >= lw["min_accounts"]:
                self.review_cd[("slow", ev.ip)] = now + timedelta(minutes=lw["minutes"])
                hours = (f24[-1][0] - f24[0][0]).total_seconds() / 3600
                self.reviews.append({"ts": now.isoformat(), "subject": ev.ip, "kind": "slow_probing", "failures": len(f24)})
                self.say(f"\n[SLOW-PROBING REVIEW] {now:%H:%M:%S} {ev.ip}: {len(f24)} failures over {hours:.1f} h using {len(names)} different user names - "
                         f"too slow for an alert, but unusual. No action taken - please review.")
        return None

    def _ml(self, r, ev, foreign):
        return self.ml.predict(r["failures"], r["minutes"], r.get("distinct", 1), foreign, ev.ts.hour < 6 or ev.ts.hour >= 23)

    # ---- one incident: rules -> guard -> act -> explain
    def _incident(self, ev, exists, a_risk, ip_risk, a_alert, ip_alert, compromised):
        trace_start = len(self.lines)
        now, acct = ev.ts, ev.account
        n = len(self.incidents) + 1
        typ = self.registry[acct]["type"] if exists else "unknown"
        kind = "takeover" if compromised else "brute_force" if a_alert else "ip_attack"
        main = a_risk if a_alert else ip_risk
        risk = 100.0 if compromised else main["risk"]
        self.say("\n" + "-" * 74)
        self.say(f"INCIDENT {n} at {now:%Y-%m-%d %H:%M:%S}  (event #{self.n_events}): {kind.upper()}")
        self.say(f"  account={safe_name(acct)} ({typ})  ip={ev.ip}  country={ev.country or 'unknown'}")
        for label, r, on in (("account", a_risk, a_alert), ("source IP", ip_risk, ip_alert)):
            if r:
                self.say(f"  [FUZZY {label}] best window {r['window']} min: {r['failures']} failures in {r['minutes']:.1f} min "
                         f"= {r['rate']:.2f}/min | many={r['many']:.2f} fast={r['fast']:.2f}")
                extra = (f" + {r['fbonus']} foreign" if r["fbonus"] else "") + (f" + {r['sbonus']} spraying ({r['distinct']} accounts)" if r["sbonus"] else "")
                self.say(f"                  score {r['score']:.1f}{extra} = RISK {r['risk']:.0f}/100 -> {'ALERT (escalated by ML)' if r.get('escalated') else 'ALERT' if on else 'below alert'}")
        if compromised:
            self.say(f"  [TAKEOVER] a successful login came after >= {self.cfg['takeover_min_failures']} failures from the same IP")
        review, ml = False, None
        if main:
            ml = self._ml(main, ev, ev.country not in (None, self.cfg["home_country"]))
            alerted = risk >= self.cfg["alert_score"] or main.get("escalated")
            agree = (ml["p"] >= .5) == bool(alerted)
            review = not agree
            self.say(f"  [ML] attack probability {ml['p']:.0%} | anomaly: {'yes' if ml['anomaly'] else 'no'} | unusual: "
                     f"{'; '.join(ml['unusual'])} -> " + ("agrees" if agree else "DISAGREES -> flagged for human review"))
        facts = [(f"i{n}", "checked", "yes")]
        if exists: facts.append((f"i{n}", "acct", typ))
        if a_alert: facts.append((f"i{n}", "alert", "yes"))
        if ip_alert: facts.append((f"i{n}", "src_alert", "yes"))
        if compromised: facts.append((f"i{n}", "compromised", "yes"))
        self.say("  [RULES] forward chaining (py_rete):")
        proposals, derived = forward_chain(facts, self.say)
        onto_classes = None
        if self.cfg.get("ontology_classify"):               # a SECOND, independent reasoner (OWL) cross-checks the rules
            onto_classes = self.kb.classify([{"risk": risk, "distinct": (ip_risk or {}).get("distinct", 1),
                                              "succeeded": compromised, "account": acct if exists else None}])[0]
            same = ("CriticalIncident" in onto_classes) == (("level", "critical") in derived)
            self.say(f"  [ONTOLOGY] the OWL reasoner classifies this incident as: {sorted(onto_classes) or 'nothing special'} -> "
                     + ("agrees with the rules" if same else "DISAGREES with the rules (flagged for review)"))
            if not same: review = True

        ctx = {"account": acct, "ip": ev.ip, "exists": exists}
        executed, blocked, queue = [], [], list(proposals)
        self.say("  [GUARD] type check + policy check:")
        while queue:
            action = queue.pop(0)
            why = type_check(action, ctx)
            tag = "type check"
            if not why and self.feat["guard"]: why, tag = policy_check(action, ctx, self, now), "policy"
            if why:
                self.say(f"           {action}: BLOCKED by {tag} - {why}"); blocked.append((action, why))
                fb = FALLBACK.get(action)
                if fb and fb not in queue and fb not in executed and not type_check(fb, ctx):
                    self.say(f"           agent re-plans: try {fb} instead"); queue.append(fb)
                continue
            self.say(f"           {action}: allowed")
            need = self.cfg.get("approval", {}).get("required_for", [])
            if action in need or f"{action}:{typ}" in need:
                self.approvals.append({"id": len(self.approvals) + 1, "action": action, "account": acct, "ip": ev.ip,
                                       "ts": now.isoformat(), "status": "pending"})
                self.say(f"  [APPROVAL NEEDED] #{self.approvals[-1]['id']} {action} on {safe_name(acct)}: waiting for a human (agent.approve({self.approvals[-1]['id']}))")
                continue
            self.say(f"  [ACT] {self.enforcer.do(action, ctx, self, now)}")
            executed.append(action)
        llm_agree = None
        if self.llm:
            pf = {"kind": kind, "risk": risk, "account": acct if exists else None, "type": typ, "mfa": bool(exists and self.registry[acct]["mfa"]),
                  "ip": ev.ip, "country": ev.country, "failures": main["failures"] if main else 0}
            prop = self.llm.propose(pf)
            if prop is None:
                self.say("  [LLM PROPOSAL] output rejected (not valid JSON / not allowed actions) - ignored")
            else:
                self.say(f"  [LLM PROPOSAL] {prop['actions']} - \"{prop['reason']}\"")
                extra = []
                for a in prop["actions"]:
                    if a in executed or a in [b[0] for b in blocked]: continue
                    why = type_check(a, ctx) or policy_check(a, ctx, self, now)
                    if why: self.say(f"           {a}: BLOCKED by guard - {why}")
                    else: extra.append(a)
                for a in extra:
                    if a in self.llm_cfg.get("can_add", []):
                        self.say(f"           {a}: allowed by guard and on the can_add list -> executed")
                        self.say(f"  [ACT] {self.enforcer.do(a, ctx, self, now)}"); executed.append(a)
                    else:
                        self.say(f"           {a}: guard allows it, but it is not in the rules' plan -> NOT executed (human review)")
                        review = True
                llm_agree = set(executed) <= set(prop["actions"]) and not extra
        if (a_alert or compromised) and acct: self.acct_cd[acct] = now + timedelta(minutes=self.cfg["cooldown_minutes"])
        if (ip_alert or compromised) and ev.ip: self.ip_cd[ev.ip] = now + timedelta(minutes=self.cfg["cooldown_minutes"])
        inc = {"n": n, "ts": now.isoformat(), "event_no": self.n_events, "kind": kind, "account": safe_name(acct) if acct else None, "type": typ,
               "ip": ev.ip, "country": ev.country, "risk": risk, "executed": executed,
               "blocked": [b[0] for b in blocked], "dry_run": isinstance(self.enforcer, DryRunEnforcer),
               "blocked_text": "; ".join(f"{a} ({w})" for a, w in blocked),
               "ml_p": ml["p"] if ml else None, "ontology": sorted(onto_classes) if onto_classes is not None else None, "llm_agree": llm_agree, "review": review}
        fallback = template_message(inc)
        msg, src = fallback, "template"
        if self.llm:
            msg = self.llm.explain({"kind": kind, "risk": risk, "target": acct if (exists and kind != "ip_attack") else "several accounts",
                                    "ip": ev.ip, "executed": executed, "blocked_text": inc["blocked_text"],
                                    "ips": [ev.ip] if ev.ip else [], "accounts": [acct] if exists else []}, fallback)
            src = "template (LLM text rejected)" if msg == fallback else self.llm.client.name
        self.say(f"  [ALERT TEXT, {src}] {msg}")
        if review: self.say("  [REVIEW] this incident is flagged for a human to look at")
        inc["trace"] = self.lines[trace_start:]
        self.incidents.append(inc); self._save_state()
        return inc

    # ---- feeding lines
    def feed(self, line):
        if not line.strip(): return []
        events = parse_line(line, self.cfg, self.resolver)
        noise = any(re.search(p, line) for p in self.llm_cfg.get("skip_patterns", []))
        if noise and self.llm: self.llm.stats["noise_lines_not_sent"] += 1      # known system noise: never pay an LLM call (or double count)
        if not events and self.llm and not noise:        # unknown format -> ask the LLM, then validate strictly
            d = self.llm.parse_log(line.strip())
            if d:
                events = [Event(d["ts"], d["account"], d["ip"], self.resolver.country_of(d["ip"]), d["ok"])]; self.llm_parsed += 1
        if not events:
            self.skipped += 1; self.vsay(f"  (skipped unreadable line: {line.strip()[:60]})"); return []
        return [i for i in (self.handle(e) for e in events) if i]

    def handle_report(self, text, now=None):
        """A user writes 'someone is trying to get into my account'. The LLM only EXTRACTS the claim;
        the agent verifies it against its own logs before doing anything."""
        now = now or self.last_ts or datetime.now()
        self.say(f"\n[USER REPORT] {text!r}")
        if not self.llm: self.say("  no LLM configured: report kept for a human"); return {"status": "no_llm"}
        rep = self.llm.extract_report(text)
        if not rep: self.say("  LLM output rejected (invalid): report kept for a human"); return {"status": "rejected"}
        acct = rep["account"]
        self.say(f"  LLM understood: account={acct}, claim={rep['claim']}")
        if rep["claim"] != "attack": self.say("  claim is not an attack -> no security action"); return {"status": "no_action"}
        if acct not in self.registry: self.say("  account is unknown to the system -> not acting"); return {"status": "unknown_account"}
        fails = [t for t, _, ok in self.hist_acct.get(acct, []) if not ok and t >= now - timedelta(minutes=60)]
        need = self.llm_cfg.get("min_report_failures", 3)
        if len(fails) < need:
            self.say(f"  logs show only {len(fails)} failed logins in the last hour (need {need}): NO evidence -> not acting, flagged for human")
            return {"status": "no_evidence"}
        ctx = {"account": acct, "ip": None, "exists": True}
        why = type_check("force_password_reset", ctx) or policy_check("force_password_reset", ctx, self, now)
        if why: self.say(f"  guard blocked the precaution: {why}"); return {"status": "blocked"}
        self.say(f"  logs confirm {len(fails)} failed logins in the last hour -> precaution")
        self.say(f"  [ACT] {self.enforcer.do('force_password_reset', ctx, self, now)}")
        return {"status": "acted", "action": "force_password_reset"}

    def approve(self, approval_id, now=None):
        """A human approves a queued action. The guard is checked again at the moment of approval."""
        a = next(x for x in self.approvals if x["id"] == approval_id and x["status"] == "pending")
        now = now or self.last_ts or datetime.now()
        ctx = {"account": a["account"], "ip": a["ip"], "exists": a["account"] in self.registry}
        why = type_check(a["action"], ctx) or policy_check(a["action"], ctx, self, now)
        if why: a["status"] = "refused"; self.say(f"[APPROVAL #{approval_id}] guard refuses now: {why}"); return False
        a["status"] = "approved"; self.say(f"[APPROVAL #{approval_id}] approved by a human -> {self.enforcer.do(a['action'], ctx, self, now)}")
        self._save_state(); return True
    def reject(self, approval_id):
        next(x for x in self.approvals if x["id"] == approval_id)["status"] = "rejected"; self._save_state()

    def summary(self):
        self.say("\n" + "=" * 74)
        self.say(f"Events processed: {self.n_events} | unreadable lines skipped: {self.skipped} | dropped (blocked IP): {self.dropped}")
        if self.llm: self.say(f"LLM ({self.llm.client.name}): parsed {self.llm_parsed} unknown-format lines | outputs: " + ", ".join(f"{k}={v}" for k, v in sorted(self.llm.stats.items())))
        self.say(f"ML reviews flagged: {len(self.reviews)} | incidents flagged for review: {sum(1 for i in self.incidents if i['review'])}")
        self.say(f"Incidents: {len(self.incidents)} | active locks: {list(self.locks)} | blocked IPs: {list(self.blocked)}")
        if self.max_risk:
            self.say("Highest risk seen: " + ", ".join(f"{k}={v:.0f}" for k, v in sorted(self.max_risk.items(), key=lambda x: str(x[0]))))
        self._save_state()

# ------------------------------------------------------------------ command line
def main():
    ap = argparse.ArgumentParser(description="AuthSentry v3")
    ap.add_argument("--log", required=True); ap.add_argument("--config", default="config.json")
    ap.add_argument("--owl", default="authsentry.owl"); ap.add_argument("--state", default=None)
    ap.add_argument("--dry-run", action="store_true"); ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--follow", action="store_true", help="keep watching the file for new lines (live mode)")
    ap.add_argument("--llm", choices=["off", "offline", "claude"], default="offline")
    ap.add_argument("--ml-escalate", action="store_true", help="let ML turn a grey-zone risk into an alert")
    ap.add_argument("--ml-real", default=None, help="real SSH log used to add real attacker windows to ML training")
    ap.add_argument("--report", action="append", default=[], help="a user's message to check (repeatable)")
    a = ap.parse_args()
    cfg = json.load(open(a.config)); cfg["dry_run"] = cfg["dry_run"] or a.dry_run
    from knowledge import Knowledge
    cfg["ml"]["escalate"] = cfg["ml"]["escalate"] or a.ml_escalate
    llm = None if a.llm == "off" else LLMService(OfflineLLM() if a.llm == "offline" else ClaudeClient())
    ml = None
    if a.ml_real:
        from ml_real import build_windows
        ml = get_model(real_attacks=build_windows(a.ml_real)[0])
    agent = Agent(cfg, Knowledge(a.owl), state_path=a.state, verbose=a.verbose, llm=llm, ml=ml)
    agent.say(f"AuthSentry v3 started ({'DRY-RUN' if cfg['dry_run'] else 'ACTIVE'} mode), watching {a.log}")
    with open(a.log) as f:
        try:
            while True:
                line = f.readline()
                if line: agent.feed(line)
                elif a.follow: time.sleep(0.5)
                else: break
        except KeyboardInterrupt: pass
    for text in a.report: agent.handle_report(text)
    agent.summary()

if __name__ == "__main__":
    main()

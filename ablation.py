"""Ablation study: switch ONE component off (or on) and measure what breaks.
Part 1: the 19 test scenarios (which scenarios give a wrong answer?)  Part 2: the real SSH log."""
import json, copy, collections
from datetime import timedelta
from adapters import parse_line
from knowledge import Knowledge
from agent import Agent
from scenarios import build

base = json.load(open("config.json")); kb = Knowledge("authsentry.owl"); exp = json.load(open("data/expected_v3.json"))
VARIANTS = [("Full AuthSentry (default)", {}),
            ("fuzzy logic -> plain counter (5 fails / 10 min)", {"features": {"fuzzy_mode": "count"}}),
            ("NAIVE lockout: plain counter, NO time window (v1's complaint)", {"features": {"fuzzy_mode": "count", "count_window": 1440}}),
            ("no foreign-country bonus", {"features": {"foreign": False}}),
            ("no password-spraying detection", {"features": {"spray": False}}),
            ("no takeover detection", {"features": {"takeover": False}}),
            ("no guard (policy checks off)", {"features": {"guard": False}}),
            ("only the 5-minute window", {"windows_minutes": [5]}),
            ("only the 60-minute window", {"windows_minutes": [60]}),
            ("+ ML escalation", {"ml": {"escalate": True, "grey_min": 45, "escalate_prob": 0.8}}),
            ("config never_lock emptied (root is still protected by the ONTOLOGY)", {"never_lock": []})]
def merged(over):
    c = copy.deepcopy(base)
    for k, v in over.items(): c[k] = {**c[k], **v} if isinstance(v, dict) else v
    return c

# ---------- part 1: scenarios
S = build(); rows1 = []
for name, over in VARIANTS:
    c = merged(over); broken, timing = [], []
    for n, lines in S.items():
        ag = Agent(c, kb, quiet=True)
        for l in lines: ag.feed(l)
        got = (sorted({a for i in ag.incidents for a in i["executed"]}), sorted({a for i in ag.incidents for a in i["blocked"]}))
        ev_no = ag.incidents[0]["event_no"] if ag.incidents else None
        if got != (sorted(exp[n]["executed"]), sorted(exp[n]["blocked"])): broken.append(n.split("_")[0])
        elif ev_no != exp[n]["detect_at_event"]: timing.append(f"{n.split('_')[0]}({ev_no} vs {exp[n]['detect_at_event']})")
    rows1.append((name, len(S) - len(broken), broken, timing))
print("PART 1 - the 19 test scenarios: right actions? (and: detected at the expected event?)\n")
for n, ok, b, tm in rows1:
    print(f"  {n:<62}{ok:>3}/{len(S)}" + ("   WRONG: " + ", ".join(b) if b else "") + ("   detected at a different event: " + ", ".join(tm) if tm else ""))

# ---------- part 2: real log
lines = [l.rstrip("\r\n") for l in open("data/real/OpenSSH_2k.clean.log", errors="replace")]
rc = copy.deepcopy(base); rc["ip_country"] = {}; rc["allowlist_ips"] = []; rc["never_lock"] = ["root"]
ev0 = [e for l in lines for e in parse_line(l, rc, Agent(rc, kb, quiet=True).resolver)]
fails = [e for e in ev0 if not e.ok]; per_ip = collections.Counter(e.ip for e in fails)
persistent = {ip for ip, n in per_ip.items() if n >= 5}; legit = {e.ip for e in ev0 if e.ok}
print("\nPART 2 - real SSH log: 527 failed logins, 12 persistent attacker IPs, 1 legitimate IP\n")
print(f"  {'Variant':<62}{'attackers blocked':>18}{'failures stopped':>18}{'legit blocked':>14}{'root locked':>12}")
for name, over in VARIANTS:
    c = merged(over); c["ip_country"] = {}; c["allowlist_ips"] = []
    if "never_lock" not in over: c["never_lock"] = ["root"]
    ag = Agent(c, kb, quiet=True); block_at, seen = {}, collections.Counter()
    for l in lines:
        for ev in parse_line(l, c, ag.resolver):
            n0 = len(ag.incidents)
            if not ev.ok and ev.ip not in block_at and not ag.is_ip_blocked(ev.ip, ev.ts): seen[ev.ip] += 1
            ag.handle(ev)
            for inc in ag.incidents[n0:]:
                if "block_ip" in inc["executed"] and inc["ip"] not in block_at: block_at[inc["ip"]] = seen[inc["ip"]]
    through = sum(min(per_ip[ip], block_at.get(ip, per_ip[ip])) for ip in per_ip)
    root = any(i["account"] == "root" and "lock_account" in i["executed"] for i in ag.incidents)
    print(f"  {name:<62}{len(persistent & set(block_at)):>14}/12{len(fails) - through:>18}{len(legit & set(block_at)):>14}{'YES' if root else 'no':>12}")

print("""
HOW TO READ THIS
- Guard, takeover detection, foreign bonus and the long window each fix scenarios that break without them.
- A plain counter WITH a time window matches fuzzy logic on these tests (and is even slightly better on the real log, where every failure is an attack).
  Fuzzy logic is NOT proven better by these numbers. What it adds is a graded, explainable score that other signals (foreign, spraying, ML) can add to.
- A counter with NO time window (the weakness named in the proposal) raises false alarms on slow, human-looking failures: that is why time matters.
- Protecting root removes the one harmful action the real log exposed (locking the server owner out).""")

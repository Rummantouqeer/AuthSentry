"""Ontology tests: the reasoner classifies incidents, policies live in the ontology, and it cross-checks the rules."""
import json, copy
from knowledge import Knowledge
from agent import Agent
from scenarios import build, burst

cfg = json.load(open("config.json")); kb = Knowledge("authsentry.owl"); res = []
def check(name, ok, note=""): res.append(ok); print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"   [{note}]" if note else ""))

# expected classes decided by hand BEFORE running (alert limit 60, spraying limit 4 accounts, Critical = serious + admin)
cases = [("risk 95 on admin",            dict(risk=95, account="admin_ali"),                    {"HighRiskIncident", "CriticalIncident"}),
         ("risk 95 on normal user",      dict(risk=95, account="user_hina"),                    {"HighRiskIncident"}),
         ("risk 55 on admin (below 60)", dict(risk=55, account="admin_ali"),                    set()),
         ("risk exactly 60 on admin",    dict(risk=60, account="admin_ali"),                    {"HighRiskIncident", "CriticalIncident"}),
         ("spraying: 6 accounts, risk 40", dict(risk=40, distinct=6),                           {"SprayingIncident"}),
         ("fast spraying: 8 accounts, risk 100", dict(risk=100, distinct=8),                    {"HighRiskIncident", "SprayingIncident"}),
         ("takeover of an admin",        dict(risk=100, succeeded=True, account="admin_omar"),  {"HighRiskIncident", "TakeoverIncident", "CriticalIncident"}),
         ("takeover of a normal user",   dict(risk=50, succeeded=True, account="user_hina"),    {"TakeoverIncident"})]
out = kb.classify([c[1] for c in cases])          # ONE reasoner run for all eight
for (name, _, want), got in zip(cases, out): check(f"reasoner: {name}", got == want, f"got {sorted(got)}")

# policies stored in the ontology, not in config
c0 = copy.deepcopy(cfg); c0["never_lock"] = []; c0["allowlist_ips"] = []
ag = Agent(c0, kb, quiet=True)
for k in range(12): ag.feed(f"2026-12-09 10:00:{k*5:02d} AUTH FAIL user=root ip=198.51.100.99")
ex = {a for i in ag.incidents for a in i["executed"]}; bl = {a for i in ag.incidents for a in i["blocked"]}
check("policy in ontology: 'root' is a ProtectedAccount, so it is never locked (config list empty)",
      "lock_account" not in ex and "lock_account" in bl and "root" not in ag.locks and "block_ip" in ex, f"executed {sorted(ex)}")
ag = Agent(c0, kb, quiet=True)
for l in build()["S12_trusted_ip_not_blocked"]: ag.feed(l)
check("policy in ontology: 10.0.0.5 is a TrustedIP, never blocked (config allowlist empty)",
      "10.0.0.5" in kb.trusted_ips and not any("block_ip" in i["executed"] for i in ag.incidents) and any("block_ip" in i["blocked"] for i in ag.incidents))

# two reasoners must agree: OWL (reasoner) vs forward chaining (rules)
c1 = copy.deepcopy(cfg); c1["ontology_classify"] = True
for name in ("S01_admin_fast_foreign", "S02_normal_fast_home", "S09_takeover_after_few_fails"):
    ag = Agent(c1, kb, quiet=True)
    for l in build()[name]: ag.feed(l)
    check(f"cross-check on {name}: OWL reasoner and rules agree", ag.incidents and all(i["ontology"] is not None and not i["review"] for i in ag.incidents),
          f"classes {[i['ontology'] for i in ag.incidents]}")
ag = Agent(c1, kb, quiet=True)
for k in range(12): ag.feed(f"2026-12-09 10:00:{k*5:02d} AUTH FAIL user=admin_new ip=198.51.100.44")
check("unknown admin-looking account is added to the ontology and still cross-checks correctly",
      ag.incidents and kb.onto["admin_new"] is not None and all(i["ontology"] and "CriticalIncident" in i["ontology"] for i in ag.incidents))
print(f"\n{sum(res)}/{len(res)} ontology checks passed")

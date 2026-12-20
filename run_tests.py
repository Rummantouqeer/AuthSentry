"""Runs all scenarios, compares with the hand-written expected results, plus extra safety tests."""
import json, os, tempfile
from datetime import datetime, timedelta
from knowledge import Knowledge
from agent import Agent, DryRunEnforcer
from core import fuzzy_risk, type_check, policy_check
from scenarios import build, T0

cfg = json.load(open("config.json")); kb = Knowledge("authsentry.owl")
expected = json.load(open("data/expected_v3.json")); results = []
print("Hand-calculated risk (6 failures / 2 min) = 53.5, code =", round(fuzzy_risk(6, 2, cfg)["score"], 1), "\n")

passed = 0
for name, lines in build().items():
    ag = Agent(cfg, kb, quiet=True)
    for l in lines: ag.feed(l)
    inc = ag.incidents[0] if ag.incidents else None
    got = {"executed": sorted({a for i in ag.incidents for a in i["executed"]}),
           "blocked": sorted({a for i in ag.incidents for a in i["blocked"]}),
           "detect_at_event": inc["event_no"] if inc else None}
    e = expected[name]
    want = {"executed": sorted(e["executed"]), "blocked": sorted(e["blocked"]), "detect_at_event": e["detect_at_event"]}
    ok = got == want and ("skipped_lines" not in e or ag.skipped == e["skipped_lines"])
    passed += ok
    print(f"{'PASS' if ok else 'FAIL'}  {name:<32} detect@{got['detect_at_event']}  executed={got['executed']} blocked={got['blocked']}")
    if not ok: print("      expected:", want, "skipped:", e.get("skipped_lines"), "got skipped:", ag.skipped)
print(f"\n{passed}/{len(expected)} scenarios passed")

# ---- extra tests
checks = []
ag = Agent(cfg, kb, quiet=True); now = T0
ag.locks["user_hina"] = now + timedelta(minutes=5); ag.blocked["1.2.3.4"] = now + timedelta(minutes=5)
ctx = lambda a, ip: {"account": a, "ip": ip, "exists": a in ag.registry}
checks.append(("guard: lock on locked account blocked", policy_check("lock_account", ctx("admin_sara", None), ag, now) is not None))
checks.append(("guard: lock on temp-locked account blocked", policy_check("lock_account", ctx("user_hina", None), ag, now) is not None))
checks.append(("guard: MFA reset without MFA blocked", policy_check("require_mfa_reset", ctx("admin_omar", None), ag, now) is not None))
checks.append(("guard: trusted IP never blocked", policy_check("block_ip", ctx(None, "10.0.0.5"), ag, now) is not None))
checks.append(("guard: already-blocked IP not blocked again", policy_check("block_ip", ctx(None, "1.2.3.4"), ag, now) is not None))
pc = dict(cfg); pc["never_lock"] = ["admin_ali"]; agp = Agent(pc, kb, quiet=True)
checks.append(("guard: protected account is never locked", policy_check("lock_account", ctx("admin_ali", None), agp, now) is not None))
checks.append(("type check: unknown action rejected", type_check("delete_database", ctx("admin_ali", "1.1.1.1")) is not None))
checks.append(("type check: nonexistent account rejected", type_check("lock_account", {"account": "ghost", "ip": None, "exists": False}) is not None))

lines = build()["S01_admin_fast_foreign"]
ag = Agent(cfg, kb, enforcer=DryRunEnforcer(), quiet=True)           # dry-run
for l in lines: ag.feed(l)
checks.append(("dry-run: incident found but nothing locked or blocked", len(ag.incidents) >= 1 and not ag.locks and not ag.blocked))

with tempfile.TemporaryDirectory() as d:                              # persistence + temporary lock expiry
    sp = os.path.join(d, "state.json")
    ag = Agent(cfg, kb, state_path=sp, quiet=True)
    for l in lines: ag.feed(l)
    ag2 = Agent(cfg, kb, state_path=sp, quiet=True)
    checks.append(("state: lock and IP block survive a restart", "admin_ali" in ag2.locks and "198.51.100.9" in ag2.blocked))
    later = T0 + timedelta(hours=2)
    ag2._expire(later)
    checks.append(("state: temporary lock and IP block expire", not ag2.locks and not ag2.blocked))

ag = Agent(cfg, kb, quiet=True)
for l in lines: ag.feed(l)
checks.append(("blocked IP: later events are dropped", ag.dropped >= 1))
for name, ok in checks: print(f"{'PASS' if ok else 'FAIL'}  {name}")
print(f"\n{sum(ok for _, ok in checks)}/{len(checks)} extra checks passed")

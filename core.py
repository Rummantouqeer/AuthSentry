"""AuthSentry v3 core: fuzzy risk, forward-chaining rules, guard checks, ML opinion, LLM message."""
from py_rete.network import Network
from py_rete.common import Has, Neg, Rule, WME

ALLOWED_ACTIONS = {"lock_account", "require_mfa_reset", "force_password_reset", "block_ip", "no_action"}
ACTION_ORDER = ["lock_account", "require_mfa_reset", "force_password_reset", "block_ip"]   # run account actions first
FALLBACK = {"require_mfa_reset": "force_password_reset"}

# ------------------------------------------------------------------ fuzzy logic
def ramp_up(x, a, b):
    return 0.0 if x <= a else 1.0 if x >= b else (x - a) / (b - a)

def fuzzy_risk(failures, minutes, cfg):
    """Failures + speed -> risk score 0..100 (same method as v1)."""
    rate = failures / max(minutes, cfg["min_span_minutes"])
    many = ramp_up(failures, *cfg["fuzzy"]["many"]); few = 1 - many
    fast = ramp_up(rate, *cfg["fuzzy"]["fast"]);     slow = 1 - fast
    rules = [("MANY and FAST", min(many, fast), 95), ("MANY and SLOW", min(many, slow), 55),
             ("FEW and FAST", min(few, fast), 40),   ("FEW and SLOW", min(few, slow), 10)]
    total = sum(w for _, w, _ in rules)
    return {"rate": rate, "many": many, "fast": fast, "rules": rules,
            "score": sum(w * z for _, w, z in rules) / total}

# ------------------------------------------------------------------ rules (py_rete)
def build_rules(net):
    R = []
    def add(name, prio, text, conds, then):
        R.append({"name": name, "prio": prio, "text": text, "then": then,
                  "node": net.add_production(Rule(*conds))})
    add("R8 takeover detected", 120, "compromised(i) => threat(i, takeover)",
        [Has("$i", "compromised", "yes")], lambda i: [(i, "threat", "takeover")])
    add("R1 detect brute force", 100, "alert(i) => threat(i, brute_force)",
        [Has("$i", "alert", "yes")], lambda i: [(i, "threat", "brute_force")])
    add("R8b admin takeover", 95, "threat(i, takeover) & account(i, admin) => level(i, critical)",
        [Has("$i", "threat", "takeover"), Has("$i", "acct", "admin")], lambda i: [(i, "level", "critical")])
    add("R2 admin is critical", 90, "threat(i, brute_force) & account(i, admin) => level(i, critical)",
        [Has("$i", "threat", "brute_force"), Has("$i", "acct", "admin")], lambda i: [(i, "level", "critical")])
    add("R10 block source IP", 85, "src_alert(i) => propose(block_ip)",
        [Has("$i", "src_alert", "yes")], lambda i: [(i, "proposed", "block_ip"), (i, "decided", "yes")])
    add("R3 lock + MFA reset", 80, "level(i, critical) => propose(lock_account), propose(require_mfa_reset)",
        [Has("$i", "level", "critical")],
        lambda i: [(i, "proposed", "lock_account"), (i, "proposed", "require_mfa_reset"), (i, "decided", "yes")])
    add("R9 takeover response", 75, "threat(i, takeover) => propose(lock_account), propose(force_password_reset), propose(block_ip)",
        [Has("$i", "threat", "takeover")],
        lambda i: [(i, "proposed", "lock_account"), (i, "proposed", "force_password_reset"),
                   (i, "proposed", "block_ip"), (i, "decided", "yes")])
    add("R4 normal -> password reset", 70, "threat(i, brute_force) & account(i, normal) => propose(force_password_reset)",
        [Has("$i", "threat", "brute_force"), Has("$i", "acct", "normal")],
        lambda i: [(i, "level", "high"), (i, "proposed", "force_password_reset"), (i, "decided", "yes")])
    add("R5 safety net", 10, "threat(i, brute_force) & NOT decided(i) => propose(force_password_reset)",
        [Has("$i", "threat", "brute_force"), Neg("$i", "decided", "yes")],
        lambda i: [(i, "proposed", "force_password_reset"), (i, "decided", "yes")])
    return R

def forward_chain(facts, say):
    """Run rules until none is left. Conflict resolution = highest priority fires first."""
    net = Network(); rules = build_rules(net)
    fired, proposals, cycle, derived = set(), [], 0, set()
    for f in facts: net.add_wme(WME(*f))
    while True:
        ready = [(r, t.get_binding("$i")) for r in rules for t in r["node"].items
                 if (r["name"], t.get_binding("$i")) not in fired]
        if not ready: break
        cycle += 1
        ready.sort(key=lambda x: -x[0]["prio"])
        say(f"    cycle {cycle}: ready = " + ", ".join(f"{r['name'].split()[0]}(p={r['prio']})" for r, _ in ready))
        rule, inc = ready[0]
        if len(ready) > 1: say(f"             conflict -> {rule['name'].split()[0]} wins (highest priority)")
        fired.add((rule["name"], inc))
        say(f"             FIRE {rule['name']}:  {rule['text']}")
        for n in rule["then"](inc):
            net.add_wme(WME(*n)); derived.add((n[1], n[2]))
            if n[1] == "proposed" and n[2] not in proposals: proposals.append(n[2])
    return sorted(proposals, key=ACTION_ORDER.index), derived
    return sorted(proposals, key=ACTION_ORDER.index), derived

# ------------------------------------------------------------------ guard
def type_check(action, ctx):
    """Door check: is this a known action with a real target?"""
    if action not in ALLOWED_ACTIONS: return "unknown action"
    if action == "block_ip" and not ctx["ip"]: return "no source IP known"
    if action != "block_ip" and not ctx["exists"]: return "target account does not exist"
    return None

def policy_check(action, ctx, agent, now):
    """Logic check: facts from the ontology registry + current state."""
    if action == "block_ip":
        if agent.is_trusted(ctx["ip"]): return "IP is on the trusted allowlist"
        if agent.is_ip_blocked(ctx["ip"], now): return "IP is already blocked"
        return None
    acct = ctx["account"]
    if action == "lock_account" and (acct in agent.cfg.get("never_lock", []) or agent.registry[acct].get("protected")):
        return "protected account (locking it would lock out its owner); blocking the IP is safer"
    if action == "lock_account" and agent.is_locked(acct, now): return "account is already locked"
    if action == "require_mfa_reset" and not agent.registry[acct]["mfa"]:
        return "account has no MFA enrolled, so there is nothing to reset"
    return None

# ------------------------------------------------------------------ plain template alert text (fallback)
def template_message(inc):
    if inc["kind"] == "takeover":
        what, target = "a possible account takeover (login succeeded after many failures)", inc["account"]
    elif inc["kind"] == "ip_attack":
        what, target = "password guessing from one source IP (fast attempts or many accounts)", "several accounts"
    else:
        what, target = "a brute force attack", inc["account"]
    return (f"Security alert: {what} on {target} from {inc['ip'] or 'unknown IP'} (risk {inc['risk']:.0f}/100). "
            f"Done: {', '.join(inc['executed']) or 'nothing'}." + (f" Blocked by policy: {inc['blocked_text']}." if inc["blocked_text"] else ""))

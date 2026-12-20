"""Evaluates AuthSentry on a REAL log: Loghub OpenSSH (OpenSSH_2k.log, an internet-facing lab SSH server).
Ground truth (honest proxy): this server has no legitimate password users, so every IP with failed passwords is an
attacker, and the only legitimate person is the one IP with an Accepted login. Nobody labelled this by hand."""
import json, copy, sys, collections
from datetime import timedelta
from adapters import parse_line, Resolver
from knowledge import Knowledge
from agent import Agent
from ml_model import get_model

path = sys.argv[1] if len(sys.argv) > 1 else "data/real/OpenSSH_2k.clean.log"
cfg = json.load(open("config.json")); cfg["ip_country"] = {}; cfg["allowlist_ips"] = []; cfg["never_lock"] = ["root"]     # real IPs: no GeoIP map, no trusted IPs
lines = [l.rstrip("\r\n") for l in open(path, errors="replace")]
R = Resolver(cfg); events = []
for l in lines: events += parse_line(l, cfg, R)
fails = [e for e in events if not e.ok]
per_ip = collections.Counter(e.ip for e in fails)
legit_ips = {e.ip for e in events if e.ok}
persistent = {ip for ip, n in per_ip.items() if n >= 5}
print(f"REAL LOG: {path}\n  {len(lines)} log lines -> {len(events)} login events ({len(fails)} failed, {len(events)-len(fails)} accepted)")
print(f"  {len(per_ip)} different attacking IPs ({len(persistent)} with 5+ failures), legitimate IPs: {sorted(legit_ips)}")
print(f"  log covers {events[0].ts:%H:%M} to {events[-1].ts:%H:%M} ({(events[-1].ts-events[0].ts).total_seconds()/3600:.1f} hours)\n")

def run_agent(escalate):
    c = copy.deepcopy(cfg); c["ml"]["escalate"] = escalate
    ag = Agent(c, Knowledge("authsentry.owl"), quiet=True)
    block_at = {}                                               # ip -> index of the failure event at which it was blocked
    seen = collections.Counter()
    for l in lines:
        for ev in parse_line(l, c, ag.resolver):
            before = len(ag.incidents)
            if not ev.ok and ev.ip not in block_at and not ag.is_ip_blocked(ev.ip, ev.ts): seen[ev.ip] += 1
            ag.handle(ev)
            for inc in ag.incidents[before:]:
                if "block_ip" in inc["executed"] and inc["ip"] not in block_at: block_at[inc["ip"]] = seen[inc["ip"]]
    locks = [i["account"] for i in ag.incidents if "lock_account" in i["executed"]]
    return ag, block_at, locks

def run_threshold(maxretry, findtime):                          # fail2ban-style baseline
    block_at, win = {}, collections.defaultdict(list); seen = collections.Counter()
    for e in events:
        if e.ok or e.ip in block_at: continue
        seen[e.ip] += 1; win[e.ip] = [t for t in win[e.ip] if t >= e.ts - timedelta(minutes=findtime)] + [e.ts]
        if len(win[e.ip]) >= maxretry: block_at[e.ip] = seen[e.ip]
    return block_at

def row(name, block_at, locks=()):
    through = sum(min(per_ip[ip], block_at.get(ip, per_ip[ip])) for ip in per_ip)
    return (name, len(persistent & set(block_at)), len(set(block_at) & set(per_ip)), through, len(fails) - through,
            len(legit_ips & set(block_at)), len(locks))

agA, bA, lA = run_agent(False)
agB, bB, lB = run_agent(True)
rows = [row("AuthSentry (fuzzy + rules)", bA, lA), row("AuthSentry + ML escalation", bB, lB),
        row("fail2ban-style: 5 fails / 10 min", run_threshold(5, 10)), row("fail2ban-style: 10 fails / 10 min", run_threshold(10, 10)),
        row("no protection", {})]
print(f"{'Method':<34}{'persistent':>11}{'any IP':>8}{'let through':>12}{'stopped':>9}{'legit blocked':>14}{'locks':>6}")
print(f"{'':<34}{'(of %d)' % len(persistent):>11}{'(of %d)' % len(per_ip):>8}{'(of %d)' % len(fails):>12}")
for r in rows: print(f"{r[0]:<34}{r[1]:>11}{r[2]:>8}{r[3]:>12}{r[4]:>9}{r[5]:>14}{r[6]:>6}")

print("\nFailures the attacker got BEFORE being blocked (smaller is better):")
b52, b510 = run_threshold(5, 10), run_threshold(10, 10)
print(f"{'IP':<17}{'total':>6}{'AuthSentry':>11}{'+ML esc.':>9}{'f2b 5/10':>9}{'f2b 10/10':>10}")
for ip, n in per_ip.most_common():
    if ip not in persistent: continue
    f = lambda b: str(b[ip]) if ip in b else "never"
    print(f"{ip:<17}{n:>6}{f(bA):>11}{f(bB):>9}{f(b52):>9}{f(b510):>10}")
print("\nAccounts locked by AuthSentry on this log:", sorted(set(lA)) or "none", "| with ML escalation:", sorted(set(lB)) or "none")
print("Legitimate user 'fztu' touched by any action:", any(i["account"] == "fztu" for i in agB.incidents))

print("\nReal attackers seen by the models (last failure of each persistent IP, 60-min window):")
ml = get_model(); print(f"{'IP':<17}{'fuzzy risk':>11}{'ML attack prob':>16}")
for ip in sorted(persistent, key=lambda i: -per_ip[i]):
    es = [e for e in fails if e.ip == ip]; last = es[-1].ts
    ts = [e.ts for e in es if e.ts >= last - timedelta(minutes=60)]
    r = agA._best_window(ts, last, False)
    d = len({e.account for e in es if e.ts >= last - timedelta(minutes=5)})
    p = ml.predict(r["failures"], r["minutes"], d, 0, last.hour < 6 or last.hour >= 23)["p"]
    print(f"{ip:<17}{r['risk']:>11.0f}{p:>15.0%}")

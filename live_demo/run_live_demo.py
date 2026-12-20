"""LIVE DEMO: attacker -> website -> auth log -> AuthSentry (running in parallel) -> real HTTP actions on the website."""
import json, os, sys, tempfile, threading, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from knowledge import Knowledge
from agent import Agent
from live_demo.victim_app import Victim, make_server, TOKEN, PASSWORDS
from live_demo.attacker import attack, try_login
from live_demo.http_enforcer import HttpEnforcer

cfg = json.load(open("config.json"))
log_path = os.path.join(tempfile.mkdtemp(), "app_auth.log"); victim = Victim(log_path)
server = make_server(victim); port = server.server_address[1]; threading.Thread(target=server.serve_forever, daemon=True).start()
print(f"Demo management-system login running on 127.0.0.1:{port}; auth log: {log_path}")
agent = Agent(cfg, Knowledge("authsentry.owl"), enforcer=HttpEnforcer(port, TOKEN), quiet=True)
stop = threading.Event(); shown = [0]
def watch():                                                     # AuthSentry in live mode: tail the log file
    with open(log_path) as f:
        while not stop.is_set():
            line = f.readline()
            if line: agent.feed(line)
            else: time.sleep(0.01)
threading.Thread(target=watch, daemon=True).start()
def agent_says(title):
    time.sleep(0.6); new = agent.lines[shown[0]:]; shown[0] = len(agent.lines)
    keep = [l for l in new if any(t in l for t in ("INCIDENT", "[ACT]", "BLOCKED", "[TAKEOVER]", "FUZZY", "ML]", "APPROVAL"))]
    print("  AuthSentry says:"); [print("   ", l.strip()) for l in keep] if keep else print("    (nothing - no threat)")
results = []
def check(name, ok): results.append(ok); print(f"  {'PASS' if ok else 'FAIL'}  {name}")
H = "127.0.0.1"

print("\n=== 1. A real user mistypes twice, then logs in (must NOT be punished) ===")
codes = [try_login(H, port, "user_bilal", p, "10.0.0.30") for p in ("bilal-pas", "bilal-pass1", "bilal-pass")]; time.sleep(.2)
print("  HTTP codes:", codes); agent_says("1")
check("legit user got in and was not locked or blocked", codes[-1] == 200 and "user_bilal" not in victim.locked and not victim.blocked)

print("\n=== 2. Fast brute force on admin_ali from 198.51.100.9 (40 guesses) ===")
t0 = time.time(); codes = attack(H, port, [("admin_ali", f"guess{i}") for i in range(40)], "198.51.100.9", 0.05)
print("  HTTP codes:", codes); agent_says("2")
leaked = sum(1 for c in codes if c == 401)
print(f"  guesses that reached the login before the block: {leaked} of 40; refused afterwards: {sum(1 for c in codes if c in (403, 423))}")
check("attacker never got in", 200 not in codes)
check("admin_ali locked, attacker IP blocked, on the real website", "admin_ali" in victim.locked and "198.51.100.9" in victim.blocked)
check("attack stopped quickly (at most 10 guesses leaked)", leaked <= 10)

print("\n=== 3. Password spraying: one guess on each of 8 accounts from 198.51.100.50 ===")
names = ["admin_omar", "admin_sara", "ghost1", "ghost2", "ghost3", "ghost4", "ghost5", "ghost6"]   # no user_* here: keeps scenario 4 independent
codes = attack(H, port, [(n, "Summer2026!") for n in names], "198.51.100.50", 0.05)
print("  HTTP codes:", codes); agent_says("3")
check("spraying source blocked even though no single account had many failures", "198.51.100.50" in victim.blocked and 200 not in codes)

print("\n=== 4. Takeover: attacker gets the password right after 4 wrong guesses (from 203.0.113.9) ===")
codes = attack(H, port, [("user_hina", w) for w in ("a", "b", "c", "d")] + [("user_hina", PASSWORDS["user_hina"])], "203.0.113.9", 0.2)
print("  HTTP codes:", codes); agent_says("4")
print("  attacker tries the stolen password again:", end=" "); again = try_login(H, port, "user_hina", PASSWORDS["user_hina"], "203.0.113.9"); print(again)
check("honest result: the correct guess DID work once (no system can stop a first valid login)", codes[-1] == 200)
check("then contained: account locked, password reset forced, IP blocked, stolen password refused",
      "user_hina" in victim.locked and "user_hina" in victim.must_reset and "203.0.113.9" in victim.blocked and again in (403, 423))

print("\n=== 5. Innocent users are still fine at the end ===")
code = try_login(H, port, "user_zain", PASSWORDS["user_zain"], "10.0.0.31"); print("  user_zain login:", code)
check("an unrelated user can still log in", code == 200)
stop.set(); time.sleep(.1)
print("\nFinal state of the website:", json.dumps(json.loads(__import__("urllib.request").request.urlopen(f"http://127.0.0.1:{port}/").read())))
print(f"AuthSentry handled {agent.n_events} events and {len(agent.incidents)} incidents, dropped {agent.dropped} events from blocked IPs.")
print(f"\n{sum(results)}/{len(results)} live-demo checks passed")

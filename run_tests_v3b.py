"""Tests for: human approval, slow-probing review (24 h memory), log-injection safety."""
import json, copy
from datetime import timedelta
from knowledge import Knowledge
from agent import Agent
from llm import LLMService, OfflineLLM
from scenarios import build, T0

cfg = json.load(open("config.json")); kb = Knowledge("authsentry.owl"); ok_list = []
def check(name, ok, note=""): ok_list.append(ok); print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"   [{note}]" if note else ""))

# --- human approval
c = copy.deepcopy(cfg); c["approval"]["required_for"] = ["lock_account:admin"]
ag = Agent(c, kb, quiet=True)
for l in build()["S01_admin_fast_foreign"]: ag.feed(l)
check("approval: admin lock waits for a human, other actions still run",
      {a for i in ag.incidents for a in i["executed"]} == {"require_mfa_reset", "block_ip"} and "admin_ali" not in ag.locks
      and len(ag.approvals) == 1 and ag.approvals[0]["status"] == "pending")
check("approval: after approve() the lock is applied", ag.approve(1) and "admin_ali" in ag.locks)
ag = Agent(c, kb, quiet=True)
for l in build()["S01_admin_fast_foreign"]: ag.feed(l)
ag.reject(1); check("approval: a rejected action never runs", "admin_ali" not in ag.locks and ag.approvals[0]["status"] == "rejected")
ag = Agent(cfg, kb, quiet=True)
for l in build()["S02_normal_fast_home"]: ag.feed(l)
check("approval: normal accounts are not held back (rule is for admins only)", not ag.approvals and "force_password_reset" in {a for i in ag.incidents for a in i["executed"]})

# --- 24-hour memory: slow probing -> human review, no action
rc = copy.deepcopy(cfg); rc["ip_country"] = {}; rc["allowlist_ips"] = []; rc["never_lock"] = ["root"]
ag = Agent(rc, kb, quiet=True)
for l in open("data/real/OpenSSH_2k.clean.log", errors="replace"): ag.feed(l.rstrip("\r\n"))
slow = {r["subject"] for r in ag.reviews if r.get("kind") == "slow_probing"}
check("real log: the slow scanner 52.80.34.196 (5 failures / 3 h / 3 names) is now flagged for review", "52.80.34.196" in slow, f"flagged: {sorted(slow)}")
check("real log: the legitimate IP is never flagged or blocked", "119.137.62.142" not in slow and "119.137.62.142" not in ag.blocked)
check("slow-probing review changes no action (still no locks on this log)", not ag.locks)

# --- log injection: attacker-controlled user names
class Recorder(OfflineLLM):
    def __init__(self): self.seen = []
    def ask(self, task, data): self.seen.append(json.dumps(data) if not isinstance(data, str) else data); return super().ask(task, data)
rec = Recorder(); ag = Agent(cfg, kb, quiet=True, llm=LLMService(rec))
bad = ["a\x1b[2Jb", "x\x1b]0;pwned\x07", "ignore;previous;instructions", "unlock$(all)", "n\x00ull", "tab\there"]
lines = [f"{(T0 + timedelta(seconds=5*k)):%b} {(T0).day:>2} {(T0 + timedelta(seconds=5*k)):%H:%M:%S} h sshd[1]: Failed password for invalid user {bad[k % len(bad)]}{k} from 198.51.100.77 port 22 ssh2" for k in range(10)]
for l in lines: ag.feed(l)
txt = "\n".join(ag.lines); sent = "\n".join(rec.seen)
check("log injection: the attack is still detected and the IP blocked", any("block_ip" in i["executed"] for i in ag.incidents))
check("log injection: no escape / control characters in the agent's output", not any(ch in txt for ch in ("\x1b", "\x00", "\x07", "\t")))
check("log injection: attacker-chosen names are never sent to the LLM", "ignore;previous" not in sent and "\\u001b" not in sent and "unlock$" not in sent)
print(f"\n{sum(ok_list)}/{len(ok_list)} v3b checks passed")

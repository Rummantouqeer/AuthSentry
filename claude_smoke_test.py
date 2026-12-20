"""Run this yourself with a key:  export ANTHROPIC_API_KEY=...   python claude_smoke_test.py
Sends 4 tasks to the real Claude API and shows whether each answer passes AuthSentry's validators."""
import json
from llm import LLMService, ClaudeClient
s = LLMService(ClaudeClient())
print("parse_log:", s.parse_log('{"time":"2026-12-09T10:00:03Z","event":"login_failed","username":"admin_ali","src":"198.51.100.9"}'))
print("proposal :", s.propose({"kind": "brute_force", "risk": 95, "account": "admin_ali", "type": "admin", "mfa": True, "ip": "198.51.100.9", "country": "RU", "failures": 12}))
print("report   :", s.extract_report("Someone keeps trying to log in as user_noor, I got many MFA prompts"))
f = {"kind": "brute_force", "risk": 95, "target": "admin_ali", "ip": "198.51.100.9", "executed": ["lock_account"], "blocked_text": "", "ips": ["198.51.100.9"], "accounts": ["admin_ali"]}
print("explain  :", s.explain(f, "TEMPLATE USED (LLM text rejected)"))
print("stats    :", dict(s.stats), "(a *_no_answer count means no key / no internet)")

# AuthSentry v3 - stronger core (the submission version in `authsentry/` is untouched)

## Run
    pip install owlready2 py_rete scikit-learn numpy      # Java is needed once for the HermiT reasoner
    python run_tests.py                                   # 19 scenarios + 11 safety checks
    python agent.py --log data/demo_stream.log            # replay a log file
    python agent.py --log /var/log/auth.log --dry-run --follow   # live watching, report only (no actions)
    python agent.py --log app.log --state state.json      # remember locks and blocks between runs

## What is new compared with v1
| Area | v1 | v3 |
|---|---|---|
| Input | one summary per burst | single events; agent counts failures itself in sliding windows (5 and 60 min, worst one is used) |
| Log formats | one text format | adapters: app log, Linux SSH (`sshd`), v1 summary lines (add a new system = add one adapter) |
| Attacks | brute force on one account | + password spraying / many invalid users from one IP, + account takeover (success after >= 4 failures) |
| Actions | lock, MFA reset, password reset | + block IP; locks and IP blocks are temporary (admin 30 min, normal 60 min, IP 60 min) |
| Safety | guard (locked / no MFA) | + trusted-IP allowlist, cooldown (no repeated actions), dry-run mode, blocked IPs are dropped |
| Unknown things | crash | unknown accounts are registered automatically, unreadable lines are skipped and counted |
| Memory | none | state.json keeps locks, blocks and incidents |
| Config | in code | `config.json` (thresholds, windows, allowlist, IP-to-country map) |

## Files
adapters.py (log formats) | knowledge.py (ontology + reasoner, run once) | core.py (fuzzy, rules, guard, ML, LLM) |
agent.py (windows, state, enforcers, CLI) | scenarios.py + data/expected_v3.json (expected results written BEFORE running) | run_tests.py

## Honest limits
- Enforcement is simulated (`SimulatedEnforcer`). To act on a real system, write one class with a `do()` method (firewall, app API) - nothing else changes.
- IP-to-country comes from a small map in config.json (no GeoIP database yet).
- Events must arrive in time order. One shared office IP can look like spraying: use `allowlist_ips`.
- The reasoner runs once at start-up; accounts seen later are added to the registry only (not written back to the OWL file).
- Thresholds are chosen by hand, not learned from real data. ML is advice only; LLM text is an offline template unless an API key and `--llm` are used.
- Test only on systems you own or are allowed to test.

---
# Stronger ML and LLM, and a REAL dataset (added later)

## Real dataset
**Loghub OpenSSH** (`data/real/OpenSSH_2k.clean.log`): 2,000 real lines from an OpenSSH server that stayed open to the internet in a lab
for 28+ days (this is the 2k sample of the log; the full log is on the Loghub page / Zenodo).
Cite: Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. *Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics.* ISSRE 2023.

    python eval_real.py                         # agent vs fail2ban-style baselines on the real log  -> real_data_report.txt
    python eval_real.py path/to/full_log.log    # same, on the FULL Loghub log if you download it
    python ml_real.py                           # does real attacker data improve the ML? (grouped cross-validation)
    python agent.py --log data/real/OpenSSH_2k.clean.log --ml-real data/real/OpenSSH_2k.clean.log

Ground truth is a proxy: no legitimate users type wrong passwords on this server, so every failing IP is treated as an attacker and the one
IP with an accepted login as legitimate. Nobody labelled it by hand.

| Method (real log, 527 failed logins, 23 attacking IPs, 12 of them persistent) | persistent IPs blocked | failures stopped | legit blocked |
|---|---|---|---|
| AuthSentry (fuzzy + rules) | 10 / 12 | 436 | 0 |
| AuthSentry + ML escalation | 11 / 12 | 440 | 0 |
| fail2ban-style, 5 fails / 10 min | 11 / 12 | 447 | 0 |
| fail2ban-style, 10 fails / 10 min | 6 / 12 | 412 | 0 |

Honest reading: on a log where EVERY failure is an attack, a plain threshold is as good as AuthSentry (slightly better here). AuthSentry's
advantage - telling a human who mistypes from a bot, and slow / many-account attacks - cannot be shown on this log because it has no mistyping humans.
The one attacker nobody caught: 52.80.34.196 (5 failures spread over 3 hours).

What the real data taught us (all fixed): `message repeated N times` lines (adapter), the agent locking `root` (a real attacker could lock the owner out ->
`never_lock` protected accounts), and 1,480 noise lines that must not be sent to an LLM (`llm.skip_patterns`).

## ML (ml_model.py, ml_eval.py, ml_real.py)
- RandomForest (attack probability) + IsolationForest (unusual vs normal), 6 features: failures, minutes, rate, distinct accounts, foreign, night.
- Simulated data from separate normal-user and attacker generators; held-out F1 0.99 vs fuzzy alone 0.92 (`ml_report.txt`) - same simulators, so optimistic.
- Grey zone: when fuzzy risk is 45-59 the ML may raise a human REVIEW flag, or (opt-in, `ml.escalate`) turn it into an alert. Threshold 0.8 chosen from data (0 false escalations in simulation).
  Catches slow, high-volume attacks that fuzzy scores 55 (`S13` in run_tests_ml_llm.py).
- Real attacker windows added to training (`--ml-real`): on attacker IPs never seen in training, attacks caught 72% -> 80%, caught early 14% -> 50%.

## LLM (llm.py) - "the LLM suggests, the logic checks"
1. Reads log formats the regex adapters do not know (JSON lines, key=value) - strict schema, rejected if invalid.
2. Proposes actions - schema check, then the same guard as the rules; extra actions are NOT executed unless listed in `llm.can_add`.
3. Writes the alert text - rejected if it mentions an IP, account, link or risk number it was not given (falls back to a template).
4. User reports ("someone is trying to get into my account") - the LLM only extracts account + claim; the agent checks its own logs before acting; prompt injection is tested.
Clients: `ClaudeClient` (needs ANTHROPIC_API_KEY; NOT tested against the live API here), `OfflineLLM` (deterministic stand-in - proves the pipeline, not LLM quality),
`FaultyLLM` (test double that lies on purpose).

## Tests
`python run_tests.py` (19 scenarios + 12 checks) and `python run_tests_ml_llm.py` (29 checks).

---
# FINAL STATUS

Run everything: `python run_tests.py; python run_tests_ml_llm.py; python run_tests_v3b.py; python run_tests_ontology.py; python live_demo/run_live_demo.py`
Results: 19/19 scenarios + 12 checks, 29 ML+LLM checks, 10 extra-feature checks, 14 ontology checks, 8/8 live-demo checks.
Reports: real_data_report.txt, ablation_report.txt, tuning_report.txt, ml_report.txt, ml_real_report.txt, live_demo_log.txt.

## Testing on a management system
Done here: a small demo management-system login (`live_demo/`, localhost only) with real HTTP actions (lock account, force reset, block IP).
To test on YOUR system: (1) make its login write lines like `2026-12-09 10:00:03 AUTH FAIL user=NAME ip=1.2.3.4` (or use sshd logs, or add one regex in adapters.py);
(2) start with `python agent.py --log your_auth.log --follow --dry-run` and read what it WOULD do; (3) only then write an enforcer (copy live_demo/http_enforcer.py)
that calls your system's lock / reset / block endpoints. Test only systems you own or may test.

## New in the last round
Ablation (ablation.py), data-driven threshold search (tune.py - default kept, conservative profile in config_tuned.json), deeper ontology (incident classes inferred by the OWL reasoner,
ProtectedAccount and TrustedIP policies, cross-check against the rules), human approval for admin locks, 24 h slow-probing review, log-injection safety, live demo.
Not done: a test against the real Claude API (no key available here - run claude_smoke_test.py yourself), a second real dataset, a dashboard.

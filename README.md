# AuthSentry

## Run
    pip install owlready2 py_rete scikit-learn numpy      # Java is needed once for the HermiT reasoner
    python run_tests.py                                   # 19 scenarios + 11 safety checks
    python agent.py --log data/demo_stream.log            # replay a log file
    python agent.py --log /var/log/auth.log --dry-run --follow   # live watching, report only (no actions)
    python agent.py --log app.log --state state.json      # remember locks and blocks between runs


## Files
adapters.py (log formats) | knowledge.py (ontology + reasoner, run once) | core.py (fuzzy, rules, guard, ML, LLM) |
agent.py (windows, state, enforcers, CLI) | scenarios.py + data/expected_v3.json (expected results written BEFORE running) | run_tests.py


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


# STATUS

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

# AuthSentry: Complete Guide to Run the Agent and the Demo System

## 0. The dashboard (recommended: no terminal work)
Start it with a double-click on `start_gui.bat` (Windows), or run `python gui/gui_app.py` once. Your browser opens `http://127.0.0.1:8765`.
Left side = the **Management System** login (you or the instructor type real or wrong credentials). Right side = **AuthSentry watching live**: risk meters that climb, the login attempts it sees, incident cards with a "Why did it decide this?" button (full reasoning), and the real state of the website (locked accounts, blocked IPs).
Other tabs: **Ontology** (class tree, properties, individuals, and an "Ask the reasoner" box) and **Real log and your own log** (replay the real SSH log, or upload any log file; it is a simulation, nothing real changes). Switches at the top: **Dry-run** (only report) and **Human approval for admin locks**.

### Demo script for your instructor (about 4 minutes)
1. Point out the two sides: the login system on the left, the agent's live view on the right.
2. Log in as `user_zain` with the right password (`zain-pass`): HTTP 200, nothing happens. Type a wrong password twice from "Home network", then the right one: the agent leaves him alone (a normal mistake).
3. Change "Login from" to **Abroad**. As `admin_ali`, type wrong passwords quickly (5 to 6 times). Watch the meter cross the dashed line (60). An incident appears, the account is locked and the IP is blocked. The next login says `403 ip blocked`.
4. Click **Why did it decide this?** to show fuzzy score, rule trace, guard and alert text.
5. Press the attack buttons (spraying, takeover). Press **Reset demo** between runs. Try the Dry-run and Approval switches.
6. Open the **Ontology** tab: show the defined classes, then use **Ask the reasoner** (risk 95, target `admin_ali`): it answers HighRiskIncident and CriticalIncident.
7. Open **Real log and your own log** and replay the real SSH log (12 incidents, about 82% of failed guesses stopped).
Note: the dashboard counts strict temporary blocks (60 minutes), so it shows 431 of 527 stopped; the report says 436 because it assumes blocks never expire.

### Seeing the ontology in Protégé
1. Install Protégé 5.x (protege.stanford.edu) and Java.
2. File, Open, choose `authsentry.owl` (or download it from the Ontology tab).
3. Classes tab: the class tree with comments. Entities, Individuals: the accounts and countries.
4. Reasoner menu, HermiT, **Start reasoner**. Then you can see inferred types (for example `admin_sara` becomes a LockedAccount).
5. To try the incident classes: Individuals, add `incident1` of type `Incident`, give it `riskScore` 95 (xsd:float) and `targetsAccount` = `admin_ali`, start the reasoner: it becomes a HighRiskIncident and a CriticalIncident.
The file is valid OWL (RDF/XML) and the same reasoner is used by the agent, but I could not run Protégé itself in my environment, so take a screenshot of your own Protégé window for the report.

## 1. What is in the folder
| Path | What it is |
|---|---|
| `agent.py` | The agent (command-line program) |
| `adapters.py`, `knowledge.py`, `core.py`, `ml_model.py`, `llm.py` | Log reading, ontology + reasoner, fuzzy + rules + guard, ML, LLM |
| `authsentry.owl`, `build_ontology.py` | The ontology (and the script that builds it) |
| `config.json` | All settings (thresholds, windows, trusted IPs, protected accounts) |
| `gui/` | **The dashboard** (`gui_app.py` + `static/index.html`); `start_gui.bat` starts it |
| `live_demo/` | **The demo system**: a small management-system login website, an attacker simulator, and the live demo script |
| `data/real/OpenSSH_2k.clean.log` | Real SSH log (Loghub OpenSSH sample) |
| `data/demo_stream.log`, `data/expected_v3.json` | Demo log and the expected answers (written before running) |
| `run_tests*.py` | Test suites |
| `eval_real.py`, `ablation.py`, `ml_real.py`, `tune.py`, `ml_eval.py` | Experiments |
| `*_report.txt`, `test_results_v3.txt`, `live_demo_log.txt` | Saved results |

## 2. One-time setup
You need **Python 3.10 or newer** (tested on 3.12) and **Java** (the HermiT reasoner runs on Java).

1. Check Python: `python --version` (on Windows you may need `py --version`).
2. Check Java: `java -version`. If missing, install Java 17 or newer (for example Eclipse Temurin from adoptium.net) and open a NEW terminal.
3. Unzip `AuthSentry_v3.zip` and open a terminal inside the `authsentry_v3` folder.
4. (Recommended) make a virtual environment so pip never complains:
   - Windows: `python -m venv venv` then `venv\Scripts\activate`
   - Mac or Linux: `python3 -m venv venv` then `source venv/bin/activate`
5. Install libraries: `pip install -r requirements.txt`
   (If you see "externally managed environment", you skipped step 4. Do step 4 and try again.)

## 3. Quick start (5 minutes)
```
python run_tests.py                      # 19 scenarios + 12 safety checks (about 1 minute)
python live_demo/run_live_demo.py        # the demo system under attack (about 15 seconds)
python agent.py --log data/demo_stream.log --dry-run     # read a log, only report what it WOULD do
```
Expected endings: `19/19 scenarios passed`, `12/12 extra checks passed`, `8/8 live-demo checks passed`.
The first start of the agent takes 2 to 3 seconds because the reasoner is starting. That is normal.

## 4. The demo system (management-system login)
`live_demo/` contains a small website that listens on `127.0.0.1` only (your own computer; nothing is exposed).
- `victim_app.py`: the login website. It writes an auth log (`AUTH FAIL user=... ip=...`) and has admin endpoints to lock an account, force a reset, require an MFA reset and block an IP.
- `attacker.py`: an attack simulator. It refuses to target anything except localhost.
- `http_enforcer.py`: lets the agent take REAL actions on the website over HTTP.
- `run_live_demo.py`: starts the website, starts AuthSentry watching the log in parallel, then runs five scenarios:
  1. A real user mistypes twice, then logs in: nothing happens to him.
  2. Fast brute force on `admin_ali` (40 guesses): the account is locked and the IP blocked after about 5 guesses.
  3. Password spraying (one guess on each of 8 accounts): the source IP is blocked.
  4. Takeover (correct password after 4 wrong guesses): the first valid login works once, then the account is locked, a reset is forced and the IP is blocked.
  5. An unrelated user can still log in.

Run it: `python live_demo/run_live_demo.py`. The output is also saved in `live_demo_log.txt`.

## 5. Running the agent on a log file
```
python agent.py --log FILE [options]
```
| Option | Meaning |
|---|---|
| `--dry-run` | Only say what it would do. Nothing changes. **Always start with this on a new system.** |
| `--follow` | Keep watching the file for new lines (live mode). Stop with Ctrl+C |
| `--state state.json` | Remember locks, blocks and incidents between runs |
| `--verbose` | Print every event, not only incidents |
| `--config FILE` | Use another settings file (for example `config_tuned.json`, the conservative profile) |
| `--llm off / offline / claude` | LLM mode. Default `offline` (a built-in stand-in, no internet) |
| `--ml-escalate` | Let ML turn a grey-zone risk (45 to 59) into an alert |
| `--ml-real FILE` | Train ML with real attacker windows from a real SSH log, for example `data/real/OpenSSH_2k.clean.log` |
| `--report "text"` | Check a user's message such as "someone is trying to log in as user_noor" against the logs (needs an LLM mode) |

Examples:
```
python agent.py --log data/real/OpenSSH_2k.clean.log --llm off          # real SSH log
python agent.py --log /var/log/auth.log --dry-run --follow              # your own Linux server, report only
python agent.py --log data/demo_stream.log --state state.json --verbose
python agent.py --log data/demo_stream.log --report "Someone keeps trying to log in as user_noor"
```
The last example is a correct "no": the demo log has almost no failures for `user_noor`, so the agent says there is NO evidence and does not act. A report is only acted on when the logs confirm it.

## 6. How to read the output
Every incident prints: the fuzzy risk and its parts, the ML opinion, the rule trace (which rules were ready, which won), the guard decisions (allowed or BLOCKED with a reason), the actions (`[ACT]`), and a plain-English alert. Lines marked `[ML REVIEW]`, `[SLOW-PROBING REVIEW]` or `[REVIEW]` need a human to look. At the end you get a summary (events, incidents, active locks and blocked IPs).

## 7. Experiments and tests
| Command | What it shows |
|---|---|
| `python run_tests.py` | 19 scenarios (expected answers written first) + 12 checks |
| `python run_tests_ml_llm.py` | 29 ML and LLM checks (lying LLM, prompt injection, no API key) |
| `python run_tests_v3b.py` | Approvals, 24-hour slow probing, log-injection safety |
| `python run_tests_ontology.py` | The OWL reasoner classifies incidents; policies stored in the ontology |
| `python eval_real.py` | Agent vs simple thresholds on the real SSH log |
| `python ablation.py` | What breaks when one part is switched off |
| `python ml_real.py`, `python ml_eval.py` | ML with real attacker data; ML metrics |
| `python tune.py` | Data-driven threshold search (default settings are kept) |
To use the FULL Loghub OpenSSH log, download it from the Loghub page, then run `python eval_real.py PATH_TO_LOG`.

## 8. Using it on your own system
1. **Logs.** The agent understands these line formats: the app format `2026-12-09 10:00:03 AUTH FAIL user=NAME ip=1.2.3.4` (or `AUTH OK`), Linux SSH (`sshd` lines in auth.log), and the old summary format. For another format, add one regex in `adapters.py` (see `APP` and `SSH_FAIL`). An LLM can read unknown formats, but its answer is strictly validated.
2. **Accounts.** Unknown accounts are registered automatically (names starting with `admin`, or `root`, count as admin). To define accounts, MFA, protected accounts or trusted IPs properly, edit `build_ontology.py` and run `python build_ontology.py`.
3. **Settings.** Edit `config.json` (see section 9).
4. **Start safe.** Run with `--dry-run --follow` and read what it would do for a few days.
5. **Real actions.** Copy `live_demo/http_enforcer.py`, change the URLs to your system's lock, reset and block endpoints, and use it as the agent's enforcer (see `run_live_demo.py` for how). Locks and blocks are temporary by default.
Only test on systems you own or have permission to test.

## 9. Important settings in config.json
| Setting | Meaning | Default |
|---|---|---|
| `home_country` | Logins from other countries get a bonus | PK |
| `alert_score` | Risk at or above this is an alert | 60 |
| `foreign_bonus` / `spray_bonus` | Extra risk for foreign logins / many accounts from one IP | 10 / 15 |
| `windows_minutes` | Time windows for counting failures | 5, 60 |
| `lock_minutes` | Temporary lock length (admin, normal) | 30, 60 |
| `ip_block_minutes` | Temporary IP block length | 60 |
| `never_lock`, `allowlist_ips` | Accounts never locked, IPs never blocked (the ontology also holds `root` and 10.0.0.5) | empty / 10.0.0.5 |
| `ip_country` | IP range to country map (no GeoIP database) | test ranges |
| `approval.required_for` | Example `["lock_account:admin"]` makes a human approve admin locks | empty |
| `ml.escalate` | ML may turn grey-zone risk into an alert | false |
| `ontology_classify` | Cross-check every incident with the OWL reasoner (adds about 2 seconds per incident) | false |
| `dry_run` | Never act | false |

## 10. LLM options (honest)
- **offline** (default): a deterministic stand-in. It proves the pipeline works, but it is not a language model.
- **claude**: set `ANTHROPIC_API_KEY` and run with `--llm claude`. This path was **not run against the live API** while building the project. Test it first with `python claude_smoke_test.py`. Any bad or invented LLM output is rejected and the agent falls back to safe text.
- The LLM can never run an action by itself. Every proposed action goes through the same guard as the rules.

## 11. Troubleshooting
| Problem | Fix |
|---|---|
| `java` not found or reasoner error | Install Java 17+, open a new terminal, check `java -version` |
| `ModuleNotFoundError` | `pip install -r requirements.txt` (use the same Python you run, ideally inside the virtual environment) |
| `externally managed environment` | Create and activate a virtual environment (section 2, step 4) |
| `python` not found on Windows | Try `py` instead of `python` |
| Agent starts slowly | The reasoner takes 2 to 3 seconds; normal |
| `unreadable lines skipped` is large | Normal on real logs (disconnect and PAM lines are not logins) |
| Port or firewall message in the demo | The demo uses a free random localhost port; allow Python if the firewall asks |
| `--follow` shows nothing | The file must receive NEW lines in time order; check the log format with `--verbose` |
| Numbers differ slightly | ML is retrained at start with fixed seeds, so results should repeat; different library versions can shift ML numbers a little |

## 12. Demo-day checklist
1. Run `python run_tests.py` and `python live_demo/run_live_demo.py` once at home.
2. Keep `execution_log_v3.txt`, `real_data_report.txt` and `ablation_report.txt` open as proof.
3. Be ready to say: the real actions were tested only on the demo system, the Claude API was not run live, and a plain threshold does as well on the all-attack real log.

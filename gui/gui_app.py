"""AuthSentry GUI: a local web dashboard (standard library only, nothing new to install).
Run:  python gui/gui_app.py     then it opens http://127.0.0.1:8765 in your browser. Localhost only."""
import copy, json, os, sys, tempfile, threading, time, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT); os.chdir(ROOT)
from knowledge import Knowledge
from agent import Agent, DryRunEnforcer
from adapters import parse_line
from llm import LLMService, OfflineLLM
from live_demo.victim_app import Victim, make_server, TOKEN, PASSWORDS
from live_demo.attacker import try_login
from live_demo.http_enforcer import HttpEnforcer

NAMES = ["admin_omar", "admin_sara", "ghost1", "ghost2", "ghost3", "ghost4", "ghost5", "ghost6"]
SCEN = {"legit": ("A real user mistypes twice, then logs in", "10.0.0.30", [("user_bilal", "bilal-pas"), ("user_bilal", "bilal-pass1"), ("user_bilal", PASSWORDS["user_bilal"])], 0.7),
        "brute": ("Fast brute force on admin_ali (40 guesses)", "198.51.100.9", [("admin_ali", f"guess{i}") for i in range(40)], 0.08),
        "spray": ("Password spraying on 8 accounts", "198.51.100.50", [(n, "Summer2026!") for n in NAMES], 0.25),
        "takeover": ("Takeover: right password after 4 wrong guesses", "203.0.113.9", [("user_hina", w) for w in "abcd"] + [("user_hina", PASSWORDS["user_hina"])], 0.5)}

class Runtime:
    def __init__(self):
        self.kb = Knowledge("authsentry.owl"); self.cfg = json.load(open("config.json"))
        self.log_path = os.path.join(tempfile.mkdtemp(), "app_auth.log"); self.victim = Victim(self.log_path)
        srv = make_server(self.victim); self.vport = srv.server_address[1]; threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.mode = {"dry_run": False, "approval": False}; self.attacks = []; self.running = False
        self.job = None; self.stop = None; self._onto = None; self.klock = threading.Lock(); self.start_agent()

    def start_agent(self):
        if self.stop: self.stop.set()
        cfg = copy.deepcopy(self.cfg); cfg["dry_run"] = self.mode["dry_run"]
        cfg["approval"] = {"required_for": ["lock_account:admin"] if self.mode["approval"] else []}
        enf = DryRunEnforcer() if self.mode["dry_run"] else HttpEnforcer(self.vport, TOKEN)
        self.agent = Agent(cfg, self.kb, enforcer=enf, quiet=True, llm=LLMService(OfflineLLM()))
        self.stop = threading.Event(); threading.Thread(target=self._watch, args=(self.stop, self.agent), daemon=True).start()

    def _watch(self, stop, agent):                               # AuthSentry live: tail the website's auth log
        with open(self.log_path) as f:
            f.seek(0, 2)
            while not stop.is_set():
                line = f.readline()
                if line: agent.feed(line)
                else: time.sleep(0.02)

    def reset(self):
        v = self.victim; v.locked.clear(); v.blocked.clear(); v.must_reset.clear(); v.mfa_reset.clear()
        open(self.log_path, "w").close(); self.attacks = []; self.start_agent()

    def set_mode(self, m):
        self.mode.update({k: bool(m[k]) for k in ("dry_run", "approval") if k in m}); self.start_agent()

    def scenario(self, key):
        if self.running or key not in SCEN: return False
        title, ip, tries, delay = SCEN[key]; rec = {"id": len(self.attacks) + 1, "title": title, "ip": ip, "codes": [], "done": False}
        self.attacks.append(rec); self.running = True
        def go():
            for u, p in tries: rec["codes"].append(try_login("127.0.0.1", self.vport, u, p, ip)); time.sleep(delay)
            rec["done"] = True; self.running = False
        threading.Thread(target=go, daemon=True).start(); return True

    def run_job(self, label, lines, real):
        if self.job and self.job["status"] == "running": return False
        job = self.job = {"label": label, "status": "running", "progress": 0, "total": len(lines), "incidents": [], "summary": None}
        def go():
            cfg = copy.deepcopy(self.cfg)
            if real: cfg["ip_country"] = {}; cfg["allowlist_ips"] = []; cfg["never_lock"] = ["root"]
            ag = Agent(cfg, self.kb, quiet=True); fails = 0
            for i, l in enumerate(lines):
                l = l.rstrip("\r\n"); fails += sum(1 for e in parse_line(l, cfg, ag.resolver) if not e.ok); ag.feed(l)
                if i % 25 == 0: job["progress"] = i; job["incidents"] = [slim(x, 40) for x in ag.incidents[-200:]][::-1]; time.sleep(0.003)
            job["progress"] = len(lines); job["incidents"] = [slim(x, 40) for x in ag.incidents[-200:]][::-1]
            job["summary"] = {"lines": len(lines), "events": ag.n_events, "failed": fails, "incidents": len(ag.incidents), "stopped": ag.dropped,
                              "blocked_ips": sorted({i["ip"] for i in ag.incidents if "block_ip" in i["executed"]}), "locked": sorted({i["account"] for i in ag.incidents if "lock_account" in i["executed"]}), "reviews": len(ag.reviews), "skipped": ag.skipped}
            job["status"] = "done"
        threading.Thread(target=go, daemon=True).start(); return True

    def ontology(self):
        if self._onto is None:
            from owlready2 import ObjectProperty
            o = self.kb.onto; clean = lambda x: str(x).replace("authsentry.", "")
            nm = lambda x: getattr(x, "name", getattr(x, "__name__", str(x)))
            self._onto = {
                "classes": [{"name": c.name, "parents": [p.name for p in c.is_a if hasattr(p, "name") and p.name != "Thing"],
                             "equiv": [clean(e) for e in c.equivalent_to], "comment": c.comment[0] if c.comment else ""} for c in o.classes()],
                "properties": [{"name": p.name, "kind": "object" if issubclass(p, ObjectProperty) else "data",
                                "domain": [nm(d) for d in p.domain], "range": [nm(r) for r in p.range]} for p in o.properties()],
                "individuals": [{"name": i.name, "types": [t.name for t in i.is_a if hasattr(t, "name")]} for i in o.individuals()]}
        return self._onto

    def classify(self, req):
        acct = req.get("account") if req.get("account") in self.kb.registry else None
        with self.klock:
            out = self.kb.classify([{"risk": max(0.0, min(100.0, float(req.get("risk", 0)))), "distinct": max(1, int(req.get("distinct", 1))),
                                     "succeeded": bool(req.get("succeeded")), "account": acct}])[0]
        return sorted(out)

    def state(self):
        a, v = self.agent, self.victim
        try: tail = open(self.log_path).read().splitlines()[-14:]
        except Exception: tail = []
        job = None
        if self.job: job = {k: self.job[k] for k in ("label", "status", "progress", "total", "incidents", "summary")}
        return {"mode": self.mode, "running": self.running, "vport": self.vport,
                "stats": {"events": a.n_events, "incidents": len(a.incidents), "dropped": a.dropped, "reviews": len(a.reviews)},
                "victim": {"locked": sorted(v.locked), "blocked": sorted(v.blocked), "must_reset": sorted(v.must_reset), "mfa_reset": sorted(v.mfa_reset)},
                "incidents": [slim(i) for i in a.incidents[-30:]][::-1], "approvals": [x for x in a.approvals if x["status"] == "pending"],
                "attacks": self.attacks[-6:][::-1], "log": tail, "job": job,
                "live": [{"kind": k[0], "name": k[1], "risk": v["risk"], "failures": v["failures"]} for k, v in sorted(a.live.items(), key=lambda kv: kv[1]["t"], reverse=True)[:5]],
                "stream": a.stream[-8:][::-1]}

def slim(i, max_trace=200):
    alert = next((l.split("] ", 1)[1].strip() for l in reversed(i.get("trace", [])) if "[ALERT TEXT" in l and "] " in l), "")
    keys = ("n", "ts", "kind", "account", "type", "ip", "country", "risk", "executed", "blocked", "blocked_text", "ml_p", "review", "dry_run")
    d = {k: i.get(k) for k in keys}; d["alert"] = alert; d["trace"] = [l for l in i.get("trace", [])[:max_trace]]; return d

RT = None
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _json(self, obj, code=200):
        data = json.dumps(obj).encode(); self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        if self.path == "/api/state": return self._json(RT.state())
        if self.path == "/api/ontology": return self._json(RT.ontology())
        if self.path == "/authsentry.owl":
            data = open(os.path.join(ROOT, "authsentry.owl"), "rb").read(); self.send_response(200); self.send_header("Content-Type", "application/rdf+xml")
            self.send_header("Content-Disposition", "attachment; filename=authsentry.owl"); self.send_header("Content-Length", str(len(data))); self.end_headers(); return self.wfile.write(data)
        if self.path in ("/", "/index.html"):
            data = open(os.path.join(ROOT, "gui", "static", "index.html"), "rb").read()
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(data)))
            self.end_headers(); return self.wfile.write(data)
        self._json({"error": "not found"}, 404)
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        if n > 6_000_000: return self._json({"error": "too big"}, 413)
        req = json.loads(self.rfile.read(n) or b"{}"); p = self.path
        if p == "/api/login":
            code, msg = RT.victim.login(str(req.get("user", ""))[:64], str(req.get("password", ""))[:64], str(req.get("ip", "10.0.0.50"))[:45]); return self._json({"code": code, "message": msg})
        if p == "/api/classify": return self._json({"classes": RT.classify(req)})
        if p == "/api/scenario": return self._json({"started": RT.scenario(req.get("name"))})
        if p == "/api/reset": RT.reset(); return self._json({"ok": True})
        if p == "/api/mode": RT.set_mode(req); return self._json(RT.mode)
        if p == "/api/approve":
            ag = RT.agent; i = int(req.get("id", 0))
            try: ok = ag.approve(i) if req.get("decision") == "approve" else (ag.reject(i) or True)
            except StopIteration: ok = False
            return self._json({"ok": ok})
        if p == "/api/replay_real":
            lines = open(os.path.join(ROOT, "data", "real", "OpenSSH_2k.clean.log"), errors="replace").read().splitlines()
            return self._json({"started": RT.run_job("Real SSH server log (Loghub OpenSSH sample)", lines, True)})
        if p == "/api/analyze":
            lines = str(req.get("text", "")).splitlines()[:50000]
            return self._json({"started": RT.run_job("Your uploaded log: " + str(req.get("name", "log"))[:60], lines, False)})
        self._json({"error": "not found"}, 404)

def main():
    global RT
    print("Starting AuthSentry (the reasoner needs 2-3 seconds) ...")
    RT = Runtime(); port = 8765
    while True:
        try: srv = ThreadingHTTPServer(("127.0.0.1", port), H); break
        except OSError: port += 1
    url = f"http://127.0.0.1:{port}"; print(f"AuthSentry GUI is running at {url}   (Ctrl+C to stop)")
    if "--no-browser" not in sys.argv: webbrowser.open(url)
    try: srv.serve_forever()
    except KeyboardInterrupt: print("bye")

if __name__ == "__main__": main()

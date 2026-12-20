"""A tiny login website to protect (the 'victim'). It listens on 127.0.0.1 only and writes an auth log like a real app.
Admin API (token protected) lets the agent lock accounts, force resets and block IPs."""
import json, threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = "demo-admin-token"
PASSWORDS = {"admin_ali": "Tr0ub4dor&3", "admin_omar": "omar-secret", "admin_sara": "s4ra-secret", "user_hina": "hina123",
             "user_bilal": "bilal-pass", "user_zain": "zain-pass", "user_noor": "noor-pass"}

class Victim:
    def __init__(self, log_path):
        self.log_path, self.lock = log_path, threading.Lock()
        self.locked, self.blocked, self.must_reset, self.mfa_reset = set(), set(), set(), set()
        open(log_path, "w").close()
    def log(self, ok, user, ip):
        with self.lock, open(self.log_path, "a") as f:
            f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} AUTH {'OK' if ok else 'FAIL'} user={user} ip={ip}\n")
    def login(self, user, password, ip):
        if ip in self.blocked: return 403, "ip blocked"                       # firewall: dropped, nothing is logged
        good = PASSWORDS.get(user) == password and user not in self.locked and user not in self.must_reset
        self.log(good, user, ip)
        if user in self.locked: return 423, "account locked"
        return (200, "welcome") if good else (401, "wrong password")

def make_server(victim, port=0):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def _send(self, code, body):
            data = json.dumps({"message": body} if isinstance(body, str) else body).encode()
            self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(data)))
            self.end_headers(); self.wfile.write(data)
        def do_POST(self):
            req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            if self.path == "/login":
                return self._send(*victim.login(req.get("user", ""), req.get("password", ""), self.headers.get("X-Real-IP", self.client_address[0])))
            if self.headers.get("X-Admin-Token") != TOKEN: return self._send(401, "admin token required")
            if self.path == "/admin/lock": victim.locked.add(req["user"])
            elif self.path == "/admin/force_reset": victim.must_reset.add(req["user"])
            elif self.path == "/admin/mfa_reset": victim.mfa_reset.add(req["user"])
            elif self.path == "/admin/block_ip": victim.blocked.add(req["ip"])
            else: return self._send(404, "unknown")
            self._send(200, "done")
        def do_GET(self):
            self._send(200, {"locked": sorted(victim.locked), "blocked_ips": sorted(victim.blocked),
                             "must_reset": sorted(victim.must_reset), "mfa_reset": sorted(victim.mfa_reset)})
    return ThreadingHTTPServer(("127.0.0.1", port), H)     # localhost only

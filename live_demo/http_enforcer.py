"""Enforcer that really changes the victim website over HTTP (instead of only changing the agent's own state)."""
import json, sys, os, urllib.request
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from agent import SimulatedEnforcer

class HttpEnforcer(SimulatedEnforcer):
    def __init__(self, port, token): self.port, self.token = port, token
    def _post(self, path, body):
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", json.dumps(body).encode(),
                                     {"Content-Type": "application/json", "X-Admin-Token": self.token})
        return urllib.request.urlopen(req, timeout=5).status
    def do(self, action, ctx, agent, now):
        msg = super().do(action, ctx, agent, now)               # keep the agent's own state (locks, blocks) as before
        path = {"lock_account": ("/admin/lock", {"user": ctx["account"]}), "force_password_reset": ("/admin/force_reset", {"user": ctx["account"]}),
                "require_mfa_reset": ("/admin/mfa_reset", {"user": ctx["account"]}), "block_ip": ("/admin/block_ip", {"ip": ctx["ip"]})}[action]
        return f"{msg}  [website answered HTTP {self._post(*path)}]"

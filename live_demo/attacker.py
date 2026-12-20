"""Brute-force simulator for the DEMO website only. It refuses to talk to anything except localhost."""
import json, time, urllib.request, urllib.error

def _check(host):
    if host not in ("127.0.0.1", "localhost"): raise SystemExit("attacker.py only targets the local demo site")

def try_login(host, port, user, password, fake_ip):
    _check(host)
    req = urllib.request.Request(f"http://{host}:{port}/login", json.dumps({"user": user, "password": password}).encode(),
                                 {"Content-Type": "application/json", "X-Real-IP": fake_ip})
    try: return urllib.request.urlopen(req, timeout=5).status
    except urllib.error.HTTPError as e: return e.code

def attack(host, port, tries, fake_ip, delay=0.05):
    """tries: list of (user, password). Returns the list of HTTP status codes."""
    out = []
    for user, pw in tries:
        out.append(try_login(host, port, user, pw, fake_ip)); time.sleep(delay)
    return out

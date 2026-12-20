"""Log adapters: turn a raw log line from ANY supported system into common Event objects.
To support a new system, add one regex + one small function here. The rest of the agent never changes."""
import re, ipaddress
from dataclasses import dataclass
from datetime import datetime, timedelta

@dataclass
class Event:
    ts: datetime
    account: str          # user name (may not exist on the system)
    ip: str               # source IP, or None
    country: str          # 2-letter code, or None if unknown
    ok: bool              # True = successful login, False = failed login
    exists: bool = True   # False when the system itself says "invalid user"

APP      = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\s+AUTH\s+(FAIL|OK)\s+user=(\S+)\s+ip=(\S+)(?:\s+country=([A-Z]{2}))?")
SSH_FAIL = re.compile(r"^(\w{3})\s+(\d{1,2})\s+(\d\d:\d\d:\d\d)\s+\S+\s+sshd\[\d+\]:\s+Failed password for (invalid user )?(\S+) from (\S+) port \d+")
SSH_REP  = re.compile(r"^(\w{3})\s+(\d{1,2})\s+(\d\d:\d\d:\d\d)\s+\S+\s+sshd\[\d+\]:\s+message repeated (\d+) times: \[ Failed password for (invalid user )?(\S+) from (\S+) port \d+")
SSH_OK   = re.compile(r"^(\w{3})\s+(\d{1,2})\s+(\d\d:\d\d:\d\d)\s+\S+\s+sshd\[\d+\]:\s+Accepted \w+ for (\S+) from (\S+) port \d+")
LEGACY   = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\s+\w+\s+auth:\s+(.*)$")

# ---- number words ("nine" -> 9) used by the legacy burst-summary format
WORDS = {w: i for i, w in enumerate(
    "zero one two three four five six seven eight nine ten eleven twelve thirteen "
    "fourteen fifteen sixteen seventeen eighteen nineteen twenty".split())}
UNIT_MIN = {"s": 1/60, "m": 1, "h": 60}

def _num(tok):
    tok = tok.lower()
    return 1 if tok in ("a", "an") else WORDS[tok] if tok in WORDS else float(tok)

def parse_summary(text):
    """v1 format: '12 failed login attempts for user 'x' from RU within 2 minutes'."""
    num = r"(\d+(?:\.\d+)?|" + "|".join(WORDS) + r")"
    count = re.search(num + r"\s+failed", text, re.I)
    user = re.search(r"'([\w.-]+)'", text)
    country = re.search(r"from\s+([A-Z]{2})\b", text)
    dur = re.search(r"(?:within|over|in)\s+(an?|" + num[1:-1] + r")\s*(sec\w*|min\w*|h\w*)", text, re.I)
    if not (count and user and country and dur):
        return None
    return (int(_num(count.group(1))), user.group(1), country.group(1),
            _num(dur.group(1)) * UNIT_MIN[dur.group(2)[0].lower()])

class Resolver:
    """Finds the country of an IP from the config map; private IPs count as home."""
    def __init__(self, cfg):
        self.cfg = cfg
        self.nets = [(ipaddress.ip_network(n), c) for n, c in cfg["ip_country"].items()]
    def country_of(self, ip):
        if not ip: return None
        try: addr = ipaddress.ip_address(ip)
        except ValueError: return None
        for net, c in self.nets:
            if addr in net: return c
        if self.cfg["private_ranges_are_home"] and addr.is_private: return self.cfg["home_country"]
        return None

def _syslog_ts(mon, day, hms, year):
    return datetime.strptime(f"{year} {mon} {day} {hms}", "%Y %b %d %H:%M:%S")

def parse_line(line, cfg, resolver):
    """Return a list of Events (empty list = line not understood)."""
    line = line.strip()
    if m := APP.match(line):
        ts, res, user, ip, cc = m.groups()
        return [Event(datetime.strptime(ts, "%Y-%m-%d %H:%M:%S"), user, ip, cc or resolver.country_of(ip), res == "OK")]
    if m := SSH_FAIL.match(line):
        mon, day, hms, invalid, user, ip = m.groups()
        return [Event(_syslog_ts(mon, day, hms, cfg["log_year"]), user, ip, resolver.country_of(ip), False, exists=not invalid)]
    if m := SSH_REP.match(line):             # real syslog compresses repeats into one line
        mon, day, hms, n, invalid, user, ip = m.groups()
        ts = _syslog_ts(mon, day, hms, cfg["log_year"]); cc = resolver.country_of(ip)
        return [Event(ts, user, ip, cc, False, exists=not invalid) for _ in range(int(n))]
    if m := SSH_OK.match(line):
        mon, day, hms, user, ip = m.groups()
        return [Event(_syslog_ts(mon, day, hms, cfg["log_year"]), user, ip, resolver.country_of(ip), True)]
    if m := LEGACY.match(line):
        rec = parse_summary(m.group(2))
        if rec:
            n, user, cc, minutes = rec
            end = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")
            step = timedelta(minutes=minutes / max(n - 1, 1))
            return [Event(end - timedelta(minutes=minutes) + step * k, user, None, cc, False) for k in range(n)]
    return []

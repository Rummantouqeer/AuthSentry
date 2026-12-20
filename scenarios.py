"""Builds the test log streams (19 scenarios). Expected results live in data/expected_v3.json (written first)."""
from datetime import datetime, timedelta
T0 = datetime(2026, 12, 9, 10, 0, 0)

def app(ts, ok, user, ip):
    return f"{ts:%Y-%m-%d %H:%M:%S} AUTH {'OK' if ok else 'FAIL'} user={user} ip={ip}"
def burst(user, ip, n, step_s):
    return [app(T0 + timedelta(seconds=step_s * k), False, user, ip) for k in range(n)]
def ssh(ts, user, ip, invalid=True):
    return (f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S} web01 sshd[2211]: Failed password for "
            f"{'invalid user ' if invalid else ''}{user} from {ip} port 52114 ssh2")

def build():
    S = {}
    S["S01_admin_fast_foreign"] = burst("admin_ali", "198.51.100.9", 12, 10)
    S["S02_normal_fast_home"] = burst("user_hina", "10.0.0.77", 12, 10)
    S["S03_home_slow_many"] = burst("user_bilal", "10.0.0.30", 9, 420)
    S["S04_few_failures_abroad"] = burst("user_zain", "192.0.2.4", 2, 150)
    S["S05_slow_attack_abroad"] = burst("user_noor", "203.0.113.20", 20, 135)
    S["S06_admin_already_locked"] = burst("admin_sara", "198.51.100.60", 12, 10)
    S["S07_admin_no_mfa"] = burst("admin_omar", "198.51.100.70", 12, 10)
    names = ["user_hina", "user_bilal", "user_zain", "user_noor", "user_a", "user_b", "user_c", "user_d"]
    S["S08_password_spraying"] = [app(T0 + timedelta(seconds=10 * k), False, u, "198.51.100.50") for k, u in enumerate(names)]
    S["S09_takeover_after_few_fails"] = burst("user_hina", "203.0.113.9", 4, 20) + [app(T0 + timedelta(seconds=80), True, "user_hina", "203.0.113.9")]
    lines = burst("user_new", "10.0.0.88", 12, 10)
    lines[2:2] = ["Dec  9 10:00:05 host kernel: usb 1-1: new high-speed USB device", "random garbage line"]
    lines.insert(9, "!!! corrupted ###")
    S["S10_unknown_account_garbage"] = lines
    users = ["oracle", "test", "ubuntu", "postgres", "ftp", "git", "admin", "guest", "pi", "deploy"]
    S["S11_ssh_invalid_users"] = [ssh(T0 + timedelta(seconds=6 * k), u, "198.51.100.7") for k, u in enumerate(users)]
    S["S12_trusted_ip_not_blocked"] = burst("user_hina", "10.0.0.5", 12, 10)
    legacy = [l.rstrip("\n") for l in open("data/legacy_raw_logs.txt") if l.strip()]
    for name, line in zip(["L1_legacy_admin_fast", "L2_legacy_normal_fast", "L3_legacy_home_slow", "L4_legacy_few_abroad",
                           "L5_legacy_slow_abroad", "L6_legacy_admin_locked", "L7_legacy_admin_no_mfa"], legacy):
        S[name] = [line]
    return S

#!/usr/bin/env python3
"""
Generate realistic sample log files that trigger all four SIEM detection rules.

Output
------
data/sample_logs/auth.log   — SSH and sudo events
data/sample_logs/access.log — HTTP access events (NCSA Combined Log Format)

Detection rules triggered
-------------------------
SSH_BRUTE_FORCE      15 failures from 203.0.113.42 in ~30 s
CREDENTIAL_STUFFING  same IP also gets a success after the failures
WEB_SCANNER          15 x 404 from 198.51.100.7 in ~45 s
HIGH_REQUEST_RATE    150 requests from 192.0.2.99 in ~55 s
"""

import os
import random
import string
from datetime import datetime, timedelta, timezone

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT   = os.path.dirname(SCRIPT_DIR)
AUTH_LOG    = os.path.join(REPO_ROOT, "data", "sample_logs", "auth.log")
ACCESS_LOG  = os.path.join(REPO_ROOT, "data", "sample_logs", "access.log")

os.makedirs(os.path.dirname(AUTH_LOG), exist_ok=True)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
NOW = datetime.now(timezone.utc)


def auth_ts(dt: datetime) -> str:
    """Format datetime as syslog timestamp: 'Jan 15 03:42:11'"""
    return dt.strftime("%b %d %H:%M:%S")


def clf_ts(dt: datetime) -> str:
    """Format datetime as NCSA CLF timestamp: '15/Jan/2024:03:42:11 +0000'"""
    return dt.strftime("%d/%b/%Y:%H:%M:%S +0000")


def rand_ip(pool: list) -> str:
    return random.choice(pool)


def rand_user(pool: list) -> str:
    return random.choice(pool)


def rand_port() -> int:
    return random.randint(1024, 65535)


# ---------------------------------------------------------------------------
# Common data pools
# ---------------------------------------------------------------------------
BACKGROUND_IPS = [
    "10.0.0.{}".format(i) for i in range(1, 21)
]

LEGIT_USERS  = ["alice", "bob", "carol", "dave", "eve"]
ATTACK_IPS   = (
    ["203.0.113.42"]  # brute-force + credential stuffing attacker
    + ["203.0.113.{}".format(i) for i in range(50, 60)]  # 10 more for background
)

SCANNER_IP   = "198.51.100.7"
HIGH_RATE_IP = "192.0.2.99"

SCANNER_PATHS = [
    "/admin", "/wp-login.php", "/.env", "/config.php", "/.git/config",
    "/phpinfo.php", "/wp-admin/", "/backup.zip", "/install.php",
    "/administrator", "/.htaccess", "/xmlrpc.php", "/robots.txt",
    "/server-status", "/cgi-bin/", "/shell.php", "/cmd.php",
    "/old/", "/test/", "/.DS_Store",
]

NORMAL_PATHS = [
    "/", "/index.html", "/about", "/contact", "/login",
    "/static/main.css", "/static/app.js", "/api/v1/users",
    "/images/logo.png", "/favicon.ico",
]

USER_AGENTS = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36',
    'curl/7.88.1',
    'python-requests/2.31.0',
]

HOSTS = ["webserver01", "auth-server", "prod-host"]

# ---------------------------------------------------------------------------
# auth.log generation
# ---------------------------------------------------------------------------
auth_lines = []


def ssh_fail(dt, username, ip, host="auth-server"):
    ts = auth_ts(dt)
    pid = random.randint(1000, 9999)
    prefix = "invalid user " if username not in LEGIT_USERS else ""
    return (
        f"{ts} {host} sshd[{pid}]: "
        f"Failed password for {prefix}{username} from {ip} port {rand_port()} ssh2"
    )


def ssh_success(dt, username, ip, host="auth-server", method="password"):
    ts = auth_ts(dt)
    pid = random.randint(1000, 9999)
    return (
        f"{ts} {host} sshd[{pid}]: "
        f"Accepted {method} for {username} from {ip} port {rand_port()} ssh2"
    )


def sudo_event(dt, username, host="auth-server", command="/usr/bin/apt"):
    ts = auth_ts(dt)
    pid = random.randint(1000, 9999)
    return (
        f"{ts} {host} sudo: {username} : TTY=pts/0 ; PWD=/home/{username} ; "
        f"USER=root ; COMMAND={command}"
    )


# --- 1. Background SSH failures (200 events, 10 IPs, spread over 2 hours) ---
bg_attack_ips = [f"203.0.113.{i}" for i in range(50, 60)]
bg_users = ["root", "admin", "ubuntu", "pi", "test", "git", "oracle", "postgres"]
for _ in range(200):
    dt = NOW - timedelta(seconds=random.randint(120, 7200))
    ip = rand_ip(bg_attack_ips)
    user = rand_ip(bg_users)
    auth_lines.append((dt, ssh_fail(dt, user, ip)))

# --- 2. Brute-force burst: 15 failures from 203.0.113.42 within 30 seconds ---
attacker_ip = "203.0.113.42"
base_bf = NOW - timedelta(seconds=50)   # start 50 s ago → all within 60 s window
for i in range(15):
    dt = base_bf + timedelta(seconds=i * 2)  # spaced 2 s apart → 30 s total span
    user = rand_ip(bg_users)
    auth_lines.append((dt, ssh_fail(dt, user, attacker_ip)))

# --- 3. Successful login from same IP (credential stuffing) ---
success_dt = base_bf + timedelta(seconds=35)
auth_lines.append((success_dt, ssh_success(success_dt, "alice", attacker_ip)))

# --- 4. 5 sudo events from legitimate users ---
sudo_commands = [
    "/usr/bin/apt update",
    "/usr/bin/systemctl restart nginx",
    "/usr/bin/tail -f /var/log/syslog",
    "/usr/bin/cat /etc/passwd",
    "/usr/sbin/useradd newuser",
]
for i, (user, cmd) in enumerate(zip(LEGIT_USERS, sudo_commands)):
    dt = NOW - timedelta(minutes=random.randint(5, 90))
    auth_lines.append((dt, sudo_event(dt, user, command=cmd)))

# Sort all auth events by timestamp and write
auth_lines.sort(key=lambda x: x[0])

with open(AUTH_LOG, "w", encoding="utf-8") as fh:
    for _, line in auth_lines:
        fh.write(line + "\n")

print(f"Wrote {len(auth_lines)} lines to {AUTH_LOG}")

# ---------------------------------------------------------------------------
# access.log generation
# ---------------------------------------------------------------------------
access_lines = []


def http_line(dt, ip, method, path, status, size=None, referer="-", ua=None):
    ts = clf_ts(dt)
    if size is None:
        size = random.randint(200, 8192)
    if ua is None:
        ua = random.choice(USER_AGENTS)
    return f'{ip} - - [{ts}] "{method} {path} HTTP/1.1" {status} {size} "{referer}" "{ua}"'


# --- 5. 500 normal requests from 20 IPs (200/301) ---
web_ips = [f"172.16.{random.randint(0,5)}.{random.randint(1,254)}" for _ in range(20)]
for _ in range(500):
    dt = NOW - timedelta(seconds=random.randint(60, 7200))
    ip = rand_ip(web_ips)
    path = rand_ip(NORMAL_PATHS)
    status = random.choice([200, 200, 200, 301])
    access_lines.append((dt, http_line(dt, ip, "GET", path, status)))

# --- 6. Scanner: 15 x 404 from 198.51.100.7 within 45 seconds ---
base_scan = NOW - timedelta(seconds=55)   # start 55 s ago → fits within 60 s window
for i in range(15):
    dt = base_scan + timedelta(seconds=i * 3)  # spaced 3 s → 42 s total span
    path = SCANNER_PATHS[i % len(SCANNER_PATHS)]
    access_lines.append((dt, http_line(dt, SCANNER_IP, "GET", path, 404, size=0)))

# --- 7. High rate: 150 requests from 192.0.2.99 within 55 seconds ---
base_hr = NOW - timedelta(seconds=58)    # start 58 s ago → fits within 60 s window
for i in range(150):
    dt = base_hr + timedelta(microseconds=i * 360000)  # ~0.36 s apart → ~54 s span
    path = rand_ip(NORMAL_PATHS)
    status = random.choice([200, 200, 304])
    access_lines.append((dt, http_line(dt, HIGH_RATE_IP, "GET", path, status)))

# Sort and write
access_lines.sort(key=lambda x: x[0])

with open(ACCESS_LOG, "w", encoding="utf-8") as fh:
    for _, line in access_lines:
        fh.write(line + "\n")

print(f"Wrote {len(access_lines)} lines to {ACCESS_LOG}")
print("\nSample log generation complete.")
print("Triggers embedded:")
print("  SSH_BRUTE_FORCE      — 15 failures from 203.0.113.42 in ~30 s")
print("  CREDENTIAL_STUFFING  — success after failures from same IP")
print("  WEB_SCANNER          — 15 x 404 from 198.51.100.7 in ~45 s")
print("  HIGH_REQUEST_RATE    — 150 requests from 192.0.2.99 in ~55 s")

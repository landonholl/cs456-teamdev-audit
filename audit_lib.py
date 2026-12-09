"""Shared helpers for the teamdev audit of Planet Express (Demo Bank).

Every test uses `Client` to talk to the running target over HTTPS and `target_sql`
to read or adjust its SQLite database (white-box access, used only to read state,
reset the login limiter between tests and simulate the passage of time).
"""
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import time

import requests
import urllib3

# 127.0.0.1, not localhost: on Windows "localhost" tries IPv6 first and stalls 2 s per request.
BASE_URL = os.environ.get("TARGET_URL", "https://127.0.0.1:8443").rstrip("/")
# Docker (the target's recommended setup): container name from `docker compose ps`.
CONTAINER = os.environ.get("TARGET_CONTAINER", "planet-express-target-bank-1")
CONTAINER_DB = "/app/data/bank.sqlite3"
# Native run (python run.py): set TARGET_DB to the target's data/bank.sqlite3 instead.
LOCAL_DB = os.environ.get("TARGET_DB")

COOKIE = "__Host-bank_session"
USERS = {
    "user1": "DemoUser1!2026",
    "user2": "DemoUser2!2026",
    "admin": "DemoAdmin!2026",
}
# Seeded data (README of the target): user1 owns accounts 1 and 2, user2 owns 3 and 4.
USER1_ACCOUNTS = (1, 2)
USER2_ACCOUNTS = (3, 4)

CSRF_RE = re.compile(r'name="csrf_token" value="([A-Za-z0-9_-]+)"')
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)  # self-signed localhost cert


def short(token):
    return f"{token[:8]}...{token[-4:]}" if token else "(none)"


def token_hash(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def summarize_body(text):
    bits = re.findall(r"<h1>(.*?)</h1>|role=\"alert\">(.*?)<", text, re.S)
    found = [b for pair in bits for b in pair if b.strip()]
    return " | ".join(found)[:200]


class Client:
    """One browser. Keeps its own session cookie and records every exchange."""

    def __init__(self, label, recorder=None):
        self.label = label
        self.token = None
        self.recorder = recorder

    # --- raw HTTP -------------------------------------------------------
    def request(self, method, path, data=None, headers=None, cookie=True, record=True):
        hdrs = dict(headers or {})
        if cookie and self.token:
            hdrs["Cookie"] = f"{COOKIE}={self.token}"
        sent_token = hdrs.get("Cookie")
        r = requests.request(method, BASE_URL + path, data=data, headers=hdrs, verify=False,
                             allow_redirects=False, timeout=20)
        self._absorb_cookie(r)
        if record and self.recorder is not None:
            self.recorder.exchange(self, method, path, data, sent_token, r)
        return r

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post(self, path, data=None, csrf=True, **kw):
        fields = list(data.items()) if isinstance(data, dict) else list(data or [])
        if csrf is True:
            fields.append(("csrf_token", self.csrf()))
        elif isinstance(csrf, str):
            fields.append(("csrf_token", csrf))
        return self.request("POST", path, data=fields, **kw)

    def _absorb_cookie(self, r):
        for value in r.raw.headers.getlist("Set-Cookie") if hasattr(r.raw.headers, "getlist") else []:
            if not value.startswith(COOKIE + "="):
                continue
            token = value.split(";", 1)[0].split("=", 1)[1]
            expired = "max-age=0" in value.lower() or "1970" in value
            self.token = None if expired or not token else token

    # --- app-level helpers ----------------------------------------------
    def csrf(self):
        """Return the CSRF token for this client's current session."""
        for path in ("/", "/login"):
            r = self.get(path, record=False)
            m = CSRF_RE.search(r.text)
            if m:
                return m.group(1)
        return ""

    def start_anonymous(self):
        r = self.get("/login")
        assert r.status_code == 200, r.status_code
        return self.token

    def login(self, username, password=None):
        if self.token is None:
            self.start_anonymous()
        pw = USERS[username] if password is None else password
        return self.post("/login", {"username": username, "password": pw})

    def logout(self):
        return self.post("/logout")


class Recorder:
    """Collects request/response transcripts for one test and writes them to evidence/."""

    def __init__(self, title):
        self.title = title
        self.lines = []

    def client(self, label):
        return Client(label, self)

    def note(self, text):
        self.lines.append(f"\n> {text}\n")

    def exchange(self, client, method, path, data, sent_cookie, r):
        shown = []
        for k, v in (data or []):
            if k == "password":
                v = "*" * len(v) if v in USERS.values() else v
            if k == "csrf_token":
                v = short(v)
            shown.append(f"{k}={v}")
        cookie = short(sent_cookie.split("=", 1)[1]) if sent_cookie else "(no cookie)"
        self.lines.append(f"[{client.label}] {method} {path}  cookie={cookie}" +
                          (f"  form: {', '.join(shown)}" if shown else ""))
        set_cookie = r.headers.get("Set-Cookie")
        extra = []
        if r.headers.get("Location"):
            extra.append(f"Location: {r.headers['Location']}")
        if set_cookie:
            extra.append("Set-Cookie: " + re.sub(r"=([A-Za-z0-9_-]{20,})", lambda m: "=" + short(m.group(1)), set_cookie))
        body = summarize_body(r.text)
        self.lines.append(f"    -> {r.status_code} {r.reason}" + ("".join(f"\n       {e}" for e in extra)) +
                          (f"\n       page: {body}" if body else ""))


# --- white-box database access ---------------------------------------------

def target_sql(sql, params=()):
    """Run one SQL statement against the target's database and return rows as dicts."""
    if LOCAL_DB:
        db = sqlite3.connect(LOCAL_DB, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            rows = [dict(r) for r in db.execute(sql, params).fetchall()]
            db.commit()
            return rows
        finally:
            db.close()
    script = (
        "import sqlite3, json\n"
        f"db = sqlite3.connect({CONTAINER_DB!r}, timeout=10)\n"
        "db.row_factory = sqlite3.Row\n"
        f"rows = [dict(r) for r in db.execute({sql!r}, {tuple(params)!r}).fetchall()]\n"
        "db.commit()\n"
        "print(json.dumps(rows))\n"
    )
    out = subprocess.run(["docker", "exec", "-i", CONTAINER, "python", "-"], input=script,
                         capture_output=True, text=True, timeout=60)
    if out.returncode != 0:
        raise RuntimeError(f"docker exec failed: {out.stderr.strip()}")
    return json.loads(out.stdout)


def session_row(token):
    rows = target_sql("SELECT * FROM sessions WHERE token_hash=?", (token_hash(token),))
    return rows[0] if rows else None


def age_session(token, idle_seconds=0, absolute=False):
    """Pretend time has passed for one session (idle and/or absolute lifetime)."""
    now = int(time.time())
    if idle_seconds:
        target_sql("UPDATE sessions SET last_activity=? WHERE token_hash=?", (now - idle_seconds, token_hash(token)))
    if absolute:
        target_sql("UPDATE sessions SET expires_at=? WHERE token_hash=?", (now, token_hash(token)))


def balances():
    return {r["id"]: r["balance_cents"] for r in target_sql("SELECT id, balance_cents FROM accounts ORDER BY id")}


def reset_limiter():
    target_sql("DELETE FROM login_failures")


def restore_seed_state():
    """Undo admin actions a test may have taken (re-enable users, unfreeze accounts)."""
    target_sql("UPDATE users SET active=1")
    target_sql("UPDATE accounts SET frozen=0")

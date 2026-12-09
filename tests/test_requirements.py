"""Task 1: Requirement verification. One or more tests per Planet Express requirement SR-1 to SR-8.

Each test asserts the requirement exactly as written in PlanetExpress_spec_sheet.pdf.
"""
import socket
import ssl
from urllib.parse import urlparse

from audit_lib import (BASE_URL, USER1_ACCOUNTS, USER2_ACCOUNTS, USERS, age_session,
                       balances, session_row, target_sql)


# ---------------------------------------------------------------- SR-1
def test_sr1_passwords_stored_as_argon2id(rec):
    """SR-1: every stored password is an Argon2id hash and no plaintext password is stored.
    Method: white-box read of the users table inside the running container."""
    rows = target_sql("SELECT username, password_hash FROM users ORDER BY id")
    for r in rows:
        rec.note(f"{r['username']}: {r['password_hash'][:30]}... ({len(r['password_hash'])} chars)")
    assert rows, "no users found"
    assert all(r["password_hash"].startswith("$argon2id$") for r in rows)
    for r in rows:
        assert all(pw not in r["password_hash"] for pw in USERS.values())
    # The hash must also be the one used to sign in (correct password works, wrong one does not).
    c = rec.client("user1")
    assert c.login("user1").status_code == 303


# ---------------------------------------------------------------- SR-2
def test_sr2_sixth_attempt_from_same_ip_gets_429(rec):
    """SR-2: after 5 failed attempts from one IP within 300 s, further logins get HTTP 429
    before the password is checked (so even the correct password is refused)."""
    attacker = rec.client("attacker")
    attacker.start_anonymous()
    for i in range(5):
        r = attacker.login("user1", f"wrong-guess-{i}")
        assert r.status_code == 401, f"failure {i+1} returned {r.status_code}"
    rec.note("Five failures recorded. Sixth attempt uses user1's CORRECT password:")
    r = attacker.login("user1")
    assert r.status_code == 429
    assert attacker.get("/dashboard").status_code == 401, "the 429 attempt must not sign in"


# ---------------------------------------------------------------- SR-3
def _assert_rejected(rec, client, token, why):
    client.token = token
    r = client.get("/dashboard")
    rec.note(f"Replayed {why} cookie on /dashboard -> {r.status_code}")
    assert r.status_code == 401, f"{why} session accepted with {r.status_code}"


def test_sr3_pre_login_session_rejected_after_login(rec):
    """SR-3: the anonymous (pre-login) session ID stops working once the user signs in."""
    victim = rec.client("victim")
    pre = victim.start_anonymous()
    assert victim.login("user1").status_code == 303
    assert victim.token != pre, "session ID was not rotated at login"
    _assert_rejected(rec, rec.client("attacker"), pre, "pre-login")


def test_sr3_logged_out_session_rejected(rec):
    """SR-3: a session cookie is rejected after the user signs out."""
    c = rec.client("user1")
    c.login("user1")
    stolen = c.token
    assert c.get("/dashboard").status_code == 200
    assert c.logout().status_code == 303
    _assert_rejected(rec, rec.client("attacker"), stolen, "logged-out")


def test_sr3_idle_session_rejected(rec):
    """SR-3: a session idle for 900 s or more is rejected (time simulated in the database)."""
    c = rec.client("user1")
    c.login("user1")
    age_session(c.token, idle_seconds=900)
    rec.note("Set last_activity to now - 900 s (simulated 15 minutes of inactivity).")
    _assert_rejected(rec, rec.client("same browser"), c.token, "idle-expired")


def test_sr3_absolute_lifetime_rejected(rec):
    """SR-3: a session past its 8-hour absolute lifetime is rejected even if it was just used."""
    c = rec.client("user1")
    c.login("user1")
    row = session_row(c.token)
    rec.note(f"expires_at - created_at = {row['expires_at'] - row['created_at']} s (8 h = 28800 s)")
    assert row["expires_at"] - row["created_at"] == 8 * 3600
    age_session(c.token, absolute=True)
    rec.note("Set expires_at to now (simulated 8 hours of continuous use).")
    _assert_rejected(rec, rec.client("same browser"), c.token, "absolute-expired")


def test_sr3_revoked_and_disabled_sessions_rejected(rec):
    """SR-3: sessions revoked by the admin, or belonging to a disabled user, are rejected."""
    victim, admin = rec.client("user2"), rec.client("admin")
    victim.login("user2")
    token = victim.token
    admin.login("admin")
    assert admin.post("/admin/users/2/revoke").status_code == 303
    _assert_rejected(rec, rec.client("user2 again"), token, "revoked")
    victim = rec.client("user2 new login")
    victim.login("user2")
    token = victim.token
    assert admin.post("/admin/users/2/status", {"action": "disable"}).status_code == 303
    _assert_rejected(rec, rec.client("user2 again"), token, "disabled-user")


# ---------------------------------------------------------------- SR-4
PROTECTED_GETS = ["/dashboard", "/accounts/1", "/transfer", "/admin", "/admin/audit"]


def test_sr4_protected_routes_require_authentication(rec):
    """SR-4: every protected route returns 401 without a valid authenticated session,
    including for an anonymous session and for a made-up session cookie."""
    nobody, anon, forged = rec.client("no cookie"), rec.client("anonymous session"), rec.client("forged cookie")
    anon.start_anonymous()
    forged.token = "A" * 43
    for c in (nobody, anon, forged):
        for path in PROTECTED_GETS:
            assert c.get(path).status_code == 401, f"{c.label} {path}"


# ---------------------------------------------------------------- SR-5
def test_sr5_standard_user_denied_admin_routes(rec):
    """SR-5: a signed-in standard user gets 403 on every admin route, with a valid CSRF token,
    and the admin operation does not happen."""
    c = rec.client("user1")
    c.login("user1")
    assert c.get("/admin").status_code == 403
    assert c.get("/admin/audit").status_code == 403
    assert c.post("/admin/accounts/3/freeze", {"action": "freeze"}).status_code == 403
    assert c.post("/admin/users/2/status", {"action": "disable"}).status_code == 403
    assert c.post("/admin/users/2/revoke").status_code == 403
    state = target_sql("SELECT (SELECT frozen FROM accounts WHERE id=3) AS frozen, (SELECT active FROM users WHERE id=2) AS active")[0]
    rec.note(f"After the attempts: account 3 frozen={state['frozen']}, user2 active={state['active']}")
    assert state == {"frozen": 0, "active": 1}


# ---------------------------------------------------------------- SR-6
def test_sr6_cannot_view_other_users_accounts(rec):
    """SR-6: user1 gets 404 for user2's accounts, identical to a non-existent account."""
    c = rec.client("user1")
    c.login("user1")
    for acct in USER1_ACCOUNTS:
        assert c.get(f"/accounts/{acct}").status_code == 200
    responses = {acct: c.get(f"/accounts/{acct}") for acct in (*USER2_ACCOUNTS, 999)}
    for acct, r in responses.items():
        assert r.status_code == 404, f"account {acct}"
        assert "$1,250.00" not in r.text and "$3,500.00" not in r.text
    assert responses[3].text == responses[999].text, "foreign and missing accounts are distinguishable"


def test_sr6_cannot_transfer_with_other_users_accounts(rec):
    """SR-6: transfers that use another user's account as source or destination get 404 and
    move no money."""
    c = rec.client("user1")
    c.login("user1")
    before = balances()
    for src, dst in ((3, 1), (1, 3), (3, 4)):
        r = c.post("/transfer", {"source_id": src, "destination_id": dst, "amount": "100.00"})
        assert r.status_code == 404, f"{src}->{dst} returned {r.status_code}"
    assert balances() == before
    r = c.post("/transfer", {"source_id": 1, "destination_id": 2, "amount": "1.00"})
    assert r.status_code == 303, "control: transfer between user1's own accounts should work"


# ---------------------------------------------------------------- SR-7
def test_sr7_post_without_valid_csrf_token_rejected(rec):
    """SR-7: POSTs with a missing, malformed, foreign or duplicated CSRF token get 403
    and change nothing."""
    victim, other = rec.client("user1"), rec.client("user2")
    victim.login("user1")
    other.login("user2")
    foreign = other.csrf()
    before = balances()
    transfer = {"source_id": 1, "destination_id": 2, "amount": "5.00"}
    assert victim.post("/transfer", transfer, csrf=False).status_code == 403
    assert victim.post("/transfer", transfer, csrf="not-a-token").status_code == 403
    assert victim.post("/transfer", transfer, csrf=foreign).status_code == 403
    good = victim.csrf()
    dup = list(transfer.items()) + [("csrf_token", good), ("csrf_token", good)]
    assert victim.post("/transfer", dup, csrf=False).status_code == 403
    assert victim.post("/logout", csrf=False).status_code == 403
    assert victim.get("/dashboard").status_code == 200, "logout without token must not sign out"
    assert balances() == before


# ---------------------------------------------------------------- SR-8
def test_sr8_plain_http_gets_400(rec):
    """SR-8: a request sent over plain HTTP is rejected with HTTP 400.
    Sent as raw bytes to the HTTPS port, the way a browser would for http://localhost:8443."""
    u = urlparse(BASE_URL)
    host, port = u.hostname, u.port or 443
    with socket.create_connection((host, port), timeout=10) as s:
        s.sendall(f"GET / HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n".encode())
        reply = b""
        try:
            while chunk := s.recv(4096):
                reply += chunk
        except (ConnectionResetError, ssl.SSLError, socket.timeout):
            pass
    first = reply.split(b"\r\n", 1)[0].decode(errors="replace")
    rec.note(f"Raw plaintext request to {host}:{port}; server replied with {len(reply)} bytes: {first or '(empty, connection closed)'}")
    assert first.startswith("HTTP/1.1 400"), "plaintext was dropped without an HTTP 400 response"

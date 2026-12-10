"""Task 2, part A: session attacks (architecture breakers against the session tactic).

Each test asserts the SECURE behaviour. PASSED = their defense held; FAILED = weakness found.
"""
import time

from audit_lib import TOKEN_RE, COOKIE, session_row, target_sql


def test_b1_session_fixation_planted_cookie(rec):
    """B1 Session fixation. The attacker gets a real anonymous session from the server, plants
    that cookie in the victim's browser, waits for the victim to sign in, then reuses it.
    Also tries planting a made-up (well-formed) ID the server never issued."""
    attacker = rec.client("attacker")
    planted = attacker.start_anonymous()
    rec.note("Attacker plants their own anonymous session ID in the victim's browser.")
    victim = rec.client("victim")
    victim.token = planted
    assert victim.login("user1").status_code == 303
    rec.note("Victim signed in. Attacker now replays the planted ID:")
    attacker.token = planted
    assert attacker.get("/dashboard").status_code == 401
    assert victim.token != planted
    assert session_row(planted) is None, "planted session still exists server-side"

    rec.note("Variant: plant an ID the server never issued.")
    made_up = ("fixated" * 7)[:43]  # 43 base64url characters, same shape as a real ID
    victim2 = rec.client("victim 2")
    victim2.token = made_up
    victim2.login("user2")
    assert victim2.token != made_up, "server adopted an attacker-chosen session ID"


def test_b2_stolen_cookie_after_logout_and_timeout(rec):
    """B2 Stale sessions. A cookie copied from the victim's browser (e.g. a shared lab PC) is
    replayed after the victim signs out, and a second one after it has been idle 15 minutes."""
    victim = rec.client("victim")
    victim.login("user1")
    copied = victim.token
    attacker = rec.client("attacker")
    attacker.token = copied
    assert attacker.get("/dashboard").status_code == 200, "control: copied cookie works while signed in"
    victim.logout()
    attacker.token = copied
    assert attacker.get("/dashboard").status_code == 401
    victim.login("user1")
    copied = victim.token
    target_sql("UPDATE sessions SET last_activity=last_activity-900 WHERE user_id=1")
    rec.note("Simulated 15 minutes of inactivity for the victim's new session.")
    attacker.token = copied
    assert attacker.get("/dashboard").status_code == 401


def test_b3_logout_leaves_other_sessions_alive(rec):
    """B3 Other sessions survive sign-out. Someone who signed in as the victim from another
    device (phished password) keeps full access after the victim signs out, and the victim
    has no way to end it: there is no "sign out everywhere" or password change for users,
    only the admin can revoke."""
    intruder = rec.client("intruder device")
    intruder.login("user1")
    victim = rec.client("victim laptop")
    victim.login("user1")
    victim.logout()
    rec.note("Victim signed out on their laptop. Intruder's session:")
    r = intruder.get("/dashboard")
    live = target_sql("SELECT COUNT(*) AS n FROM sessions WHERE user_id=1")[0]["n"]
    rec.note(f"Sessions still active for user1 after the victim signed out: {live}")
    assert r.status_code == 401, "another session for the same account survived sign-out"


def test_b4_cookie_flags_and_no_token_in_urls(rec):
    """B4 Cookie flags and token exposure. Checks Secure, HttpOnly, SameSite and the __Host-
    prefix on every Set-Cookie, and that the session ID never appears in a URL or page."""
    c = rec.client("user1")
    seen = []
    r = c.get("/login")
    seen.append(r)
    seen.append(c.login("user1"))
    for path in ("/dashboard", "/accounts/1", "/transfer"):
        seen.append(c.get(path))
    token = c.token
    for r in seen:
        for value in r.raw.headers.getlist("Set-Cookie"):
            if value.startswith(COOKIE):
                flags = value.lower()
                rec.note(f"Set-Cookie flags: {value.split(';', 1)[1].strip()}")
                assert "secure" in flags and "httponly" in flags and "samesite=" in flags
                assert "domain=" not in flags and "path=/" in flags
        assert token not in r.headers.get("Location", "")
        assert token not in r.text
    samesite = [v for r in seen for v in r.raw.headers.getlist("Set-Cookie") if "SameSite" in v]
    rec.note("SameSite is Lax, not Strict; safe here only because every state change is a POST "
             "with a CSRF token (see B5).")
    assert samesite


def test_b5_cross_site_request_forgery(rec):
    """B5 CSRF from another website. A page on evil.example submits the transfer and admin
    forms in a signed-in victim's browser. A real browser would attach the cookie for a
    top-level form POST only if SameSite allowed it; we send it anyway (worst case: an old
    browser) with an Origin of evil.example and no, or the attacker's own, CSRF token."""
    victim = rec.client("victim (user1)")
    victim.login("user1")
    attacker = rec.client("attacker's own session")
    attacker.login("user2")
    evil = {"Origin": "https://evil.example", "Referer": "https://evil.example/win-a-prize"}
    before = target_sql("SELECT balance_cents FROM accounts WHERE id=1")[0]["balance_cents"]
    for token in (False, attacker.csrf()):
        r = victim.post("/transfer", {"source_id": 1, "destination_id": 2, "amount": "1000.00"},
                        csrf=token, headers=evil)
        assert r.status_code == 403
    r = victim.post("/logout", csrf=False, headers=evil)
    assert r.status_code == 403
    after = target_sql("SELECT balance_cents FROM accounts WHERE id=1")[0]["balance_cents"]
    assert after == before


def test_b6_session_ids_are_unpredictable(rec):
    """B6 Session ID guessing. Collects 200 fresh session IDs and checks length, alphabet,
    uniqueness and that no two share a long prefix (no counter or timestamp in the ID)."""
    tokens = []
    for i in range(200):
        c = rec.client(f"sample {i}")
        c.recorder = None  # keep the evidence file short
        tokens.append(c.start_anonymous())
    rec.note(f"Collected {len(tokens)} IDs, e.g. {tokens[0]}, {tokens[1]}")
    assert all(TOKEN_RE.fullmatch(t) for t in tokens)       # 43 chars of base64url = 256 bits
    assert len(set(tokens)) == len(tokens)
    prefixes = {t[:6] for t in tokens}
    rec.note(f"Distinct 6-character prefixes: {len(prefixes)} of {len(tokens)}")
    assert len(prefixes) > 190
    target_sql("DELETE FROM sessions WHERE user_id IS NULL")


def test_b7_anonymous_sessions_are_unbounded(rec):
    """B7 Session-store flooding. Every cookieless GET /login creates a new server-side session
    row, with no per-client cap. 300 requests create 300 rows that live for 15 minutes."""
    before = target_sql("SELECT COUNT(*) AS n FROM sessions")[0]["n"]
    start = time.time()
    for i in range(300):
        c = rec.client("bot")
        c.recorder = None
        c.start_anonymous()
    after = target_sql("SELECT COUNT(*) AS n FROM sessions")[0]["n"]
    rec.note(f"Sessions before: {before}, after 300 cookieless requests: {after} "
             f"({time.time() - start:.1f} s from one client)")
    target_sql("DELETE FROM sessions WHERE user_id IS NULL")
    assert after - before < 300, "every anonymous request created a server-side session"


def test_b8_no_hsts_header(rec):
    """B8 HTTPS downgrade. Their transport protection (QAS-4) rejects plain HTTP but never tells
    the browser to always use HTTPS, so a network attacker can serve the first plain-HTTP
    page (SSL stripping). Checks for Strict-Transport-Security."""
    c = rec.client("browser")
    r = c.get("/")
    rec.note("Response headers: " + ", ".join(f"{k}" for k in r.headers))
    assert "Strict-Transport-Security" in r.headers

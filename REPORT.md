# Security Assessment & Audit Report: Planet Express "Demo Bank"

**Our team:** teamdev

**Team members:** Wyatt A. Wright, Mitchel Mata, Landon Holland, Josh Luka

**Team audited:** Planet Express (Reese Edens, Aidan Palmer, Ethan Sheffield, Evan Zamore)

**Target repository:** https://github.com/BusterShrugz/Planet-Express-Mini-Project-Two- (commit `11c91d7`)

**Our evidence repository (scripts, payloads, transcripts):** https://github.com/landonholl/cs456-teamdev-audit

CS 456, Mini Group Project 2, Part 2. December 2026.

## Summary

Planet Express built a careful application. All 8 of their requirements hold under our tests, except
that SR-8 (plain HTTP gets a 400) is only partly met in the Docker setup their README recommends.
Session fixation, stale and stolen cookies, CSRF, IDOR, privilege escalation, SQL injection and XSS
were all blocked.

The weaknesses we found are in what the specification **did not cover**:

| # | Finding | Severity | Test |
|---|---|---|---|
| F1 | One attacker can lock every user (including the admin) out of sign-in | Medium | A5 |
| F2 | An attacker can push their password guessing off the admin's audit log, and the log never says which account was targeted | Medium | A6 |
| F3 | Signing out does not end the account's other sessions, and users have no way to end them | Low | B3 |
| F4 | SR-8 is not met under Docker: plain HTTP gets a dropped connection, not HTTP 400 | Low | SR-8 |
| F5 | Any anonymous client can create unlimited server-side sessions | Low | B7 |
| F6 | No HSTS header, so the first plain-HTTP visit can be intercepted | Low | B8 |

## Method

- **Setup:** we cloned the target and ran it with `docker compose up --build` as the README says
  (Windows 11, Docker 29.4). For SR-8 we also ran it natively with `python run.py`.
- **White-box review:** we read every file in `bank/` and their spec documents, mapped routes, guards
  and cookies (`notes/recon.md` in our repo), and wrote tests for each lead.
- **Dynamic testing:** 27 automated tests in Python (`pytest` + `requests`). They act as one or more
  browsers over HTTPS, extract CSRF tokens from forms like a browser would, and record every request
  and response to `evidence/`. Every test asserts the **secure** behaviour, so a failed test is a
  finding.
- **Database access:** tests read the target's SQLite database through `docker exec` to check things
  pages do not show (hashes, session rows, balances). They also reset the login limiter between tests
  and simulate time passing (15 minutes idle, 8 hours old) instead of waiting. No attack relies on it.
- **Run it yourself:** see the README of our repo. One command (`python -m pytest`), about 3 minutes.

## 1. Requirements Compliance Matrix

Evidence paths are in our repository. Test names start with the requirement they verify.

| Req. | Requirement (short) | Test methodology | Verdict | Evidence |
|---|---|---|---|---|
| SR-1 | Passwords stored only as Argon2id hashes | Read every `users.password_hash` inside the container: all start with `$argon2id$`, none contain a seeded password; correct password still signs in. | **Pass** | `evidence/requirements/test_sr1_*` |
| SR-2 | 6th login from an IP after 5 failures in 300 s gets 429, before the password is checked | 5 wrong passwords for user1, then the **correct** password: 401 ×5, then 429, and the client is not signed in. | **Pass** | `test_sr2_*` |
| SR-3 | Pre-login, logged-out, revoked, idle (≥900 s) and expired (≥8 h) sessions get 401 | Replay each kind of cookie on `/dashboard`: pre-login ID after sign-in; ID after sign-out; after admin "Revoke sessions"; after admin disables the user; session aged 900 s; session at its 8 h limit (`expires_at − created_at` = 28,800 s). All 401. | **Pass** | `test_sr3_*` (5 tests) |
| SR-4 | Protected routes need an authenticated session (401) | 5 protected GET routes × 3 clients (no cookie, anonymous session, forged 43-char cookie): all 401. | **Pass** | `test_sr4_*` |
| SR-5 | Non-admin gets 403 on admin routes, before the operation runs | user1 with a valid CSRF token: `/admin`, `/admin/audit`, freeze account 3, disable user2, revoke user2: all 403; database shows account 3 not frozen and user2 still active. | **Pass** | `test_sr5_*` |
| SR-6 | Another user's account: view or transfer gets 404 before data is read | user1 views accounts 3, 4 and 999: 404, and the page for user2's account is byte-identical to the one for a missing account. Transfers 3→1, 1→3, 3→4: 404, no balance changed; control transfer 1→2 works. | **Pass** | `test_sr6_*` (2 tests) |
| SR-7 | Unsafe methods without a valid session-bound CSRF token get 403 before any handler | Transfer POST with no token, a malformed token, user2's (valid) token, and the right token twice: all 403. Logout without a token: 403 and the user stays signed in. No balance changed. | **Pass** | `test_sr7_*` |
| SR-8 | Plain HTTP gets 400 before any handler | Raw `GET / HTTP/1.1` in plaintext to port 8443. **Docker (recommended setup): 0 bytes back, connection closed.** Native `python run.py`: `HTTP/1.1 400 Bad Request`. Plaintext never reaches the app in either case. | **Partial** | `test_sr8_*`, finding F4 |

## 2. Exploit & Architecture Breaker Findings

Test IDs refer to `tests/test_session_breakers.py` (B1 to B8) and `tests/test_access_breakers.py`
(A1 to A6). Each has a transcript in `evidence/`.

### F1. One attacker locks every user out of sign-in (Medium)

**Breaker type:** specification gap (QAS-1 throttles per IP only) made worse by the deployment.

**Reproduce (browser, about 1 minute):**
1. Start the target with Docker. Open https://localhost:8443/login.
2. Sign in 5 times as username `nobody`, password anything. Each time: "Invalid username or password."
3. In a different browser (or a private window), sign in as `admin` / `DemoAdmin!2026`, the **correct**
   password.
4. Result: **HTTP 429, "Too many failed attempts. Try again later."** user2 gets the same. Everyone is
   locked out for 5 minutes, and the attacker can repeat step 2 every 5 minutes.

**Script:** `pytest tests/test_access_breakers.py -k a5` (fails = weakness present).

**Why it happens:** `login_bucket()` (`bank/security.py:146`) keys the limiter only on
`request.remote_addr`, and `login()` (`bank/app.py:99`) checks it before anything else, including for
the correct password. Under Docker every client reaches Gunicorn from the Docker gateway (172.19.0.1 in
our run; our test confirms there is only one limiter bucket), so the "per-IP" limit is a global limit.
The same happens behind any reverse proxy, NAT, office or campus network. The attacker does not even
need a real username.

**Impact:** anyone who can reach the login page can deny service to all users and the administrator.
The admin cannot sign in to respond to the attack.

### F2. Password guessing can be hidden from the admin's audit log (Medium)

**Breaker type:** specification gap (QAS-1/QAS-3 require events to be "logged" and "audited", but set
no requirement that the log stays usable or says what happened).

**Reproduce:**
1. Make 4 wrong sign-in attempts as `admin` (stays under the limiter).
2. Send 200 anonymous POSTs with no cookie and no token, for example
   `for i in $(seq 200); do curl -sk -o /dev/null -X POST https://127.0.0.1:8443/transfer; done`.
   Each is rejected with 403 and written to the audit log as `csrf_rejected`.
3. Sign in as admin and open **Audit log**.
4. Result: the page lists only the newest 200 events, all `csrf_rejected` by "Anonymous". **None of the
   4 `login_failed` events is visible.** They are still in the database, but there is no paging or
   filter to reach them. Even if visible, each has an empty `details` field: no username, no source.

**Script:** `pytest tests/test_access_breakers.py -k a6`.

**Why it happens:** `audit_page()` (`bank/app.py:210-212`) shows `LIMIT 200` with no filter or paging;
`check_csrf()` (`bank/security.py:108`) writes an audit row for every rejected request from anyone,
with no rate limit; and `audit('login_failed')` (`bank/app.py:114`) records no username or client.

**Impact:** an attacker can guess passwords slowly (4 every 5 minutes) and cover each round with noise,
and the admin cannot tell which account is being attacked. It also lets any anonymous client grow the
`audit_events` table without limit.

### F3. Sign-out leaves the account's other sessions alive (Low)

**Breaker type:** specification gap (QAS-2 covers the current session only).

**Reproduce:**
1. In browser A (the intruder, who has the password from phishing), sign in as user1.
2. In browser B (the real user), sign in as user1, then click **Sign out**.
3. Reload `/dashboard` in browser A: **200, full access.** The database still holds browser A's session.

**Script:** `pytest tests/test_session_breakers.py -k b3`.

**Why it happens:** `logout()` (`bank/app.py:124-126`) calls `destroy_session()`, which deletes only the
current row. Users have no "sign out of all devices", no list of active sessions and no password
change. Only the admin's "Revoke sessions" ends other sessions, and the user cannot see that they need it.
The intruder keeps access for up to 8 hours as long as they make a request every 15 minutes.

### F4. SR-8 is not met in the Docker setup (Low)

**Breaker type:** implementation does not match the specification in the recommended deployment.

**Reproduce:** with the Docker container running, `curl -i http://localhost:8443/` prints
`curl: (52) Empty reply from server`. SR-8 requires `HTTP 400`. With `python run.py` the same command
returns `HTTP/1.1 400 Bad Request`, so only the native path meets the requirement.

**Script:** `pytest tests/test_requirements.py -k sr8`.

**Why it happens:** the 400 reply is implemented in their own server (`bank/server.py`), which Docker
does not use. `run.py:23` starts Gunicorn with TLS instead, and Gunicorn drops non-TLS connections. The
Flask fallback (`bank/app.py:33`) can never run for plaintext because the request never gets that far.
Their transport tests (`tests/test_transport.py`) only cover the native server.

**Impact:** low. Plaintext is still refused and no data leaks. But the requirement is not met as
written, and a user gets a blank error instead of the promised message.

### F5. Unlimited anonymous sessions (Low)

**Reproduce:** request `/login` 300 times with no cookie
(`for i in $(seq 300); do curl -sk -o /dev/null https://127.0.0.1:8443/login; done`). The `sessions`
table grows by exactly 300 rows, each kept for 15 minutes. It took about 30 seconds from one client.

**Script:** `pytest tests/test_session_breakers.py -k b7`.

**Why it happens:** `login()` calls `new_session()` (`bank/app.py:106`) for every cookieless GET, and
nothing limits how many sessions a client can create. Every new session also runs a cleanup query over
the whole table (`bank/security.py:65-71`), so a flood makes every sign-in slower.

### F6. No HSTS header (Low)

**Reproduce:** `curl -skI https://127.0.0.1:8443/` shows no `Strict-Transport-Security` header.

**Script:** `pytest tests/test_session_breakers.py -k b8`.

**Why it matters:** rejecting plain HTTP (SR-8) only helps if the browser actually reaches this server.
On a hostile network, an attacker can answer the user's first `http://` request themselves and keep the
user on plain HTTP (SSL stripping). The `Secure` cookie stops the session ID from leaking, but the user
would type their password into the attacker's page. HSTS tells the browser to never use plain HTTP for
the site.

### Attacks their defenses blocked (with proof of why)

| Test | Attack | Result | Why the defense held |
|---|---|---|---|
| B1 | **Session fixation:** attacker plants their own anonymous session ID (and, separately, a made-up well-formed ID) in the victim's browser, waits for sign-in, replays it | 401; the planted row is deleted; made-up ID never adopted | `new_session()` deletes the current session and issues a new `token_urlsafe(32)` on every login (`bank/security.py:65-80`); unknown IDs are cleared in `load_session()`. |
| B2 | **Stale or stolen cookie** replayed after sign-out and after 15 minutes idle | Works while signed in (control), 401 after | Logout deletes the row; `load_session()` checks idle and absolute time on every request. |
| B4 | **Cookie flags and token exposure** | `Secure; HttpOnly; Path=/; SameSite=Lax`, `__Host-` prefix, no `Domain`; ID never in a URL, redirect or page | `apply_cookie()` (`bank/security.py:93`). SameSite is Lax rather than Strict, which is safe here only because no GET changes state and every POST needs a CSRF token. |
| B5 | **CSRF** from `https://evil.example`: transfer and logout with no token, and with the attacker's own valid token | 403, balance unchanged | `check_csrf()` runs before every handler and compares with the token bound to *this* session (`hmac.compare_digest`). |
| B6 | **Session ID prediction:** 200 fresh IDs | All 43-char base64url (256 bits), all unique, 200 of 200 distinct 6-char prefixes | `secrets.token_urlsafe(32)` (`bank/security.py:73`). |
| A1 | **IDOR:** accounts 3, 4, 0, -3, 03, 3.0, 2^63, `3%20`; transfers using user2's accounts, duplicated `source_id`, negative and huge amounts, `1e9` | All 404/400; user2's balances unchanged. A duplicated `source_id` uses the first value for both the check and the transfer, so it cannot mix accounts. | Flask `<int:>` routing, then `WHERE id=? AND owner_id=?` on both accounts before any balance is read (`bank/domain.py:28-36`); strict amount regex. |
| A2 | **Vertical escalation:** `role=admin` cookie and form field, `X-Original-URL`/`X-Rewrite-URL`/`X-Forwarded-For` headers, HEAD/OPTIONS on admin routes, admin moving users' money | 403 (OPTIONS returns only an `Allow` header, no data); admin transfer 403 | `require_role()` reads the role from the database on every request, never from the client (`bank/security.py:116`). |
| A3 | **SQL injection:** 4 classic login bypasses (`' OR '1'='1' --`, `admin'--`, ...), injection in `source_id`, `destination_id`, `amount` and the URL | Login 401; transfers 400/404; no 500 errors; 4 accounts and all balances intact | Every query uses `?` parameters; IDs are converted to integers and amounts must match `^[0-9]{1,7}(\.[0-9]{1,2})?$`. |
| A4 | **XSS:** `<script>alert(document.cookie)</script>` in username, password, amount, account IDs, a query string and an admin action, then viewed in the admin audit log and admin page | Never reflected unescaped | Jinja autoescaping; user input is never echoed into pages; CSP `default-src 'none'` would block any script anyway. |

## 3. Omission & Design Gap Analysis

Their four QAS cover authentication, session lifecycle, access control and request integrity well, and
the code matches them closely. What they left out is mostly **availability and accountability**: what
an attacker can do to other users or to the admin's view of events without breaking in.

| Gap | What the specification missed | Recommendation (code/config) |
|---|---|---|
| G1 (F1) | QAS-1 limits guesses per IP only and never asks "can an attacker use the limiter against others?" No per-account limit, and no requirement that a correct password from a different client still works. | Track failures **per username and per IP** and limit each separately, so one client's failures cannot block others. Example change in `bank/app.py` `login()`: `bucket = login_bucket() + ':' + username.lower()` for the account counter, keeping the IP counter at a higher threshold (e.g. 50 / 5 min). Add an increasing delay instead of a hard block. For Docker, run Gunicorn behind a proxy that passes the client IP and set `--forwarded-allow-ips` plus Werkzeug `ProxyFix`, so `remote_addr` is the real client. Add a QAS: "an attacker's failures do not stop a legitimate user with the correct password from signing in." |
| G2 (F2) | Audit logging is mentioned only as a response ("denials are audited"), with no requirement on what each entry contains, how long it is kept, or that it can't be flooded. | Record the attempted username (or its hash) and client IP with `login_failed` (`audit('login_failed', f'username={username[:80]}')` at `bank/app.py:114`). Do not audit anonymous `csrf_rejected` events individually: count them per minute instead. Add paging and an event-type filter to `/admin/audit` instead of `LIMIT 200`. Add a requirement such as "every failed sign-in is visible to the admin with the target username for 30 days." |
| G3 (F3) | QAS-2 treats "the session" as the only session. No requirement about other sessions of the same account. | Add `POST /sessions/revoke-others` for users (`DELETE FROM sessions WHERE user_id=? AND token_hash<>?`), show the number of active sessions on the dashboard, and cap sessions per user (e.g. 5, deleting the oldest in `new_session()`). |
| G4 (F4, F6) | SR-8 was written for their own server and not checked against the Gunicorn deployment. Transport protection stops at refusing plain HTTP and does not cover SSL stripping. | Either serve plaintext rejection in Docker too (run `python run.py` without `--docker`, or put a small proxy in front that answers plain HTTP with 400 or a redirect), or reword SR-8 to "plaintext connections are refused". Add `response.headers['Strict-Transport-Security'] = 'max-age=31536000'` in `finish_request()` next to `Referrer-Policy` (`bank/app.py:68`). Run the transport tests against the Docker container as well. Hide `Server: gunicorn`. |
| G5 (F5) | No QAS considers using up server resources (sessions, audit rows) without signing in. | Do not store a session for a plain `GET /login`. Issue a signed, short-lived CSRF value for the login form instead (e.g. `itsdangerous`), and create the server-side session only at successful sign-in. Otherwise cap anonymous sessions per IP and add an index on `last_activity` for the cleanup query. |
| G6 | SR-3 says "any rejection condition in the session table below", but the PDF (and `docs/SecurityRequirements.md`) has no such table, so SR-3 cannot be tested from the spec alone. We had to take the conditions from QAS-2. | Add the table to the specification: unknown ID, malformed ID, idle ≥ 900 s, age ≥ 8 h, signed out, revoked, user disabled, each with its HTTP status. |
| G7 | Injection (SQL, XSS) is defended in code (parameters, autoescape, strict CSP) but appears in no QAS or requirement, so nothing stops a future change from removing it. | Add a requirement such as "all database access uses bound parameters and all user-supplied text is HTML-escaped; the CSP allows no script sources", and keep tests like our A3/A4 in their suite. |
| G8 | Admin sessions have the same 15-minute idle and 8-hour lifetimes as user sessions, and admin actions do not ask for the password again. | Shorter admin idle timeout (e.g. 5 minutes), and re-enter the password for disable/revoke/freeze. |

## Appendix: test run

Full output is in `results.txt` in our repository. Summary of the run used for this report:
27 tests, 21 passed (defenses held), 6 failed (findings F1 to F6). Target: Docker on Windows 11,
Docker 29.4.1, commit `11c91d7`.

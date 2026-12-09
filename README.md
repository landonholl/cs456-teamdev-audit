# Security audit of Planet Express (Demo Bank), by teamdev

CS456 Mini Group Project 2, Part 2 (red team). This repository holds the test scripts, payloads and
evidence for our audit of **Planet Express**:
https://github.com/BusterShrugz/Planet-Express-Mini-Project-Two- (audited at commit `11c91d7`).

The full write-up is in `REPORT.pdf` (source: `REPORT.md`).

**Auditors (teamdev):** Wyatt A. Wright, Mitchel Mata, Landon Holland, Josh Luka

## Results at a glance

27 automated tests. Every test asserts the **secure** behaviour, so a **failed test is a finding**
and a passed test is a defense that held.

| File | What it covers | Result |
|---|---|---|
| `tests/test_requirements.py` | Task 1: their requirements SR-1 to SR-8 | 12 passed, 1 failed (SR-8 under Docker) |
| `tests/test_session_breakers.py` | Task 2: session fixation, stale sessions, cookie flags, CSRF, ID guessing, session flooding, HSTS | 5 passed, 3 failed |
| `tests/test_access_breakers.py` | Task 2: IDOR, privilege escalation, SQL injection, XSS, login lockout, audit-log flooding | 3 passed, 3 failed |

Each test writes a request/response transcript to `evidence/<file>/<test>.md`. `results.txt` is the
pytest output of the run used in the report.

## How to reproduce

You need Docker, Python 3.9 or newer, and git.

**1. Start the target** (their recommended setup):
```sh
git clone https://github.com/BusterShrugz/Planet-Express-Mini-Project-Two- planet-express-target
cd planet-express-target
docker compose up --build -d
```
It serves https://localhost:8443 with a self-signed certificate.

**2. Set up this repo:**
```sh
python3 -m venv .venv                         # Windows: py -m venv .venv
.venv/bin/pip install -r requirements.txt     # Windows: .venv\Scripts\pip install -r requirements.txt
```

**3. Run everything** (about 3 minutes):
```sh
.venv/bin/python -m pytest                    # Windows: .venv\Scripts\python -m pytest
```
One file or one test: `python -m pytest tests/test_access_breakers.py -k a5`.

### Settings

| Variable | Default | When to change it |
|---|---|---|
| `TARGET_URL` | `https://127.0.0.1:8443` | Different host or port. We use 127.0.0.1 because on Windows `localhost` tries IPv6 first and adds 2 s to every request. |
| `TARGET_CONTAINER` | `planet-express-target-bank-1` | If `docker compose ps` shows a different container name (it depends on the folder you cloned into). |
| `TARGET_DB` | (unset) | When the target runs natively (`python run.py`) instead of Docker: set it to the target's `data/bank.sqlite3`. |

### Database access (white-box)

The tests read and adjust the target's SQLite database through `docker exec` (see `target_sql()` in
`audit_lib.py`). This is used only to:

- read state the web pages do not show (password hashes, session rows, balances, audit rows);
- clear the login limiter and restore seeded user/account status between tests, so tests are
  independent and can run in any order;
- simulate time passing (age a session by 15 minutes or 8 hours) instead of waiting.

It is never used to make an attack succeed. Every attack goes through HTTPS like a real client.

## Layout

```text
audit_lib.py                     HTTP client with cookie/CSRF handling, evidence recorder, DB helpers
conftest.py                      fixtures: per-test reset, evidence files, pre-flight check
tests/test_requirements.py       Task 1, requirement verification
tests/test_session_breakers.py   Task 2, session attacks (B1 to B8)
tests/test_access_breakers.py    Task 2, access-control and input attacks (A1 to A6)
evidence/                        transcripts written by the last test run
notes/recon.md                   routes, roles, cookies and code map of the target
REPORT.md / REPORT.pdf           the audit report
```

All accounts, balances and credentials are the target's fictional seeded demo data. Run these tests
only against your own local copy of the target.

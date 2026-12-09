# Recon: Planet Express "Demo Bank"

Target: https://github.com/BusterShrugz/Planet-Express-Mini-Project-Two- at commit `11c91d7`.
Spec reviewed: `PlanetExpress_spec_sheet.pdf`, `docs/QualityAttributeScenarios.md`,
`docs/SecurityRequirements.md`, `README.md`.

## Setup

| | |
|---|---|
| Recommended start | `docker compose up --build` (Gunicorn, 1 worker, 4 threads, TLS on 0.0.0.0:8443 inside the container, published on 127.0.0.1:8443 only) |
| Native start | `python run.py` (their own threaded TLS server in `bank/server.py`, 127.0.0.1:8443) |
| URL | https://localhost:8443 (self-signed certificate, SAN localhost / 127.0.0.1 / ::1) |
| Stack | Flask 3.1, SQLite (WAL), Argon2id (argon2-cffi), cryptography for the certificate |
| Data | Docker volume `bank_data` (`/app/data/bank.sqlite3`), or `data/` when native |
| Reset | `docker compose down -v` then `up --build` |

Docker on Windows: requests reach Gunicorn from the Docker network gateway (172.19.0.1 in our run),
so every host client has the same `request.remote_addr`. Confirmed by matching the SHA-256 login
limiter bucket against candidate addresses.

## Accounts

| User | Password | Role | Accounts |
|---|---|---|---|
| user1 | DemoUser1!2026 | user | 1 Checking $1,250.00, 2 Savings $3,500.00 |
| user2 | DemoUser2!2026 | user | 3 Checking, 4 Savings |
| admin | DemoAdmin!2026 | admin | none |

## Routes

| Method | Path | Guard | Notes |
|---|---|---|---|
| GET | `/` | none | |
| GET, POST | `/login` | CSRF on POST; per-IP limiter (5 failures / 300 s, 429) | GET creates an anonymous session if none |
| POST | `/logout` | CSRF, any signed-in user | deletes only the current session |
| GET | `/dashboard` | role user | |
| GET | `/accounts/<int>` | role user + owner (404) | |
| GET, POST | `/transfer` | role user + owner of both accounts (404) | amount regex, max $1,000,000 |
| GET | `/admin` | role admin | |
| GET | `/admin/audit` | role admin | newest 200 events only |
| POST | `/admin/accounts/<int>/freeze` | role admin | action=freeze/unfreeze |
| POST | `/admin/users/<int>/status` | role admin | action=disable/enable, disable deletes sessions |
| POST | `/admin/users/<int>/revoke` | role admin | deletes all of that user's sessions |

Check order in `start_request()` (`bank/app.py`): HTTPS (400), load session, CSRF on unsafe methods
(403), then route decorators: authentication (401), role (403), ownership (404).

## Session cookie

`__Host-bank_session=<43 chars base64url>; Secure; HttpOnly; Path=/; SameSite=Lax`

- 256-bit token from `secrets.token_urlsafe(32)`; only its SHA-256 is stored (`sessions.token_hash`).
- Idle timeout 900 s, absolute 8 h, checked on every request in `load_session()`.
- Rotated at login (`new_session()` deletes the previous row). Logout deletes the row.
- CSRF token: one per session, stored in `sessions.csrf_token`, compared with `hmac.compare_digest`.

## Response headers

`Cache-Control: no-store`, a strict CSP (`default-src 'none'`, no scripts at all), `X-Frame-Options: DENY`,
`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`. No `Strict-Transport-Security`.
`Server: gunicorn` is disclosed under Docker.

## Code map

| File | Lines | Role |
|---|---|---|
| `bank/app.py` | 215 | factory, before/after request hooks, all routes |
| `bank/security.py` | 162 | sessions, CSRF, `require_role`, credential check, limiter, audit |
| `bank/domain.py` | 68 | ownership checks (`authorize_accounts`) and the transfer transaction |
| `bank/db.py` | 63 | SQLite setup, seeding, Argon2id parameters |
| `bank/server.py` | 68 | native TLS server; replies 400 to plaintext |

## First impressions / leads

- Limiter is keyed on IP only, and under Docker all clients share one IP. Lead for lockout DoS (A5).
- `audit('login_failed')` stores no username or source; audit page shows only the newest 200; anonymous
  CSRF rejections are audited without limit. Lead for log flooding (A6).
- `logout()` deletes only the current session; users cannot see or end their other sessions (B3).
- `GET /login` creates a session row per cookieless request, no cap (B7).
- SR-8 promises HTTP 400 for plaintext, but only `bank/server.py` does that; Gunicorn (Docker) just
  closes the connection.
- SR-3 refers to "the session table below", which is not in the PDF or in `docs/SecurityRequirements.md`.
- Everything else (SQL parameters, Jinja autoescape, CSP, ownership queries, CSRF before role checks,
  rotation at login) looked solid on review, so those tests are written to prove the defense holds.

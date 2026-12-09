# test_sr3_idle_session_rejected

**Test result:** PASSED (tests assert the secure behaviour; FAILED means the weakness is present)

SR-3: a session idle for 900 s or more is rejected (time simulated in the database).

```text
[user1] GET /login  cookie=(no cookie)
    -> 200 OK
       Set-Cookie: __Host-bank_session=9_d1qUd5...rrCI; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Sign in
[user1] POST /login  cookie=9_d1qUd5...rrCI  form: username=user1, password=**************, csrf_token=SVUqkvFg...g1pE
    -> 303 SEE OTHER
       Location: /dashboard
       Set-Cookie: __Host-bank_session=IO1MlMoX..._xEU; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...

> Set last_activity to now - 900 s (simulated 15 minutes of inactivity).

[same browser] GET /dashboard  cookie=IO1MlMoX..._xEU
    -> 401 UNAUTHORIZED
       Set-Cookie: __Host-bank_session=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Request unsuccessful | Please sign in to access this page.

> Replayed idle-expired cookie on /dashboard -> 401

```

# test_sr3_absolute_lifetime_rejected

**Test result:** PASSED (tests assert the secure behaviour; FAILED means the weakness is present)

SR-3: a session past its 8-hour absolute lifetime is rejected even if it was just used.

```text
[user1] GET /login  cookie=(no cookie)
    -> 200 OK
       Set-Cookie: __Host-bank_session=iYttt7XY...KRCA; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Sign in
[user1] POST /login  cookie=iYttt7XY...KRCA  form: username=user1, password=**************, csrf_token=U3-lMXk0...nqzk
    -> 303 SEE OTHER
       Location: /dashboard
       Set-Cookie: __Host-bank_session=_6Z5OccF...umkU; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...

> expires_at - created_at = 28800 s (8 h = 28800 s)


> Set expires_at to now (simulated 8 hours of continuous use).

[same browser] GET /dashboard  cookie=_6Z5OccF...umkU
    -> 401 UNAUTHORIZED
       Set-Cookie: __Host-bank_session=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Request unsuccessful | Please sign in to access this page.

> Replayed absolute-expired cookie on /dashboard -> 401

```

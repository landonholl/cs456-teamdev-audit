# test_sr3_logged_out_session_rejected

**Test result:** PASSED (tests assert the secure behaviour; FAILED means the weakness is present)

SR-3: a session cookie is rejected after the user signs out.

```text
[user1] GET /login  cookie=(no cookie)
    -> 200 OK
       Set-Cookie: __Host-bank_session=tAcuE7ju...4ioE; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Sign in
[user1] POST /login  cookie=tAcuE7ju...4ioE  form: username=user1, password=**************, csrf_token=9QG74BmM...4Wl8
    -> 303 SEE OTHER
       Location: /dashboard
       Set-Cookie: __Host-bank_session=uTmVDiVN...Fg2A; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...
[user1] GET /dashboard  cookie=uTmVDiVN...Fg2A
    -> 200 OK
       page: Your accounts
[user1] POST /logout  cookie=uTmVDiVN...Fg2A  form: csrf_token=qo2Jf3aJ...hAtU
    -> 303 SEE OTHER
       Location: /
       Set-Cookie: __Host-bank_session=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...
[attacker] GET /dashboard  cookie=uTmVDiVN...Fg2A
    -> 401 UNAUTHORIZED
       Set-Cookie: __Host-bank_session=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Request unsuccessful | Please sign in to access this page.

> Replayed logged-out cookie on /dashboard -> 401

```

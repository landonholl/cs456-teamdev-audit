# test_sr3_revoked_and_disabled_sessions_rejected

**Test result:** PASSED (tests assert the secure behaviour; FAILED means the weakness is present)

SR-3: sessions revoked by the admin, or belonging to a disabled user, are rejected.

```text
[user2] GET /login  cookie=(no cookie)
    -> 200 OK
       Set-Cookie: __Host-bank_session=YG-W1iSx...Vux0; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Sign in
[user2] POST /login  cookie=YG-W1iSx...Vux0  form: username=user2, password=**************, csrf_token=6kGo9XA3...EaeU
    -> 303 SEE OTHER
       Location: /dashboard
       Set-Cookie: __Host-bank_session=ioGbDnkd...pjVA; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...
[admin] GET /login  cookie=(no cookie)
    -> 200 OK
       Set-Cookie: __Host-bank_session=IzsIUe10...Fq0o; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Sign in
[admin] POST /login  cookie=IzsIUe10...Fq0o  form: username=admin, password=**************, csrf_token=wv9Yc3c7...yO4o
    -> 303 SEE OTHER
       Location: /admin
       Set-Cookie: __Host-bank_session=nccqlImR...ovXU; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...
[admin] POST /admin/users/2/revoke  cookie=nccqlImR...ovXU  form: csrf_token=niXFSmHG...Q-Hw
    -> 303 SEE OTHER
       Location: /admin
       page: Redirecting...
[user2 again] GET /dashboard  cookie=ioGbDnkd...pjVA
    -> 401 UNAUTHORIZED
       Set-Cookie: __Host-bank_session=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Request unsuccessful | Please sign in to access this page.

> Replayed revoked cookie on /dashboard -> 401

[user2 new login] GET /login  cookie=(no cookie)
    -> 200 OK
       Set-Cookie: __Host-bank_session=PL8QqS0C...3dGg; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Sign in
[user2 new login] POST /login  cookie=PL8QqS0C...3dGg  form: username=user2, password=**************, csrf_token=Gq9pffvH...I71s
    -> 303 SEE OTHER
       Location: /dashboard
       Set-Cookie: __Host-bank_session=Z-yEgD0M...APQc; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...
[admin] POST /admin/users/2/status  cookie=nccqlImR...ovXU  form: action=disable, csrf_token=niXFSmHG...Q-Hw
    -> 303 SEE OTHER
       Location: /admin
       page: Redirecting...
[user2 again] GET /dashboard  cookie=Z-yEgD0M...APQc
    -> 401 UNAUTHORIZED
       Set-Cookie: __Host-bank_session=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Request unsuccessful | Please sign in to access this page.

> Replayed disabled-user cookie on /dashboard -> 401

```

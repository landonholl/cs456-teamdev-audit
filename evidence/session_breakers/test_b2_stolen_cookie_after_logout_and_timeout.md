# test_b2_stolen_cookie_after_logout_and_timeout

**Test result:** PASSED (tests assert the secure behaviour; FAILED means the weakness is present)

B2 Stale sessions. A cookie copied from the victim's browser (e.g. a shared lab PC) is
replayed after the victim signs out, and a second one after it has been idle 15 minutes.

```text
[victim] GET /login  cookie=(no cookie)
    -> 200 OK
       Set-Cookie: __Host-bank_session=bpjUqmgg...2Fps; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Sign in
[victim] POST /login  cookie=bpjUqmgg...2Fps  form: username=user1, password=**************, csrf_token=5aLlEHoL...osiU
    -> 303 SEE OTHER
       Location: /dashboard
       Set-Cookie: __Host-bank_session=qINTqw3U...KhBc; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...
[attacker] GET /dashboard  cookie=qINTqw3U...KhBc
    -> 200 OK
       page: Your accounts
[victim] POST /logout  cookie=qINTqw3U...KhBc  form: csrf_token=ESKm8lzb...PaFM
    -> 303 SEE OTHER
       Location: /
       Set-Cookie: __Host-bank_session=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...
[attacker] GET /dashboard  cookie=qINTqw3U...KhBc
    -> 401 UNAUTHORIZED
       Set-Cookie: __Host-bank_session=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Request unsuccessful | Please sign in to access this page.
[victim] GET /login  cookie=(no cookie)
    -> 200 OK
       Set-Cookie: __Host-bank_session=F25wgIsa...7FOY; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Sign in
[victim] POST /login  cookie=F25wgIsa...7FOY  form: username=user1, password=**************, csrf_token=ZOkYP007...LaMg
    -> 303 SEE OTHER
       Location: /dashboard
       Set-Cookie: __Host-bank_session=S2WzMJ1z...-AX8; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...

> Simulated 15 minutes of inactivity for the victim's new session.

[attacker] GET /dashboard  cookie=S2WzMJ1z...-AX8
    -> 401 UNAUTHORIZED
       Set-Cookie: __Host-bank_session=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Request unsuccessful | Please sign in to access this page.
```

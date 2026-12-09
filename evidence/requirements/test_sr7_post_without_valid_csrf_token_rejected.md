# test_sr7_post_without_valid_csrf_token_rejected

**Test result:** PASSED (tests assert the secure behaviour; FAILED means the weakness is present)

SR-7: POSTs with a missing, malformed, foreign or duplicated CSRF token get 403
and change nothing.

```text
[user1] GET /login  cookie=(no cookie)
    -> 200 OK
       Set-Cookie: __Host-bank_session=G1l5Pm6V...sPfA; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Sign in
[user1] POST /login  cookie=G1l5Pm6V...sPfA  form: username=user1, password=**************, csrf_token=TozTuIKO...Lk8g
    -> 303 SEE OTHER
       Location: /dashboard
       Set-Cookie: __Host-bank_session=s60pnVZj...mqYk; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...
[user2] GET /login  cookie=(no cookie)
    -> 200 OK
       Set-Cookie: __Host-bank_session=vHfhFAPt...ayUI; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Sign in
[user2] POST /login  cookie=vHfhFAPt...ayUI  form: username=user2, password=**************, csrf_token=ilo-PF-X...M2yw
    -> 303 SEE OTHER
       Location: /dashboard
       Set-Cookie: __Host-bank_session=um9qgO3x...AFiE; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...
[user1] POST /transfer  cookie=s60pnVZj...mqYk  form: source_id=1, destination_id=2, amount=5.00
    -> 403 FORBIDDEN
       page: Request unsuccessful | Invalid or missing security token. Reload the page and try again.
[user1] POST /transfer  cookie=s60pnVZj...mqYk  form: source_id=1, destination_id=2, amount=5.00, csrf_token=not-a-to...oken
    -> 403 FORBIDDEN
       page: Request unsuccessful | Invalid or missing security token. Reload the page and try again.
[user1] POST /transfer  cookie=s60pnVZj...mqYk  form: source_id=1, destination_id=2, amount=5.00, csrf_token=NK4bwJa9...2taA
    -> 403 FORBIDDEN
       page: Request unsuccessful | Invalid or missing security token. Reload the page and try again.
[user1] POST /transfer  cookie=s60pnVZj...mqYk  form: source_id=1, destination_id=2, amount=5.00, csrf_token=Qxx1g6Ej...C0XM, csrf_token=Qxx1g6Ej...C0XM
    -> 403 FORBIDDEN
       page: Request unsuccessful | Invalid or missing security token. Reload the page and try again.
[user1] POST /logout  cookie=s60pnVZj...mqYk
    -> 403 FORBIDDEN
       page: Request unsuccessful | Invalid or missing security token. Reload the page and try again.
[user1] GET /dashboard  cookie=s60pnVZj...mqYk
    -> 200 OK
       page: Your accounts
```

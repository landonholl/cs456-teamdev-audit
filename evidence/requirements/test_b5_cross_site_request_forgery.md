# test_b5_cross_site_request_forgery

**Test result:** PASSED (tests assert the secure behaviour; FAILED means the weakness is present)

B5 CSRF from another website. A page on evil.example submits the transfer and admin
forms in a signed-in victim's browser. A real browser would attach the cookie for a
top-level form POST only if SameSite allowed it; we send it anyway (worst case: an old
browser) with an Origin of evil.example and no, or the attacker's own, CSRF token.

```text
[victim (user1)] GET /login  cookie=(no cookie)
    -> 200 OK
       Set-Cookie: __Host-bank_session=Xjl27rYh...cJrs; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Sign in
[victim (user1)] POST /login  cookie=Xjl27rYh...cJrs  form: username=user1, password=**************, csrf_token=nKFXxpa3...50wc
    -> 303 SEE OTHER
       Location: /dashboard
       Set-Cookie: __Host-bank_session=zSUF7SSM...eKcs; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...
[attacker's own session] GET /login  cookie=(no cookie)
    -> 200 OK
       Set-Cookie: __Host-bank_session=uxaL_VbR...OpI4; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Sign in
[attacker's own session] POST /login  cookie=uxaL_VbR...OpI4  form: username=user2, password=**************, csrf_token=wpBeSLoF...z8NU
    -> 303 SEE OTHER
       Location: /dashboard
       Set-Cookie: __Host-bank_session=NfWBSQys...Fy4k; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...
[victim (user1)] POST /transfer  cookie=zSUF7SSM...eKcs  form: source_id=1, destination_id=2, amount=1000.00
    -> 403 FORBIDDEN
       page: Request unsuccessful | Invalid or missing security token. Reload the page and try again.
[victim (user1)] POST /transfer  cookie=zSUF7SSM...eKcs  form: source_id=1, destination_id=2, amount=1000.00, csrf_token=HmqPuIi-...jNTI
    -> 403 FORBIDDEN
       page: Request unsuccessful | Invalid or missing security token. Reload the page and try again.
[victim (user1)] POST /logout  cookie=zSUF7SSM...eKcs
    -> 403 FORBIDDEN
       page: Request unsuccessful | Invalid or missing security token. Reload the page and try again.
```

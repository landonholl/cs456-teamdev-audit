# test_sr3_pre_login_session_rejected_after_login

**Test result:** PASSED (tests assert the secure behaviour; FAILED means the weakness is present)

SR-3: the anonymous (pre-login) session ID stops working once the user signs in.

```text
[victim] GET /login  cookie=(no cookie)
    -> 200 OK
       Set-Cookie: __Host-bank_session=SnZO7CuR...GYQo; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Sign in
[victim] POST /login  cookie=SnZO7CuR...GYQo  form: username=user1, password=**************, csrf_token=bSHbigjX...o5b0
    -> 303 SEE OTHER
       Location: /dashboard
       Set-Cookie: __Host-bank_session=P_7rxDB_...LNTA; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...
[attacker] GET /dashboard  cookie=SnZO7CuR...GYQo
    -> 401 UNAUTHORIZED
       Set-Cookie: __Host-bank_session=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Request unsuccessful | Please sign in to access this page.

> Replayed pre-login cookie on /dashboard -> 401

```

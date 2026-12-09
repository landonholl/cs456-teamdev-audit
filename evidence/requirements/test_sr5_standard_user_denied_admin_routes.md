# test_sr5_standard_user_denied_admin_routes

**Test result:** PASSED (tests assert the secure behaviour; FAILED means the weakness is present)

SR-5: a signed-in standard user gets 403 on every admin route, with a valid CSRF token,
and the admin operation does not happen.

```text
[user1] GET /login  cookie=(no cookie)
    -> 200 OK
       Set-Cookie: __Host-bank_session=JMtnTLpx...DBSI; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Sign in
[user1] POST /login  cookie=JMtnTLpx...DBSI  form: username=user1, password=**************, csrf_token=rAjRX_Nw...Wr30
    -> 303 SEE OTHER
       Location: /dashboard
       Set-Cookie: __Host-bank_session=-yOsHRcb...00UA; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...
[user1] GET /admin  cookie=-yOsHRcb...00UA
    -> 403 FORBIDDEN
       page: Request unsuccessful | You do not have permission to access this page.
[user1] GET /admin/audit  cookie=-yOsHRcb...00UA
    -> 403 FORBIDDEN
       page: Request unsuccessful | You do not have permission to access this page.
[user1] POST /admin/accounts/3/freeze  cookie=-yOsHRcb...00UA  form: action=freeze, csrf_token=9PaQacVo...XNmg
    -> 403 FORBIDDEN
       page: Request unsuccessful | You do not have permission to access this page.
[user1] POST /admin/users/2/status  cookie=-yOsHRcb...00UA  form: action=disable, csrf_token=9PaQacVo...XNmg
    -> 403 FORBIDDEN
       page: Request unsuccessful | You do not have permission to access this page.
[user1] POST /admin/users/2/revoke  cookie=-yOsHRcb...00UA  form: csrf_token=9PaQacVo...XNmg
    -> 403 FORBIDDEN
       page: Request unsuccessful | You do not have permission to access this page.

> After the attempts: account 3 frozen=0, user2 active=1

```

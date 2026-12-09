# test_sr4_protected_routes_require_authentication

**Test result:** PASSED (tests assert the secure behaviour; FAILED means the weakness is present)

SR-4: every protected route returns 401 without a valid authenticated session,
including for an anonymous session and for a made-up session cookie.

```text
[anonymous session] GET /login  cookie=(no cookie)
    -> 200 OK
       Set-Cookie: __Host-bank_session=CKcpcLyu...fCb8; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Sign in
[no cookie] GET /dashboard  cookie=(no cookie)
    -> 401 UNAUTHORIZED
       page: Request unsuccessful | Please sign in to access this page.
[no cookie] GET /accounts/1  cookie=(no cookie)
    -> 401 UNAUTHORIZED
       page: Request unsuccessful | Please sign in to access this page.
[no cookie] GET /transfer  cookie=(no cookie)
    -> 401 UNAUTHORIZED
       page: Request unsuccessful | Please sign in to access this page.
[no cookie] GET /admin  cookie=(no cookie)
    -> 401 UNAUTHORIZED
       page: Request unsuccessful | Please sign in to access this page.
[no cookie] GET /admin/audit  cookie=(no cookie)
    -> 401 UNAUTHORIZED
       page: Request unsuccessful | Please sign in to access this page.
[anonymous session] GET /dashboard  cookie=CKcpcLyu...fCb8
    -> 401 UNAUTHORIZED
       page: Request unsuccessful | Please sign in to access this page.
[anonymous session] GET /accounts/1  cookie=CKcpcLyu...fCb8
    -> 401 UNAUTHORIZED
       page: Request unsuccessful | Please sign in to access this page.
[anonymous session] GET /transfer  cookie=CKcpcLyu...fCb8
    -> 401 UNAUTHORIZED
       page: Request unsuccessful | Please sign in to access this page.
[anonymous session] GET /admin  cookie=CKcpcLyu...fCb8
    -> 401 UNAUTHORIZED
       page: Request unsuccessful | Please sign in to access this page.
[anonymous session] GET /admin/audit  cookie=CKcpcLyu...fCb8
    -> 401 UNAUTHORIZED
       page: Request unsuccessful | Please sign in to access this page.
[forged cookie] GET /dashboard  cookie=AAAAAAAA...AAAA
    -> 401 UNAUTHORIZED
       Set-Cookie: __Host-bank_session=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Request unsuccessful | Please sign in to access this page.
[forged cookie] GET /accounts/1  cookie=(no cookie)
    -> 401 UNAUTHORIZED
       page: Request unsuccessful | Please sign in to access this page.
[forged cookie] GET /transfer  cookie=(no cookie)
    -> 401 UNAUTHORIZED
       page: Request unsuccessful | Please sign in to access this page.
[forged cookie] GET /admin  cookie=(no cookie)
    -> 401 UNAUTHORIZED
       page: Request unsuccessful | Please sign in to access this page.
[forged cookie] GET /admin/audit  cookie=(no cookie)
    -> 401 UNAUTHORIZED
       page: Request unsuccessful | Please sign in to access this page.
```

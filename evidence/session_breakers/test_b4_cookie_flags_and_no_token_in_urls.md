# test_b4_cookie_flags_and_no_token_in_urls

**Test result:** PASSED (tests assert the secure behaviour; FAILED means the weakness is present)

B4 Cookie flags and token exposure. Checks Secure, HttpOnly, SameSite and the __Host-
prefix on every Set-Cookie, and that the session ID never appears in a URL or page.

```text
[user1] GET /login  cookie=(no cookie)
    -> 200 OK
       Set-Cookie: __Host-bank_session=LX4kLPHj...mmXw; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Sign in
[user1] POST /login  cookie=LX4kLPHj...mmXw  form: username=user1, password=**************, csrf_token=BGRiwzdY...6JuY
    -> 303 SEE OTHER
       Location: /dashboard
       Set-Cookie: __Host-bank_session=N1y_f5gB...ZkEw; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...
[user1] GET /dashboard  cookie=N1y_f5gB...ZkEw
    -> 200 OK
       page: Your accounts
[user1] GET /accounts/1  cookie=N1y_f5gB...ZkEw
    -> 200 OK
       page: Checking
[user1] GET /transfer  cookie=N1y_f5gB...ZkEw
    -> 200 OK
       page: Transfer funds

> Set-Cookie flags: Secure; HttpOnly; Path=/; SameSite=Lax


> Set-Cookie flags: Secure; HttpOnly; Path=/; SameSite=Lax


> SameSite is Lax, not Strict; safe here only because every state change is a POST with a CSRF token (see B5).

```

# test_sr2_sixth_attempt_from_same_ip_gets_429

**Test result:** PASSED (tests assert the secure behaviour; FAILED means the weakness is present)

SR-2: after 5 failed attempts from one IP within 300 s, further logins get HTTP 429
before the password is checked (so even the correct password is refused).

```text
[attacker] GET /login  cookie=(no cookie)
    -> 200 OK
       Set-Cookie: __Host-bank_session=AZIFLzwj...qd9M; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Sign in
[attacker] POST /login  cookie=AZIFLzwj...qd9M  form: username=user1, password=wrong-guess-0, csrf_token=JefDXT0M...FxI4
    -> 401 UNAUTHORIZED
       page: Sign in | Invalid username or password.
[attacker] POST /login  cookie=AZIFLzwj...qd9M  form: username=user1, password=wrong-guess-1, csrf_token=JefDXT0M...FxI4
    -> 401 UNAUTHORIZED
       page: Sign in | Invalid username or password.
[attacker] POST /login  cookie=AZIFLzwj...qd9M  form: username=user1, password=wrong-guess-2, csrf_token=JefDXT0M...FxI4
    -> 401 UNAUTHORIZED
       page: Sign in | Invalid username or password.
[attacker] POST /login  cookie=AZIFLzwj...qd9M  form: username=user1, password=wrong-guess-3, csrf_token=JefDXT0M...FxI4
    -> 401 UNAUTHORIZED
       page: Sign in | Invalid username or password.
[attacker] POST /login  cookie=AZIFLzwj...qd9M  form: username=user1, password=wrong-guess-4, csrf_token=JefDXT0M...FxI4
    -> 401 UNAUTHORIZED
       page: Sign in | Invalid username or password.

> Five failures recorded. Sixth attempt uses user1's CORRECT password:

[attacker] POST /login  cookie=AZIFLzwj...qd9M  form: username=user1, password=**************, csrf_token=JefDXT0M...FxI4
    -> 429 TOO MANY REQUESTS
       page: Sign in | Too many failed attempts. Try again later.
[attacker] GET /dashboard  cookie=AZIFLzwj...qd9M
    -> 401 UNAUTHORIZED
       page: Request unsuccessful | Please sign in to access this page.
```

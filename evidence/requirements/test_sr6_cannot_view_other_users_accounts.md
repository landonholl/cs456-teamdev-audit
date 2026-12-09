# test_sr6_cannot_view_other_users_accounts

**Test result:** PASSED (tests assert the secure behaviour; FAILED means the weakness is present)

SR-6: user1 gets 404 for user2's accounts, identical to a non-existent account.

```text
[user1] GET /login  cookie=(no cookie)
    -> 200 OK
       Set-Cookie: __Host-bank_session=osNlirt1..._voY; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Sign in
[user1] POST /login  cookie=osNlirt1..._voY  form: username=user1, password=**************, csrf_token=RySXugAM...cpzU
    -> 303 SEE OTHER
       Location: /dashboard
       Set-Cookie: __Host-bank_session=qDq6s6hl...x374; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...
[user1] GET /accounts/1  cookie=qDq6s6hl...x374
    -> 200 OK
       page: Checking
[user1] GET /accounts/2  cookie=qDq6s6hl...x374
    -> 200 OK
       page: Savings
[user1] GET /accounts/3  cookie=qDq6s6hl...x374
    -> 404 NOT FOUND
       page: Request unsuccessful | Account not found.
[user1] GET /accounts/4  cookie=qDq6s6hl...x374
    -> 404 NOT FOUND
       page: Request unsuccessful | Account not found.
[user1] GET /accounts/999  cookie=qDq6s6hl...x374
    -> 404 NOT FOUND
       page: Request unsuccessful | Account not found.
```

# test_b3_logout_leaves_other_sessions_alive

**Test result:** FAILED (tests assert the secure behaviour; FAILED means the weakness is present)

B3 Other sessions survive sign-out. Someone who signed in as the victim from another
device (phished password) keeps full access after the victim signs out, and the victim
has no way to end it: there is no "sign out everywhere" or password change for users,
only the admin can revoke.

```text
[intruder device] GET /login  cookie=(no cookie)
    -> 200 OK
       Set-Cookie: __Host-bank_session=Z6QKs5Jv...E9hw; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Sign in
[intruder device] POST /login  cookie=Z6QKs5Jv...E9hw  form: username=user1, password=**************, csrf_token=c6wb5OY4...rc_4
    -> 303 SEE OTHER
       Location: /dashboard
       Set-Cookie: __Host-bank_session=IRQXo6tM...3TQg; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...
[victim laptop] GET /login  cookie=(no cookie)
    -> 200 OK
       Set-Cookie: __Host-bank_session=4_qu_oMY...EEJ8; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Sign in
[victim laptop] POST /login  cookie=4_qu_oMY...EEJ8  form: username=user1, password=**************, csrf_token=4m8i9e4Z...5voc
    -> 303 SEE OTHER
       Location: /dashboard
       Set-Cookie: __Host-bank_session=Czbescf-...wTQ8; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...
[victim laptop] POST /logout  cookie=Czbescf-...wTQ8  form: csrf_token=NijEpdrl...A-0M
    -> 303 SEE OTHER
       Location: /
       Set-Cookie: __Host-bank_session=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...

> Victim signed out on their laptop. Intruder's session:

[intruder device] GET /dashboard  cookie=IRQXo6tM...3TQg
    -> 200 OK
       page: Your accounts

> Sessions still active for user1 after the victim signed out: 1

```

**Assertion:** `AssertionError: another session for the same account survived sign-out assert 200 == 401  +  where 200 = <Response [200]>.status_code`

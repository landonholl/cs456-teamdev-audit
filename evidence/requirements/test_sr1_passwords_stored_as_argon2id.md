# test_sr1_passwords_stored_as_argon2id

**Test result:** PASSED (tests assert the secure behaviour; FAILED means the weakness is present)

SR-1: every stored password is an Argon2id hash and no plaintext password is stored.
Method: white-box read of the users table inside the running container.

```text

> user1: $argon2id$v=19$m=65536,t=3,p=2... (97 chars)


> user2: $argon2id$v=19$m=65536,t=3,p=2... (97 chars)


> admin: $argon2id$v=19$m=65536,t=3,p=2... (97 chars)

[user1] GET /login  cookie=(no cookie)
    -> 200 OK
       Set-Cookie: __Host-bank_session=YWJ7Ao-Y...XV_U; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Sign in
[user1] POST /login  cookie=YWJ7Ao-Y...XV_U  form: username=user1, password=**************, csrf_token=AYMro6tc...B92g
    -> 303 SEE OTHER
       Location: /dashboard
       Set-Cookie: __Host-bank_session=PNdon9IY...5aPI; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...
```

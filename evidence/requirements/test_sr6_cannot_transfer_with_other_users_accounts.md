# test_sr6_cannot_transfer_with_other_users_accounts

**Test result:** PASSED (tests assert the secure behaviour; FAILED means the weakness is present)

SR-6: transfers that use another user's account as source or destination get 404 and
move no money.

```text
[user1] GET /login  cookie=(no cookie)
    -> 200 OK
       Set-Cookie: __Host-bank_session=so5HqoNK...zWv8; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Sign in
[user1] POST /login  cookie=so5HqoNK...zWv8  form: username=user1, password=**************, csrf_token=n32gaAmI...K-A8
    -> 303 SEE OTHER
       Location: /dashboard
       Set-Cookie: __Host-bank_session=-36r5ir2...Lyo0; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...
[user1] POST /transfer  cookie=-36r5ir2...Lyo0  form: source_id=3, destination_id=1, amount=100.00, csrf_token=4KVZh_hL...ChoI
    -> 404 NOT FOUND
       page: Request unsuccessful | Account not found.
[user1] POST /transfer  cookie=-36r5ir2...Lyo0  form: source_id=1, destination_id=3, amount=100.00, csrf_token=4KVZh_hL...ChoI
    -> 404 NOT FOUND
       page: Request unsuccessful | Account not found.
[user1] POST /transfer  cookie=-36r5ir2...Lyo0  form: source_id=3, destination_id=4, amount=100.00, csrf_token=4KVZh_hL...ChoI
    -> 404 NOT FOUND
       page: Request unsuccessful | Account not found.
[user1] POST /transfer  cookie=-36r5ir2...Lyo0  form: source_id=1, destination_id=2, amount=1.00, csrf_token=4KVZh_hL...ChoI
    -> 303 SEE OTHER
       Location: /accounts/1
       page: Redirecting...
```

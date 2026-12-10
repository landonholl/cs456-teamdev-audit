# test_b1_session_fixation_planted_cookie

**Test result:** PASSED (tests assert the secure behaviour; FAILED means the weakness is present)

B1 Session fixation. The attacker gets a real anonymous session from the server, plants
that cookie in the victim's browser, waits for the victim to sign in, then reuses it.
Also tries planting a made-up (well-formed) ID the server never issued.

```text
[attacker] GET /login  cookie=(no cookie)
    -> 200 OK
       Set-Cookie: __Host-bank_session=mz8kRds-...5UaU; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Sign in

> Attacker plants their own anonymous session ID in the victim's browser.

[victim] POST /login  cookie=mz8kRds-...5UaU  form: username=user1, password=**************, csrf_token=ePVVrYmn...ccns
    -> 303 SEE OTHER
       Location: /dashboard
       Set-Cookie: __Host-bank_session=M7aylCFw...ixDI; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...

> Victim signed in. Attacker now replays the planted ID:

[attacker] GET /dashboard  cookie=mz8kRds-...5UaU
    -> 401 UNAUTHORIZED
       Set-Cookie: __Host-bank_session=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Request unsuccessful | Please sign in to access this page.

> Variant: plant an ID the server never issued.

[victim 2] POST /login  cookie=O-RDT8_R...I-X8  form: username=user2, password=**************, csrf_token=CcN1CsxK...lIuo
    -> 303 SEE OTHER
       Location: /dashboard
       Set-Cookie: __Host-bank_session=Wz_3SKEt...A5w0; Secure; HttpOnly; Path=/; SameSite=Lax
       page: Redirecting...
```

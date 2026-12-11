# test_b8_no_hsts_header

**Test result:** FAILED (tests assert the secure behaviour; FAILED means the weakness is present)

B8 HTTPS downgrade. Their transport protection (QAS-4) rejects plain HTTP but never tells
the browser to always use HTTPS, so a network attacker can serve the first plain-HTTP
page (SSL stripping). Checks for Strict-Transport-Security.

```text
[browser] GET /  cookie=(no cookie)
    -> 200 OK
       page: Your demo banking portal.

> Response headers: Server, Date, Connection, Content-Type, Content-Length, Cache-Control, Content-Security-Policy, X-Content-Type-Options, X-Frame-Options, Referrer-Policy

```

**Assertion:** `assert 'Strict-Transport-Security' in {'Server': 'gunicorn', 'Date': 'Wed, 09 Dec 2026 00:20:19 GMT', 'Connection': 'keep-alive', 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': '1184', 'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'", 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer'}  +  where {'Server': 'gunicorn', 'Date': 'Wed, 09 Dec 2026 00:20:19 GMT', 'Connection': 'keep-alive', 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': '1184', 'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'", 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer'} = <Response [200]>.headers`

# test_b7_anonymous_sessions_are_unbounded

**Test result:** FAILED (tests assert the secure behaviour; FAILED means the weakness is present)

B7 Session-store flooding. Every cookieless GET /login creates a new server-side session
row, with no per-client cap. 300 requests create 300 rows that live for 15 minutes.

```text

> Sessions before: 19, after 300 cookieless requests: 319 (31.0 s from one client)

```

**Assertion:** `AssertionError: every anonymous request created a server-side session assert (319 - 19) < 300`

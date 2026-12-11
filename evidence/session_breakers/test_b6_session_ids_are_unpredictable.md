# test_b6_session_ids_are_unpredictable

**Test result:** PASSED (tests assert the secure behaviour; FAILED means the weakness is present)

B6 Session ID guessing. Collects 200 fresh session IDs and checks length, alphabet,
uniqueness and that no two share a long prefix (no counter or timestamp in the ID).

```text

> Collected 200 IDs, e.g. 45bVMbI4UDDlteIhIMNSzYY7xpR_kZnNFgu9WAlkqww, Jm2gc14Db_8pnEHlhLVG9uSC9SJEcz0M-FfjPKkQQII


> Distinct 6-character prefixes: 200 of 200

```

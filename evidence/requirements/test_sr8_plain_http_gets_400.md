# test_sr8_plain_http_gets_400

**Test result:** FAILED (tests assert the secure behaviour; FAILED means the weakness is present)

SR-8: a request sent over plain HTTP is rejected with HTTP 400.
Sent as raw bytes to the HTTPS port, the way a browser would for http://localhost:8443.

```text

> Raw plaintext request to 127.0.0.1:8443; server replied with 0 bytes: (empty, connection closed)

```

**Assertion:** `AssertionError: plaintext was dropped without an HTTP 400 response assert False  +  where False = <built-in method startswith of str object at 0x00007FFD4346C790>('HTTP/1.1 400')  +    where <built-in method startswith of str object at 0x00007FFD4346C790> = ''.startswith`

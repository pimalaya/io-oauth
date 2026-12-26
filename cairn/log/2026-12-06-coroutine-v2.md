---
cairn: log
change: coroutine-v2
landed: 2026-12-06
---

# The std client's read deadline bounds the connect, the handshake and writes

A follow-up of coroutine-v2, landed after its 2026-12-05 entry: that entry recorded the read deadline as bounding the reads only, the TCP connect and the TLS handshake waiting for ever, a gap left to the owner. pimalaya-stream's `NetHost` took connect and write timeouts the next day (its change connect-and-write-deadlines), and `Oauth20ClientStd` now sets `read_timeout` as both on each exchange: the deadline bounds the connect too, through a proxy or not, the TLS handshake and each write to a server that stops reading, only the name resolution waiting for ever. A timeout before any byte of the request fails with `HttpSendError::Connect`, after with `HttpSendError::Net`.

Capabilities moved: client, "The std client has a read deadline" widened to the connect, the handshake and writes, with the scenario "A token endpoint that never answers the ClientHello".

Verified by `client::tests::a_silent_tls_endpoint_fails_after_the_read_timeout` (the fresh review's proof, ported), failing on the code before: still blocked 2 s past a 100 ms read timeout, checked on 2026-12-06. The CHANGELOG entry of `read_timeout` names the connect, the handshake and writes.

These facts were first written into the 2026-12-05 entry; they moved here on 2026-12-06, a log entry being immutable, and that entry was restored to what landed on 2026-12-05.

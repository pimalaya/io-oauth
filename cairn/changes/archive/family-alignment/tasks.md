---
cairn: tasks
change: family-alignment
---

# Tasks

- [x] Re-lock io-http on its pushed `coroutine-v2` head (910c308)
- [x] Ruling 10: `client` module gated on `client`, std items gated on `std`; `std` enables `io-http/std`; `--no-default-features --features client` builds without pimalaya-stream (`cargo tree`)
- [x] Ruling 9: `Oauth20ClientStd` wraps `HttpClientStd` (`http()` in place of `layer()` and the `read_timeout` field, `OAUTH20_READ_TIMEOUT` gone), device polling through `close_connections`, redacting `Debug`
- [x] Ruling 6: `Oauth20ClientError::http_send_error`, test `http_send_error_tells_the_network_from_a_refusal` (a refused connection through the std client, a lost exchange, a refused scheme, a `Transport`)
- [x] Ruling 11: renames in the trait pair, the std client, the listener, the examples and the tests
- [x] Rulings 3, 3a and 7: trait docs; spec requirement on redirects
- [x] Ruling 13: src/script.rs in the shared shape, every coroutine test moved to it, assertions unchanged
- [x] Test `std_client_offers_http11_and_debug_hides_its_secrets`
- [x] CHANGELOG, README, lib.rs docs
- [x] Checks: fmt, test, clippy (all features, `--no-default-features`, `client`, `client,jwt-bearer`, `std`), doc
- [x] Spec folded, log written, change archived

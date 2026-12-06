---
cairn: log
change: family-alignment
landed: 2026-12-06
---

# The family's API shape

io-oauth applied the owner's rulings of 2026-12-06 on the family's API shape (io-free cairn/changes/family-alignment), on io-http's `coroutine-v2` head 910c308.

- The `client` module (the `Oauth20Client` and `Oauth20ClientAsync` pair, `Oauth20ClientError` but its `Io` variant, `IO`, `oauth20_post`) builds under `client` with no std and no pimalaya-stream; `Oauth20ClientStd` and the redirect listener stay under `std`, which now enables `io-http/std`.
- The trait methods are Target_Verb after their coroutines (`access_token_request`, `access_token_refresh`, `client_credentials_request`, `jwt_bearer_grant_request`, `jwt_bearer_client_credentials_request`, `device_auth_request`, `device_access_token_request`, `client_register`, `token_revoke`), and so are the std client's (`device_access_token_await`, `jwt_bearer_assertion_sign`); the listener carries the prefix (`oauth20_redirect_await`, `oauth20_redirect_await_on`).
- `Oauth20ClientStd` wraps io-http's `HttpClientStd` (reached through `http()`, which replaces `layer()` and the `read_timeout` field; `OAUTH20_READ_TIMEOUT` is gone for io-http's equal `HTTP_READ_TIMEOUT`), closes its connections with `close_connections` before each device poll, offers `http/1.1` and has a `Debug` hiding its secrets.
- `Oauth20ClientError::http_send_error` tells a network failure from a refusal over io-http's walk, handing it the send variant of each exchange error, which `#[error(transparent)]` hides from the source chain.
- The trait docs say the host stamps the profile, that the coroutines read with no deadline of their own, and that a host never follows a redirect, answering `HttpRedirectDecide` to decide one.
- The scripted host of the tests takes the family's shape (`script` returning a `Run`, `HttpOutput` replies of every kind).

No discovery lives here (RFC 8414 is io-pim-discovery's), so no coroutine moved onto `http_redirect_follow`; URLs were already printed through `HttpUrlLog` (change redirect-url-redaction).

Capabilities moved: client (stream ownership, fresh connection per poll, client authentication, the trait pair, the read deadline; added: a host never follows a redirect, a network failure is told from a refusal, the std client's Debug hides its secrets), packaging (feature layering).

Verified by `client::tests::http_send_error_tells_the_network_from_a_refusal` and `client::tests::std_client_offers_http11_and_debug_hides_its_secrets`, beside every earlier test, kept under its name.

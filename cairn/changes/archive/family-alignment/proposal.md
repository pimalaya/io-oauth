---
cairn: change
id: family-alignment
status: landed
created: 2026-12-06
---

# One API shape across the io-free family

## Why

The cross-crate review of 2026-12-06 found the io-free ports drifting in shape, each drift costing an application host that implements several trait pairs one more rule to learn. The owner ruled on every item the same day: io-free's change family-alignment (~/code/pimalaya/io-free/cairn/changes/family-alignment/proposal.md, section "Owner rulings, 2026-12-06") holds the items and the rulings. io-http landed its part first (its change family-alignment, `coroutine-v2` head 910c308); io-oauth builds on it.

## What

The rulings applied here, by number:

- 3: the trait docs say the host stamps the network profile (`HttpYield::set_profile`); the exchanges keep asking the default one.
- 3a: the trait docs say the coroutines read with no deadline of their own; the std client relies on `HttpClientStd`'s deadlines, `OAUTH20_READ_TIMEOUT` going (io-http's `HTTP_READ_TIMEOUT` is the same 60 s).
- 6: `Oauth20ClientError::http_send_error`, over io-http's `http_send_error`.
- 7: the redirect paragraph of the trait docs names `HttpRedirectDecide`, and the client spec gains the requirement that a host hands a 3xx back unchanged and never follows it.
- 7b: nothing to move. io-oauth has no discovery (RFC 8414 metadata lives in io-pim-discovery) and no coroutine following a redirect: every exchange reads a 3xx as its `Redirect` error.
- 8: already done by the change redirect-url-redaction (2026-12-06): every URL io-oauth prints goes through io-http's `HttpUrlLog`.
- 9: `Oauth20ClientStd` wraps `HttpClientStd` (dropping its copied buffer constants, pump and `net`), polls the device endpoint after `close_connections`, offers `http/1.1` through ALPN as io-http's default layer does, and gets a redacting `Debug`.
- 10: the trait pair, `Oauth20ClientError` (its `Io` variant apart), `IO` and `oauth20_post` move under `client`, building with no std and no pimalaya-stream; `Oauth20ClientStd` and the redirect listener stay under `std`, which now enables `io-http/std`.
- 11: trait methods Target_Verb after their coroutines (`access_token_request`, `access_token_refresh`, `client_credentials_request`, `jwt_bearer_grant_request`, `jwt_bearer_client_credentials_request`, `device_auth_request`, `device_access_token_request`, `client_register`, `token_revoke`), the std client's own methods likewise (`device_access_token_await`, `jwt_bearer_assertion_sign`), and the listener carrying the crate prefix (`oauth20_redirect_await`, `oauth20_redirect_await_on`).
- 13: the scripted host (src/script.rs) takes the family's shape: `script(coroutine, replies)` over `HttpOutput` replies of any kind, the `RedirectDecide` arm included, returning a `Run` with `output`, `asked` and `requests()`, and the reply helpers `send` and `send_with`.

Rulings 4, 5 and 12 do not concern io-oauth.

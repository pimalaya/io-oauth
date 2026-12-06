---
cairn: log
change: coroutine-v2
landed: 2026-12-05
---

# io-oauth on io-free, through io-http's exchange request

Every exchange left its `new` and `resume(Option<&[u8]>)` state machine over io-http 0.9's `Http11Send` for a function taking the vocabulary token (`Io<V>`, `V: Yields<HttpSend>`), the `HttpSendParams` it posts and its OAuth params, and asking one `HttpSend`: `oauth20_access_token_request`, `oauth20_access_token_refresh`, `oauth20_client_credentials_request`, `oauth20_jwt_bearer_grant_request`, `oauth20_jwt_bearer_client_credentials_request`, `oauth20_device_auth_request`, `oauth20_device_access_token_request`, `oauth20_client_register`, `oauth20_token_revoke`. The future completes with the response or an `Error`-suffixed enum whose send variant wraps `HttpSendError`. The sorting of a response (success, OAuth error body, bare status, redirect) is written once, in src/send.rs, instead of nine times. Only a 301, 302, 303, 307 or 308 whose `Location` resolves against the request is a redirect error now, following io-http's `HttpRedirect::from_response`; another 3xx is an error status. A request head the host cannot serialise is refused by the host (io-http's layer, before any connection), no longer by the coroutine.

The `Oauth20Client` and `Oauth20ClientAsync` trait pair (owner ruling P5) requires `run` over io-http's `Http` vocabulary and `token_endpoint`, `post` giving the request an exchange posts, and gives every exchange as a default method under the std client's names. `Oauth20ClientStd::new(host, token_endpoint, client_id)` answers through io-http's `HttpLayer` over pimalaya-stream's `NetHost`, one connection per origin, with a read deadline (`OAUTH20_READ_TIMEOUT`, 60 s); it closes its connections before each device poll, since the layer would otherwise reuse a connection a server may close as the POST arrives. `Oauth20AccessTokenErrorParams::device_poll_interval` tells a caller polling by itself when to poll next. The registration request carries no client authentication any more (RFC 7591 section 3): the std client now reaches each endpoint's own origin, where master's single stream kept every request on the token endpoint's origin, so Basic credentials would have reached a registration host elsewhere. The TLS features, `vendored`, anyhow, `Oauth20ClientStd::connect`, `Oauth20ClientStdError::Tls` and `UrlUnsupportedScheme` went: the application picks a TLS provider on pimalaya-stream; `Oauth20ClientStdError` is renamed `Oauth20ClientError`.

Capabilities moved:

- coroutines: "Coroutine shape", "Per-coroutine result enum", "Redirects are errors" and "Invalid request head" modified; the intro rewritten for io-free.
- client: "The trait pair runs the exchanges" and "The std client has a read deadline" added; "Stream ownership", "Fresh connection per poll" and "Client authentication" modified; the intro rewritten. The removed "TLS-gated connection" had no block of its own: its content lived in the old "Stream ownership", gone with it.
- device-grant: "When to poll next" added.
- packaging: "Feature layering" and "Source layout" modified.
- token-lifecycle: "Secret handling" modified.

Verified by the change's tasks: master's 73 unit and 10 doc tests kept under their names, the coroutine ones on a scripted host answering `HttpSend` (src/script.rs), `a_header_value_holding_a_line_break_fails_before_any_write` now run through io-http's layer and `debug_hides_the_request_body` checking the yielded `HttpSendParams`; new tests for the issuance instant and redirects through the shared exchange, posted bodies, device poll intervals, a fresh connection per device poll (failing without the close), reuse per origin with Basic credentials, and the trait pair (blocking, async `Send`, a bare `http_send`). The fresh review's fixes each started from a test failing on the code before: `a_registration_carries_no_client_credentials` and `a_registration_posts_none_of_the_credentials_post_adds` (Authorization header present).

Left open, outside this change: the live-provider-tests change's command lines (`--features rustls-ring,jwt-bearer` becomes `--features jwt-bearer`, its clients built with `Oauth20ClientStd::new`), ortie and Himalaya following, and the review findings for the owner listed in the archived tasks.md (registration initial access token, the trait pair gated on `std`, GitHub-style endpoints), and the std client's read deadline, which bounds the reads only: the TCP connect and the TLS handshake wait for ever.

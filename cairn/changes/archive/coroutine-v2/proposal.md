---
cairn: change
id: coroutine-v2
status: landed
created: 2026-12-05
---

# io-oauth on io-free, through io-http's exchange request

## Why

The family moves every io-* crate onto io-free (io-free cairn/changes/family-migration, owner rulings of 2026-12-05). io-oauth has its own coroutine model: each exchange is a struct with `new` and `resume(Option<&[u8]>)`, wrapping io-http 0.9's `Http11Send` and yielding `WantsRead` and `WantsWrite`. io-http now defines one exchange request, `HttpSend` (the request, its `NetProfile` and the body bound going up, an owned response coming back), and a layer answering it over io-free's network requests, one connection per origin. An API crate binds `Yields<HttpSend>` alone, so a host answers HTTP once for every crate it runs.

## What

1. Every coroutine becomes a function taking the vocabulary token (`Io<V>`, `V: Yields<HttpSend>`), the `HttpSendParams` of the request it posts and its OAuth params, returning a future that asks one `HttpSend` and completes with the response or its own error. The names follow the coroutines they replace: `oauth20_access_token_request`, `oauth20_access_token_refresh`, `oauth20_client_credentials_request`, `oauth20_jwt_bearer_grant_request`, `oauth20_jwt_bearer_client_credentials_request`, `oauth20_device_auth_request`, `oauth20_device_access_token_request`, `oauth20_client_register`, `oauth20_token_revoke`. The structs and their `Result`-suffixed enums go; the error enums stay, their send variant wrapping `HttpSendError`.
2. The sorting of a response (success, OAuth error body, bare status, redirect) is written once, in a private crate-root module (src/send.rs), instead of nine times.
3. The clock, randomness and identity stay parameters (owner ruling P3): the PKCE verifier, the state and the JWT claims are drawn by the caller before the call. The std client draws no state and no verifier: the caller-side constructors do (`Oauth20State::new` or `default`, `Oauth20PkceCodeVerifier::new` or `default`, or their `from_entropy` with entropy of the caller's own); it only reads the clock for the claims `sign_jwt_bearer_assertion` leaves unset. The device flow keeps one poll per coroutine; what master's std client decided between polls becomes `Oauth20AccessTokenErrorParams::device_poll_interval`, telling a caller when to poll next, the waiting being the caller's or the std client's.
4. The trait pair `Oauth20Client` and `Oauth20ClientAsync` (owner ruling P5): `run`, `token_endpoint`, and `post` (the request an exchange posts, unauthenticated by default), every exchange a default method under master's std client names, so an application runs the flows on its own host.
5. `Oauth20ClientStd` runs on pimalaya-stream's `NetHost` through io-http's `HttpLayer`, with a read deadline (60 s). It keeps the clock (`sign_jwt_bearer_assertion`), the sleep between device polls (`await_device_access_token`, closing its connections before each poll) and the local redirect listener (`await_redirect`, `await_redirect_on`, unchanged).
6. Features follow io-http and io-imap: the TLS features, `vendored` and anyhow go, the application picking its TLS provider on pimalaya-stream; `std` joins the defaults.

## Out of scope

- The vocabulary modules (authorization request and response, issued token, state, PKCE, registration source, assertion) are untouched, their `//` comments included.
- The live provider suites (active change live-provider-tests) are not written here. Their recorded plan stands; only its command lines name a feature that no longer exists (`rustls-ring`, see tasks.md).

## Consumers

- ortie: `Oauth20ClientStd::connect(url, &tls, id)?` becomes `Oauth20ClientStd::new(NetHost::new(tls, proxy), url, id)` with `Oauth20Client` in scope; `await_device_access_token` loses its `&Tls`; `Oauth20ClientStdError` is `Oauth20ClientError`, without `Tls`, `UrlUnsupportedScheme` and `SerializeClientRegisterParams`; its connectivity probe (src/account/check.rs) runs io-http's `http_send` through `Oauth20Client::run` instead of writing on the client's stream; its TLS features stop forwarding to io-oauth.
- Himalaya: only its live tests (tests/google.rs, tests/microsoft.rs) build `Oauth20ClientStd::connect`; its dependency drops the `rustls-ring` feature of io-oauth and takes io-oauth and io-http by git pins on `coroutine-v2`.

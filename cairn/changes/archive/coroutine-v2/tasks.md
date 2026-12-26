---
cairn: tasks
change: coroutine-v2
---

## A. Read and snapshot

- [x] Read io-oauth cairn/ (spec, active change live-provider-tests), the whole src/, io-free's spec, io-http's spec (exchange, layer, std-client) and its change coroutine-v2, io-imap's client template
- [x] Snapshot master: 73 unit tests and 10 doc tests (`cargo test --all-features -- --list`), clippy clean, `--no-default-features` build

## B. Coroutines

- [x] src/send.rs: the shared exchange (`oauth20_send`, `oauth20_token_send`, `Oauth20SendError`)
- [x] rfc6749: access token request, refresh, client credentials
- [x] rfc7009 revoke, rfc7523 auth grant and client auth, rfc7591 register (serialization error moved into `Oauth20ClientRegisterError::SerializeParams`)
- [x] rfc8628: device authorization, device token poll, `Oauth20AccessTokenErrorParams::device_poll_interval`

## C. Clients

- [x] `Oauth20Client` and `Oauth20ClientAsync` written by one macro, `run`, `token_endpoint`, `post`
- [x] `Oauth20ClientStd` on `NetHost` through `HttpLayer`, read deadline, connections closed before each device poll
- [x] `Oauth20ClientError` (renamed), `HttpSend` and `Transport` variants
- [x] Examples on the std client

## D. Tests

- [x] Every master test kept under its name, the coroutine ones on a scripted host answering `HttpSend` (src/script.rs)
- [x] `a_header_value_holding_a_line_break_fails_before_any_write` runs through io-http's layer: the layer, not the coroutine, refuses the head now, before any network request
- [x] `debug_hides_the_request_body` checks the `HttpSendParams` the coroutine yields: a coroutine future has no `Debug`
- [x] New risks: issuance instant and redirect through the shared exchange, form and JSON bodies as posted, device poll intervals, a fresh connection per device poll (fails without the close), connection reuse per origin with Basic credentials, the trait pair on a client of its own (blocking, async `Send`, a bare `http_send`)

## E. Docs and land

- [x] lib.rs header, module examples, README, CHANGELOG
- [ ] live-provider-tests: its CI commands name `--features rustls-ring,jwt-bearer`; with this change they become `--features jwt-bearer` (the dev-dependency on pimalaya-stream enables `rustls-ring`), and its clients are built with `Oauth20ClientStd::new(NetHost, ..)`
- [x] Controller: review, fold the delta into spec/ (coroutines, client, device-grant, packaging, token-lifecycle), log, archive
- [ ] ortie and Himalaya follow (proposal, Consumers)

## F. Fresh review fixes

- [x] The default `register_client` of the trait pair posts `oauth20_post`, never what `post` gives (RFC 7591 section 3), so neither `Oauth20ClientStd` (whose `post` adds HTTP Basic credentials) nor an implementor authenticating in `post` sends its secret to the registration endpoint, which the port now reaches on its own origin; token, revocation and device authorization requests keep their credentials. The macro marks each exchange `post` or `bare` (`oauth20_client_send!`). Tests `a_registration_carries_no_client_credentials` (std client over TCP) and `a_registration_posts_none_of_the_credentials_post_adds` (an implementor, blocking and async), each failing on the code before its fix (Authorization header present)
- [x] Trait pair docs: a host answering `HttpSend` returns a 3xx as it came, never follows it; delta "Redirects are errors" says so
- [x] src/lib.rs: coroutines complete with an `Error`-suffixed enum; only a 301, 302, 303, 307 or 308 whose `Location` resolves is a `Redirect` error, another 3xx an error status. proposal.md: the std client draws no state and no verifier, the caller-side constructors do
- [x] delta "The std client has a read deadline": the scenario narrowed to a server silent once connected, the connect and handshake gap recorded
- [x] The read deadline bounds the connect, the TLS handshake and writes (pimalaya-stream connect-and-write-deadlines): `net` sets `read_timeout` as the `NetHost` connect and write timeouts on each exchange; test `a_silent_tls_endpoint_fails_after_the_read_timeout` (the review's proof, ported, failing on the code before); docs, CHANGELOG and the delta requirement widened

## Review findings left for the owner

- Initial access token for registration (RFC 7591 section 3, `Authorization: Bearer`): the trait can only add it by overriding `register_client`, or by adding it while answering `HttpSend` in `run`. Trigger: a consumer registering against a server that requires one.
- The trait pair is gated on `std`, so an application answering `HttpSend` itself still pulls pimalaya-stream. Trigger: an application host (Android, a wasm or async consumer) that wants the trait pair without the std client.
- GitHub-style endpoints stay unsupported, as on master: no `Accept: application/json` on token requests (GitHub answers form-encoded otherwise), a device poll answered 200 with an error body read as a parse failure, and a transient poll failure ending the device flow instead of backing off (RFC 8628 section 3.5). Trigger: a consumer adding a GitHub account or any provider shaped like it.
- Closed 2026-12-06: the std client's read deadline did not cover the TCP connect and the TLS handshake. pimalaya-stream's `NetHost` now takes connect and write timeouts (its change connect-and-write-deadlines), `Oauth20ClientStd` sets `read_timeout` as both on each exchange, and the delta requirement is widened; `client::tests::a_silent_tls_endpoint_fails_after_the_read_timeout` (the review's `review_a_silent_tls_endpoint_fails_after_the_read_timeout`, ported) fails on the code before (still blocked 2 s past a 100 ms read timeout, checked on 2026-12-06).

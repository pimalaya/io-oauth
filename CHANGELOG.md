# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Added `client::Oauth20Run` and `client::Oauth20RunAsync`, io-free's runners extended with the OAuth exchanges by `run_traits!`, for any catalogue answering the network and time requests (`client::Oauth20Io`): an application declares its catalogue with `app!` (its net and time modules from io-net-std and io-time-std, say) and calls `oauth20_access_token_request`, `oauth20_access_token_refresh`, `oauth20_client_credentials_request`, `oauth20_jwt_bearer_grant_request`, `oauth20_jwt_bearer_client_credentials_request`, `oauth20_device_auth_request`, `oauth20_device_access_token_request`, `oauth20_device_access_token_await`, `oauth20_client_register` and `oauth20_token_revoke` on it. Each runs its coroutine inside io-http's layer and returns `Oauth20ClientError`; the async twin returns `Send` futures.
- Added `client::Oauth20Session`, the no_std value lent to each command: the token endpoint, the client id, the client secret (sent as form-urlencoded HTTP Basic credentials by `Oauth20Session::post`), the network profile of every exchange and io-http's `HttpLayer` keeping the connections from command to command. `jwt_bearer_assertion_sign` moved onto it (`std` and `jwt-bearer` features).

  ```rust
  // before
  let mut client = Oauth20ClientStd::new(NetHost::default(), token_endpoint, client_id);
  let token = client.access_token_refresh(params)?;
  // after
  use io_free::app;

  app! {
      net: io_net_std;
      env: io_env_std;
      time: io_time_std;
  }
  let mut app = App::new(&config);
  let mut session = Oauth20Session::new(token_endpoint, client_id);
  let token = app.oauth20_access_token_refresh(&mut session, params)?;
  ```
- **BREAKING**: Added `rfc7009::revoke::Oauth20TokenRevokeErrorCode::InvalidToken`, read as `Unknown` before.

  Some servers refuse a token already expired or revoked, where [RFC 7009](https://datatracker.ietf.org/doc/html/rfc7009#section-2.2) asks for a success: a caller can now take it as done.

### Removed

- **BREAKING**: Removed the std client and the client traits, superseding the entries on them below: `client::std::Oauth20ClientStd`, `client::Oauth20Client`, `client::Oauth20ClientAsync`, the public `client::IO` and `Oauth20ClientError::Transport`. The library builds no host: the sockets, TLS, proxy, deadlines and clock belong to the application's catalogue. The redirect listener stays under `client::redirect` (`std` feature), and `client::oauth20_post` stays.
- **BREAKING**: Removed the pimalaya-stream dependency: `std` now gates only the OS random source (getrandom) and the redirect listener, and no longer implies `client` nor pulls io-http's `std`, which is gone.
- **BREAKING**: Removed `rfc6749::issue_access_token::parse_http_date` from the public API, and the `From` implementations of `Oauth20JwtBearerKeyError` and `Oauth20JwtBearerSignError` for the errors of the RSA crates.

### Changed

- **BREAKING**: Changed the `resource` of `Oauth20AuthRequestParams` and `Oauth20AccessTokenRequestParams` from `Vec<Url>` to `Vec<Cow<str>>`, sent as written.

  An IMAP or SMTP server is asked for by its bare hostname, which is no URL ([draft-ietf-mailmaint-oauth-public](https://datatracker.ietf.org/doc/html/draft-ietf-mailmaint-oauth-public#section-5.2)), and a parsed URL went out with a trailing slash the server had not written.
- **BREAKING**: Ported the coroutines onto [io-free](https://github.com/io-free/io-free) and io-http's exchange request. Every coroutine is now a function taking the vocabulary token (`Io<V>`, `V: Yields<HttpSend>`), the `HttpSendParams` of the request it posts and its params, returning a future that asks one `HttpSend` and completes with the response or its error, in place of a struct with `new` and `resume(Option<&[u8]>)` yielding `WantsRead` and `WantsWrite`: `Oauth20AccessTokenRequest::new(request, params)` is now `oauth20_access_token_request(io, HttpSendParams::new(request), params)`, and likewise `oauth20_access_token_refresh`, `oauth20_client_credentials_request`, `oauth20_jwt_bearer_grant_request`, `oauth20_jwt_bearer_client_credentials_request`, `oauth20_device_auth_request`, `oauth20_device_access_token_request`, `oauth20_client_register` and `oauth20_token_revoke`. The `Result`-suffixed enums are gone.
- **BREAKING**: Changed the send variant of every coroutine error (`SendHttpRequest`, `SendHttpRefresh`, `SendHttpRevoke`, `SendHttpRegister`) to wrap io-http's `HttpSendError` instead of `Http11SendError`: a connection that could not open is `HttpSendError::Connect`, a failure once the exchange started `Net`, an invalid request head `Send(Http11SendError::InvalidRequest)`, refused by the host (io-http's layer) before any connection.
- **BREAKING**: Narrowed the redirect error to a 301, 302, 303, 307 or 308 whose `Location` resolves against the request URL, the target resolved; a 300, 304 or 305 is read as any error status.
- **BREAKING**: Moved the serialization of the client registration params inside the coroutine: a failure is `Oauth20ClientRegisterError::SerializeParams`, and `Oauth20ClientStdError::SerializeClientRegisterParams` is gone.
- **BREAKING**: Renamed `client::Oauth20ClientStdError` to `client::Oauth20ClientError`, shared by the client traits and the std client. `Tls` and `UrlUnsupportedScheme` are gone (an unsupported scheme fails the exchange with `HttpSendError::UrlUnsupportedScheme`), `Io` only reports the redirect listener, and `HttpSend` and `Transport` are added.
- **BREAKING**: Changed `client::Oauth20ClientStd` to run on pimalaya-stream's `NetHost` through io-http's `HttpLayer`, one connection per origin kept alive while the server allows: `Oauth20ClientStd::new(host, token_endpoint, client_id)` takes the host, and `connect`, `set_stream`, the public `stream` field and the `Oauth20Stream` trait are gone. An exchange to another endpoint (device authorization, registration, revocation) reaches that endpoint's origin. Its exchanges are the default methods of `Oauth20Client`, which callers bring into scope.

  ```rust
  // before
  let mut client = Oauth20ClientStd::connect(token_endpoint, &tls, client_id)?;
  // after
  use io_oauth::client::Oauth20Client;
  let host = NetHost::new(tls, Proxy::default());
  let mut client = Oauth20ClientStd::new(host, token_endpoint, client_id);
  ```

- **BREAKING**: Changed `Oauth20ClientStd::await_device_access_token` (now `device_access_token_await`, see below) to take the device params only, closing the client's connections before each poll instead of reconnecting with a `Tls`.
- **BREAKING**: Removed the `rustls-ring`, `rustls-aws`, `native-tls` and `vendored` features and the anyhow dependency: an application picks its TLS provider on pimalaya-stream. `std` now pulls pimalaya-stream with `net` and `time`, and the defaults are `["client", "std"]`. Without a provider, an `https` exchange fails at its connection. A consumer naming `rustls-ring` on io-oauth names it on pimalaya-stream instead, with `net`.
- **BREAKING**: Renamed the exchanges of `client::Oauth20ClientStd`, now the default methods of `Oauth20Client` and `Oauth20ClientAsync`, Target_Verb after their coroutines, as the family's trait methods are: `request_access_token` is now `access_token_request`, `refresh_access_token` is `access_token_refresh`, `request_client_credentials` is `client_credentials_request`, `request_jwt_bearer_grant` is `jwt_bearer_grant_request`, `request_jwt_bearer_client_credentials` is `jwt_bearer_client_credentials_request`, `request_device_auth` is `device_auth_request`, `request_device_access_token` is `device_access_token_request`, `register_client` is `client_register` and `revoke_token` is `token_revoke`. Likewise `Oauth20ClientStd::await_device_access_token` is now `device_access_token_await` and `Oauth20ClientStd::sign_jwt_bearer_assertion` is `jwt_bearer_assertion_sign`.
- **BREAKING**: Renamed the redirect listener with the crate prefix: `client::await_redirect` is now `client::oauth20_redirect_await`, and `client::await_redirect_on` is `client::oauth20_redirect_await_on`.
- **BREAKING**: Split the `client` module by concern, with no re-export: `client::Oauth20ClientStd` is now `client::std::Oauth20ClientStd`, `client::Oauth20ClientError` is `client::error::Oauth20ClientError`, and `client::oauth20_redirect_await` and `client::oauth20_redirect_await_on` are under `client::redirect`. The traits, `IO` and `oauth20_post` stay in `client`.
- Changed `client::Oauth20ClientStd` to wrap io-http's `HttpClientStd`, its connections, read buffers and deadlines included, instead of a copy of them, and to close its connections before each device poll with `HttpClientStd::close_connections`. Its `read_timeout` and `layer` are reached through `Oauth20ClientStd::http`.
- Changed `client::Oauth20ClientStd::device_access_token_await` to go on polling after a network failure of a poll.

  The interval doubles, up to one minute, until the device code lifetime (RFC 8628 section 3.5). A refusal still ends the wait.
- **BREAKING**: Wrote every error by hand: the crate no longer depends on thiserror, and no error message repeats the message of the error it wraps, which `source()` alone returns, so a caller prints the whole cause by walking the source chain. `Oauth20ClientRegisterError::SerializeParams`, `Oauth20JwtBearerKeyError` and `Oauth20JwtBearerSignError::{Serialize, Sign}` no longer print their cause; the send and parse variants and every `Oauth20ClientError` variant but `DeviceCodeExpired`, `UrlMissingHost` and `UrlMissingPort` stay transparent.
- **BREAKING**: Moved the random generators from the `client` feature to `std`, with the getrandom dependency: `Oauth20State::new`, `Oauth20PkceCodeVerifier::new` and the `Default` of `Oauth20State`, `Oauth20PkceCodeVerifier` and `Oauth20PkceCodeChallenge`. Under `client` alone randomness is a parameter: build the state and the verifier with `from_entropy` from 32 bytes the application drew.
- Raised the minimum supported Rust version from 1.89 to 1.92, the family's single MSRV, the threshold io-imap's and io-smtp's async clients need.
- **BREAKING**: Moved onto io-net and io-time, io-free holding no request since its split of 2026-12-13: the network and time types come from `io_net` and `io_time` instead of `io_free::net` and `io_free::time` (`io_net::NetIo` and `io_time::TimeIo` bounding `client::Oauth20Io`, `io_net::connect::NetProfile` in `client::Oauth20Session`, `io_net::NetError` in the device wait, `io_time::TimeInterrupted` in `Oauth20DeviceAccessTokenAwaitError::Interrupted` and `Oauth20ClientError`), `Handle` from `io_free::buffer`. A host of the device wait answers io-time's `TimeNow` and `TimeSleep`. The `client` feature pulls io-net and io-time beside io-free; the examples name io-net-std, io-env-std and io-time-std as their catalogue's modules in place of io-free-hosts.

- **BREAKING**: Changed `Oauth20JwtBearerKeyError::Pkcs8`, `Oauth20JwtBearerKeyError::Pkcs1` and `Oauth20JwtBearerSignError::Sign` to hold `Box<dyn Error + Send + Sync>`, so a release of the RSA crates is not one of this crate.

### Added

- Added `client::Oauth20Client` and `client::Oauth20ClientAsync`, under the `client` feature with no std: implement `run` and `token_endpoint` (and `post`, to authenticate the client) and inherit every exchange, so an application runs the flows on its own host. The `client` module (the traits, `Oauth20ClientError`, `IO` and `oauth20_post`) builds with `--no-default-features --features client`, without pimalaya-stream; `Oauth20ClientStd`, the redirect listener and the `Io` variant of `Oauth20ClientError` stay under `std`.
- Added `client::oauth20_post`, the unauthenticated `POST` an exchange sends by default.
- Added `rfc6749::issue_access_token::Oauth20AccessTokenErrorParams::device_poll_interval`, the wait before the next device poll: the interval on `authorization_pending`, 5 seconds more on `slow_down`, none on any other code.
- Added `client::Oauth20ClientStd::http`, the io-http `HttpClientStd` answering its exchanges. Its `read_timeout`, 60 s by default (io-http's `HTTP_READ_TIMEOUT`), fails an exchange against a server silent once connected with `TimedOut`, and bounds the connect too, through a proxy or not, the TLS handshake, and each write to a server that stops reading; its `layer()` holds the ALPN protocols (`http/1.1` by default) and the head limit.
- Added `client::Oauth20ClientError::http_send_error`, the io-http `HttpSendError` of the exchange that failed, a refusal apart: a caller tells a network failure, worth a retry later, from a refusal of the authorization server without matching every exchange's error.
- Added `Debug` for `client::Oauth20ClientStd`, showing neither its client secret nor the userinfo and query values of its token endpoint.
- Added `client::IO`, the vocabulary token every exchange of `Oauth20Client` and `Oauth20ClientAsync` runs with.
- Added I/O-free `rfc8628::token_await::oauth20_device_access_token_await` coroutine.

  It polls the token endpoint to the end of the device flow on its host's clock: a host answers io-time's `TimeNow` and `TimeSleep` beside `HttpSend`. `client::Oauth20ClientStd::device_access_token_await` runs it.
- Added `client::Oauth20ClientStd::time`, the pimalaya-stream `TimeHost` answering the device wait.

  Set a `TimeHost::interruptible` one to end the wait from another thread.
- Added `client::Oauth20ClientError::DeviceAccessTokenAwaitInterrupted`, the device wait ended by its host.

### Fixed

- Fixed `client_register` (the default method of `client::Oauth20Client` and `client::Oauth20ClientAsync`, so `client::Oauth20ClientStd` too) to post `client::oauth20_post`, with no client authentication (RFC 7591 section 3), never what `post` gives: the std client sent its HTTP Basic credentials there, and now reaches the registration endpoint's own origin, which may not be the token endpoint's. Token, revocation and device authorization requests keep them.
- Stopped the `Redirect` error of every coroutine (`Oauth20AccessTokenRequestError`, `Oauth20AccessTokenRefreshError`, `Oauth20ClientCredentialsRequestError`, `Oauth20JwtBearerGrantRequestError`, `Oauth20JwtBearerClientCredentialsRequestError`, `Oauth20DeviceAuthRequestError`, `Oauth20DeviceAccessTokenRequestError`, `Oauth20ClientRegisterError`, `Oauth20TokenRevokeError`) printing the userinfo, the query values and the fragment of its target in its message and its `Debug`, and the URL each coroutine logs at trace level is redacted the same way: a server may put a password or a token in a redirect. They show through io-http's `HttpUrlLog`; the `url` field keeps the target whole.

## [0.8.0] - 2026-11-21

### Changed

- Moved to io-http 0.9; `client` enables `io-http/client`.
- **BREAKING**: Renamed the `client` feature, which gated the blocking client, to `std`.

  A consumer naming it moves to the new name:

  ```toml
  # before
  io-oauth = { version = "0.7", default-features = false, features = ["client"] }
  # after
  io-oauth = { version = "0.8", default-features = false, features = ["std"] }
  ```

- **BREAKING**: Changed the `client` feature to gate the coroutines (`rfc6749::access_token_request`, `rfc6749::client_credentials`, `rfc6749::refresh_access_token`, `rfc7009`, `rfc7523::auth_grant`, `rfc7523::client_auth`, `rfc7591::register`, `rfc8628`), the random state and code verifier generators, and the io-http and getrandom dependencies.

  It is on by default and implied by `std` and the TLS features. A consumer turning default features off to drive the coroutines itself adds it:

  ```toml
  # before
  io-oauth = { version = "0.7", default-features = false }
  # after
  io-oauth = { version = "0.8", default-features = false, features = ["client"] }
  ```

- **BREAKING**: Changed the TLS features (`rustls-ring`, `rustls-aws`, `native-tls`) to imply `std`.

## [0.7.0] - 2026-11-13

### Changed

- **BREAKING**: Changed the pimalaya-stream dependency to 0.4.

  Its `tls::Tls` moved the trusted certificate from `cert` to `server`, and gained `client`, the certificate presented when the server asks for one (mutual TLS).

- **BREAKING**: Changed the io-http dependency to 0.8.

## [0.6.0] - 2026-11-13

### Added

- Added `rfc8628::auth::Oauth20DeviceAuthSuccessParams::lifetime`, the device code lifetime capped at one hour.
- Added `rfc8628::auth::Oauth20DeviceAuthSuccessParams::poll_interval`, the polling interval kept between 1 and 60 seconds.
- Added `rfc6749::state::Oauth20State::from_entropy`, building a state from 32 random bytes of the caller.
- Added `rfc7636::pkce::Oauth20PkceCodeVerifier::from_entropy`, building a verifier from 32 random bytes of the caller (RFC 7636 section 4.1).
- Added `TryFrom<&[u8]>` for `rfc6749::state::Oauth20State`, failing with `Oauth20StateError`.
- Added `TryFrom<&[u8]>` for `rfc7636::pkce::Oauth20PkceCodeVerifier`, failing with `Oauth20PkceCodeVerifierError`.
- Added `to_body` to the request params of `rfc6749::access_token_request`, `rfc6749::refresh_access_token`, `rfc7009::revoke`, `rfc7523::auth_grant`, `rfc7523::client_auth` and `rfc8628::token`, building the form body.

### Changed

- **BREAKING**: Changed `client::await_redirect` and `client::await_redirect_on` to take the expected state and to wait for the authorization redirect only.

  The wait ends on a `GET` to the redirect path carrying a `code` or an `error`, and echoing the state when one is given. Any other connection is answered `404 Not Found` and dropped, after at most 5 seconds and an 8 KiB request line. The `200 OK` page no longer claims a success.

- **BREAKING**: Changed `rfc6749::auth_response::Oauth20AuthParams::validate` to take the expected issuer (RFC 9207).

  A code from a response naming another issuer fails with the new `Oauth20AuthParamsValidationError::IssuerMismatch`. `Oauth20AuthSuccessParams` carries the `iss` parameter.

- **BREAKING**: Changed a non-success status without an OAuth error body to end in a new `Status(u16)` error, in the access token, refresh, client credentials, device, JWT bearer and registration coroutines.

  It ended in `ParseHttpResponse`, the status lost.

- **BREAKING**: Changed `expires_in` of `rfc6749::issue_access_token::Oauth20AccessTokenSuccessParams` to `Option<u64>`, read from a number or from a numeric string.
- Changed `token_type` of `rfc6749::issue_access_token::Oauth20AccessTokenSuccessParams` to default to `Bearer` when the server sends none.
- **BREAKING**: Changed `FromStr` for `rfc7636::pkce::Oauth20PkceCodeVerifier` to refuse a verifier outside 43 to 128 characters.

  Its error is `Oauth20PkceCodeVerifierError` instead of the offending byte.

- Changed `rfc6749::state::Oauth20State` generation to the unreserved characters.

  An empty state no longer deserializes.

- **BREAKING**: Changed the io-http dependency to 0.7.

  A request whose method or headers cannot be serialised fails the first resume with `Http11SendError::InvalidRequest`, before any write.

### Removed

- **BREAKING**: Removed `client::Oauth20ClientStdError::InvalidRedirectRequest`.

  A malformed request no longer ends the wait on the redirect.

- **BREAKING**: Removed `Display` from the request params carrying a secret, the six that gained `to_body`.

### Fixed

- Fixed `client::Oauth20ClientStd::await_device_access_token` panicking or sleeping without end on a server-chosen `expires_in` or `interval`.

  Both are bounded, and no sleep outlasts the device code lifetime.

- Fixed `rfc6749::issue_access_token::parse_http_date` overflowing on a day zero or a date before 1970.

  It returns `None`, where a release build returned a wrapped date.

- Fixed `client::Oauth20ClientStd` sending the client id and secret of its Basic credentials without the form encoding of RFC 6749 section 2.3.1.

  Letters, digits and `*-._~` stay literal, `~` included although the form encoding escapes it: a server comparing the raw credentials only knows the literal one. An id or a secret made of these characters is unchanged on the wire.

- Fixed `Debug` on `rfc6749::access_token_request::Oauth20AccessTokenRequest` printing the pending request, code and client secret included.

## [0.5.2] - 2026-11-11

### Changed

- Replaced rand with [getrandom](https://crates.io/crates/getrandom) for the state and PKCE code verifier generation.

  The `client` feature no longer pulls rand, rand_core and chacha20.

- Bumped rsa to 0.10.0, its first stable release, outside the RUSTSEC-2023-0071 range the release candidates fell in (the `jwt-bearer` feature).

### Fixed

- Fixed `rfc6749::state::Oauth20State` and `rfc7636::pkce::Oauth20PkceCodeVerifier` generation never repeating a character.

  Each character is now drawn independently, so `new` honours sizes above the alphabet length: `Oauth20PkceCodeVerifier::new(128)` held 66 characters, `Oauth20State::new` stopped at 95.

## [0.5.1] - 2026-11-04

### Added

- Added `client::await_redirect_on`, accepting the authorization redirect on a listener the caller bound.

## [0.5.0] - 2026-11-04

### Added

- Added `rfc7009::revoke`, the RFC 7009 token revocation coroutine.
- Added `client::Oauth20ClientStd::revoke_token`.

### Changed

- **BREAKING**: Changed `rfc6749::auth_request::Oauth20AuthRequestParams` to carry `resource`, the RFC 8707 resource indicators.

  Each entry is one `resource` parameter. A `resource` extra or endpoint parameter replaces them.

- **BREAKING**: Changed `rfc6749::access_token_request::Oauth20AccessTokenRequestParams` to carry `resource`, the RFC 8707 resource indicators.

## [0.4.1] - 2026-11-03

### Changed

- Replaced the base64 crate with [base64-codec](https://crates.io/crates/base64-codec) for the PKCE challenge and the JWT bearer assertion.

  It runs on the CPU token the application installs with `simd_cpu::SimdCpu::install_detected`, the portable baseline when none is.

### Security

- Raised the pimalaya-stream requirement to 0.3.1, fixing RUSTSEC-2026-0346 to RUSTSEC-2026-0349.

  It requires rustls 0.23.46.

## [0.4.0] - 2026-11-03

### Changed

- **BREAKING**: Bumped io-http to 0.6.

  The coroutines take and yield its types, so consumers bump it in step. A token response over 64 KiB of head or 256 MiB of body now fails with `SendHttpRequest`.

- Raised the minimum supported Rust version from 1.88 to 1.89.

## [0.3.1] - 2026-11-03

### Changed

- Bumped rsa to 0.10.0-rc.20.

  Its error types surface in `Oauth20JwtBearerKeyError`, behind the `jwt-bearer` feature.

### Removed

- Removed the docs/ folder, replaced by cairn/.

## [0.3.0] - 2026-08-15

### Changed

- Bumped io-http to 0.5.

  The coroutines take and yield its types, so consumers bump it in step.

- Bumped pimalaya-stream to 0.3.

  Its `Read` and `Write` retry a stream reporting `EAGAIN` for up to a minute before failing with `TimedOut`, and connects arm a socket read deadline. Its `StreamStd` is renamed `stream::Stream`.

## [0.2.3] - 2026-08-15

### Changed

- Bumped io-http to 0.4.

  The coroutines take and yield its types, so consumers bump it in step.

## [0.2.2] - 2026-08-15

### Changed

- Bumped pimalaya-stream to 0.2.
- Raised the minimum supported Rust version from 1.87 to 1.88.

## [0.2.1] - 2026-08-06

### Added

- Added the RFC 7523 `rfc7523::auth_grant::Oauth20JwtBearerGrantRequest` coroutine.

  The JWT bearer authorization grant (section 2.1), with user impersonation through the `sub` claim.

- Added the RFC 7523 `rfc7523::client_auth::Oauth20JwtBearerClientCredentialsRequest` coroutine.

  The client credentials grant authenticated by a signed `client_assertion` (section 2.2).

- Added `rfc7523::assertion::Oauth20JwtBearerClaims`, a clock-free JWT claim set.
- Added `rfc7523::assertion::Oauth20JwtBearerKey`, an RS256 signing key read from PKCS#8 or PKCS#1, PEM or DER.
- Added the `rfc7523::assertion::x5t_from_der` certificate thumbprint helper.
- Added the `jwt-bearer` cargo feature, gating the signing key and the thumbprint helper.
- Added `Oauth20ClientStd::request_jwt_bearer_grant` and `Oauth20ClientStd::request_jwt_bearer_client_credentials`.
- Added `Oauth20ClientStd::sign_jwt_bearer_assertion`, behind the `jwt-bearer` feature.

  It defaults `aud` to the token endpoint and `iat` and `exp` to the system clock.

- Added the `jwt_bearer_client_credentials` example.

### Changed

- Bumped base64 to 0.23.
- Lowered the minimum supported Rust version to 1.87.

## [0.2.0] - 2026-07-15

### Added

- Added `rfc7591::source::Oauth20ClientSource`, the ways a client obtains its registration, in preference order.
- Added `Oauth20ClientStd::register_client`.

### Changed

- Moved `Oauth20ClientStd` and `await_redirect` from `rfc6749::client` to the crate-root `client` module.
- Renamed `Oauth20RequestAccessToken*` to `Oauth20AccessTokenRequest*`.
- Renamed `Oauth20RefreshAccessToken*` to `Oauth20AccessTokenRefresh*`.
- Renamed `Oauth20RequestClientCredentials*` to `Oauth20ClientCredentialsRequest*`.
- Renamed `Oauth20RequestDeviceAuth*` to `Oauth20DeviceAuthRequest*`.
- Renamed `Oauth20RequestDeviceAccessToken*` to `Oauth20DeviceAccessTokenRequest*`.
- Renamed `Oauth20RegisterClient*` to `Oauth20ClientRegister*`.
- Renamed `Oauth20IssueAccessTokenSuccessParams` to `Oauth20AccessTokenSuccessParams`.
- Renamed `Oauth20IssueAccessTokenErrorParams` to `Oauth20AccessTokenErrorParams`.
- Renamed `Oauth20IssueAccessTokenErrorCode` to `Oauth20AccessTokenErrorCode`.
- Renamed `Oauth20ClientStd::request_device_authorization` to `Oauth20ClientStd::request_device_auth`.
- Renamed the `Oauth20ClientStdError` variants after the renamed coroutines.
- Changed `Oauth20ClientStdError::UrlUnsupportedScheme` to a struct variant with `url` and `scheme` fields.
- Renamed the examples to snake_case: `auth_code_grant` and `device_auth_grant`.
- Bumped io-http to 0.3.
- Bumped pimalaya-stream to 0.1.

## [0.1.0] - 2026-07-13

### Added

- Added the RFC 8628 `Oauth20RequestDeviceAuth` and `Oauth20RequestDeviceAccessToken` coroutines.
- Added `Oauth20ClientStd::request_device_authorization` and `Oauth20ClientStd::request_device_access_token`.
- Added `Oauth20ClientStd::await_device_access_token`, polling until a token is issued.

  It honors `slow_down` and the device code lifetime.

- Added the RFC 6749 `Oauth20RequestClientCredentials` coroutine.
- Added `Oauth20ClientStd::request_client_credentials`.
- Added the RFC 7591 `Oauth20RegisterClient` coroutine.

  A public client registers with `token_endpoint_auth_method: none`, so no secret is needed.

- Added the blocking `Oauth20ClientStd`, behind the new `client` feature.

  It wraps any `Read + Write + Send` stream, or opens the TCP and TLS connection itself behind `native-tls`, `rustls-aws` or `rustls-ring`.

- Added the `await_redirect` helper for the loopback authorization redirect.
- Added the optional `client_secret` field to the access token and refresh params.
- Added `extras` to the authorization request, for extra query parameters.
- Added `Oauth20AuthParams::validate`, extracting the code after a CSRF check.
- Added `parse_http_date` for the HTTP `Date` header.
- Added the `invalid_target` and `Unknown` variants to the OAuth error code enums.

  An unregistered code no longer reads as `InvalidRequest`.

### Changed

- Made the crate `no_std`.

  It needs `alloc` only. `std` and the random `Oauth20State` and `Oauth20PkceCodeVerifier` constructors come with the `client` feature.

- Migrated every coroutine from io-stream to io-http.

  `new` is infallible, `resume` takes `Option<&[u8]>` and yields `WantsRead` or `WantsWrite`, and an unexpected redirect fails with `Redirect`.

- Reorganised the modules by RFC: `rfc6749`, `rfc7636`, `rfc8628` and `rfc7591`.
- Renamed every public type with the `Oauth20` prefix and the `<Verb><Target>` order.

  For example `RequestOauth2AccessToken` is now `Oauth20RequestAccessToken` and `State` is now `Oauth20State`.

- Changed `Oauth20IssueAccessTokenSuccessParams::issued_at` from `SystemTime` to optional Unix epoch seconds, read from the HTTP `Date` header.
- Changed scope collections from `HashSet` to `BTreeSet`.
- Changed the authorization URL to keep the query parameters already present in the endpoint.
- Made the crate-level rustdoc the architecture document.

### Removed

- Removed `sync_expires_in`.
- Removed the `oauth2`, `rfc6749`, `pkce` and `rfc7636` cargo features, OAuth 2.0 and PKCE being always compiled.

## [0.0.4] - 2026-02-12

### Changed

- Bumped sha2 to 0.11.0-rc.5.
- Bumped rand to 0.10.

## [0.0.3] - 2025-10-24

### Changed

- Bumped all dependencies.

## [0.0.2] - 2025-09-11

### Changed

- Cleaned the whole library.

## [0.0.1] - 2025-06-04

### Added

- Added the OAuth 2.0 authorization code grant.

[unreleased]: https://github.com/io-free/io-oauth/compare/v0.8.0..HEAD
[0.8.0]: https://github.com/io-free/io-oauth/compare/v0.7.0..v0.8.0
[0.7.0]: https://github.com/io-free/io-oauth/compare/v0.6.0..v0.7.0
[0.6.0]: https://github.com/io-free/io-oauth/compare/v0.5.2..v0.6.0
[0.5.2]: https://github.com/io-free/io-oauth/compare/v0.5.1..v0.5.2
[0.5.1]: https://github.com/io-free/io-oauth/compare/v0.5.0..v0.5.1
[0.5.0]: https://github.com/io-free/io-oauth/compare/v0.4.1..v0.5.0
[0.4.1]: https://github.com/io-free/io-oauth/compare/v0.4.0..v0.4.1
[0.4.0]: https://github.com/io-free/io-oauth/compare/v0.3.1..v0.4.0
[0.3.1]: https://github.com/io-free/io-oauth/compare/v0.3.0..v0.3.1
[0.3.0]: https://github.com/io-free/io-oauth/compare/v0.2.3..v0.3.0
[0.2.3]: https://github.com/io-free/io-oauth/compare/v0.2.2..v0.2.3
[0.2.2]: https://github.com/io-free/io-oauth/compare/v0.2.1..v0.2.2
[0.2.1]: https://github.com/io-free/io-oauth/compare/v0.2.0..v0.2.1
[0.2.0]: https://github.com/io-free/io-oauth/compare/v0.1.0..v0.2.0
[0.1.0]: https://github.com/io-free/io-oauth/compare/v0.0.4..v0.1.0
[0.0.4]: https://github.com/io-free/io-oauth/compare/v0.0.3..v0.0.4
[0.0.3]: https://github.com/io-free/io-oauth/compare/v0.0.2..v0.0.3
[0.0.2]: https://github.com/io-free/io-oauth/compare/v0.0.1..v0.0.2
[0.0.1]: https://github.com/io-free/io-oauth/compare/root..v0.0.1

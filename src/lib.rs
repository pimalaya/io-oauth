#![no_std]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

//! # io-oauth
//!
//! I/O-free OAuth coroutines built on [io-free] and [io-http]. Every
//! network exchange is a plain `async fn` asking one HTTP exchange of its
//! host, io-http's [`HttpSend`], instead of performing I/O itself: the
//! host owns the connections and answers the request, whatever the
//! runtime (blocking, async, in-memory tests). The `client` feature gates
//! the coroutines, and the `std` feature ships a ready-made std-blocking
//! client for callers who just want a working one.
//!
//! [io-free]: https://docs.rs/io-free
//! [io-http]: https://docs.rs/io-http
//! [`HttpSend`]: https://docs.rs/io-http/latest/io_http/coroutine/enum.HttpSend.html
//!
//! ## Layout: one folder per RFC
//!
//! io-oauth covers OAuth in general; today only OAuth 2.0 is
//! implemented. The source tree is organised by RFC, mirroring
//! io-http, so the RFC number is the version discriminator (no `2.x`
//! wrapper). A future OAuth 2.1 (largely a consolidation of RFC 6749,
//! 6750 and 7636 with mandatory PKCE and the deprecated grants
//! removed) would slot in as its own RFC modules alongside the
//! existing ones.
//!
//! [`rfc6749`] holds the OAuth 2.0 Authorization Framework: the
//! authorization code grant through [`rfc6749::auth_request`],
//! [`rfc6749::auth_response`], [`rfc6749::access_token_request`] and
//! [`rfc6749::state`] (the section 10.12 CSRF value); the client
//! credentials grant through [`rfc6749::client_credentials`]; and the
//! token issuance and refresh exchanges shared by every grant through
//! [`rfc6749::issue_access_token`] and
//! [`rfc6749::refresh_access_token`].
//!
//! Around it, [`rfc7636`] provides PKCE ([`rfc7636::pkce`]), consumed
//! by the authorization code grant; [`rfc8628`] the device
//! authorization grant, with the device and user code request in
//! [`rfc8628::auth`], one poll of the token endpoint in
//! [`rfc8628::token`] and the polling to its end in
//! [`rfc8628::token_await`]; and [`rfc7591`] dynamic client registration
//! ([`rfc7591::register`]), plus the preference order between the
//! ways a client obtains its registration ([`rfc7591::source`]).
//!
//! [`rfc7009`] revokes a token once it is no longer needed
//! ([`rfc7009::revoke`]), against the revocation endpoint the RFC 8414
//! metadata advertises.
//!
//! [`rfc7523`] adds the JWT profile for fully headless
//! machine-to-machine authentication: a signed JWT as an
//! authorization grant of its own ([`rfc7523::auth_grant`], the
//! Google service account flow) or as the client authentication of
//! the client credentials grant ([`rfc7523::client_auth`], the
//! Microsoft certificate credentials flow). The assertion claims and
//! coroutines are unconditional wire code, while the RS256 signing
//! key in [`rfc7523::assertion`] sits behind the `jwt-bearer` feature
//! since it pulls the rsa and sha1 crates.
//!
//! The optional `client` module (`client` feature, no std) holds the
//! `Oauth20Client` and `Oauth20ClientAsync` traits, which run the
//! exchanges on any host implementing their `run`, and, under the `std`
//! feature, the std-blocking `Oauth20ClientStd`: io-http's
//! `HttpClientStd` over pimalaya-stream's network host, one connection
//! per origin, plus pimalaya-stream's time host answering the wait for a
//! device access token, the clock dating a JWT assertion and the local
//! listener waiting for the authorization redirect. It spans the
//! RFC modules (token operations, device grant, dynamic client
//! registration), which is why it lives at the crate root rather than
//! under one of them; a future OAuth version would add its own client
//! alongside, unified behind a version-agnostic wrapper only once one
//! exists.
//!
//! ## Running a coroutine
//!
//! A host answers [`HttpSend`] with io-http's layer over its network
//! requests, with an HTTP stack of its own, or, here, with a canned
//! response:
//!
//! ```rust
//! # #[cfg(feature = "client")]
//! # {
//! use std::pin::pin;
//!
//! use io_free::{
//!     buffer::ReadBufferNone,
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_http::{
//!     coroutine::{Http, HttpOutput, HttpSendParams, HttpYield},
//!     rfc9110::{
//!         request::HttpRequest, response::HttpResponse,
//!         status::HttpStatusCode,
//!     },
//! };
//! use io_oauth::rfc6749::refresh_access_token::*;
//! use url::Url;
//!
//! let request = HttpRequest {
//!     method: "POST".into(),
//!     url: Url::parse("https://example.com/token").unwrap(),
//!     headers: Vec::new(),
//!     body: Vec::new(),
//! };
//!
//! let send = HttpSendParams::new(request);
//! let params = Oauth20AccessTokenRefreshParams::new("id", "token");
//! let io = Io::<Http>::new();
//! let coroutine = pin!(oauth20_access_token_refresh(io, send, params));
//! let mut pump =
//!     Pump::<Http, _, _>::new(coroutine, ReadBufferNone::default());
//!
//! let response = loop {
//!     match pump.resume() {
//!         PumpState::Yielded {
//!             request: HttpYield::Send(params),
//!             answer,
//!         } => {
//!             assert_eq!(params.request.url.path(), "/token");
//!
//!             let response = HttpResponse {
//!                 status: HttpStatusCode(200),
//!                 version: "HTTP/1.1".into(),
//!                 headers: Vec::new(),
//!                 body: br#"{"access_token":"fresh"}"#.to_vec(),
//!             };
//!
//!             answer.reply(HttpOutput::Send(Ok(response)))
//!         }
//!         PumpState::Yielded { .. } => unreachable!("no stream asked"),
//!         PumpState::Complete(output) => break output.unwrap(),
//!     }
//! };
//!
//! assert_eq!(response.unwrap().token_type, "Bearer");
//! # }
//! ```
//!
//! ## Intentional omissions
//!
//! The implicit grant (section 4.2) and the resource owner password
//! credentials grant (section 4.3) are removed by OAuth 2.1 and the
//! OAuth Security BCP (RFC 9700); they are deliberately not
//! implemented. Extension grants (section 4.5) are a
//! `grant_type=<URI>` mechanism, not a concrete flow, so there is
//! nothing generic to ship. Accessing protected resources (section 7)
//! means sending the issued bearer token on each request, which is
//! RFC 6750 and lives in io-http, not here: io-oauth issues the
//! token, the consumer uses it.
//!
//! ## Discovery lives elsewhere
//!
//! Fetching a provider's OAuth metadata (RFC 8414 authorization
//! server metadata, RFC 9728 protected resource metadata) is
//! discovery, not an OAuth action, and lives in [io-pim-discovery]. A
//! consumer discovers the token and registration endpoints there,
//! then runs the grants and registration here.
//!
//! [io-pim-discovery]: https://github.com/pimalaya/io-pim-discovery
//!
//! ## Conventions
//!
//! The crate is no_std with alloc; std only enters behind the
//! `std` feature. Every public type carries the version-scoped
//! `Oauth20` prefix (mirroring io-http's `Http11`), reading from the
//! largest scope down to the narrowest: [`rfc8628::auth`] exposes
//! `Oauth20DeviceAuthRequestParams`, never a bare `DeviceAuthRequestParams`.
//! Each coroutine is a function named after its exchange
//! (`oauth20_access_token_request`), taking the vocabulary token, the
//! [`HttpSend`] params of the request it posts and its OAuth params, and
//! completing with the response or an `Error`-suffixed error enum of its
//! own. A 301, 302, 303, 307 or 308 whose `Location` resolves against the
//! request surfaces as a `Redirect` error, never followed; any other 3xx
//! is read as an error status. The clock and randomness are parameters
//! drawn by the caller, but for the wait of [`rfc8628::token_await`],
//! which asks its host the time and sleeps through it. RFC wire tokens
//! are never renamed: the
//! `authorization_pending` and `authorization_declined` error codes keep
//! their spelling even though identifiers otherwise shorten authorization
//! to auth.

extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod client;
#[cfg(feature = "std")]
mod random;
pub mod rfc6749;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod rfc7009;
pub mod rfc7523;
pub mod rfc7591;
pub mod rfc7636;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod rfc8628;
#[cfg(all(test, feature = "client"))]
mod script;
#[cfg(feature = "client")]
mod send;

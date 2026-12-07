//! # OAuth 2.0 client surfaces
//!
//! The traits [`Oauth20Client`] and [`Oauth20ClientAsync`] carry the exchange
//! surface of a client of one authorization server (`client` feature, no
//! std): implement [`run`], which pumps a coroutine over io-http's [`Http`]
//! vocabulary against your transport, and [`token_endpoint`], and inherit
//! every exchange.
//!
//! The client spans the RFC modules (token operations, device grant, JWT
//! bearer exchanges, dynamic client registration), hence its home at the
//! crate root. Its error lives in [`error`]; the blocking client
//! [`Oauth20ClientStd`] in [`std`](mod@std) and the redirect listener in
//! [`redirect`] (`std` feature), leaving room for a client of another runtime.
//!
//! The crate picks no TLS provider: the application enables one on
//! pimalaya-stream (`rustls-ring`, `rustls-aws` or `native-tls`), and
//! feature unification hands it to the host. Without one, an `https`
//! exchange fails at its connection.
//!
//! [`run`]: Oauth20Client::run
//! [`token_endpoint`]: Oauth20Client::token_endpoint
//! [`Oauth20ClientStd`]: crate::client::std::Oauth20ClientStd

pub mod error;
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub mod redirect;
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub mod std;

use core::future::Future;

use alloc::{string::String, vec::Vec};

use io_free::io::Io;
use io_http::{
    coroutine::{Http, HttpSendParams},
    rfc9110::request::HttpRequest,
};
use url::Url;

use crate::{
    client::error::Oauth20ClientError,
    rfc6749::{
        access_token_request::*, client_credentials::*, issue_access_token::*,
        refresh_access_token::*,
    },
    rfc7009::revoke::*,
    rfc7523::{auth_grant::*, client_auth::*},
    rfc7591::register::*,
    rfc8628::{auth::*, token::*},
};

/// The vocabulary token every client exchange runs with.
pub const IO: Io<Http> = Io::new();

/// The `POST` an exchange sends to `endpoint`, with the default profile and
/// body bound, and no client authentication.
pub fn oauth20_post(endpoint: &Url) -> HttpSendParams {
    HttpSendParams::new(HttpRequest {
        method: String::from("POST"),
        url: endpoint.clone(),
        headers: Vec::new(),
        body: Vec::new(),
    })
}

/// Builds the request an exchange of the client surfaces posts to
/// `endpoint`: `post` asks the client's own `post`, which may add its
/// client authentication, `bare` takes [`oauth20_post`], which never
/// does.
macro_rules! oauth20_client_send {
    (post, $client:expr, $endpoint:expr) => {
        $client.post($endpoint)
    };
    (bare, $client:expr, $endpoint:expr) => {
        oauth20_post($endpoint)
    };
}

/// Emits the [`Oauth20Client`] and [`Oauth20ClientAsync`] exchange
/// surfaces from a single list of delegations.
///
/// Both traits carry the same one-line bodies, differing only in whether
/// they hand back a value or a future, so the list is written once and
/// expanded twice.
///
/// The invocation opens with `|send, token|`, the names its expressions
/// give the request an exchange posts and the token endpoint: each
/// generated body binds `token` to [`Oauth20Client::token_endpoint`] and
/// `send` to the request for the endpoint the command names, built as
/// `oauth20_client_send!` says from the `post` or `bare` word before it,
/// hygiene keeping the expressions from naming `self` themselves.
macro_rules! oauth20_client_commands {
    (
        |$send:ident, $token:ident|
        $(
            $(#[$meta:meta])*
            fn $name:ident($($arg:ident: $ty:ty),* $(,)?) -> $out:ty {
                $post:ident $endpoint:expr => $coroutine:expr
            }
        )*
    ) => {
        /// Blocking OAuth 2.0 exchange surface: implement [`run`] and
        /// [`token_endpoint`], and inherit every exchange.
        ///
        /// [`Oauth20ClientStd`] (`std` feature) implements it over
        /// io-http's `HttpClientStd`; a caller whose transport is its own
        /// (an application host, a platform HTTP stack, an in-memory test
        /// double) implements the same methods, answering [`HttpSend`], and
        /// gets the rest.
        ///
        /// Each exchange posts to its endpoint the request [`post`] gives,
        /// with no client authentication by default: a confidential client
        /// overrides it to add its credentials. [`client_register`] alone
        /// posts [`oauth20_post`] whatever [`post`] adds, registration
        /// taking no client authentication.
        ///
        /// [`run`] takes any future, as io-free pumps them: a coroutine of
        /// another vocabulary, or a future that is no coroutine at all,
        /// compiles and panics at its first resume. The exchanges below run
        /// over [`Http`].
        ///
        /// The host stamps the network profile: an exchange asks with the
        /// default [`NetProfile`], and a host serving several backends sets
        /// the profile of the one whose coroutine it runs on each request
        /// before answering it ([`HttpYield::set_profile`]).
        ///
        /// The coroutines read with no deadline of their own: [`run`]
        /// bounds each read, as [`Oauth20ClientStd`] does with the
        /// `read_timeout` of its `HttpClientStd`, or a server gone silent
        /// blocks the run for ever.
        ///
        /// A host hands a 3xx response back unchanged and never follows it
        /// itself: the exchange reads it as a redirect error. A platform
        /// stack following redirects by default would resend the code, the
        /// PKCE verifier, the refresh token, the client secret or the
        /// assertion to another origin; turn that off. A coroutine for
        /// which a redirect belongs to the protocol asks
        /// [`HttpRedirectDecide`] before following one, which the host
        /// answers to decide; no exchange below asks it.
        ///
        /// A host may resend a safe request: io-http's layer, which
        /// [`Oauth20ClientStd`] runs, sends a GET once more on a new
        /// connection when a reused one fails before any byte of the
        /// response. It never sends a write again, and every exchange below
        /// is a POST: one lost that way is written once and fails with the
        /// network error that lost it, which
        /// [`Oauth20ClientError::http_send_error`] finds. Its first attempt
        /// may have landed: a code or a refresh token sent again may be
        /// refused as already used, so start the flow again rather than
        /// resend a code, and expect a rotated refresh token to be spent.
        ///
        /// The trait is not dyn-compatible, because [`run`] is generic.
        ///
        /// [`run`]: Self::run
        /// [`token_endpoint`]: Self::token_endpoint
        /// [`post`]: Self::post
        /// [`client_register`]: Self::client_register
        /// [`HttpSend`]: io_http::coroutine::HttpSend
        /// [`HttpRedirectDecide`]: io_http::coroutine::HttpRedirectDecide
        /// [`HttpYield::set_profile`]: io_http::coroutine::HttpYield::set_profile
        /// [`NetProfile`]: io_free::net::NetProfile
        /// [`Oauth20ClientStd`]: crate::client::std::Oauth20ClientStd
        pub trait Oauth20Client {
            /// Runs a coroutine over [`Http`] to completion, answering its
            /// requests against the transport.
            fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, Oauth20ClientError>
            where
                F: Future<Output = Result<T, E>>,
                Oauth20ClientError: From<E>;

            /// The token endpoint of the authorization server.
            fn token_endpoint(&self) -> &Url;

            /// The request every exchange but `client_register` posts to
            /// `endpoint`: [`oauth20_post`] by default.
            fn post(&self, endpoint: &Url) -> HttpSendParams {
                oauth20_post(endpoint)
            }

            $(
                $(#[$meta])*
                fn $name(&mut self, $($arg: $ty),*) -> Result<$out, Oauth20ClientError> {
                    #[allow(unused_variables)]
                    let $token = self.token_endpoint();
                    let $send = oauth20_client_send!($post, self, $endpoint);
                    let coroutine = $coroutine;
                    self.run(coroutine)
                }
            )*
        }

        /// Async OAuth 2.0 exchange surface, the [`Oauth20Client`] twin
        /// for callers whose transport is a future.
        ///
        /// The coroutines know nothing of the runtime: [`run`] answers
        /// their requests with the transport's own futures between two
        /// resumes. The `Send` bounds keep every exchange spawnable: a
        /// plain `async fn` in a trait cannot promise that the future it
        /// returns is `Send`, so the return types are spelled out as
        /// `impl Future<..> + Send`, with `Send` as a supertrait so `&mut
        /// Self` carries through. [`Oauth20Client`] carries no such bound:
        /// a blocking call returns a value, and requiring `Send` there
        /// would exclude a client built on a thread-affine handle.
        ///
        /// What [`Oauth20Client`] says of [`post`], of the profile, of the
        /// read deadline, of redirects and of resends holds here: a host
        /// stamps the profile ([`HttpYield::set_profile`]), bounds each
        /// read, hands a 3xx response back unchanged, never following it,
        /// lest the secrets an exchange posts reach another origin, and
        /// never sends an exchange, a POST, twice.
        ///
        /// [`run`]: Self::run
        /// [`post`]: Self::post
        /// [`HttpYield::set_profile`]: io_http::coroutine::HttpYield::set_profile
        pub trait Oauth20ClientAsync: Send {
            /// Runs a coroutine over [`Http`] to completion, answering its
            /// requests against the transport.
            fn run<F, T, E>(
                &mut self,
                coroutine: F,
            ) -> impl Future<Output = Result<T, Oauth20ClientError>> + Send
            where
                F: Future<Output = Result<T, E>> + Send,
                T: Send,
                E: Send,
                Oauth20ClientError: From<E>;

            /// The token endpoint of the authorization server.
            fn token_endpoint(&self) -> &Url;

            /// The request every exchange but `client_register` posts to
            /// `endpoint`: [`oauth20_post`] by default.
            fn post(&self, endpoint: &Url) -> HttpSendParams {
                oauth20_post(endpoint)
            }

            $(
                $(#[$meta])*
                fn $name(
                    &mut self,
                    $($arg: $ty),*
                ) -> impl Future<Output = Result<$out, Oauth20ClientError>> + Send {
                    #[allow(unused_variables)]
                    let $token = self.token_endpoint();
                    let $send = oauth20_client_send!($post, self, $endpoint);
                    let coroutine = $coroutine;
                    async move { self.run(coroutine).await }
                }
            )*
        }
    };
}

oauth20_client_commands! {
    |send, token|

    /// Exchanges an authorization code for an access token at the token
    /// endpoint.
    fn access_token_request(
        params: Oauth20AccessTokenRequestParams<'_>,
    ) -> Oauth20AccessTokenResponse {
        post token => oauth20_access_token_request(IO, send, params)
    }

    /// Refreshes an access token using a refresh token, at the token
    /// endpoint.
    fn access_token_refresh(
        params: Oauth20AccessTokenRefreshParams<'_>,
    ) -> Oauth20AccessTokenResponse {
        post token => oauth20_access_token_refresh(IO, send, params)
    }

    /// Requests an access token with the client credentials grant, at the
    /// token endpoint.
    ///
    /// The client authenticates with its own credentials (what [`post`]
    /// adds) and receives a token scoped to resources under its own
    /// control. No refresh token is issued; the caller repeats the request
    /// on expiry.
    ///
    /// [`post`]: Self::post
    fn client_credentials_request(
        params: Oauth20ClientCredentialsRequestParams<'_>,
    ) -> Oauth20AccessTokenResponse {
        post token => oauth20_client_credentials_request(IO, send, params)
    }

    /// Requests an access token with the JWT bearer authorization grant
    /// (RFC 7523 section 2.1), at the token endpoint.
    ///
    /// The signed assertion is the grant itself, so no client secret is
    /// involved. Sign it with [`crate::rfc7523::assertion`]. No refresh
    /// token is issued; the caller signs a fresh assertion and repeats the
    /// request on expiry.
    fn jwt_bearer_grant_request(
        params: Oauth20JwtBearerGrantRequestParams<'_>,
    ) -> Oauth20AccessTokenResponse {
        post token => oauth20_jwt_bearer_grant_request(IO, send, params)
    }

    /// Requests an access token with the client credentials grant
    /// authenticated by a JWT client assertion (RFC 7523 section 2.2), at
    /// the token endpoint.
    ///
    /// The assertion replaces the client secret: the request [`post`]
    /// gives should carry no other client authentication. No refresh token
    /// is issued; the caller signs a fresh assertion and repeats the
    /// request on expiry.
    ///
    /// [`post`]: Self::post
    fn jwt_bearer_client_credentials_request(
        params: Oauth20JwtBearerClientCredentialsRequestParams<'_>,
    ) -> Oauth20AccessTokenResponse {
        post token => oauth20_jwt_bearer_client_credentials_request(IO, send, params)
    }

    /// Requests a device and user code pair from the device authorization
    /// `endpoint`.
    fn device_auth_request(
        endpoint: &Url,
        params: Oauth20DeviceAuthRequestParams<'_>,
    ) -> Oauth20DeviceAuthResponse {
        post endpoint => oauth20_device_auth_request(IO, send, params)
    }

    /// Polls the token endpoint once with a device code.
    ///
    /// A pending authorization surfaces as an error params response
    /// carrying the `authorization_pending` (or `slow_down`) code;
    /// [`Oauth20AccessTokenErrorParams::device_poll_interval`] tells how
    /// long to wait before the next poll. A host answering the time
    /// requests too runs [`oauth20_device_access_token_await`], which
    /// polls to the end.
    ///
    /// [`oauth20_device_access_token_await`]: crate::rfc8628::token_await::oauth20_device_access_token_await
    fn device_access_token_request(
        params: Oauth20DeviceAccessTokenRequestParams<'_>,
    ) -> Oauth20AccessTokenResponse {
        post token => oauth20_device_access_token_request(IO, send, params)
    }

    /// Registers a client dynamically against the registration `endpoint`
    /// (RFC 7591).
    ///
    /// Returns the server's response: the issued client information, or the
    /// params of a rejected registration.
    ///
    /// Registration takes no client authentication (RFC 7591 section 3):
    /// it posts [`oauth20_post`], never what [`post`] gives, so the client
    /// credentials an implementor adds there never reach the registration
    /// endpoint. A server asking an initial access token gets it from an
    /// override of this method, or from the host adding it while
    /// answering [`HttpSend`] in [`run`].
    ///
    /// [`post`]: Self::post
    /// [`run`]: Self::run
    /// [`HttpSend`]: io_http::coroutine::HttpSend
    fn client_register(
        endpoint: &Url,
        params: &Oauth20ClientRegisterParams,
    ) -> Oauth20ClientRegisterResponse {
        bare endpoint => oauth20_client_register(IO, send, params)
    }

    /// Revokes a token against the revocation `endpoint` (RFC 7009).
    ///
    /// Returns the server's response: done, or the params of a rejected
    /// revocation.
    fn token_revoke(
        endpoint: &Url,
        params: Oauth20TokenRevokeParams,
    ) -> Oauth20TokenRevokeResponse {
        post endpoint => oauth20_token_revoke(IO, send, params)
    }
}

//! # OAuth 2.0 client surfaces
//!
//! Two traits and one implementation of them. [`Oauth20Client`] and
//! [`Oauth20ClientAsync`] carry the exchange surface of a client talking
//! to one authorization server (`client` feature, no std): implement
//! [`run`], which pumps a coroutine over io-http's [`Http`] vocabulary
//! against your transport, and [`token_endpoint`], and inherit every
//! exchange. [`Oauth20ClientStd`] (`std` feature) is the opinionated
//! blocking implementation: io-http's [`HttpClientStd`], an `HttpLayer`
//! keeping one connection per origin over pimalaya-stream's `NetHost`.
//!
//! The client spans the RFC modules (token operations, device grant, JWT
//! bearer exchanges, dynamic client registration), hence its home at the
//! crate root; a future OAuth version would add its own client alongside,
//! unified behind a version-agnostic wrapper only once one exists.
//!
//! The local listener waiting for the authorization redirect and the
//! system clock dating a JWT assertion live in the std client only. The
//! wait for a device access token asks its host the time, as any coroutine
//! would: the std client answers it with pimalaya-stream's [`TimeHost`],
//! its `time` field.
//!
//! The crate picks no TLS provider: the application enables one on
//! pimalaya-stream (`rustls-ring`, `rustls-aws` or `native-tls`), and
//! feature unification hands it to the host. Without one, an `https`
//! exchange fails at its connection.
//!
//! [`run`]: Oauth20Client::run
//! [`token_endpoint`]: Oauth20Client::token_endpoint
//! [`HttpClientStd`]: io_http::client::HttpClientStd

use core::{error::Error, fmt, future::Future};
#[cfg(feature = "std")]
use core::{pin::pin, str, time::Duration};

use alloc::{boxed::Box, string::String, vec::Vec};
#[cfg(feature = "std")]
use alloc::{format, string::ToString};

#[cfg(all(feature = "std", feature = "jwt-bearer"))]
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(feature = "std")]
use std::{
    io::{self, Read, Write},
    net::{Shutdown, TcpListener},
    time::Instant,
};

#[cfg(feature = "std")]
use io_free::{
    buffer::ReadBufferNone,
    pump::{Pump, PumpState},
};
use io_free::{io::Io, time::TimeInterrupted};
#[cfg(feature = "std")]
use io_http::{
    client::{HttpClient, HttpClientError, HttpClientStd},
    coroutine::http_send,
    rfc3986::redact::HttpUrlLog,
    rfc7617::basic::HttpAuthBasic,
};
use io_http::{
    coroutine::{Http, HttpSendError, HttpSendParams, http_send_error},
    rfc9110::request::HttpRequest,
};
#[cfg(feature = "std")]
use pimalaya_stream::{net::NetHost, time::TimeHost};
#[cfg(feature = "std")]
use secrecy::{ExposeSecret, SecretString};
use url::Url;
#[cfg(feature = "std")]
use url::form_urlencoded::byte_serialize;

#[cfg(feature = "std")]
use crate::rfc6749::state::Oauth20State;
#[cfg(feature = "jwt-bearer")]
use crate::rfc7523::assertion::Oauth20JwtBearerSignError;
#[cfg(all(feature = "std", feature = "jwt-bearer"))]
use crate::rfc7523::assertion::{Oauth20JwtBearerClaims, Oauth20JwtBearerKey};
use crate::{
    rfc6749::{
        access_token_request::*, client_credentials::*, issue_access_token::*,
        refresh_access_token::*,
    },
    rfc7009::revoke::*,
    rfc7523::{auth_grant::*, client_auth::*},
    rfc7591::register::*,
    rfc8628::{auth::*, token::*, token_await::*},
};

/// The vocabulary token every client exchange runs with.
pub const IO: Io<Http> = Io::new();

#[cfg(feature = "std")]
const REDIRECT_LINE_MAX: usize = 8 * 1024;
#[cfg(feature = "std")]
const REDIRECT_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Errors returned by the client surfaces.
///
/// Every variant but [`Self::DeviceCodeExpired`],
/// [`Self::DeviceAccessTokenAwaitInterrupted`], [`Self::UrlMissingHost`]
/// and [`Self::UrlMissingPort`] is transparent: it shows its inner error's
/// message and hands on its inner error's source.
#[derive(Debug)]
pub enum Oauth20ClientError {
    /// The redirect listener failed.
    #[cfg(feature = "std")]
    #[cfg_attr(docsrs, doc(cfg(feature = "std")))]
    Io(io::Error),
    /// The authorization code exchange failed.
    AccessTokenRequest(Oauth20AccessTokenRequestError),
    /// The token refresh failed.
    AccessTokenRefresh(Oauth20AccessTokenRefreshError),
    /// The client credentials exchange failed.
    ClientCredentialsRequest(Oauth20ClientCredentialsRequestError),
    /// The device authorization request failed.
    DeviceAuthRequest(Oauth20DeviceAuthRequestError),
    /// A device access token poll failed.
    DeviceAccessTokenRequest(Oauth20DeviceAccessTokenRequestError),
    /// The device code expired before the user completed the flow.
    DeviceCodeExpired,
    /// The host interrupted the wait for a device access token.
    DeviceAccessTokenAwaitInterrupted(TimeInterrupted),
    /// The JWT bearer grant exchange failed.
    JwtBearerGrantRequest(Oauth20JwtBearerGrantRequestError),
    /// The JWT-authenticated client credentials exchange failed.
    JwtBearerClientCredentialsRequest(Oauth20JwtBearerClientCredentialsRequestError),
    /// The JWT bearer assertion could not be signed.
    #[cfg(feature = "jwt-bearer")]
    JwtBearerSign(Oauth20JwtBearerSignError),
    /// The token revocation failed.
    TokenRevoke(Oauth20TokenRevokeError),
    /// The client registration failed.
    ClientRegister(Oauth20ClientRegisterError),
    /// A bare HTTP exchange run on the client failed, such as io-http's
    /// `http_send` probing an endpoint.
    HttpSend(HttpSendError),
    /// The redirect URI has no host.
    UrlMissingHost(String),
    /// The redirect URI has no port and no known default.
    UrlMissingPort(String),
    /// The implementor's own transport failed.
    ///
    /// [`Oauth20ClientStd`] answers its network failures to the coroutine,
    /// so they come back in the exchange's error; this variant is for
    /// failures outside any coroutine, such as a JNI upcall or a
    /// runtime-specific socket error.
    Transport(Box<dyn Error + Send + Sync>),
}

impl fmt::Display for Oauth20ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(feature = "std")]
            Self::Io(err) => fmt::Display::fmt(err, f),
            Self::AccessTokenRequest(err) => fmt::Display::fmt(err, f),
            Self::AccessTokenRefresh(err) => fmt::Display::fmt(err, f),
            Self::ClientCredentialsRequest(err) => fmt::Display::fmt(err, f),
            Self::DeviceAuthRequest(err) => fmt::Display::fmt(err, f),
            Self::DeviceAccessTokenRequest(err) => fmt::Display::fmt(err, f),
            Self::DeviceCodeExpired => {
                f.write_str("OAuth 2.0 device code expired before the user completed authorization")
            }
            Self::DeviceAccessTokenAwaitInterrupted(_) => {
                f.write_str("OAuth 2.0 device access token wait interrupted")
            }
            Self::JwtBearerGrantRequest(err) => fmt::Display::fmt(err, f),
            Self::JwtBearerClientCredentialsRequest(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "jwt-bearer")]
            Self::JwtBearerSign(err) => fmt::Display::fmt(err, f),
            Self::TokenRevoke(err) => fmt::Display::fmt(err, f),
            Self::ClientRegister(err) => fmt::Display::fmt(err, f),
            Self::HttpSend(err) => fmt::Display::fmt(err, f),
            Self::UrlMissingHost(url) => write!(f, "OAuth 2.0 URL `{url}` has no host"),
            Self::UrlMissingPort(url) => write!(f, "OAuth 2.0 URL `{url}` has no port"),
            Self::Transport(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for Oauth20ClientError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            #[cfg(feature = "std")]
            Self::Io(err) => err.source(),
            Self::AccessTokenRequest(err) => err.source(),
            Self::AccessTokenRefresh(err) => err.source(),
            Self::ClientCredentialsRequest(err) => err.source(),
            Self::DeviceAuthRequest(err) => err.source(),
            Self::DeviceAccessTokenRequest(err) => err.source(),
            Self::DeviceAccessTokenAwaitInterrupted(err) => Some(err),
            Self::JwtBearerGrantRequest(err) => err.source(),
            Self::JwtBearerClientCredentialsRequest(err) => err.source(),
            #[cfg(feature = "jwt-bearer")]
            Self::JwtBearerSign(err) => err.source(),
            Self::TokenRevoke(err) => err.source(),
            Self::ClientRegister(err) => err.source(),
            Self::HttpSend(err) => err.source(),
            Self::Transport(err) => err.source(),
            Self::DeviceCodeExpired | Self::UrlMissingHost(_) | Self::UrlMissingPort(_) => None,
        }
    }
}

#[cfg(feature = "std")]
impl From<io::Error> for Oauth20ClientError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<Oauth20AccessTokenRequestError> for Oauth20ClientError {
    fn from(err: Oauth20AccessTokenRequestError) -> Self {
        Self::AccessTokenRequest(err)
    }
}

impl From<Oauth20AccessTokenRefreshError> for Oauth20ClientError {
    fn from(err: Oauth20AccessTokenRefreshError) -> Self {
        Self::AccessTokenRefresh(err)
    }
}

impl From<Oauth20ClientCredentialsRequestError> for Oauth20ClientError {
    fn from(err: Oauth20ClientCredentialsRequestError) -> Self {
        Self::ClientCredentialsRequest(err)
    }
}

impl From<Oauth20DeviceAuthRequestError> for Oauth20ClientError {
    fn from(err: Oauth20DeviceAuthRequestError) -> Self {
        Self::DeviceAuthRequest(err)
    }
}

impl From<Oauth20DeviceAccessTokenRequestError> for Oauth20ClientError {
    fn from(err: Oauth20DeviceAccessTokenRequestError) -> Self {
        Self::DeviceAccessTokenRequest(err)
    }
}

impl From<Oauth20DeviceAccessTokenAwaitError> for Oauth20ClientError {
    fn from(err: Oauth20DeviceAccessTokenAwaitError) -> Self {
        match err {
            Oauth20DeviceAccessTokenAwaitError::Request(err) => Self::DeviceAccessTokenRequest(err),
            Oauth20DeviceAccessTokenAwaitError::DeviceCodeExpired => Self::DeviceCodeExpired,
            Oauth20DeviceAccessTokenAwaitError::Interrupted(err) => {
                Self::DeviceAccessTokenAwaitInterrupted(err)
            }
        }
    }
}

impl From<Oauth20JwtBearerGrantRequestError> for Oauth20ClientError {
    fn from(err: Oauth20JwtBearerGrantRequestError) -> Self {
        Self::JwtBearerGrantRequest(err)
    }
}

impl From<Oauth20JwtBearerClientCredentialsRequestError> for Oauth20ClientError {
    fn from(err: Oauth20JwtBearerClientCredentialsRequestError) -> Self {
        Self::JwtBearerClientCredentialsRequest(err)
    }
}

#[cfg(feature = "jwt-bearer")]
impl From<Oauth20JwtBearerSignError> for Oauth20ClientError {
    fn from(err: Oauth20JwtBearerSignError) -> Self {
        Self::JwtBearerSign(err)
    }
}

impl From<Oauth20TokenRevokeError> for Oauth20ClientError {
    fn from(err: Oauth20TokenRevokeError) -> Self {
        Self::TokenRevoke(err)
    }
}

impl From<Oauth20ClientRegisterError> for Oauth20ClientError {
    fn from(err: Oauth20ClientRegisterError) -> Self {
        Self::ClientRegister(err)
    }
}

impl From<HttpSendError> for Oauth20ClientError {
    fn from(err: HttpSendError) -> Self {
        Self::HttpSend(err)
    }
}

impl Oauth20ClientError {
    /// The [`HttpSendError`] of the exchange that failed, if any, a
    /// refusal apart (io-http's [`http_send_error`]): the connection could
    /// not be opened, was lost once the exchange started, or the response
    /// could not be read. A caller tells a network failure, worth a retry
    /// later, from a refusal of the authorization server.
    ///
    /// `None` for a failure of OAuth's own: an error status, an OAuth
    /// error body, a redirect, a response that does not parse, an expired
    /// device code, an interrupted wait.
    ///
    /// The send variant of each exchange error is transparent, so its
    /// [`HttpSendError`] is handed to the walk rather than found in the
    /// source chain, which skips it.
    pub fn http_send_error(&self) -> Option<&HttpSendError> {
        use Oauth20AccessTokenRefreshError::SendHttpRefresh;
        use Oauth20AccessTokenRequestError::SendHttpRequest as AccessTokenSend;
        use Oauth20ClientCredentialsRequestError::SendHttpRequest as ClientCredentialsSend;
        use Oauth20ClientRegisterError::SendHttpRegister;
        use Oauth20DeviceAccessTokenRequestError::SendHttpRequest as DeviceTokenSend;
        use Oauth20DeviceAuthRequestError::SendHttpRequest as DeviceAuthSend;
        use Oauth20JwtBearerClientCredentialsRequestError::SendHttpRequest as JwtClientSend;
        use Oauth20JwtBearerGrantRequestError::SendHttpRequest as JwtGrantSend;
        use Oauth20TokenRevokeError::SendHttpRevoke;

        let err = match self {
            Self::AccessTokenRequest(AccessTokenSend(err))
            | Self::AccessTokenRefresh(SendHttpRefresh(err))
            | Self::ClientCredentialsRequest(ClientCredentialsSend(err))
            | Self::DeviceAuthRequest(DeviceAuthSend(err))
            | Self::DeviceAccessTokenRequest(DeviceTokenSend(err))
            | Self::JwtBearerGrantRequest(JwtGrantSend(err))
            | Self::JwtBearerClientCredentialsRequest(JwtClientSend(err))
            | Self::TokenRevoke(SendHttpRevoke(err))
            | Self::ClientRegister(SendHttpRegister(err))
            | Self::HttpSend(err) => err,
            Self::Transport(err) => return http_send_error(err.as_ref()),
            _ => return None,
        };

        http_send_error(err)
    }
}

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

#[cfg(feature = "std")]
mod host {
    //! The vocabulary of the std client's wait for a device access token:
    //! the exchange every coroutine asks, and the time requests.

    use io_free::{
        time::{TimeNow, TimeSleep},
        vocab,
    };
    use io_http::coroutine::HttpSend;

    vocab! {
        Oauth20StdAwait, Oauth20StdAwaitYield, Oauth20StdAwaitOutput {
            Send(HttpSend),
            Now(TimeNow),
            Sleep(TimeSleep),
        }
    }
}

#[cfg(feature = "std")]
use host::{Oauth20StdAwait, Oauth20StdAwaitOutput, Oauth20StdAwaitYield};

/// Std-blocking OAuth 2.0 client of one authorization server: io-http's
/// [`HttpClientStd`], keeping one connection per origin over
/// pimalaya-stream's [`NetHost`], and the client's own identity.
///
/// Connections open as the exchanges need them, plain TCP for `http://`
/// and TLS for `https://`, with the TLS and the proxy of the host's
/// default profile.
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub struct Oauth20ClientStd {
    http: HttpClientStd,
    /// The token endpoint the client issues requests against.
    pub token_endpoint: Url,
    /// The client identifier.
    pub client_id: String,
    /// The client secret, for confidential clients.
    ///
    /// Sent with the client identifier as HTTP Basic credentials, both
    /// form-urlencoded first: letters, digits and `*-._~` stay literal. Leave
    /// the `client_secret` of the request params unset then: a client
    /// authenticates once per request.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-2.3.1>
    pub client_secret: Option<SecretString>,
    /// The clock and the sleeps of [`Self::device_access_token_await`].
    ///
    /// Sleeps run to their end by default: set a
    /// [`TimeHost::interruptible`] one to end the wait from another
    /// thread.
    pub time: TimeHost,
}

#[cfg(feature = "std")]
impl Oauth20Client for Oauth20ClientStd {
    fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, Oauth20ClientError>
    where
        F: Future<Output = Result<T, E>>,
        Oauth20ClientError: From<E>,
    {
        let coroutine = async { Ok::<_, HttpClientError>(coroutine.await) };

        match self.http.run(coroutine) {
            Ok(output) => Ok(output?),
            Err(err) => Err(Oauth20ClientError::Transport(Box::new(err))),
        }
    }

    fn token_endpoint(&self) -> &Url {
        &self.token_endpoint
    }

    /// The `POST` to `endpoint`, carrying the client's HTTP Basic
    /// credentials when it holds a secret.
    fn post(&self, endpoint: &Url) -> HttpSendParams {
        let mut send = oauth20_post(endpoint);

        if let Some(secret) = &self.client_secret {
            let id = form_urlencode(self.client_id.as_bytes());
            let secret = form_urlencode(secret.expose_secret().as_bytes());
            let creds = HttpAuthBasic::new(id, secret);
            send.request = send
                .request
                .header("Authorization", creds.to_authorization());
        }

        send
    }
}

#[cfg(feature = "std")]
impl Oauth20ClientStd {
    /// Builds a client of the authorization server whose token endpoint is
    /// `token_endpoint`, opening its connections on `host`.
    ///
    /// Its HTTP client is io-http's `HttpClientStd::new(host)`: it offers
    /// `http/1.1` through ALPN and waits `HTTP_READ_TIMEOUT` (60 s) for a
    /// read, both tuned through [`Self::http`].
    pub fn new(host: NetHost, token_endpoint: Url, client_id: impl Into<String>) -> Self {
        Self {
            http: HttpClientStd::new(host),
            token_endpoint,
            client_id: client_id.into(),
            client_secret: None,
            time: TimeHost::new(),
        }
    }

    /// The HTTP client answering the exchanges: its layer (ALPN, head
    /// limit) and its `read_timeout` are the OAuth client's.
    pub fn http(&mut self) -> &mut HttpClientStd {
        &mut self.http
    }

    /// Signs a JWT bearer assertion, defaulting the claims the
    /// coroutine layer leaves to the caller.
    ///
    /// An empty `aud` defaults to the token endpoint, an unset `iat`
    /// to the system clock's now, and an unset `exp` to now plus
    /// `validity`. Claims already set are kept, so the clock-free
    /// explicit path stays available by setting them all (or by
    /// calling [`Oauth20JwtBearerKey::sign`] directly).
    #[cfg(feature = "jwt-bearer")]
    pub fn jwt_bearer_assertion_sign(
        &self,
        key: &Oauth20JwtBearerKey,
        mut claims: Oauth20JwtBearerClaims<'_>,
        x5t: Option<&str>,
        validity: Duration,
    ) -> Result<SecretString, Oauth20ClientError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        if claims.aud.is_empty() {
            claims.aud = self.token_endpoint.to_string().into();
        }
        if claims.iat.is_none() {
            claims.iat = Some(now);
        }
        if claims.exp.is_none() {
            claims.exp = Some(now + validity.as_secs());
        }

        Ok(key.sign(&claims, x5t)?)
    }

    /// Polls the token endpoint until the end user completes or denies the
    /// device authorization, then returns the token response.
    ///
    /// Runs [`oauth20_device_access_token_await`], its clock and its sleeps
    /// answered by [`Self::time`]: it blocks through the polling interval
    /// before each attempt (raised by 5 s on `slow_down`, doubled up to one
    /// minute on a network failure), and gives up with
    /// [`Oauth20ClientError::DeviceCodeExpired`] past the code lifetime,
    /// which no sleep outlasts. An interrupted sleep ends it with
    /// [`Oauth20ClientError::DeviceAccessTokenAwaitInterrupted`].
    ///
    /// Each attempt goes on a fresh connection, servers rarely keeping the
    /// socket alive that long (`HttpClientStd::close_connections`).
    pub fn device_access_token_await(
        &mut self,
        device: &Oauth20DeviceAuthSuccessParams,
    ) -> Result<Oauth20AccessTokenResponse, Oauth20ClientError> {
        let send = self.post(&self.token_endpoint);

        let params = Oauth20DeviceAccessTokenAwaitParams {
            client_id: self.client_id.clone().into(),
            device,
        };

        let io = Io::<Oauth20StdAwait>::new();
        let coroutine = pin!(oauth20_device_access_token_await(io, send, params));
        let mut pump = Pump::<Oauth20StdAwait, _, _>::new(coroutine, ReadBufferNone::default());

        loop {
            let (request, answer) = match pump.resume() {
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(output) => return Ok(output?),
            };

            match request {
                Oauth20StdAwaitYield::Send(params) => {
                    self.http.close_connections();

                    let exchange = async { Ok::<_, HttpClientError>(http_send(IO, params).await) };

                    let sent = match self.http.run(exchange) {
                        Ok(sent) => sent,
                        Err(err) => return Err(Oauth20ClientError::Transport(Box::new(err))),
                    };

                    answer.reply(Oauth20StdAwaitOutput::Send(sent));
                }
                Oauth20StdAwaitYield::Now(()) => self.time.answer_now(answer),
                Oauth20StdAwaitYield::Sleep(duration) => self.time.answer_sleep(duration, answer),
            }
        }
    }
}

#[cfg(feature = "std")]
impl fmt::Debug for Oauth20ClientStd {
    /// Shows the HTTP client as io-http shows it (its host and buffers
    /// hidden), the token endpoint redacted as [`HttpUrlLog`] does, the
    /// client id, and the client secret redacted.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Oauth20ClientStd")
            .field("http", &self.http)
            .field("token_endpoint", &HttpUrlLog(self.token_endpoint.as_str()))
            .field("client_id", &self.client_id)
            .field("client_secret", &self.client_secret)
            .field("time", &self.time)
            .finish()
    }
}

/// Waits on a local TCP listener for the authorization redirect and returns
/// the redirected URL (carrying `code` and `state`).
///
/// Single-shot: the listener closes once one redirect is handled, answering a
/// `200 OK` placeholder. The PKCE verifier and original state are the caller's
/// to track and to validate. Connections are filtered as in
/// [`oauth20_redirect_await_on`].
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub fn oauth20_redirect_await(
    redirect_uri: &Url,
    expected_state: Option<&Oauth20State>,
) -> Result<Url, Oauth20ClientError> {
    let host = redirect_uri
        .host_str()
        .ok_or_else(|| Oauth20ClientError::UrlMissingHost(redirect_uri.to_string()))?;
    let port = redirect_uri
        .port_or_known_default()
        .ok_or_else(|| Oauth20ClientError::UrlMissingPort(redirect_uri.to_string()))?;

    let listener = TcpListener::bind((host, port))?;
    oauth20_redirect_await_on(&listener, redirect_uri, expected_state)
}

/// Waits on `listener` for the authorization redirect sent to
/// `redirect_uri`, and returns the redirected URL.
///
/// The caller binds the listener, typically before handing out the
/// authorization URL, so no other process can take the port in between.
/// Single-shot, as [`oauth20_redirect_await`].
///
/// Only a `GET` to the path of `redirect_uri` carrying a `code` or an `error`
/// ends the wait, and only when it echoes `expected_state` if one is given.
/// Any other connection is dropped: it has 5 seconds to send a request line
/// of at most 8 KiB, and is answered `404 Not Found`.
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub fn oauth20_redirect_await_on(
    listener: &TcpListener,
    redirect_uri: &Url,
    expected_state: Option<&Oauth20State>,
) -> Result<Url, Oauth20ClientError> {
    let scheme = redirect_uri.scheme();
    let host = redirect_uri
        .host_str()
        .ok_or_else(|| Oauth20ClientError::UrlMissingHost(redirect_uri.to_string()))?;
    let port = redirect_uri
        .port_or_known_default()
        .ok_or_else(|| Oauth20ClientError::UrlMissingPort(redirect_uri.to_string()))?;

    loop {
        let (mut stream, _) = listener.accept()?;
        let start = Instant::now();
        let mut head = [0u8; REDIRECT_LINE_MAX];
        let mut len = 0;

        while len < head.len() && !head[..len].contains(&b'\n') {
            let left = REDIRECT_READ_TIMEOUT.saturating_sub(start.elapsed());

            if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
                break;
            }

            match stream.read(&mut head[len..]) {
                Ok(0) => break,
                Ok(n) => len += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }

        let line = match head[..len].iter().position(|byte| *byte == b'\n') {
            Some(end) => str::from_utf8(&head[..end]).unwrap_or_default(),
            None => "",
        };

        let mut tokens = line.split_ascii_whitespace();
        let method = tokens.next();
        let target = tokens.next().unwrap_or_default();

        let redirected = if method == Some("GET") && target.starts_with('/') {
            format!("{scheme}://{host}:{port}{target}")
                .parse::<Url>()
                .ok()
        } else {
            None
        };

        let redirected = redirected.filter(|url| {
            let mut has_outcome = false;
            let mut state = None;

            for (key, val) in url.query_pairs() {
                if key.eq_ignore_ascii_case("code") || key.eq_ignore_ascii_case("error") {
                    has_outcome = true;
                } else if key.eq_ignore_ascii_case("state") {
                    state = Some(val);
                }
            }

            let has_state = match expected_state {
                Some(expected) => state.is_some_and(|got| got.as_bytes() == expected.expose()),
                None => true,
            };

            url.path() == redirect_uri.path() && has_outcome && has_state
        });

        let Some(redirected) = redirected else {
            let _ = stream.write_all(b"HTTP/1.0 404 Not Found\r\n\r\n");
            continue;
        };

        let page =
            b"HTTP/1.0 200 OK\r\n\r\nAuthorization response received, you can close this page";
        let _ = stream.write_all(page);
        let _ = stream.shutdown(Shutdown::Both);

        return Ok(redirected);
    }
}

/// Form-urlencodes `bytes`, the RFC 3986 unreserved characters kept literal:
/// a server comparing the raw credentials only knows a literal `~`.
#[cfg(feature = "std")]
fn form_urlencode(bytes: &[u8]) -> String {
    byte_serialize(bytes)
        .map(|part| if part == "%7E" { "~" } else { part })
        .collect()
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use core::{
        fmt,
        future::Future,
        marker::PhantomData,
        pin::pin,
        task::{Context, Poll, Waker},
    };

    use alloc::{format, string::String, vec::Vec};
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        sync::{Arc, atomic::AtomicBool, mpsc},
        thread,
        time::Duration,
    };

    use io_free::{
        buffer::ReadBufferNone,
        net::NetError,
        pump::{Pump, PumpState},
    };
    use io_http::{
        coroutine::{Http, HttpOutput, HttpSendError, HttpSendParams, HttpYield, http_send},
        rfc9110::{response::HttpResponse, status::HttpStatusCode},
    };
    use url::{Position, Url};

    use crate::client::*;

    /// Sends `stray` on a first connection, the redirect on a second one,
    /// and returns the path and query the wait ended on.
    fn await_redirect_after(stray: &'static [u8], state: Option<&'static [u8]>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let redirect_uri: Url = format!("http://127.0.0.1:{port}/cb").parse().unwrap();
        let state = state.map(|state| Oauth20State::try_from(state).unwrap());
        let (tx, rx) = mpsc::channel();

        thread::spawn(move || {
            let redirected = oauth20_redirect_await_on(&listener, &redirect_uri, state.as_ref());
            tx.send(redirected)
        });

        let mut first = TcpStream::connect(("127.0.0.1", port)).unwrap();
        first.write_all(stray).unwrap();

        let mut second = TcpStream::connect(("127.0.0.1", port)).unwrap();
        second
            .write_all(b"GET /cb?code=c&state=s HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();

        let redirected = rx
            .recv_timeout(Duration::from_secs(15))
            .expect("the wait should end on the second connection")
            .unwrap();

        drop(first);
        String::from(&redirected[Position::BeforePath..])
    }

    /// Reads one request whose body ends with `end`, and gives it whole.
    fn read_request(stream: &mut TcpStream, end: &[u8]) -> Vec<u8> {
        let mut request = Vec::new();
        let mut buf = [0u8; 1024];

        while !request.ends_with(end) {
            let n = stream.read(&mut buf).unwrap();
            assert_ne!(n, 0, "the client closed before its request ended");
            request.extend_from_slice(&buf[..n]);
        }

        request
    }

    /// Answers `body` with a 200, keeping the connection alive.
    fn write_token(stream: &mut TcpStream, body: &str) {
        let len = body.len();
        let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n{body}");
        stream.write_all(response.as_bytes()).unwrap();
    }

    fn client(token_endpoint: Url) -> Oauth20ClientStd {
        Oauth20ClientStd::new(NetHost::default(), token_endpoint, "client")
    }

    struct DisplayProbe<T>(PhantomData<T>);

    trait DisplayProbeFallback {
        fn is_display(&self) -> bool {
            false
        }
    }

    impl<T> DisplayProbeFallback for DisplayProbe<T> {}

    impl<T: fmt::Display> DisplayProbe<T> {
        fn is_display(&self) -> bool {
            true
        }
    }

    #[test]
    fn params_carrying_a_secret_are_not_display() {
        assert!(DisplayProbe::<Oauth20ClientCredentialsRequestParams>(PhantomData).is_display());

        assert!(!DisplayProbe::<Oauth20AccessTokenRequestParams>(PhantomData).is_display());
        assert!(!DisplayProbe::<Oauth20AccessTokenRefreshParams>(PhantomData).is_display());
        assert!(!DisplayProbe::<Oauth20DeviceAccessTokenRequestParams>(PhantomData).is_display());
        assert!(!DisplayProbe::<Oauth20TokenRevokeParams>(PhantomData).is_display());
        assert!(!DisplayProbe::<Oauth20JwtBearerGrantRequestParams>(PhantomData).is_display());
        assert!(
            !DisplayProbe::<Oauth20JwtBearerClientCredentialsRequestParams>(PhantomData)
                .is_display()
        );
    }

    /// Returns the `Authorization` value the client sends for the pair.
    fn authorization(client_id: &str, client_secret: &str) -> String {
        let endpoint: Url = "https://example.test/token".parse().unwrap();
        let mut client = Oauth20ClientStd::new(NetHost::default(), endpoint.clone(), client_id);
        client.client_secret = Some(client_secret.into());

        let send = client.post(&endpoint);
        let header = send
            .request
            .headers
            .into_iter()
            .find(|(name, _)| name == "Authorization");

        header.unwrap().1
    }

    #[test]
    fn basic_credentials_are_form_encoded() {
        assert_eq!(
            authorization("client:id", "se+cr%t"),
            "Basic Y2xpZW50JTNBaWQ6c2UlMkJjciUyNXQ="
        );
    }

    #[test]
    fn basic_credentials_keep_unreserved_characters() {
        assert_eq!(
            authorization("client-id.1_a", "aB3~x-y.z_w"),
            "Basic Y2xpZW50LWlkLjFfYTphQjN+eC15Lnpfdw=="
        );
    }

    #[test]
    fn a_request_to_another_path_is_skipped() {
        let redirected = await_redirect_after(b"GET /favicon.ico HTTP/1.1\r\n\r\n", None);
        assert_eq!(redirected, "/cb?code=c&state=s");
    }

    #[test]
    fn a_request_without_code_or_error_is_skipped() {
        let redirected = await_redirect_after(b"GET /cb?state=s HTTP/1.1\r\n\r\n", None);
        assert_eq!(redirected, "/cb?code=c&state=s");
    }

    #[test]
    fn a_request_that_is_not_a_get_is_skipped() {
        let stray = b"POST /cb?code=x&state=y HTTP/1.1\r\n\r\n";
        let redirected = await_redirect_after(stray, None);
        assert_eq!(redirected, "/cb?code=c&state=s");
    }

    #[test]
    fn a_target_outside_origin_form_is_skipped() {
        let stray = b"GET @x.test/cb?code=x&state=y HTTP/1.1\r\n\r\n";
        let redirected = await_redirect_after(stray, None);
        assert_eq!(redirected, "/cb?code=c&state=s");
    }

    #[test]
    fn a_request_line_over_the_cap_is_skipped() {
        let redirected = await_redirect_after(&[b'A'; 16 * 1024], None);
        assert_eq!(redirected, "/cb?code=c&state=s");
    }

    #[test]
    fn a_silent_connection_is_dropped_after_the_read_timeout() {
        let redirected = await_redirect_after(b"", None);
        assert_eq!(redirected, "/cb?code=c&state=s");
    }

    #[test]
    fn a_request_echoing_another_state_is_skipped() {
        let stray = b"GET /cb?code=x&state=forged HTTP/1.1\r\n\r\n";
        let redirected = await_redirect_after(stray, Some(b"s"));
        assert_eq!(redirected, "/cb?code=c&state=s");
    }

    #[test]
    fn a_request_echoing_no_state_is_skipped() {
        let stray = b"GET /cb?error=access_denied HTTP/1.1\r\n\r\n";
        let redirected = await_redirect_after(stray, Some(b"s"));
        assert_eq!(redirected, "/cb?code=c&state=s");
    }

    #[test]
    fn a_redirect_carrying_an_error_is_not_answered_as_a_success() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let redirect_uri: Url = format!("http://127.0.0.1:{port}/cb").parse().unwrap();

        let browser = thread::spawn(move || {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
            stream
                .write_all(b"GET /cb?error=access_denied&state=s HTTP/1.1\r\nHost: x\r\n\r\n")
                .unwrap();
            let mut answer = String::new();
            stream.read_to_string(&mut answer).unwrap();
            answer
        });

        let state = Oauth20State::try_from(&b"s"[..]).unwrap();
        let redirected = oauth20_redirect_await_on(&listener, &redirect_uri, Some(&state)).unwrap();
        let answer = browser.join().unwrap();

        assert_eq!(
            &redirected[Position::BeforePath..],
            "/cb?error=access_denied&state=s"
        );
        assert!(answer.starts_with("HTTP/1.0 200 OK"));
        assert!(!answer.contains("succeeded"), "{answer}");
    }

    #[test]
    fn a_device_lifetime_beyond_the_clock_range_does_not_panic() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let token_endpoint: Url = format!("http://127.0.0.1:{port}/token").parse().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            read_request(&mut stream, b"device_code=device");
            write_token(
                &mut stream,
                r#"{"access_token":"token","token_type":"Bearer"}"#,
            );
        });

        let device = Oauth20DeviceAuthSuccessParams {
            device_code: SecretString::from("device"),
            user_code: String::new(),
            verification_uri: String::new(),
            verification_uri_complete: None,
            expires_in: usize::MAX,
            interval: 0,
        };

        let response = client(token_endpoint).device_access_token_await(&device);

        assert!(matches!(response, Ok(Ok(_))));
        server.join().unwrap();
    }

    #[test]
    fn a_device_interval_beyond_the_lifetime_does_not_outlast_it() {
        let token_endpoint: Url = "http://127.0.0.1:1/token".parse().unwrap();
        let (tx, rx) = mpsc::channel();

        let device = Oauth20DeviceAuthSuccessParams {
            device_code: SecretString::from("device"),
            user_code: String::new(),
            verification_uri: String::new(),
            verification_uri_complete: None,
            expires_in: 1,
            interval: usize::MAX,
        };

        thread::spawn(move || tx.send(client(token_endpoint).device_access_token_await(&device)));

        let response = rx
            .recv_timeout(Duration::from_secs(15))
            .expect("the wait should end with the device code lifetime");

        assert!(matches!(
            response,
            Err(Oauth20ClientError::DeviceCodeExpired)
        ));
    }

    #[test]
    fn each_device_poll_opens_a_fresh_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let token_endpoint: Url = format!("http://127.0.0.1:{port}/token").parse().unwrap();
        let token = r#"{"access_token":"token"}"#;

        let server = thread::spawn(move || {
            let (mut first, _) = listener.accept().unwrap();
            read_request(&mut first, b"device_code=device");
            let pending = r#"{"error":"authorization_pending"}"#;
            let len = pending.len();
            let head = format!("HTTP/1.1 400 Bad Request\r\nContent-Length: {len}\r\n\r\n");
            first.write_all(head.as_bytes()).unwrap();
            first.write_all(pending.as_bytes()).unwrap();

            first
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut byte = [0u8];

            if first.read(&mut byte).unwrap_or(0) == 1 {
                read_request(&mut first, b"device_code=device");
                write_token(&mut first, token);
                return false;
            }

            let (mut second, _) = listener.accept().unwrap();
            read_request(&mut second, b"device_code=device");
            write_token(&mut second, token);
            true
        });

        let device = Oauth20DeviceAuthSuccessParams {
            device_code: SecretString::from("device"),
            user_code: String::new(),
            verification_uri: String::new(),
            verification_uri_complete: None,
            expires_in: 60,
            interval: 1,
        };

        let response = client(token_endpoint).device_access_token_await(&device);

        assert!(matches!(response, Ok(Ok(_))));
        assert!(
            server.join().unwrap(),
            "the second poll reused the first connection"
        );
    }

    /// A flag raised on the client's time host ends the wait at its first
    /// sleep, before any poll.
    #[test]
    fn an_interrupted_device_wait_ends_before_its_first_poll() {
        let token_endpoint: Url = "http://127.0.0.1:1/token".parse().unwrap();
        let mut client = client(token_endpoint);
        let flag = Arc::new(AtomicBool::new(true));
        client.time = TimeHost::interruptible(flag, Duration::from_millis(10));

        let device = Oauth20DeviceAuthSuccessParams {
            device_code: SecretString::from("device"),
            user_code: String::new(),
            verification_uri: String::new(),
            verification_uri_complete: None,
            expires_in: 1800,
            interval: 5,
        };

        let response = client.device_access_token_await(&device);

        assert!(
            matches!(
                response,
                Err(Oauth20ClientError::DeviceAccessTokenAwaitInterrupted(_))
            ),
            "{response:?}"
        );
    }

    #[test]
    fn an_exchange_fails_on_a_silent_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let token_endpoint: Url = format!("http://127.0.0.1:{port}/token").parse().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            read_request(&mut stream, b"refresh_token=r");
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest);
        });

        let mut client = client(token_endpoint);
        client.http().read_timeout = Some(Duration::from_millis(100));

        let params = Oauth20AccessTokenRefreshParams::new("client", "r");
        let refreshed = client.access_token_refresh(params);

        let Err(Oauth20ClientError::AccessTokenRefresh(err)) = refreshed else {
            panic!("expected a refresh error, got {refreshed:?}");
        };

        assert!(
            matches!(
                err,
                Oauth20AccessTokenRefreshError::SendHttpRefresh(HttpSendError::Net(
                    NetError::TimedOut
                ))
            ),
            "{err:?}"
        );

        drop(client);
        server.join().unwrap();
    }

    /// An endpoint accepting the connection and never answering the
    /// ClientHello fails the exchange once the read timeout passed: the
    /// handshake is bounded as the reads are.
    #[test]
    fn a_silent_tls_endpoint_fails_after_the_read_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let token_endpoint: Url = format!("https://127.0.0.1:{port}/token").parse().unwrap();

        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest);
        });

        let (tx, rx) = mpsc::channel();

        thread::spawn(move || {
            let mut client = client(token_endpoint);
            client.http().read_timeout = Some(Duration::from_millis(100));
            let params = Oauth20AccessTokenRefreshParams::new("client", "r");
            let _ = tx.send(client.access_token_refresh(params));
        });

        let refreshed = rx.recv_timeout(Duration::from_secs(2));
        let refreshed = refreshed.expect("still blocked 2 s after a 100 ms read timeout");

        let Err(Oauth20ClientError::AccessTokenRefresh(err)) = refreshed else {
            panic!("expected a refresh error, got {refreshed:?}");
        };

        assert!(
            matches!(
                err,
                Oauth20AccessTokenRefreshError::SendHttpRefresh(HttpSendError::Connect(
                    NetError::TimedOut
                ))
            ),
            "{err:?}"
        );
    }

    #[test]
    fn exchanges_to_one_origin_share_a_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let token_endpoint: Url = format!("http://127.0.0.1:{port}/token").parse().unwrap();
        let revoke_endpoint: Url = format!("http://127.0.0.1:{port}/revoke").parse().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let refresh = read_request(&mut stream, b"refresh_token=r");
            write_token(&mut stream, r#"{"access_token":"t"}"#);
            let revoke = read_request(&mut stream, b"client_id=client");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            (refresh, revoke)
        });

        let mut client = client(token_endpoint);
        client.client_secret = Some("secret".into());

        let params = Oauth20AccessTokenRefreshParams::new("client", "r");
        assert!(matches!(client.access_token_refresh(params), Ok(Ok(_))));

        let params = Oauth20TokenRevokeParams::new("client", "t");
        assert!(matches!(
            client.token_revoke(&revoke_endpoint, params),
            Ok(Ok(()))
        ));

        let (refresh, revoke) = server.join().unwrap();
        let refresh = String::from_utf8(refresh).unwrap();
        let revoke = String::from_utf8(revoke).unwrap();

        assert!(refresh.starts_with("POST /token HTTP/1.1\r\n"), "{refresh}");
        assert!(refresh.contains("\r\nAuthorization: Basic "), "{refresh}");
        assert!(revoke.starts_with("POST /revoke HTTP/1.1\r\n"), "{revoke}");
    }

    #[test]
    fn a_registration_carries_no_client_credentials() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let token_endpoint: Url = format!("http://127.0.0.1:{port}/token").parse().unwrap();
        let register_endpoint: Url = format!("http://127.0.0.1:{port}/register").parse().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let register = read_request(&mut stream, b"}");
            let body = r#"{"client_id":"issued"}"#;
            let len = body.len();
            let response = format!("HTTP/1.1 201 Created\r\nContent-Length: {len}\r\n\r\n{body}");
            stream.write_all(response.as_bytes()).unwrap();
            register
        });

        let mut client = client(token_endpoint);
        client.client_secret = Some("secret".into());

        let params = Oauth20ClientRegisterParams {
            client_name: Some(String::from("app")),
            ..Default::default()
        };

        let registered = client.client_register(&register_endpoint, &params);
        assert!(matches!(registered, Ok(Ok(_))), "{registered:?}");

        let register = String::from_utf8(server.join().unwrap()).unwrap();
        assert!(
            register.starts_with("POST /register HTTP/1.1\r\n"),
            "{register}"
        );
        assert!(
            !register.to_ascii_lowercase().contains("\r\nauthorization:"),
            "{register}"
        );
    }

    /// A client of its own, answering every exchange with a token and
    /// keeping what was sent, as an application host would.
    struct Canned {
        token_endpoint: Url,
        sent: Vec<HttpSendParams>,
        authorization: Option<&'static str>,
    }

    impl Canned {
        /// The `POST` to `endpoint`, carrying the client's `Authorization`
        /// value when it holds one.
        fn authorized(&self, endpoint: &Url) -> HttpSendParams {
            let mut send = oauth20_post(endpoint);

            if let Some(authorization) = self.authorization {
                send.request = send.request.header("Authorization", authorization);
            }

            send
        }

        fn answer<F, T, E>(&mut self, coroutine: F) -> Result<T, Oauth20ClientError>
        where
            F: Future<Output = Result<T, E>>,
            Oauth20ClientError: From<E>,
        {
            let coroutine = pin!(coroutine);
            let mut pump = Pump::<Http, _, _>::new(coroutine, ReadBufferNone::default());

            loop {
                match pump.resume() {
                    PumpState::Yielded {
                        request: HttpYield::Send(params),
                        answer,
                    } => {
                        self.sent.push(params);

                        let response = HttpResponse {
                            status: HttpStatusCode(200),
                            version: String::from("HTTP/1.1"),
                            headers: Vec::new(),
                            body: br#"{"access_token":"t","client_id":"c"}"#.to_vec(),
                        };

                        answer.reply(HttpOutput::Send(Ok(response)));
                    }
                    PumpState::Yielded { .. } => panic!("unexpected streaming request"),
                    PumpState::Complete(output) => return Ok(output?),
                }
            }
        }
    }

    impl Oauth20Client for Canned {
        fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, Oauth20ClientError>
        where
            F: Future<Output = Result<T, E>>,
            Oauth20ClientError: From<E>,
        {
            self.answer(coroutine)
        }

        fn token_endpoint(&self) -> &Url {
            &self.token_endpoint
        }

        fn post(&self, endpoint: &Url) -> HttpSendParams {
            self.authorized(endpoint)
        }
    }

    impl Oauth20ClientAsync for Canned {
        fn run<F, T, E>(
            &mut self,
            coroutine: F,
        ) -> impl Future<Output = Result<T, Oauth20ClientError>> + Send
        where
            F: Future<Output = Result<T, E>> + Send,
            T: Send,
            E: Send,
            Oauth20ClientError: From<E>,
        {
            let output = self.answer(coroutine);
            async move { output }
        }

        fn token_endpoint(&self) -> &Url {
            &self.token_endpoint
        }

        fn post(&self, endpoint: &Url) -> HttpSendParams {
            self.authorized(endpoint)
        }
    }

    fn assert_send<T: Send>(_: &T) {}

    /// Whether `sent` carries an `Authorization` header.
    fn has_authorization(sent: &HttpSendParams) -> bool {
        sent.request
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("Authorization"))
    }

    #[test]
    fn a_registration_posts_none_of_the_credentials_post_adds() {
        let mut client = Canned {
            token_endpoint: "https://example.test/token".parse().unwrap(),
            sent: Vec::new(),
            authorization: Some("Basic Y2xpZW50OnNlY3JldA=="),
        };

        let endpoint: Url = "https://register.test/register".parse().unwrap();
        let params = Oauth20ClientRegisterParams::default();

        let blocking = Oauth20Client::client_register(&mut client, &endpoint, &params);
        assert!(matches!(blocking, Ok(Ok(_))), "{blocking:?}");

        let future = Oauth20ClientAsync::client_register(&mut client, &endpoint, &params);
        let mut context = Context::from_waker(Waker::noop());
        let polled = pin!(future).poll(&mut context);
        assert!(matches!(polled, Poll::Ready(Ok(Ok(_)))), "{polled:?}");

        let params = Oauth20AccessTokenRefreshParams::new("client", "r");
        let refreshed = Oauth20Client::access_token_refresh(&mut client, params);
        assert!(matches!(refreshed, Ok(Ok(_))), "{refreshed:?}");

        let [blocking, future, refresh] = &client.sent[..] else {
            panic!("expected three exchanges, got {}", client.sent.len());
        };

        assert!(!has_authorization(blocking), "{blocking:?}");
        assert!(!has_authorization(future), "{future:?}");
        assert!(has_authorization(refresh), "{refresh:?}");
    }

    #[test]
    fn a_client_of_its_own_runs_the_exchanges() {
        let mut client = Canned {
            token_endpoint: "https://example.test/token".parse().unwrap(),
            sent: Vec::new(),
            authorization: None,
        };

        let params = Oauth20AccessTokenRefreshParams::new("client", "r");
        let blocking = Oauth20Client::access_token_refresh(&mut client, params);
        assert!(matches!(blocking, Ok(Ok(_))));

        let params = Oauth20AccessTokenRefreshParams::new("client", "r");
        let future = Oauth20ClientAsync::access_token_refresh(&mut client, params);
        assert_send(&future);

        let mut context = Context::from_waker(Waker::noop());
        let polled = pin!(future).poll(&mut context);
        assert!(matches!(polled, Poll::Ready(Ok(Ok(_)))));

        let probe = oauth20_post(&client.token_endpoint.clone());
        let probed = Oauth20Client::run(&mut client, http_send(IO, probe));
        assert_eq!(*probed.unwrap().status, 200);

        assert_eq!(client.sent.len(), 3);

        for sent in &client.sent {
            assert_eq!(sent.request.url.as_str(), "https://example.test/token");
            assert!(
                !sent
                    .request
                    .headers
                    .iter()
                    .any(|(name, _)| name == "Authorization")
            );
        }
    }

    #[test]
    fn a_caller_bound_listener_returns_the_redirect() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let redirect_uri: Url = format!("http://127.0.0.1:{port}/cb").parse().unwrap();

        let browser = thread::spawn(move || {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
            stream
                .write_all(b"GET /cb?code=c&state=s HTTP/1.1\r\nHost: x\r\n\r\n")
                .unwrap();
            let mut answer = String::new();
            stream.read_to_string(&mut answer).unwrap();
            answer
        });

        let redirected = oauth20_redirect_await_on(&listener, &redirect_uri, None).unwrap();
        assert_eq!(
            redirected.as_str(),
            format!("http://127.0.0.1:{port}/cb?code=c&state=s")
        );
        assert!(browser.join().unwrap().starts_with("HTTP/1.0 200 OK"));
    }

    /// The same network failure reads the same whatever the exchange, and
    /// a refusal, before or after any byte, reads as none.
    #[test]
    fn http_send_error_tells_the_network_from_a_refusal() {
        let token_endpoint: Url = "http://127.0.0.1:1/token".parse().unwrap();
        let params = Oauth20AccessTokenRefreshParams::new("client", "r");
        let err = client(token_endpoint).access_token_refresh(params);
        let err = err.unwrap_err();
        assert!(
            matches!(err.http_send_error(), Some(HttpSendError::Connect(_))),
            "{err:?}"
        );

        let lost = HttpSendError::Net(NetError::Eof);
        let err = Oauth20ClientError::from(Oauth20TokenRevokeError::SendHttpRevoke(lost));
        assert!(matches!(
            err.http_send_error(),
            Some(HttpSendError::Net(NetError::Eof))
        ));

        let ftp: Url = "ftp://example.test/token".parse().unwrap();
        let params = Oauth20AccessTokenRefreshParams::new("client", "r");
        let err = client(ftp).access_token_refresh(params).unwrap_err();
        assert!(err.http_send_error().is_none(), "{err:?}");

        let transport = HttpClientError::Send(HttpSendError::Net(NetError::Interrupted));
        let err = Oauth20ClientError::Transport(Box::new(transport));
        assert!(matches!(
            err.http_send_error(),
            Some(HttpSendError::Net(NetError::Interrupted))
        ));

        assert!(
            Oauth20ClientError::DeviceCodeExpired
                .http_send_error()
                .is_none()
        );
        let refused = Oauth20ClientError::HttpSend(HttpSendError::UrlMissingHost);
        assert!(refused.http_send_error().is_none());
    }

    /// The std client offers `http/1.1` through ALPN, and its `Debug`
    /// shows neither its secret nor the credentials of its endpoint.
    #[test]
    fn std_client_offers_http11_and_debug_hides_its_secrets() {
        let endpoint: Url = "https://alice:hunter2@example.test/token?key=s3cr3t"
            .parse()
            .unwrap();
        let mut client = client(endpoint);
        client.client_secret = Some("p4ssw0rd".into());

        assert_eq!(client.http().layer().alpn, ["http/1.1"]);

        let debug = format!("{client:?}");
        assert!(debug.contains("[REDACTED]@example.test/token?key=[REDACTED]"));
        assert!(debug.contains("\"client\""), "{debug}");

        for secret in ["alice", "hunter2", "s3cr3t", "p4ssw0rd"] {
            assert!(!debug.contains(secret), "{secret} in {debug}");
        }
    }

    /// The top message of each chain says its own level once: none
    /// repeats the message of an error its `source` chain returns
    /// (GUIDELINES crate-009).
    #[test]
    fn no_error_message_repeats_its_source() {
        use alloc::{boxed::Box, string::ToString, vec};

        use crate::{
            rfc6749::access_token_request::Oauth20AccessTokenRequestError,
            rfc7591::register::Oauth20ClientRegisterError,
        };

        let json = || serde_json::from_str::<u8>("x").unwrap_err();
        let lost = || HttpSendError::Connect(NetError::Eof);

        #[allow(unused_mut)]
        let mut errors: Vec<Box<dyn Error>> = vec![
            Box::new(Oauth20ClientRegisterError::SerializeParams(json())),
            Box::new(Oauth20ClientError::from(
                Oauth20ClientRegisterError::SerializeParams(json()),
            )),
            Box::new(Oauth20AccessTokenRequestError::SendHttpRequest(lost())),
            Box::new(Oauth20ClientError::from(
                Oauth20AccessTokenRequestError::SendHttpRequest(lost()),
            )),
            Box::new(Oauth20DeviceAccessTokenAwaitError::Interrupted(
                TimeInterrupted,
            )),
            Box::new(Oauth20ClientError::from(
                Oauth20DeviceAccessTokenAwaitError::Interrupted(TimeInterrupted),
            )),
        ];

        #[cfg(feature = "jwt-bearer")]
        {
            use crate::rfc7523::assertion::{Oauth20JwtBearerKey, Oauth20JwtBearerSignError};

            let key = Oauth20JwtBearerKey::from_pkcs8_der(b"not a key").unwrap_err();
            errors.push(Box::new(key));
            errors.push(Box::new(Oauth20JwtBearerSignError::Serialize(json())));
        }

        for err in errors {
            let top = err.to_string();
            let mut cur = err.source();

            while let Some(source) = cur {
                assert!(
                    !top.contains(&source.to_string()),
                    "{top:?} repeats {source}"
                );
                cur = source.source();
            }
        }
    }
}

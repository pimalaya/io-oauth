//! Access token refresh (RFC 6749 section 6).
//!
//! Trades a refresh token for a fresh access token against the token
//! endpoint, whatever grant issued the refresh token.
//!
//! # Example
//!
//! The coroutine asks one [`HttpSend`] of its host, which the crate root
//! shows answering it.
//!
//! ```rust
//! use io_free::io::Io;
//! use io_http::{
//!     coroutine::{Http, HttpSendParams},
//!     rfc9110::request::HttpRequest,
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
//! let params = Oauth20AccessTokenRefreshParams::new("id", "token");
//! let send = HttpSendParams::new(request);
//! let io = Io::<Http>::new();
//! let coroutine = oauth20_access_token_refresh(io, send, params);
//! # drop(coroutine);
//! ```
//!
//! [`HttpSend`]: io_http::coroutine::HttpSend

use core::{error::Error, fmt, future::Future};

use alloc::{
    borrow::Cow,
    collections::BTreeSet,
    string::{String, ToString},
    vec::Vec,
};

use io_free::{io::Io, vocab::Yields};
use io_http::{
    coroutine::{HttpSend, HttpSendError, HttpSendParams},
    rfc3986::redact::HttpUrlLog,
};
use log::{debug, trace};
use secrecy::{ExposeSecret, SecretString};
use url::{Url, form_urlencoded::Serializer};

use crate::{
    rfc6749::issue_access_token::Oauth20AccessTokenResponse,
    send::{
        OAUTH20_FORM, Oauth20SendError, oauth20_redirect_debug, oauth20_send_body,
        oauth20_token_send,
    },
};

/// Errors that can occur during the coroutine progression.
pub enum Oauth20AccessTokenRefreshError {
    /// The HTTP request could not be sent.
    SendHttpRefresh(HttpSendError),
    /// The HTTP response could not be parsed.
    ParseHttpResponse(serde_json::Error),
    /// The server answered an error status without an OAuth error body.
    Status(u16),
    /// The server answered with an unexpected redirection.
    Redirect {
        /// The redirection target URL.
        url: Url,
        /// The redirection HTTP status code.
        code: u16,
    },
}

impl fmt::Display for Oauth20AccessTokenRefreshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SendHttpRefresh(err) => fmt::Display::fmt(err, f),
            Self::ParseHttpResponse(err) => fmt::Display::fmt(err, f),
            Self::Status(status) => write!(f, "Unexpected access token refresh status {status}"),
            Self::Redirect { url, code } => {
                write!(
                    f,
                    "Unexpected redirection {code} to {}",
                    HttpUrlLog(url.as_str())
                )
            }
        }
    }
}

impl Error for Oauth20AccessTokenRefreshError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SendHttpRefresh(err) => err.source(),
            Self::ParseHttpResponse(err) => err.source(),
            Self::Status(_) | Self::Redirect { .. } => None,
        }
    }
}

impl From<HttpSendError> for Oauth20AccessTokenRefreshError {
    fn from(err: HttpSendError) -> Self {
        Self::SendHttpRefresh(err)
    }
}

impl From<serde_json::Error> for Oauth20AccessTokenRefreshError {
    fn from(err: serde_json::Error) -> Self {
        Self::ParseHttpResponse(err)
    }
}

impl fmt::Debug for Oauth20AccessTokenRefreshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SendHttpRefresh(inner) => f.debug_tuple("SendHttpRefresh").field(inner).finish(),
            Self::ParseHttpResponse(inner) => {
                f.debug_tuple("ParseHttpResponse").field(inner).finish()
            }
            Self::Status(inner) => f.debug_tuple("Status").field(inner).finish(),
            Self::Redirect { url, code } => oauth20_redirect_debug(f, url, *code),
        }
    }
}

impl Oauth20SendError for Oauth20AccessTokenRefreshError {
    fn status(code: u16) -> Self {
        Self::Status(code)
    }

    fn redirect(url: Url, code: u16) -> Self {
        Self::Redirect { url, code }
    }
}

/// Refreshes an access token.
///
/// `send` carries the request to the token endpoint: the form body and its
/// content type are set here.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-6>
pub fn oauth20_access_token_refresh<V: Yields<HttpSend>>(
    io: Io<V>,
    send: HttpSendParams,
    params: Oauth20AccessTokenRefreshParams<'_>,
) -> impl Future<Output = Result<Oauth20AccessTokenResponse, Oauth20AccessTokenRefreshError>> + use<V>
{
    debug!("prepare access token refresh request");
    trace!("url: {}", HttpUrlLog(send.request.url.as_str()));

    let send = oauth20_send_body(send, OAUTH20_FORM, params.to_body());
    oauth20_token_send(io, send, "access token refresh")
}

/// The refresh access token request parameters.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-6>
#[derive(Debug)]
pub struct Oauth20AccessTokenRefreshParams<'a> {
    /// The client identifier.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-2.2>
    pub client_id: String,
    /// The client secret, for confidential clients.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-2.3.1>
    pub client_secret: Option<SecretString>,
    /// The refresh token issued with the original grant.
    pub refresh_token: SecretString,
    /// The requested scope, narrowing the original one at most.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-3.3>
    pub scopes: BTreeSet<Cow<'a, str>>,
}

impl<'a> Oauth20AccessTokenRefreshParams<'a> {
    /// Builds params from a client id and refresh token, no secret nor scope.
    pub fn new(client_id: impl ToString, refresh_token: impl Into<SecretString>) -> Self {
        Self {
            client_id: client_id.to_string(),
            client_secret: None,
            refresh_token: refresh_token.into(),
            scopes: BTreeSet::new(),
        }
    }

    /// Serializes the params into the form-urlencoded request body.
    ///
    /// Exposes the client secret and the refresh token.
    pub fn to_serializer(&self) -> Serializer<'a, String> {
        let mut serializer = Serializer::new(String::new());

        serializer.append_pair("grant_type", "refresh_token");
        serializer.append_pair("client_id", &self.client_id);

        if let Some(secret) = &self.client_secret {
            serializer.append_pair("client_secret", secret.expose_secret());
        }

        serializer.append_pair("refresh_token", self.refresh_token.expose_secret());

        if !self.scopes.is_empty() {
            let mut scope = String::new();
            let mut glue = "";

            for token in &self.scopes {
                scope.push_str(glue);
                scope.push_str(token);
                glue = " ";
            }

            serializer.append_pair("scope", &scope);
        }

        serializer
    }

    /// Builds the form-urlencoded request body.
    ///
    /// Exposes the client secret and the refresh token.
    pub fn to_body(&self) -> Vec<u8> {
        self.to_serializer().finish().into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use crate::{
        rfc6749::refresh_access_token::*,
        script::{IO, SECRET_URL, assert_redirect_redacted, logged, post, script, secret_redirect},
    };

    #[test]
    fn an_error_status_without_oauth_body_returns_its_status() {
        let send = post("https://example.test/token");
        let params = Oauth20AccessTokenRefreshParams::new("client", "token");
        let coroutine = oauth20_access_token_refresh(IO, send, params);
        let result = script(coroutine, vec![crate::script::send(503, b"")]).output;

        assert!(matches!(
            result,
            Err(Oauth20AccessTokenRefreshError::Status(503))
        ));
    }

    #[test]
    fn a_redirect_shows_no_secret() {
        let (result, logs) = logged(|| {
            let send = post(SECRET_URL);
            let params = Oauth20AccessTokenRefreshParams::new("client", "token");
            let coroutine = oauth20_access_token_refresh(IO, send, params);
            script(coroutine, secret_redirect()).output
        });

        let Err(err @ Oauth20AccessTokenRefreshError::Redirect { .. }) = result else {
            panic!("expected a redirect, got {result:?}");
        };

        assert_redirect_redacted(&err, &logs);
    }
}

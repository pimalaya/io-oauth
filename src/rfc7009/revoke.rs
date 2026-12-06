//! Token revocation request and response (RFC 7009 section 2).
//!
//! Posts a token to the revocation endpoint advertised by the RFC 8414
//! server metadata. The server answers 200 whether or not the token was
//! valid, so success only means the token is unusable now.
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
//! use io_oauth::rfc7009::revoke::*;
//! use url::Url;
//!
//! let request = HttpRequest {
//!     method: "POST".into(),
//!     url: Url::parse("https://example.com/revoke").unwrap(),
//!     headers: Vec::new(),
//!     body: Vec::new(),
//! };
//!
//! let mut params = Oauth20TokenRevokeParams::new("id", "token");
//! params.token_type_hint = Some(Oauth20TokenTypeHint::RefreshToken);
//!
//! let send = HttpSendParams::new(request);
//! let io = Io::<Http>::new();
//! let coroutine = oauth20_token_revoke(io, send, params);
//! # drop(coroutine);
//! ```
//!
//! [`HttpSend`]: io_http::coroutine::HttpSend

use core::{error::Error, fmt, future::Future};

use alloc::{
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
use serde::Deserialize;
use url::{Url, form_urlencoded::Serializer};

use crate::send::{
    OAUTH20_FORM, Oauth20SendError, oauth20_redirect_debug, oauth20_send, oauth20_send_body,
};

/// The revocation response: done, or the params of a rejected request.
pub type Oauth20TokenRevokeResponse = Result<(), Oauth20TokenRevokeErrorParams>;

/// Errors that can occur during the coroutine progression.
pub enum Oauth20TokenRevokeError {
    /// The HTTP request could not be sent.
    SendHttpRevoke(HttpSendError),
    /// The server answered an error status without an OAuth error body.
    ///
    /// A 503 asks the client to retry later.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc7009#section-2.2.1>
    Status(u16),
    /// The server answered with an unexpected redirection.
    Redirect {
        /// The redirection target URL.
        url: Url,
        /// The redirection HTTP status code.
        code: u16,
    },
}

impl fmt::Display for Oauth20TokenRevokeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SendHttpRevoke(err) => fmt::Display::fmt(err, f),
            Self::Status(status) => write!(f, "Unexpected token revocation status {status}"),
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

impl Error for Oauth20TokenRevokeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SendHttpRevoke(err) => err.source(),
            Self::Status(_) | Self::Redirect { .. } => None,
        }
    }
}

impl From<HttpSendError> for Oauth20TokenRevokeError {
    fn from(err: HttpSendError) -> Self {
        Self::SendHttpRevoke(err)
    }
}

impl fmt::Debug for Oauth20TokenRevokeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SendHttpRevoke(inner) => f.debug_tuple("SendHttpRevoke").field(inner).finish(),
            Self::Status(inner) => f.debug_tuple("Status").field(inner).finish(),
            Self::Redirect { url, code } => oauth20_redirect_debug(f, url, *code),
        }
    }
}

impl Oauth20SendError for Oauth20TokenRevokeError {
    fn status(code: u16) -> Self {
        Self::Status(code)
    }

    fn redirect(url: Url, code: u16) -> Self {
        Self::Redirect { url, code }
    }
}

/// Revokes a token.
///
/// `send` carries the request to the revocation endpoint: the form body
/// and its content type are set here. A success status means the token is
/// revoked, whether or not it was valid.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc7009#section-2>
pub fn oauth20_token_revoke<V: Yields<HttpSend>>(
    io: Io<V>,
    send: HttpSendParams,
    params: Oauth20TokenRevokeParams,
) -> impl Future<Output = Result<Oauth20TokenRevokeResponse, Oauth20TokenRevokeError>> + use<V> {
    debug!("prepare token revocation request");
    trace!("url: {}", HttpUrlLog(send.request.url.as_str()));

    let send = oauth20_send_body(send, OAUTH20_FORM, params.to_body());

    async move {
        let sent = oauth20_send::<_, Oauth20TokenRevokeErrorParams, Oauth20TokenRevokeError>(
            io,
            send,
            "token revocation",
        );
        Ok(sent.await?.map(|_| ()))
    }
}

/// The token revocation request parameters.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc7009#section-2.1>
#[derive(Debug)]
pub struct Oauth20TokenRevokeParams {
    /// The client identifier.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-2.2>
    pub client_id: String,
    /// The client secret, for confidential clients.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-2.3.1>
    pub client_secret: Option<SecretString>,
    /// The token to revoke.
    pub token: SecretString,
    /// The kind of `token`, sparing the server a lookup.
    pub token_type_hint: Option<Oauth20TokenTypeHint>,
}

impl Oauth20TokenRevokeParams {
    /// Builds params from a client id and token, no secret nor hint.
    pub fn new(client_id: impl ToString, token: impl Into<SecretString>) -> Self {
        Self {
            client_id: client_id.to_string(),
            client_secret: None,
            token: token.into(),
            token_type_hint: None,
        }
    }

    /// Serializes the params into the form-urlencoded request body.
    pub fn to_serializer(&self) -> Serializer<'static, String> {
        let mut serializer = Serializer::new(String::new());

        serializer.append_pair("token", self.token.expose_secret());

        if let Some(hint) = self.token_type_hint {
            serializer.append_pair("token_type_hint", hint.as_str());
        }

        serializer.append_pair("client_id", &self.client_id);

        if let Some(secret) = &self.client_secret {
            serializer.append_pair("client_secret", secret.expose_secret());
        }

        serializer
    }

    /// Builds the form-urlencoded request body.
    ///
    /// Exposes the token and the client secret.
    pub fn to_body(&self) -> Vec<u8> {
        self.to_serializer().finish().into_bytes()
    }
}

/// The kind of token a revocation request carries.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc7009#section-2.1>
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Oauth20TokenTypeHint {
    /// An access token.
    AccessToken,
    /// A refresh token, revoking the grant's access tokens too when the
    /// server supports it.
    RefreshToken,
}

impl Oauth20TokenTypeHint {
    /// Returns the hint's wire value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AccessToken => "access_token",
            Self::RefreshToken => "refresh_token",
        }
    }
}

/// The error revocation response.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc7009#section-2.2.1>
#[derive(Clone, Debug, Deserialize)]
pub struct Oauth20TokenRevokeErrorParams {
    /// A single ASCII error code.
    pub error: Oauth20TokenRevokeErrorCode,
    /// Human-readable text explaining the error.
    pub error_description: Option<String>,
    /// A URI to a human-readable page about the error.
    pub error_uri: Option<String>,
}

/// Parses error params from JSON bytes.
impl TryFrom<&[u8]> for Oauth20TokenRevokeErrorParams {
    type Error = serde_json::Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        serde_json::from_slice(bytes)
    }
}

/// The error code of the [`Oauth20TokenRevokeErrorParams`].
#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Oauth20TokenRevokeErrorCode {
    /// Client authentication failed.
    InvalidClient,
    /// The request is malformed or missing a required parameter.
    InvalidRequest,
    /// The client may not revoke tokens issued to another client.
    UnauthorizedClient,
    /// The server does not support revoking this kind of token.
    UnsupportedTokenType,
    /// Any unregistered code, kept for provider-specific extensions.
    #[serde(other)]
    Unknown,
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec};

    use crate::{
        rfc7009::revoke::*,
        script::{IO, SECRET_URL, assert_redirect_redacted, logged, post, script, secret_redirect},
    };

    fn revoke(
        status: u16,
        body: &str,
    ) -> Result<Oauth20TokenRevokeResponse, Oauth20TokenRevokeError> {
        let send = post("https://example.test/revoke");
        let params = Oauth20TokenRevokeParams::new("client", "token");
        let coroutine = oauth20_token_revoke(IO, send, params);
        script(
            coroutine,
            vec![crate::script::send(status, body.as_bytes())],
        )
        .output
    }

    #[test]
    fn params_send_the_hint_and_client_id() {
        let mut params = Oauth20TokenRevokeParams::new("client", "tok en");
        params.token_type_hint = Some(Oauth20TokenTypeHint::RefreshToken);

        assert_eq!(
            String::from_utf8(params.to_body()).unwrap(),
            "token=tok+en&token_type_hint=refresh_token&client_id=client"
        );
    }

    #[test]
    fn ok_status_revokes() {
        assert!(matches!(revoke(200, ""), Ok(Ok(()))));
    }

    #[test]
    fn error_body_returns_its_code() {
        let Ok(Err(err)) = revoke(400, r#"{"error":"unsupported_token_type"}"#) else {
            panic!("expected an error response");
        };

        assert_eq!(err.error, Oauth20TokenRevokeErrorCode::UnsupportedTokenType);
    }

    #[test]
    fn unavailable_without_body_returns_its_status() {
        assert!(matches!(
            revoke(503, ""),
            Err(Oauth20TokenRevokeError::Status(503))
        ));
    }

    #[test]
    fn a_redirect_shows_no_secret() {
        let (result, logs) = logged(|| {
            let send = post(SECRET_URL);
            let params = Oauth20TokenRevokeParams::new("client", "token");
            let coroutine = oauth20_token_revoke(IO, send, params);
            script(coroutine, secret_redirect()).output
        });

        let Err(err @ Oauth20TokenRevokeError::Redirect { .. }) = result else {
            panic!("expected a redirect, got {result:?}");
        };

        assert_redirect_redacted(&err, &logs);
    }
}

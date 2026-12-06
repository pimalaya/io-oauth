//! Client credentials grant (RFC 6749 section 4.4).
//!
//! Requests an access token with the client's own credentials, for
//! machine-to-machine access without any end user involved. The grant
//! issues no refresh token: the client repeats the request on expiry.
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
//! use io_oauth::rfc6749::client_credentials::*;
//! use url::Url;
//!
//! let request = HttpRequest {
//!     method: "POST".into(),
//!     url: Url::parse("https://example.com/token").unwrap(),
//!     headers: Vec::new(),
//!     body: Vec::new(),
//! };
//!
//! let params = Oauth20ClientCredentialsRequestParams::default();
//! let send = HttpSendParams::new(request);
//! let io = Io::<Http>::new();
//! let coroutine = oauth20_client_credentials_request(io, send, params);
//! # drop(coroutine);
//! ```
//!
//! [`HttpSend`]: io_http::coroutine::HttpSend

use core::{fmt, future::Future};

use alloc::{
    borrow::Cow,
    collections::BTreeSet,
    string::{String, ToString},
};

use io_free::{io::Io, vocab::Yields};
use io_http::{
    coroutine::{HttpSend, HttpSendError, HttpSendParams},
    rfc3986::redact::HttpUrlLog,
};
use log::{debug, trace};
use thiserror::Error;
use url::{Url, form_urlencoded::Serializer};

use crate::{
    rfc6749::issue_access_token::Oauth20AccessTokenResponse,
    send::{
        OAUTH20_FORM, Oauth20SendError, oauth20_redirect_debug, oauth20_send_body,
        oauth20_token_send,
    },
};

/// The client credentials grant request parameters.
///
/// The client is authenticated by the token endpoint (typically an HTTP Basic
/// `Authorization` header), so the body only carries the grant type and scope.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-4.4.2>
#[derive(Debug, Default)]
pub struct Oauth20ClientCredentialsRequestParams<'a> {
    /// The scope of the access request.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-3.3>
    pub scope: BTreeSet<Cow<'a, str>>,
}

impl<'a> Oauth20ClientCredentialsRequestParams<'a> {
    /// Serializes the params into the form-urlencoded request body.
    pub fn to_serializer(&self) -> Serializer<'a, String> {
        let mut serializer = Serializer::new(String::new());

        serializer.append_pair("grant_type", "client_credentials");

        if !self.scope.is_empty() {
            let mut scope = String::new();
            let mut glue = "";

            for token in &self.scope {
                scope.push_str(glue);
                scope.push_str(token);
                glue = " ";
            }

            serializer.append_pair("scope", &scope);
        }

        serializer
    }
}

impl fmt::Display for Oauth20ClientCredentialsRequestParams<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_serializer().finish())
    }
}

/// Errors that can occur during the coroutine progression.
#[derive(Error)]
pub enum Oauth20ClientCredentialsRequestError {
    /// The HTTP request could not be sent.
    #[error(transparent)]
    SendHttpRequest(#[from] HttpSendError),
    /// The HTTP response could not be parsed.
    #[error(transparent)]
    ParseHttpResponse(#[from] serde_json::Error),
    /// The server answered an error status without an OAuth error body.
    #[error("Unexpected client credentials status {0}")]
    Status(u16),
    /// The server answered with an unexpected redirection.
    #[error("Unexpected redirection {code} to {}", HttpUrlLog(.url.as_str()))]
    Redirect {
        /// The redirection target URL.
        url: Url,
        /// The redirection HTTP status code.
        code: u16,
    },
}

impl fmt::Debug for Oauth20ClientCredentialsRequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SendHttpRequest(inner) => f.debug_tuple("SendHttpRequest").field(inner).finish(),
            Self::ParseHttpResponse(inner) => {
                f.debug_tuple("ParseHttpResponse").field(inner).finish()
            }
            Self::Status(inner) => f.debug_tuple("Status").field(inner).finish(),
            Self::Redirect { url, code } => oauth20_redirect_debug(f, url, *code),
        }
    }
}

impl Oauth20SendError for Oauth20ClientCredentialsRequestError {
    fn status(code: u16) -> Self {
        Self::Status(code)
    }

    fn redirect(url: Url, code: u16) -> Self {
        Self::Redirect { url, code }
    }
}

/// Requests an access token with the client credentials grant.
///
/// `send` carries the request to the token endpoint, the client
/// authentication among its headers: the form body and its content type
/// are set here. The grant issues no refresh token: the client repeats the
/// request when the token expires.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-4.4>
pub fn oauth20_client_credentials_request<V: Yields<HttpSend>>(
    io: Io<V>,
    send: HttpSendParams,
    params: Oauth20ClientCredentialsRequestParams<'_>,
) -> impl Future<Output = Result<Oauth20AccessTokenResponse, Oauth20ClientCredentialsRequestError>>
+ use<V> {
    debug!("prepare client credentials request");
    trace!("url: {}", HttpUrlLog(send.request.url.as_str()));

    let body = params.to_string().into_bytes();
    let send = oauth20_send_body(send, OAUTH20_FORM, body);
    oauth20_token_send(io, send, "client credentials")
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use crate::{
        rfc6749::client_credentials::*,
        script::{
            IO, SECRET_URL, assert_redirect_redacted, logged, post, response, script,
            secret_redirect,
        },
    };

    #[test]
    fn an_error_status_without_oauth_body_returns_its_status() {
        let send = post("https://example.test/token");
        let params = Oauth20ClientCredentialsRequestParams::default();
        let coroutine = oauth20_client_credentials_request(IO, send, params);
        let (result, _) = script(coroutine, vec![Ok(response(503, &[], ""))]);

        assert!(matches!(
            result,
            Err(Oauth20ClientCredentialsRequestError::Status(503))
        ));
    }

    #[test]
    fn a_redirect_shows_no_secret() {
        let (result, logs) = logged(|| {
            let send = post(SECRET_URL);
            let params = Oauth20ClientCredentialsRequestParams::default();
            let coroutine = oauth20_client_credentials_request(IO, send, params);
            script(coroutine, secret_redirect()).0
        });

        let Err(err @ Oauth20ClientCredentialsRequestError::Redirect { .. }) = result else {
            panic!("expected a redirect, got {result:?}");
        };

        assert_redirect_redacted(&err, &logs);
    }
}

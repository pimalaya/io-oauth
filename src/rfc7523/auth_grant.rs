//! JWT bearer authorization grant (RFC 7523 section 2.1).
//!
//! Exchanges a signed JWT assertion for an access token with
//! `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`: the
//! assertion itself is the authorization grant, no end user round
//! trip involved. This is the Google service account flow: `iss` is
//! the service account email, `aud` the token endpoint, the requested
//! scopes ride in the `scope` claim, and `sub` names the impersonated
//! user for domain-wide delegation. The assertion comes from the
//! assertion sibling module, or from any external signer.
//!
//! The coroutine follows the client credentials naming
//! (`oauth20_client_credentials_request`): the target is the JWT bearer
//! grant, the verb the token request performed with it.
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
//! use io_oauth::rfc7523::auth_grant::*;
//! use url::Url;
//!
//! let request = HttpRequest {
//!     method: "POST".into(),
//!     url: Url::parse("https://oauth2.googleapis.com/token").unwrap(),
//!     headers: Vec::new(),
//!     body: Vec::new(),
//! };
//!
//! let params = Oauth20JwtBearerGrantRequestParams {
//!     assertion: "eyJhbGciOiJSUzI1NiJ9.….…".into(),
//!     scope: Default::default(),
//! };
//!
//! let send = HttpSendParams::new(request);
//! let io = Io::<Http>::new();
//! let coroutine = oauth20_jwt_bearer_grant_request(io, send, params);
//! # drop(coroutine);
//! ```
//!
//! [`HttpSend`]: io_http::coroutine::HttpSend

use core::{error::Error, fmt, future::Future};

use alloc::{borrow::Cow, collections::BTreeSet, string::String, vec::Vec};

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

/// The JWT bearer grant request parameters.
///
/// The assertion is the grant: no client secret nor other client
/// authentication rides along. The optional `scope` request parameter
/// stays available for providers reading scopes from the body;
/// Google ignores it and reads the `scope` claim instead.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc7523#section-2.1>
#[derive(Debug)]
pub struct Oauth20JwtBearerGrantRequestParams<'a> {
    /// The compact JWS assertion used as the authorization grant.
    pub assertion: SecretString,
    /// The scope of the access request.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-3.3>
    pub scope: BTreeSet<Cow<'a, str>>,
}

impl<'a> Oauth20JwtBearerGrantRequestParams<'a> {
    /// Serializes the params into the form-urlencoded request body.
    ///
    /// Exposes the assertion.
    pub fn to_serializer(&self) -> Serializer<'a, String> {
        let mut serializer = Serializer::new(String::new());

        serializer.append_pair("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer");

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

        serializer.append_pair("assertion", self.assertion.expose_secret());

        serializer
    }

    /// Builds the form-urlencoded request body.
    ///
    /// Exposes the assertion.
    pub fn to_body(&self) -> Vec<u8> {
        self.to_serializer().finish().into_bytes()
    }
}

/// Errors that can occur during the coroutine progression.
pub enum Oauth20JwtBearerGrantRequestError {
    /// The HTTP request could not be sent.
    SendHttpRequest(HttpSendError),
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

impl fmt::Display for Oauth20JwtBearerGrantRequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SendHttpRequest(err) => fmt::Display::fmt(err, f),
            Self::ParseHttpResponse(err) => fmt::Display::fmt(err, f),
            Self::Status(status) => write!(f, "Unexpected JWT bearer grant status {status}"),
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

impl Error for Oauth20JwtBearerGrantRequestError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SendHttpRequest(err) => err.source(),
            Self::ParseHttpResponse(err) => err.source(),
            Self::Status(_) | Self::Redirect { .. } => None,
        }
    }
}

impl From<HttpSendError> for Oauth20JwtBearerGrantRequestError {
    fn from(err: HttpSendError) -> Self {
        Self::SendHttpRequest(err)
    }
}

impl From<serde_json::Error> for Oauth20JwtBearerGrantRequestError {
    fn from(err: serde_json::Error) -> Self {
        Self::ParseHttpResponse(err)
    }
}

impl fmt::Debug for Oauth20JwtBearerGrantRequestError {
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

impl Oauth20SendError for Oauth20JwtBearerGrantRequestError {
    fn status(code: u16) -> Self {
        Self::Status(code)
    }

    fn redirect(url: Url, code: u16) -> Self {
        Self::Redirect { url, code }
    }
}

/// Requests an access token with the JWT bearer authorization grant.
///
/// `send` carries the request to the token endpoint: the form body and its
/// content type are set here. Like the client credentials grant, no
/// refresh token is issued: the client signs a fresh assertion and repeats
/// the request on expiry.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc7523#section-2.1>
pub fn oauth20_jwt_bearer_grant_request<V: Yields<HttpSend>>(
    io: Io<V>,
    send: HttpSendParams,
    params: Oauth20JwtBearerGrantRequestParams<'_>,
) -> impl Future<Output = Result<Oauth20AccessTokenResponse, Oauth20JwtBearerGrantRequestError>> + use<V>
{
    debug!("prepare JWT bearer grant request");
    trace!("url: {}", HttpUrlLog(send.request.url.as_str()));

    let send = oauth20_send_body(send, OAUTH20_FORM, params.to_body());
    oauth20_token_send(io, send, "JWT bearer grant")
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec};

    use crate::{
        rfc7523::auth_grant::*,
        script::{IO, SECRET_URL, assert_redirect_redacted, logged, post, script, secret_redirect},
    };

    #[test]
    fn an_error_status_without_oauth_body_returns_its_status() {
        let send = post("https://example.test/token");

        let params = Oauth20JwtBearerGrantRequestParams {
            assertion: "aaa.bbb.ccc".into(),
            scope: Default::default(),
        };

        let coroutine = oauth20_jwt_bearer_grant_request(IO, send, params);
        let result = script(coroutine, vec![crate::script::send(503, b"")]).output;

        assert!(matches!(
            result,
            Err(Oauth20JwtBearerGrantRequestError::Status(503))
        ));
    }

    #[test]
    fn a_redirect_shows_no_secret() {
        let (result, logs) = logged(|| {
            let send = post(SECRET_URL);

            let params = Oauth20JwtBearerGrantRequestParams {
                assertion: "aaa.bbb.ccc".into(),
                scope: Default::default(),
            };

            let coroutine = oauth20_jwt_bearer_grant_request(IO, send, params);
            script(coroutine, secret_redirect()).output
        });

        let Err(err @ Oauth20JwtBearerGrantRequestError::Redirect { .. }) = result else {
            panic!("expected a redirect, got {result:?}");
        };

        assert_redirect_redacted(&err, &logs);
    }

    #[test]
    fn params_serialize_to_form_body() {
        let params = Oauth20JwtBearerGrantRequestParams {
            assertion: "aaa.bbb.ccc".into(),
            scope: ["https://mail.google.com/".into()].into(),
        };

        assert_eq!(
            String::from_utf8(params.to_body()).unwrap(),
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer\
             &scope=https%3A%2F%2Fmail.google.com%2F\
             &assertion=aaa.bbb.ccc"
        );
    }

    #[test]
    fn params_serialize_without_empty_scope() {
        let params = Oauth20JwtBearerGrantRequestParams {
            assertion: "aaa.bbb.ccc".into(),
            scope: Default::default(),
        };

        assert_eq!(
            String::from_utf8(params.to_body()).unwrap(),
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer\
             &assertion=aaa.bbb.ccc"
        );
    }
}

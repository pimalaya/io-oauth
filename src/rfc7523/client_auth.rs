//! JWT client authentication on the client credentials grant
//! (RFC 7523 section 2.2).
//!
//! Requests an access token with `grant_type=client_credentials`,
//! authenticating the client with a signed JWT assertion
//! (`client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`)
//! instead of a client secret. This is the Microsoft certificate
//! credentials flow: `client_id` rides in the body, the assertion's
//! `iss` and `sub` are both the application (client) id, its `aud` is
//! the token endpoint, its header carries the certificate `x5t`
//! thumbprint, and `scope` is the resource `.default` scope. The
//! assertion comes from the assertion sibling module, or from any
//! external signer.
//!
//! The coroutine follows the client credentials naming
//! (`oauth20_client_credentials_request`), prefixed by the JWT bearer
//! family it belongs to.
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
//! use io_oauth::rfc7523::client_auth::*;
//! use url::Url;
//!
//! let url = "https://login.microsoftonline.com/tenant-id/oauth2/v2.0/token";
//! let request = HttpRequest {
//!     method: "POST".into(),
//!     url: Url::parse(url).unwrap(),
//!     headers: Vec::new(),
//!     body: Vec::new(),
//! };
//!
//! let params = Oauth20JwtBearerClientCredentialsRequestParams {
//!     client_id: Some("app-client-id".into()),
//!     scope: ["https://graph.microsoft.com/.default".into()].into(),
//!     client_assertion: "eyJhbGciOiJSUzI1NiJ9.….…".into(),
//! };
//!
//! let io = Io::<Http>::new();
//! let send = HttpSendParams::new(request);
//! let coroutine =
//!     oauth20_jwt_bearer_client_credentials_request(io, send, params);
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

/// Errors that can occur during the coroutine progression.
pub enum Oauth20JwtBearerClientCredentialsRequestError {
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

impl fmt::Display for Oauth20JwtBearerClientCredentialsRequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SendHttpRequest(err) => fmt::Display::fmt(err, f),
            Self::ParseHttpResponse(err) => fmt::Display::fmt(err, f),
            Self::Status(status) => write!(
                f,
                "Unexpected JWT-authenticated client credentials status {status}"
            ),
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

impl Error for Oauth20JwtBearerClientCredentialsRequestError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SendHttpRequest(err) => err.source(),
            Self::ParseHttpResponse(err) => err.source(),
            Self::Status(_) | Self::Redirect { .. } => None,
        }
    }
}

impl From<HttpSendError> for Oauth20JwtBearerClientCredentialsRequestError {
    fn from(err: HttpSendError) -> Self {
        Self::SendHttpRequest(err)
    }
}

impl From<serde_json::Error> for Oauth20JwtBearerClientCredentialsRequestError {
    fn from(err: serde_json::Error) -> Self {
        Self::ParseHttpResponse(err)
    }
}

impl fmt::Debug for Oauth20JwtBearerClientCredentialsRequestError {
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

impl Oauth20SendError for Oauth20JwtBearerClientCredentialsRequestError {
    fn status(code: u16) -> Self {
        Self::Status(code)
    }

    fn redirect(url: Url, code: u16) -> Self {
        Self::Redirect { url, code }
    }
}

/// Requests an access token with the client credentials grant
/// authenticated by a JWT client assertion.
///
/// `send` carries the request to the token endpoint, with no client
/// secret: the form body and its content type are set here. Like the
/// secret-authenticated variant, no refresh token is issued: the client
/// signs a fresh assertion and repeats the request on expiry.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc7523#section-2.2>
pub fn oauth20_jwt_bearer_client_credentials_request<V: Yields<HttpSend>>(
    io: Io<V>,
    send: HttpSendParams,
    params: Oauth20JwtBearerClientCredentialsRequestParams<'_>,
) -> impl Future<
    Output = Result<Oauth20AccessTokenResponse, Oauth20JwtBearerClientCredentialsRequestError>,
> + use<V> {
    debug!("prepare JWT-authenticated client credentials request");
    trace!("url: {}", HttpUrlLog(send.request.url.as_str()));

    let send = oauth20_send_body(send, OAUTH20_FORM, params.to_body());
    oauth20_token_send(io, send, "JWT-authenticated client credentials")
}

/// The JWT-authenticated client credentials request parameters.
///
/// The client authenticates through the assertion, so no Basic
/// `Authorization` header nor client secret is involved. `client_id`
/// is optional per the spec (the assertion's `iss` already identifies
/// the client) but Microsoft requires it in the body.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc7523#section-2.2>
#[derive(Debug)]
pub struct Oauth20JwtBearerClientCredentialsRequestParams<'a> {
    /// The client identifier.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-2.2>
    pub client_id: Option<Cow<'a, str>>,
    /// The scope of the access request.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-3.3>
    pub scope: BTreeSet<Cow<'a, str>>,
    /// The compact JWS assertion authenticating the client.
    pub client_assertion: SecretString,
}

impl<'a> Oauth20JwtBearerClientCredentialsRequestParams<'a> {
    /// Serializes the params into the form-urlencoded request body.
    ///
    /// Exposes the client assertion.
    pub fn to_serializer(&self) -> Serializer<'a, String> {
        let mut serializer = Serializer::new(String::new());

        serializer.append_pair("grant_type", "client_credentials");

        if let Some(client_id) = &self.client_id {
            serializer.append_pair("client_id", client_id);
        }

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

        serializer.append_pair(
            "client_assertion_type",
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        );
        serializer.append_pair("client_assertion", self.client_assertion.expose_secret());

        serializer
    }

    /// Builds the form-urlencoded request body.
    ///
    /// Exposes the client assertion.
    pub fn to_body(&self) -> Vec<u8> {
        self.to_serializer().finish().into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec};

    use crate::{
        rfc7523::client_auth::*,
        script::{IO, SECRET_URL, assert_redirect_redacted, logged, post, script, secret_redirect},
    };

    #[test]
    fn an_error_status_without_oauth_body_returns_its_status() {
        let send = post("https://example.test/token");

        let params = Oauth20JwtBearerClientCredentialsRequestParams {
            client_id: None,
            scope: Default::default(),
            client_assertion: "aaa.bbb.ccc".into(),
        };

        let coroutine = oauth20_jwt_bearer_client_credentials_request(IO, send, params);
        let result = script(coroutine, vec![crate::script::send(503, b"")]).output;

        assert!(matches!(
            result,
            Err(Oauth20JwtBearerClientCredentialsRequestError::Status(503))
        ));
    }

    #[test]
    fn a_redirect_shows_no_secret() {
        let (result, logs) = logged(|| {
            let send = post(SECRET_URL);

            let params = Oauth20JwtBearerClientCredentialsRequestParams {
                client_id: None,
                scope: Default::default(),
                client_assertion: "aaa.bbb.ccc".into(),
            };

            let coroutine = oauth20_jwt_bearer_client_credentials_request(IO, send, params);
            script(coroutine, secret_redirect()).output
        });

        let Err(err @ Oauth20JwtBearerClientCredentialsRequestError::Redirect { .. }) = result
        else {
            panic!("expected a redirect, got {result:?}");
        };

        assert_redirect_redacted(&err, &logs);
    }

    #[test]
    fn params_serialize_to_form_body() {
        let params = Oauth20JwtBearerClientCredentialsRequestParams {
            client_id: Some("app-id".into()),
            scope: ["https://graph.microsoft.com/.default".into()].into(),
            client_assertion: "aaa.bbb.ccc".into(),
        };

        assert_eq!(
            String::from_utf8(params.to_body()).unwrap(),
            "grant_type=client_credentials\
             &client_id=app-id\
             &scope=https%3A%2F%2Fgraph.microsoft.com%2F.default\
             &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer\
             &client_assertion=aaa.bbb.ccc"
        );
    }

    #[test]
    fn params_serialize_without_empty_fields() {
        let params = Oauth20JwtBearerClientCredentialsRequestParams {
            client_id: None,
            scope: Default::default(),
            client_assertion: "aaa.bbb.ccc".into(),
        };

        assert_eq!(
            String::from_utf8(params.to_body()).unwrap(),
            "grant_type=client_credentials\
             &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer\
             &client_assertion=aaa.bbb.ccc"
        );
    }
}

//! # Access token request
//!
//! Access token request (RFC 6749 section 4.1.3).
//!
//! Exchanges an authorization code for an access token against the
//! token endpoint. Consumed by the authorization code grant, next to
//! the auth request and auth response modules.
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
//! use io_oauth::rfc6749::access_token_request::*;
//! use url::Url;
//!
//! let request = HttpRequest {
//!     method: "POST".into(),
//!     url: Url::parse("https://example.com/token").unwrap(),
//!     headers: Vec::new(),
//!     body: Vec::new(),
//! };
//!
//! let params = Oauth20AccessTokenRequestParams {
//!     code: "the-authorization-code".into(),
//!     redirect_uri: None,
//!     client_id: "client-id".into(),
//!     client_secret: None,
//!     pkce_code_verifier: None,
//!     resource: Vec::new(),
//! };
//!
//! let send = HttpSendParams::new(request);
//! let io = Io::<Http>::new();
//! let coroutine = oauth20_access_token_request(io, send, params);
//! # drop(coroutine);
//! ```
//!
//! [`HttpSend`]: io_http::coroutine::HttpSend

use core::{error::Error, fmt, future::Future};

use alloc::{borrow::Cow, string::String, vec::Vec};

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
    rfc7636::pkce::Oauth20PkceCodeVerifier,
    send::{
        OAUTH20_FORM, Oauth20SendError, oauth20_redirect_debug, oauth20_send_body,
        oauth20_token_send,
    },
};

/// Errors that can occur during the coroutine progression.
pub enum Oauth20AccessTokenRequestError {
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

impl fmt::Display for Oauth20AccessTokenRequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SendHttpRequest(err) => fmt::Display::fmt(err, f),
            Self::ParseHttpResponse(err) => fmt::Display::fmt(err, f),
            Self::Status(status) => write!(f, "Unexpected access token status {status}"),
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

impl Error for Oauth20AccessTokenRequestError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SendHttpRequest(err) => err.source(),
            Self::ParseHttpResponse(err) => err.source(),
            Self::Status(_) | Self::Redirect { .. } => None,
        }
    }
}

impl From<HttpSendError> for Oauth20AccessTokenRequestError {
    fn from(err: HttpSendError) -> Self {
        Self::SendHttpRequest(err)
    }
}

impl From<serde_json::Error> for Oauth20AccessTokenRequestError {
    fn from(err: serde_json::Error) -> Self {
        Self::ParseHttpResponse(err)
    }
}

impl fmt::Debug for Oauth20AccessTokenRequestError {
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

impl Oauth20SendError for Oauth20AccessTokenRequestError {
    fn status(code: u16) -> Self {
        Self::Status(code)
    }

    fn redirect(url: Url, code: u16) -> Self {
        Self::Redirect { url, code }
    }
}

/// The access token request parameters, exchanging the authorization code.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.3>
pub struct Oauth20AccessTokenRequestParams<'a> {
    /// The authorization code received on the redirect.
    pub code: Cow<'a, str>,
    /// The redirection URI, when it was part of the authorization request.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.2>
    pub redirect_uri: Option<Cow<'a, str>>,
    /// The client identifier.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-2.2>
    pub client_id: Cow<'a, str>,
    /// The client secret, for confidential clients.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-2.3.1>
    pub client_secret: Option<SecretString>,
    /// The PKCE code verifier, when the flow uses PKCE (RFC 7636).
    pub pkce_code_verifier: Option<Cow<'a, Oauth20PkceCodeVerifier>>,
    /// The resources the token is meant for, one `resource` parameter each,
    /// sent as written.
    ///
    /// Each is one of those the authorization request named, URI or bare
    /// hostname. Empty sends none.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc8707#section-2.2>
    pub resource: Vec<Cow<'a, str>>,
}

impl<'a> Oauth20AccessTokenRequestParams<'a> {
    /// Serializes the params into the form-urlencoded request body.
    ///
    /// Exposes the code, the client secret and the PKCE code verifier.
    pub fn to_form_url_encoded_serializer(&self) -> Serializer<'a, String> {
        let mut serializer = Serializer::new(String::new());

        serializer.append_pair("grant_type", "authorization_code");
        serializer.append_pair("code", &self.code);

        if let Some(uri) = &self.redirect_uri {
            serializer.append_pair("redirect_uri", uri);
        }

        serializer.append_pair("client_id", &self.client_id);

        if let Some(secret) = &self.client_secret {
            serializer.append_pair("client_secret", secret.expose_secret());
        }

        if let Some(verifier) = &self.pkce_code_verifier {
            let verifier = String::from_utf8_lossy(verifier.expose());
            serializer.append_pair("code_verifier", &verifier);
        }

        for resource in &self.resource {
            serializer.append_pair("resource", resource);
        }

        serializer
    }

    /// Builds the form-urlencoded request body.
    ///
    /// Exposes the code, the client secret and the PKCE code verifier.
    pub fn to_body(&self) -> Vec<u8> {
        self.to_form_url_encoded_serializer().finish().into_bytes()
    }
}

/// Exchanges an authorization code for an access token.
///
/// `send` carries the request to the token endpoint (its method, URL and
/// headers, the client authentication among them), the network profile
/// and the body bound: the form body and its content type are set here.
/// The coroutine asks one [`HttpSend`] and completes with the issued
/// token, or the error params of a rejected request.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-4.1>
pub fn oauth20_access_token_request<V: Yields<HttpSend>>(
    io: Io<V>,
    send: HttpSendParams,
    params: Oauth20AccessTokenRequestParams<'_>,
) -> impl Future<Output = Result<Oauth20AccessTokenResponse, Oauth20AccessTokenRequestError>> + use<V>
{
    debug!("prepare access token request");
    trace!("url: {}", HttpUrlLog(send.request.url.as_str()));

    let send = oauth20_send_body(send, OAUTH20_FORM, params.to_body());
    oauth20_token_send(io, send, "access token")
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec};

    use crate::rfc6749::access_token_request::Oauth20AccessTokenRequestParams;

    #[test]
    fn every_resource_is_its_own_body_pair() {
        let params = Oauth20AccessTokenRequestParams {
            code: "code".into(),
            redirect_uri: None,
            client_id: "client".into(),
            client_secret: None,
            pkce_code_verifier: None,
            resource: vec![
                "https://api.example.test/jmap".into(),
                "https://dav.example.test".into(),
                "imap.example.test".into(),
            ],
        };

        assert_eq!(
            String::from_utf8(params.to_body()).unwrap(),
            "grant_type=authorization_code&code=code&client_id=client\
             &resource=https%3A%2F%2Fapi.example.test%2Fjmap\
             &resource=https%3A%2F%2Fdav.example.test\
             &resource=imap.example.test"
        );
    }
}

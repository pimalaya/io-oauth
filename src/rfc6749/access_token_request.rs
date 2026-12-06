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
    /// The resources the token is meant for, one `resource` parameter each.
    ///
    /// Empty sends none.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc8707#section-2.2>
    pub resource: Vec<Url>,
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
            serializer.append_pair("resource", resource.as_str());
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
    use alloc::{format, string::String, vec, vec::Vec};

    use io_free::net::NetError;
    use io_http::{
        coroutine::{HttpOutput, HttpSendError},
        rfc9110::request::{HttpRequest, HttpRequestError},
        rfc9112::send::Http11SendError,
    };
    use url::Url;

    use crate::{
        rfc6749::{access_token_request::*, issue_access_token::*},
        script::{
            IO, SECRET_URL, assert_redirect_redacted, fail, layer, logged, ok, post, response,
            script, secret_redirect,
        },
    };

    fn params(code: &'static str) -> Oauth20AccessTokenRequestParams<'static> {
        Oauth20AccessTokenRequestParams {
            code: code.into(),
            redirect_uri: None,
            client_id: "client".into(),
            client_secret: None,
            pkce_code_verifier: None,
            resource: Vec::new(),
        }
    }

    fn exchange(
        status: u16,
        headers: &[(&str, &str)],
        body: &str,
    ) -> (
        Result<Oauth20AccessTokenResponse, Oauth20AccessTokenRequestError>,
        Vec<HttpRequest>,
    ) {
        let send = post("https://example.test/token");
        let coroutine = oauth20_access_token_request(IO, send, params("code"));
        let run = script(
            coroutine,
            vec![HttpOutput::Send(Ok(response(
                status,
                headers,
                body.as_bytes(),
            )))],
        );
        let requests = run.requests().into_iter().cloned().collect();
        (run.output, requests)
    }

    #[test]
    fn a_number_lifetime_is_kept() {
        let body = r#"{"access_token":"t","token_type":"example","expires_in":3600}"#;

        let (Ok(Ok(res)), _) = exchange(200, &[], body) else {
            panic!("expected a token");
        };

        assert_eq!(res.token_type, "example");
        assert_eq!(res.expires_in, Some(3600));
    }

    #[test]
    fn a_numeric_string_lifetime_is_accepted() {
        let body = r#"{"access_token":"t","token_type":"Bearer","expires_in":"3600"}"#;

        let (Ok(Ok(res)), _) = exchange(200, &[], body) else {
            panic!("expected a token");
        };

        assert_eq!(res.expires_in, Some(3600));
    }

    #[test]
    fn a_missing_token_type_defaults_to_bearer() {
        let body = r#"{"access_token":"t","refresh_token":"r"}"#;

        let (Ok(Ok(res)), _) = exchange(200, &[], body) else {
            panic!("expected a token");
        };

        assert_eq!(res.token_type, "Bearer");
        assert_eq!(res.expires_in, None);
    }

    #[test]
    fn the_date_header_sets_the_issuance_instant() {
        let body = r#"{"access_token":"t"}"#;
        let date = [("Date", "Thu, 01 Jan 1970 00:01:40 GMT")];

        let (Ok(Ok(res)), _) = exchange(200, &date, body) else {
            panic!("expected a token");
        };

        assert_eq!(res.issued_at, Some(100));
    }

    #[test]
    fn an_oauth_error_body_returns_its_code() {
        let (result, _) = exchange(400, &[], r#"{"error":"invalid_grant"}"#);

        let Ok(Err(err)) = result else {
            panic!("expected an error response");
        };

        assert_eq!(err.error, Oauth20AccessTokenErrorCode::InvalidGrant);
    }

    #[test]
    fn an_error_status_without_oauth_body_returns_its_status() {
        let (result, _) = exchange(503, &[], "<html>down</html>");

        assert!(matches!(
            result,
            Err(Oauth20AccessTokenRequestError::Status(503))
        ));
    }

    #[test]
    fn a_redirect_returns_its_target() {
        let location = [("Location", "/elsewhere")];
        let (result, _) = exchange(307, &location, "");

        let Err(Oauth20AccessTokenRequestError::Redirect { url, code }) = result else {
            panic!("expected a redirect, got {result:?}");
        };

        assert_eq!(url.as_str(), "https://example.test/elsewhere");
        assert_eq!(code, 307);
    }

    #[test]
    fn a_redirect_shows_no_secret() {
        let (result, logs) = logged(|| {
            let send = post(SECRET_URL);
            let params = params("code");
            let coroutine = oauth20_access_token_request(IO, send, params);
            script(coroutine, secret_redirect()).output
        });

        let Err(err @ Oauth20AccessTokenRequestError::Redirect { .. }) = result else {
            panic!("expected a redirect, got {result:?}");
        };

        assert_redirect_redacted(&err, &logs);
    }

    #[test]
    fn the_body_is_posted_as_a_form() {
        let body = r#"{"access_token":"t"}"#;
        let (_, sent) = exchange(200, &[], body);

        let request = &sent[0];
        let content_type = ("Content-Type".into(), OAUTH20_FORM.into());
        assert_eq!(request.method, "POST");
        assert!(request.headers.contains(&content_type));
        assert_eq!(
            request.body,
            b"grant_type=authorization_code&code=code&client_id=client"
        );
    }

    #[test]
    fn the_request_goes_on_the_wire_as_a_form_post() {
        let send = post("https://example.test/token");
        let coroutine = oauth20_access_token_request(IO, send, params("code"));
        let run = script(coroutine, vec![ok(br#"{"access_token":"t"}"#)]);
        let wire = run.wire();

        assert!(wire.starts_with("POST /token HTTP/1.1\r\n"), "{wire}");
        assert!(
            wire.contains(&format!("Content-Type: {OAUTH20_FORM}\r\n")),
            "{wire}"
        );
        assert!(wire.ends_with("\r\n\r\ngrant_type=authorization_code&code=code&client_id=client"));
    }

    /// A token request is a POST, which the layer never sends again: an
    /// exchange lost on the way fails with its network error, which
    /// `Oauth20ClientError::http_send_error` finds.
    #[test]
    fn a_lost_exchange_fails_with_its_network_error() {
        let send = post("https://example.test/token");
        let coroutine = oauth20_access_token_request(IO, send, params("code"));
        let run = script(coroutine, vec![fail(HttpSendError::Net(NetError::Eof))]);

        assert_eq!(run.requests().len(), 1);

        let Err(err) = run.output else {
            panic!("expected an error");
        };

        let Oauth20AccessTokenRequestError::SendHttpRequest(HttpSendError::Net(_)) = &err else {
            panic!("expected the network error, got {err:?}");
        };

        let err = crate::client::Oauth20ClientError::from(err);
        assert!(err.http_send_error().is_some());
    }

    #[test]
    fn a_header_value_holding_a_line_break_fails_before_any_write() {
        let mut send = post("https://example.test/token");
        send.request = send.request.header("X-Tenant", "a\r\nX-Injected: b");

        let coroutine = oauth20_access_token_request(IO, send, params("code"));

        let Err(err) = layer(coroutine) else {
            panic!("expected an error before any connection");
        };

        let Oauth20AccessTokenRequestError::SendHttpRequest(HttpSendError::Send(err)) = err else {
            panic!("expected a send error, got {err:?}");
        };

        let name = "X-Tenant".into();
        let expected = HttpRequestError::InvalidHeaderValue(name);
        assert!(matches!(err, Http11SendError::InvalidRequest(err) if err == expected));
    }

    #[test]
    fn debug_hides_the_request_body() {
        let send = post("https://example.test/token");
        let coroutine = oauth20_access_token_request(IO, send, params("s3cr3t-code"));
        let reply = crate::script::send(400, br#"{"error":"invalid_grant"}"#);
        let run = script(coroutine, vec![reply]);

        let debug = format!("{:?}", run.requests()[0]);
        assert!(!debug.contains("s3cr3t-code"), "{debug}");
    }

    #[test]
    fn every_resource_is_its_own_body_pair() {
        let params = Oauth20AccessTokenRequestParams {
            code: "code".into(),
            redirect_uri: None,
            client_id: "client".into(),
            client_secret: None,
            pkce_code_verifier: None,
            resource: vec![
                Url::parse("https://api.example.test/jmap").unwrap(),
                Url::parse("https://dav.example.test/").unwrap(),
            ],
        };

        assert_eq!(
            String::from_utf8(params.to_body()).unwrap(),
            "grant_type=authorization_code&code=code&client_id=client\
             &resource=https%3A%2F%2Fapi.example.test%2Fjmap\
             &resource=https%3A%2F%2Fdav.example.test%2F"
        );
    }
}

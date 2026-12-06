//! Client registration request and response (RFC 7591 section 3).
//!
//! Registers a client dynamically against the registration endpoint
//! advertised by the RFC 8414 server metadata, sparing any provider
//! console: a public client registers with the none token endpoint
//! auth method and needs no secret.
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
//! use io_oauth::rfc7591::register::*;
//! use url::Url;
//!
//! let request = HttpRequest {
//!     method: "POST".into(),
//!     url: Url::parse("https://example.com/register").unwrap(),
//!     headers: Vec::new(),
//!     body: Vec::new(),
//! };
//!
//! let params = Oauth20ClientRegisterParams {
//!     client_name: Some("My App".into()),
//!     redirect_uris: vec!["http://127.0.0.1/redirect".into()],
//!     token_endpoint_auth_method: Some("none".into()),
//!     ..Default::default()
//! };
//!
//! let send = HttpSendParams::new(request);
//! let io = Io::<Http>::new();
//! let coroutine = oauth20_client_register(io, send, &params);
//! # drop(coroutine);
//! ```
//!
//! [`HttpSend`]: io_http::coroutine::HttpSend

use core::{error::Error, fmt, future::Future};

use alloc::{string::String, vec::Vec};

use io_free::{io::Io, vocab::Yields};
use io_http::{
    coroutine::{HttpSend, HttpSendError, HttpSendParams},
    rfc3986::redact::HttpUrlLog,
};
use log::{debug, trace};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::send::{Oauth20SendError, oauth20_redirect_debug, oauth20_send, oauth20_send_body};

/// The registration response: client information, or error params.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc7591#section-3.2>
pub type Oauth20ClientRegisterResponse =
    Result<Oauth20ClientInformation, Oauth20ClientRegisterErrorParams>;

/// The client metadata sent to the registration endpoint.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc7591#section-2>
#[derive(Clone, Debug, Default, Serialize)]
pub struct Oauth20ClientRegisterParams {
    /// The redirection URIs the client will use in authorization requests.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub redirect_uris: Vec<String>,
    /// The client authentication method for the token endpoint (`none` for a
    /// public client without secret).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_method: Option<String>,
    /// The grant types the client will use (`authorization_code`,
    /// `refresh_token`, ...).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub grant_types: Vec<String>,
    /// The response types the client will use (`code`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub response_types: Vec<String>,
    /// Human-readable name of the client, shown on consent screens.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    /// URL of the client's home page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_uri: Option<String>,
    /// URL of the client's logo.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logo_uri: Option<String>,
    /// Space-separated scope values the client will request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Contact addresses of people responsible for the client.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub contacts: Vec<String>,
    /// URL of the client's terms of service.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tos_uri: Option<String>,
    /// URL of the client's privacy policy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_uri: Option<String>,
    /// Identifier of the client software, stable across dynamic registrations
    /// of the same software.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub software_id: Option<String>,
    /// Version of the client software.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub software_version: Option<String>,
}

/// The information issued for a successfully registered client.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc7591#section-3.2.1>
#[derive(Clone, Debug, Deserialize)]
pub struct Oauth20ClientInformation {
    /// The issued client identifier.
    pub client_id: String,
    /// The issued client secret; absent for public clients.
    #[serde(default)]
    pub client_secret: Option<SecretString>,
    /// Unix epoch seconds when the client identifier was issued.
    #[serde(default)]
    pub client_id_issued_at: Option<u64>,
    /// Unix epoch seconds when the client secret expires, 0 for never; absent
    /// without a secret.
    #[serde(default)]
    pub client_secret_expires_at: Option<u64>,
}

/// Deserializes client information from JSON bytes.
impl TryFrom<&[u8]> for Oauth20ClientInformation {
    type Error = serde_json::Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        serde_json::from_slice(bytes)
    }
}

/// The response returned by the registration endpoint when the client metadata
/// is invalid.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc7591#section-3.2.2>
#[derive(Clone, Debug, Deserialize)]
pub struct Oauth20ClientRegisterErrorParams {
    /// A single ASCII error code.
    pub error: Oauth20ClientRegisterErrorCode,
    /// Human-readable ASCII text providing additional information about the
    /// rejected registration.
    pub error_description: Option<String>,
}

/// Parses error params from JSON bytes.
impl TryFrom<&[u8]> for Oauth20ClientRegisterErrorParams {
    type Error = serde_json::Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        serde_json::from_slice(bytes)
    }
}

/// The error code of the [`Oauth20ClientRegisterErrorParams`].
#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Oauth20ClientRegisterErrorCode {
    /// The value of one or more redirection URIs is invalid.
    InvalidRedirectUri,
    /// The value of one of the client metadata fields is invalid and the server
    /// has rejected this request.
    InvalidClientMetadata,
    /// The software statement presented is invalid.
    InvalidSoftwareStatement,
    /// The software statement presented is not approved for use by this
    /// authorization server.
    UnapprovedSoftwareStatement,
    /// A code this module does not know (servers may extend the registry).
    #[serde(other)]
    Unknown,
}

/// Errors that can occur during the coroutine progression.
pub enum Oauth20ClientRegisterError {
    /// The client metadata could not be serialized.
    SerializeParams(serde_json::Error),
    /// The HTTP request could not be sent.
    SendHttpRegister(HttpSendError),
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

impl fmt::Display for Oauth20ClientRegisterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SerializeParams(_) => {
                f.write_str("Serialize OAuth 2.0 client registration params")
            }
            Self::SendHttpRegister(err) => fmt::Display::fmt(err, f),
            Self::ParseHttpResponse(err) => fmt::Display::fmt(err, f),
            Self::Status(status) => write!(f, "Unexpected client registration status {status}"),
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

impl Error for Oauth20ClientRegisterError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SerializeParams(err) => Some(err),
            Self::SendHttpRegister(err) => err.source(),
            Self::ParseHttpResponse(err) => err.source(),
            Self::Status(_) | Self::Redirect { .. } => None,
        }
    }
}

impl From<HttpSendError> for Oauth20ClientRegisterError {
    fn from(err: HttpSendError) -> Self {
        Self::SendHttpRegister(err)
    }
}

impl From<serde_json::Error> for Oauth20ClientRegisterError {
    fn from(err: serde_json::Error) -> Self {
        Self::ParseHttpResponse(err)
    }
}

impl fmt::Debug for Oauth20ClientRegisterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SerializeParams(inner) => f.debug_tuple("SerializeParams").field(inner).finish(),
            Self::SendHttpRegister(inner) => {
                f.debug_tuple("SendHttpRegister").field(inner).finish()
            }
            Self::ParseHttpResponse(inner) => {
                f.debug_tuple("ParseHttpResponse").field(inner).finish()
            }
            Self::Status(inner) => f.debug_tuple("Status").field(inner).finish(),
            Self::Redirect { url, code } => oauth20_redirect_debug(f, url, *code),
        }
    }
}

impl Oauth20SendError for Oauth20ClientRegisterError {
    fn status(code: u16) -> Self {
        Self::Status(code)
    }

    fn redirect(url: Url, code: u16) -> Self {
        Self::Redirect { url, code }
    }
}

/// Registers a client dynamically.
///
/// `send` carries the request to the registration endpoint (advertised by
/// the RFC 8414 server metadata): the JSON body and its content type are
/// set here. The coroutine completes with the issued client information or
/// the error params of a rejected registration. A public client registers
/// with `token_endpoint_auth_method: none` and needs no secret nor any
/// provider console.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc7591#section-3>
pub fn oauth20_client_register<V: Yields<HttpSend>>(
    io: Io<V>,
    send: HttpSendParams,
    params: &Oauth20ClientRegisterParams,
) -> impl Future<Output = Result<Oauth20ClientRegisterResponse, Oauth20ClientRegisterError>> + use<V>
{
    debug!("prepare client registration request");
    trace!("url: {}", HttpUrlLog(send.request.url.as_str()));

    let body = serde_json::to_vec(params);

    async move {
        let body = body.map_err(Oauth20ClientRegisterError::SerializeParams)?;
        let mut send = oauth20_send_body(send, "application/json", body);
        send.request = send.request.header("Accept", "application/json");

        let sent = oauth20_send::<_, Oauth20ClientRegisterErrorParams, Oauth20ClientRegisterError>(
            io,
            send,
            "client registration",
        );

        match sent.await? {
            Ok(response) => Ok(Ok(Oauth20ClientInformation::try_from(
                response.body.as_slice(),
            )?)),
            Err(params) => Ok(Err(params)),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec};

    use crate::{
        rfc7591::register::*,
        script::{IO, SECRET_URL, assert_redirect_redacted, logged, post, script, secret_redirect},
    };

    #[test]
    fn an_error_status_without_oauth_body_returns_its_status() {
        let send = post("https://example.test/register");
        let params = Oauth20ClientRegisterParams::default();
        let coroutine = oauth20_client_register(IO, send, &params);
        let result = script(coroutine, vec![crate::script::send(503, b"")]).output;

        assert!(matches!(
            result,
            Err(Oauth20ClientRegisterError::Status(503))
        ));
    }

    #[test]
    fn a_redirect_shows_no_secret() {
        let (result, logs) = logged(|| {
            let send = post(SECRET_URL);
            let params = &Oauth20ClientRegisterParams::default();
            let coroutine = oauth20_client_register(IO, send, params);
            script(coroutine, secret_redirect()).output
        });

        let Err(err @ Oauth20ClientRegisterError::Redirect { .. }) = result else {
            panic!("expected a redirect, got {result:?}");
        };

        assert_redirect_redacted(&err, &logs);
    }

    #[test]
    fn params_are_posted_as_json() {
        let send = post("https://example.test/register");
        let params = Oauth20ClientRegisterParams {
            client_name: Some(String::from("Cardamum")),
            ..Default::default()
        };

        let coroutine = oauth20_client_register(IO, send, &params);
        let created = r#"{"client_id":"abc"}"#;
        let run = script(
            coroutine,
            vec![crate::script::send(201, created.as_bytes())],
        );
        let result = &run.output;

        let Ok(Ok(client)) = result else {
            panic!("expected the client information, got {result:?}");
        };

        let request = run.requests()[0];
        assert_eq!(client.client_id, "abc");
        let json = String::from("application/json");
        let content_type = (String::from("Content-Type"), json.clone());
        assert!(request.headers.contains(&content_type));
        assert!(request.headers.contains(&(String::from("Accept"), json)));
        assert_eq!(request.body, br#"{"client_name":"Cardamum"}"#);
    }

    #[test]
    fn params_serialize_without_empty_fields() {
        let params = Oauth20ClientRegisterParams {
            redirect_uris: vec![String::from("http://127.0.0.1/redirect")],
            token_endpoint_auth_method: Some(String::from("none")),
            grant_types: vec![
                String::from("authorization_code"),
                String::from("refresh_token"),
            ],
            client_name: Some(String::from("Cardamum")),
            ..Default::default()
        };

        let json = serde_json::to_string(&params).unwrap();
        assert!(json.contains(r#""token_endpoint_auth_method":"none""#));
        assert!(!json.contains("software_id"));
        assert!(!json.contains("response_types"));
    }

    #[test]
    fn responses_parse_both_outcomes() {
        let created = br#"{"client_id": "abc", "client_id_issued_at": 1720000000}"#;
        let client = Oauth20ClientInformation::try_from(created.as_slice()).unwrap();
        assert_eq!(client.client_id, "abc");
        assert!(client.client_secret.is_none());

        let rejected =
            br#"{"error": "invalid_redirect_uri", "error_description": "loopback only"}"#;
        let err = Oauth20ClientRegisterErrorParams::try_from(rejected.as_slice()).unwrap();
        assert_eq!(
            err.error,
            Oauth20ClientRegisterErrorCode::InvalidRedirectUri
        );

        let unknown = br#"{"error": "not_in_the_registry"}"#;
        let err = Oauth20ClientRegisterErrorParams::try_from(unknown.as_slice()).unwrap();
        assert_eq!(err.error, Oauth20ClientRegisterErrorCode::Unknown);
    }
}

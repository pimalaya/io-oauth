//! Device authorization request and response (RFC 8628 sections 3.1
//! and 3.2).
//!
//! Requests a device and user code pair from the device authorization
//! endpoint. On success the client shows the user code and
//! verification URI, then polls the token endpoint (see the token
//! sibling module).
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
//! use io_oauth::rfc8628::auth::*;
//! use url::Url;
//!
//! let request = HttpRequest {
//!     method: "POST".into(),
//!     url: Url::parse("https://example.com/devicecode").unwrap(),
//!     headers: Vec::new(),
//!     body: Vec::new(),
//! };
//!
//! let params = Oauth20DeviceAuthRequestParams {
//!     client_id: "client-id".into(),
//!     scope: Default::default(),
//! };
//!
//! let send = HttpSendParams::new(request);
//! let io = Io::<Http>::new();
//! let coroutine = oauth20_device_auth_request(io, send, params);
//! # drop(coroutine);
//! ```
//!
//! [`HttpSend`]: io_http::coroutine::HttpSend

use core::{error::Error, fmt, future::Future, time::Duration};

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
use secrecy::SecretString;
use serde::Deserialize;
use url::{Url, form_urlencoded::Serializer};

use crate::{
    rfc6749::issue_access_token::Oauth20AccessTokenErrorParams,
    send::{
        OAUTH20_FORM, Oauth20SendError, oauth20_redirect_debug, oauth20_send, oauth20_send_body,
    },
};

const LIFETIME_MAX: Duration = Duration::from_secs(60 * 60);
const POLL_INTERVAL_MIN: Duration = Duration::from_secs(1);
const POLL_INTERVAL_MAX: Duration = Duration::from_secs(60);

/// The device authorization response: success params, or error params.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc8628#section-3.2>
pub type Oauth20DeviceAuthResponse =
    Result<Oauth20DeviceAuthSuccessParams, Oauth20AccessTokenErrorParams>;

/// Errors that can occur during the coroutine progression.
pub enum Oauth20DeviceAuthRequestError {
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

impl fmt::Display for Oauth20DeviceAuthRequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SendHttpRequest(err) => fmt::Display::fmt(err, f),
            Self::ParseHttpResponse(err) => fmt::Display::fmt(err, f),
            Self::Status(status) => write!(f, "Unexpected device authorization status {status}"),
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

impl Error for Oauth20DeviceAuthRequestError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SendHttpRequest(err) => err.source(),
            Self::ParseHttpResponse(err) => err.source(),
            Self::Status(_) | Self::Redirect { .. } => None,
        }
    }
}

impl From<HttpSendError> for Oauth20DeviceAuthRequestError {
    fn from(err: HttpSendError) -> Self {
        Self::SendHttpRequest(err)
    }
}

impl From<serde_json::Error> for Oauth20DeviceAuthRequestError {
    fn from(err: serde_json::Error) -> Self {
        Self::ParseHttpResponse(err)
    }
}

impl fmt::Debug for Oauth20DeviceAuthRequestError {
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

impl Oauth20SendError for Oauth20DeviceAuthRequestError {
    fn status(code: u16) -> Self {
        Self::Status(code)
    }

    fn redirect(url: Url, code: u16) -> Self {
        Self::Redirect { url, code }
    }
}

/// Requests a device and user code pair.
///
/// `send` carries the request to the device authorization endpoint: the
/// form body and its content type are set here. On success the client
/// shows the user code and verification URI, then polls the token
/// endpoint with the device code.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc8628#section-3.1>
pub fn oauth20_device_auth_request<V: Yields<HttpSend>>(
    io: Io<V>,
    send: HttpSendParams,
    params: Oauth20DeviceAuthRequestParams<'_>,
) -> impl Future<Output = Result<Oauth20DeviceAuthResponse, Oauth20DeviceAuthRequestError>> + use<V>
{
    debug!("prepare device authorization request");
    trace!("url: {}", HttpUrlLog(send.request.url.as_str()));

    let body = params.to_string().into_bytes();
    let send = oauth20_send_body(send, OAUTH20_FORM, body);

    async move {
        let sent = oauth20_send::<_, Oauth20AccessTokenErrorParams, Oauth20DeviceAuthRequestError>(
            io,
            send,
            "device authorization",
        );

        match sent.await? {
            Ok(response) => Ok(Ok(Oauth20DeviceAuthSuccessParams::try_from(
                response.body.as_slice(),
            )?)),
            Err(params) => Ok(Err(params)),
        }
    }
}

/// The successful device authorization response.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc8628#section-3.2>
#[derive(Clone, Debug, Deserialize)]
pub struct Oauth20DeviceAuthSuccessParams {
    /// The device code the client polls the token endpoint with.
    pub device_code: SecretString,
    /// The user code the end user types at the verification URI.
    pub user_code: String,
    /// The verification URI shown to the end user.
    pub verification_uri: String,
    /// The verification URI with the user code embedded (e.g. for a QR code).
    ///
    /// Some servers (Microsoft Entra) do not send it.
    pub verification_uri_complete: Option<String>,
    /// The lifetime of the device and user codes, in seconds.
    pub expires_in: usize,
    /// The minimum seconds to wait between polls, defaulting to 5.
    #[serde(default = "default_interval")]
    pub interval: usize,
}

impl Oauth20DeviceAuthSuccessParams {
    /// The lifetime of the device and user codes, capped at one hour.
    pub fn lifetime(&self) -> Duration {
        Duration::from_secs(self.expires_in as u64).min(LIFETIME_MAX)
    }

    /// The wait between two polls, kept between 1 and 60 seconds.
    pub fn poll_interval(&self) -> Duration {
        Duration::from_secs(self.interval as u64).clamp(POLL_INTERVAL_MIN, POLL_INTERVAL_MAX)
    }
}

/// Deserializes success params from JSON bytes.
impl TryFrom<&[u8]> for Oauth20DeviceAuthSuccessParams {
    type Error = serde_json::Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        serde_json::from_slice(bytes)
    }
}

/// The device authorization request parameters.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc8628#section-3.1>
#[derive(Debug)]
pub struct Oauth20DeviceAuthRequestParams<'a> {
    /// The client identifier.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-2.2>
    pub client_id: Cow<'a, str>,
    /// The requested access scope, as space-delimited tokens.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-3.3>
    pub scope: BTreeSet<Cow<'a, str>>,
}

impl<'a> Oauth20DeviceAuthRequestParams<'a> {
    /// Serializes the params into the form-urlencoded request body.
    pub fn to_serializer(&self) -> Serializer<'a, String> {
        let mut serializer = Serializer::new(String::new());

        serializer.append_pair("client_id", &self.client_id);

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

impl fmt::Display for Oauth20DeviceAuthRequestParams<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_serializer().finish())
    }
}

fn default_interval() -> usize {
    5
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use alloc::{format, vec};

    use crate::{
        rfc8628::auth::*,
        script::{IO, SECRET_URL, assert_redirect_redacted, logged, post, script, secret_redirect},
    };

    #[test]
    fn an_error_status_without_oauth_body_returns_its_status() {
        let send = post("https://example.test/device");

        let params = Oauth20DeviceAuthRequestParams {
            client_id: "client".into(),
            scope: Default::default(),
        };

        let coroutine = oauth20_device_auth_request(IO, send, params);
        let result = script(coroutine, vec![crate::script::send(503, b"")]).output;

        assert!(matches!(
            result,
            Err(Oauth20DeviceAuthRequestError::Status(503))
        ));
    }

    #[test]
    fn a_redirect_shows_no_secret() {
        let (result, logs) = logged(|| {
            let send = post(SECRET_URL);

            let params = Oauth20DeviceAuthRequestParams {
                client_id: "client".into(),
                scope: Default::default(),
            };

            let coroutine = oauth20_device_auth_request(IO, send, params);
            script(coroutine, secret_redirect()).output
        });

        let Err(err @ Oauth20DeviceAuthRequestError::Redirect { .. }) = result else {
            panic!("expected a redirect, got {result:?}");
        };

        assert_redirect_redacted(&err, &logs);
    }

    fn params(expires_in: u64, interval: u64) -> Oauth20DeviceAuthSuccessParams {
        let json = format!(
            r#"{{"device_code":"d","user_code":"u","verification_uri":"https://example.test","expires_in":{expires_in},"interval":{interval}}}"#
        );

        Oauth20DeviceAuthSuccessParams::try_from(json.as_bytes()).unwrap()
    }

    #[test]
    fn a_lifetime_and_interval_in_range_are_kept() {
        let params = params(900, 5);

        assert_eq!(params.lifetime(), Duration::from_secs(900));
        assert_eq!(params.poll_interval(), Duration::from_secs(5));
    }

    #[test]
    fn a_lifetime_and_interval_out_of_range_are_capped() {
        let params = params(4_000_000_000, 4_000_000_000);

        assert_eq!(params.lifetime(), Duration::from_secs(3600));
        assert_eq!(params.poll_interval(), Duration::from_secs(60));
    }

    #[test]
    fn a_zero_interval_waits_one_second() {
        let params = params(900, 0);
        assert_eq!(params.poll_interval(), Duration::from_secs(1));
    }
}

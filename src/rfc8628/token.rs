//! Device access token request and response (RFC 8628 sections 3.4
//! and 3.5).
//!
//! Polls the token endpoint once with a device code obtained from the
//! auth sibling module.
//!
//! # Example
//!
//! One coroutine performs one poll. While the response carries
//! `authorization_pending` or `slow_down`,
//! [`Oauth20AccessTokenErrorParams::device_poll_interval`] tells how long
//! to wait before the caller runs a fresh coroutine; the waiting is the
//! caller's, or the one of the await sibling module, which loops over this
//! poll on its host's clock.
//!
//! ```rust
//! use io_free::io::Io;
//! use io_http::{
//!     coroutine::{Http, HttpSendParams},
//!     rfc9110::request::HttpRequest,
//! };
//! use io_oauth::rfc8628::token::*;
//! use url::Url;
//!
//! let request = HttpRequest {
//!     method: "POST".into(),
//!     url: Url::parse("https://example.com/token").unwrap(),
//!     headers: Vec::new(),
//!     body: Vec::new(),
//! };
//!
//! let params = Oauth20DeviceAccessTokenRequestParams {
//!     client_id: "client-id".into(),
//!     device_code: "the-device-code".into(),
//! };
//!
//! let send = HttpSendParams::new(request);
//! let io = Io::<Http>::new();
//! let coroutine = oauth20_device_access_token_request(io, send, params);
//! # drop(coroutine);
//! ```

use core::{error::Error, fmt, future::Future, time::Duration};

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
    rfc6749::issue_access_token::{
        Oauth20AccessTokenErrorCode, Oauth20AccessTokenErrorParams, Oauth20AccessTokenResponse,
    },
    send::{
        OAUTH20_FORM, Oauth20SendError, oauth20_redirect_debug, oauth20_send_body,
        oauth20_token_send,
    },
};

/// How much a `slow_down` answer raises the polling interval.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc8628#section-3.5>
const SLOW_DOWN_STEP: Duration = Duration::from_secs(5);

/// Errors that can occur during the coroutine progression.
pub enum Oauth20DeviceAccessTokenRequestError {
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

impl fmt::Display for Oauth20DeviceAccessTokenRequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SendHttpRequest(err) => fmt::Display::fmt(err, f),
            Self::ParseHttpResponse(err) => fmt::Display::fmt(err, f),
            Self::Status(status) => write!(f, "Unexpected device access token status {status}"),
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

impl Error for Oauth20DeviceAccessTokenRequestError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SendHttpRequest(err) => err.source(),
            Self::ParseHttpResponse(err) => err.source(),
            Self::Status(_) | Self::Redirect { .. } => None,
        }
    }
}

impl From<HttpSendError> for Oauth20DeviceAccessTokenRequestError {
    fn from(err: HttpSendError) -> Self {
        Self::SendHttpRequest(err)
    }
}

impl From<serde_json::Error> for Oauth20DeviceAccessTokenRequestError {
    fn from(err: serde_json::Error) -> Self {
        Self::ParseHttpResponse(err)
    }
}

impl fmt::Debug for Oauth20DeviceAccessTokenRequestError {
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

impl Oauth20SendError for Oauth20DeviceAccessTokenRequestError {
    fn status(code: u16) -> Self {
        Self::Status(code)
    }

    fn redirect(url: Url, code: u16) -> Self {
        Self::Redirect { url, code }
    }
}

/// Polls the token endpoint once with a device code.
///
/// `send` carries the request to the token endpoint: the form body and its
/// content type are set here. A pending authorization surfaces as a
/// successful exchange whose error code is `authorization_pending` (or
/// `slow_down`); the caller waits the interval
/// [`Oauth20AccessTokenErrorParams::device_poll_interval`] gives, then
/// polls again with a fresh coroutine (usually over a fresh connection).
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc8628#section-3.4>
pub fn oauth20_device_access_token_request<V: Yields<HttpSend>>(
    io: Io<V>,
    send: HttpSendParams,
    params: Oauth20DeviceAccessTokenRequestParams<'_>,
) -> impl Future<Output = Result<Oauth20AccessTokenResponse, Oauth20DeviceAccessTokenRequestError>>
+ use<V> {
    debug!("prepare device access token request");
    trace!("url: {}", HttpUrlLog(send.request.url.as_str()));

    let send = oauth20_send_body(send, OAUTH20_FORM, params.to_body());
    oauth20_token_send(io, send, "device access token")
}

impl Oauth20AccessTokenErrorParams {
    /// The wait before the next device poll, when this answer to a poll
    /// asks to keep polling: `interval` on `authorization_pending`,
    /// `interval` raised by 5 seconds on `slow_down`, and `None` on any
    /// other code, which ends the flow.
    ///
    /// The raise saturates, so no number the server chose reaches
    /// arithmetic that can panic. Reads no clock.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc8628#section-3.5>
    pub fn device_poll_interval(&self, interval: Duration) -> Option<Duration> {
        match self.error {
            Oauth20AccessTokenErrorCode::AuthorizationPending => Some(interval),
            Oauth20AccessTokenErrorCode::SlowDown => Some(interval.saturating_add(SLOW_DOWN_STEP)),
            _ => None,
        }
    }
}

/// The device access token request parameters.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc8628#section-3.4>
#[derive(Debug)]
pub struct Oauth20DeviceAccessTokenRequestParams<'a> {
    /// The client identifier.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-2.2>
    pub client_id: Cow<'a, str>,
    /// The device code obtained from the device authorization response.
    pub device_code: SecretString,
}

impl<'a> Oauth20DeviceAccessTokenRequestParams<'a> {
    /// Serializes the params into the form-urlencoded request body.
    ///
    /// Exposes the device code.
    pub fn to_serializer(&self) -> Serializer<'a, String> {
        let mut serializer = Serializer::new(String::new());

        serializer.append_pair("grant_type", "urn:ietf:params:oauth:grant-type:device_code");
        serializer.append_pair("client_id", &self.client_id);
        serializer.append_pair("device_code", self.device_code.expose_secret());

        serializer
    }

    /// Builds the form-urlencoded request body.
    ///
    /// Exposes the device code.
    pub fn to_body(&self) -> Vec<u8> {
        self.to_serializer().finish().into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use alloc::vec;

    use crate::{
        rfc8628::token::*,
        script::{IO, SECRET_URL, assert_redirect_redacted, logged, post, script, secret_redirect},
    };

    fn poll(
        status: u16,
        body: &str,
    ) -> Result<Oauth20AccessTokenResponse, Oauth20DeviceAccessTokenRequestError> {
        let send = post("https://example.test/token");

        let params = Oauth20DeviceAccessTokenRequestParams {
            client_id: "client".into(),
            device_code: "device".into(),
        };

        let coroutine = oauth20_device_access_token_request(IO, send, params);
        script(
            coroutine,
            vec![crate::script::send(status, body.as_bytes())],
        )
        .output
    }

    fn next(body: &str, interval: Duration) -> Option<Duration> {
        let Ok(Err(err)) = poll(400, body) else {
            panic!("expected an error response");
        };

        err.device_poll_interval(interval)
    }

    #[test]
    fn an_error_status_without_oauth_body_returns_its_status() {
        assert!(matches!(
            poll(503, ""),
            Err(Oauth20DeviceAccessTokenRequestError::Status(503))
        ));
    }

    #[test]
    fn a_redirect_shows_no_secret() {
        let (result, logs) = logged(|| {
            let send = post(SECRET_URL);

            let params = Oauth20DeviceAccessTokenRequestParams {
                client_id: "client".into(),
                device_code: "device".into(),
            };

            let coroutine = oauth20_device_access_token_request(IO, send, params);
            script(coroutine, secret_redirect()).output
        });

        let Err(err @ Oauth20DeviceAccessTokenRequestError::Redirect { .. }) = result else {
            panic!("expected a redirect, got {result:?}");
        };

        assert_redirect_redacted(&err, &logs);
    }

    #[test]
    fn a_pending_authorization_polls_again_at_the_same_pace() {
        let body = r#"{"error":"authorization_pending"}"#;
        let interval = Duration::from_secs(5);
        assert_eq!(next(body, interval), Some(interval));
    }

    #[test]
    fn a_slow_down_raises_the_interval_by_five_seconds() {
        let body = r#"{"error":"slow_down"}"#;
        let next = next(body, Duration::from_secs(5));
        assert_eq!(next, Some(Duration::from_secs(10)));
    }

    #[test]
    fn a_slow_down_at_the_largest_interval_does_not_panic() {
        let body = r#"{"error":"slow_down"}"#;
        assert_eq!(next(body, Duration::MAX), Some(Duration::MAX));
    }

    #[test]
    fn a_denied_authorization_stops_the_polling() {
        let body = r#"{"error":"access_denied"}"#;
        assert_eq!(next(body, Duration::from_secs(5)), None);
    }
}

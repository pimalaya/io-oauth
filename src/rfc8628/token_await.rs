//! # Device access token wait
//!
//! Device access token wait (RFC 8628 section 3.5).
//!
//! Polls the token endpoint with a device code until the end user
//! completes or denies the authorization, or the code expires: the loop
//! over the one poll of the token sibling module.
//!
//! The coroutine has no clock of its own: it asks its host's, so a host
//! answers [`TimeNow`] and [`TimeSleep`] beside [`HttpSend`].
//!
//! # Example
//!
//! ```rust
//! use io_free::{io::Io, vocab};
//! use io_http::{
//!     coroutine::{HttpSend, HttpSendParams},
//!     rfc9110::request::HttpRequest,
//! };
//! use io_oauth::rfc8628::{
//!     auth::Oauth20DeviceAuthSuccessParams, token_await::*,
//! };
//! use io_time::{TimeNow, TimeSleep};
//! use url::Url;
//!
//! vocab! {
//!     App, AppYield, AppOutput {
//!         Send(HttpSend),
//!         Now(TimeNow),
//!         Sleep(TimeSleep),
//!     }
//! }
//!
//! fn main() {
//!     let request = HttpRequest {
//!         method: "POST".into(),
//!         url: Url::parse("https://example.com/token").unwrap(),
//!         headers: Vec::new(),
//!         body: Vec::new(),
//!     };
//!
//!     let device = Oauth20DeviceAuthSuccessParams {
//!         device_code: "the-device-code".into(),
//!         user_code: "WDJB-MJHT".into(),
//!         verification_uri: "https://example.com/device".into(),
//!         verification_uri_complete: None,
//!         expires_in: 1800,
//!         interval: 5,
//!     };
//!
//!     let params = Oauth20DeviceAccessTokenAwaitParams {
//!         client_id: "client-id".into(),
//!         device: &device,
//!     };
//!
//!     let send = HttpSendParams::new(request);
//!     let io = Io::<App>::new();
//!     let coroutine = oauth20_device_access_token_await(io, send, params);
//!     # drop(coroutine);
//! }
//! ```
//!
//! [`TimeNow`]: io_time::TimeNow
//! [`TimeSleep`]: io_time::TimeSleep

use core::{error::Error, fmt, time::Duration};

use alloc::borrow::Cow;

use io_free::{io::Io, vocab::Yields};
use io_http::coroutine::{HttpSend, HttpSendError, HttpSendParams, http_send_error};
use io_net::NetError;
use io_time::{TimeAsk, TimeInterrupted, TimeIo};
use log::{debug, trace};

use crate::{
    rfc6749::issue_access_token::Oauth20AccessTokenResponse,
    rfc8628::{auth::Oauth20DeviceAuthSuccessParams, token::*},
};

/// The most a network failure raises the wait between two polls to.
const BACKOFF_MAX: Duration = Duration::from_secs(60);

/// Errors that can occur during the coroutine progression.
///
/// [`Self::Request`] is transparent: it shows its inner error's message
/// and hands on its inner error's source.
#[derive(Debug)]
pub enum Oauth20DeviceAccessTokenAwaitError {
    /// A poll failed, with anything but a network failure.
    Request(Oauth20DeviceAccessTokenRequestError),
    /// The device code expired before the user completed the flow.
    DeviceCodeExpired,
    /// The host interrupted the sleep before a poll.
    Interrupted(TimeInterrupted),
}

impl fmt::Display for Oauth20DeviceAccessTokenAwaitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Request(err) => fmt::Display::fmt(err, f),
            Self::DeviceCodeExpired => {
                f.write_str("OAuth 2.0 device code expired before the user completed authorization")
            }
            Self::Interrupted(_) => f.write_str("OAuth 2.0 device access token wait interrupted"),
        }
    }
}

impl Error for Oauth20DeviceAccessTokenAwaitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Request(err) => err.source(),
            Self::DeviceCodeExpired => None,
            Self::Interrupted(err) => Some(err),
        }
    }
}

impl From<Oauth20DeviceAccessTokenRequestError> for Oauth20DeviceAccessTokenAwaitError {
    fn from(err: Oauth20DeviceAccessTokenRequestError) -> Self {
        Self::Request(err)
    }
}

impl From<TimeInterrupted> for Oauth20DeviceAccessTokenAwaitError {
    fn from(err: TimeInterrupted) -> Self {
        Self::Interrupted(err)
    }
}

/// Polls the token endpoint until the end user completes or denies the
/// device authorization, then returns the token response.
///
/// `send` carries the request to the token endpoint, sent again at each
/// poll. The coroutine sleeps the polling interval before each poll,
/// raised by 5 seconds on `slow_down`, and ends with
/// [`Oauth20DeviceAccessTokenAwaitError::DeviceCodeExpired`] past the code
/// lifetime, which no sleep outlasts.
///
/// A poll lost to the network doubles the interval, up to one minute, and
/// the polling goes on. A request refused before it was sent, an exchange
/// or a sleep the host interrupted, and any other answer of the server end
/// it.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc8628#section-3.5>
pub async fn oauth20_device_access_token_await<V>(
    io: Io<V>,
    send: HttpSendParams,
    params: Oauth20DeviceAccessTokenAwaitParams<'_>,
) -> Result<Oauth20AccessTokenResponse, Oauth20DeviceAccessTokenAwaitError>
where
    V: Yields<HttpSend> + TimeIo,
{
    let lifetime = params.device.lifetime();
    let mut interval = params.device.poll_interval();

    debug!("await device access token");
    trace!("lifetime: {lifetime:?}");
    trace!("interval: {interval:?}");

    let start = io.now().await;
    let mut elapsed = Duration::ZERO;

    loop {
        let left = lifetime.saturating_sub(elapsed);
        io.sleep(interval.min(left)).await?;

        elapsed = io.now().await.saturating_sub(start);

        if elapsed >= lifetime {
            debug!("device code expired");
            return Err(Oauth20DeviceAccessTokenAwaitError::DeviceCodeExpired);
        }

        let request = Oauth20DeviceAccessTokenRequestParams {
            client_id: Cow::Borrowed(&params.client_id),
            device_code: params.device.device_code.clone(),
        };

        let polled = oauth20_device_access_token_request(io, send.clone(), request);

        match polled.await {
            Ok(Ok(token)) => return Ok(Ok(token)),
            Ok(Err(err)) => match err.device_poll_interval(interval) {
                Some(next) => interval = next,
                None => return Ok(Err(err)),
            },
            Err(Oauth20DeviceAccessTokenRequestError::SendHttpRequest(err)) => {
                if !oauth20_device_poll_retries(&err) {
                    return Err(Oauth20DeviceAccessTokenRequestError::from(err).into());
                }

                debug!("device access token poll lost, poll again later");
                interval = oauth20_device_poll_backoff(interval);
            }
            Err(err) => return Err(err.into()),
        }

        trace!("interval: {interval:?}");
        elapsed = io.now().await.saturating_sub(start);
    }
}

/// Whether a poll whose exchange failed with `err` is polled again: a
/// network loss is, an exchange the host interrupted or a request refused
/// before it was sent is not.
fn oauth20_device_poll_retries(err: &HttpSendError) -> bool {
    let interrupted = matches!(
        err,
        HttpSendError::Connect(NetError::Interrupted) | HttpSendError::Net(NetError::Interrupted)
    );

    !interrupted && http_send_error(err).is_some()
}

/// The wait after a poll lost to the network: `interval` doubled, up to
/// [`BACKOFF_MAX`], and never lowered.
fn oauth20_device_poll_backoff(interval: Duration) -> Duration {
    interval.max(interval.saturating_mul(2).min(BACKOFF_MAX))
}

/// The device access token await parameters.
#[derive(Debug)]
pub struct Oauth20DeviceAccessTokenAwaitParams<'a> {
    /// The client identifier.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-2.2>
    pub client_id: Cow<'a, str>,
    /// The device authorization response: its device code, and its
    /// bounded lifetime and polling interval.
    pub device: &'a Oauth20DeviceAuthSuccessParams,
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use alloc::string::ToString;

    use io_http::coroutine::HttpSendError;
    use io_net::NetError;

    use crate::rfc8628::token_await::{oauth20_device_poll_backoff, oauth20_device_poll_retries};

    fn backoff(secs: u64) -> u64 {
        oauth20_device_poll_backoff(Duration::from_secs(secs)).as_secs()
    }

    #[test]
    fn a_network_failure_doubles_the_next_sleep() {
        assert_eq!(backoff(5), 10);
        assert_eq!(backoff(1), 2);
    }

    #[test]
    fn repeated_network_failures_stop_doubling_at_one_minute() {
        let mut interval = 5;
        let mut sleeps = [0; 6];

        for sleep in &mut sleeps {
            *sleep = interval;
            interval = backoff(interval);
        }

        assert_eq!(sleeps, [5, 10, 20, 40, 60, 60]);
        assert_eq!(oauth20_device_poll_backoff(Duration::MAX), Duration::MAX);
    }

    #[test]
    fn a_network_failure_never_lowers_an_interval_past_one_minute() {
        assert_eq!(backoff(60), 60);
        assert_eq!(backoff(65), 65);
    }

    #[test]
    fn an_interrupted_exchange_ends_the_poll() {
        let interrupted = [
            HttpSendError::Net(NetError::Interrupted),
            HttpSendError::Connect(NetError::Interrupted),
        ];

        for err in interrupted {
            assert!(!oauth20_device_poll_retries(&err), "{err:?}");
        }
    }

    #[test]
    fn a_refusal_ends_the_poll_and_a_network_loss_polls_again() {
        let refused = HttpSendError::UrlUnsupportedScheme("ftp".to_string());
        assert!(!oauth20_device_poll_retries(&refused));
        assert!(!oauth20_device_poll_retries(&HttpSendError::UrlMissingHost));

        let lost = [
            HttpSendError::Net(NetError::Eof),
            HttpSendError::Connect(NetError::Eof),
        ];

        for err in lost {
            assert!(oauth20_device_poll_retries(&err), "{err:?}");
        }
    }
}

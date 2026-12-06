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
//! use io_free::{
//!     io::Io,
//!     time::{TimeNow, TimeSleep},
//!     vocab,
//! };
//! use io_http::{
//!     coroutine::{HttpSend, HttpSendParams},
//!     rfc9110::request::HttpRequest,
//! };
//! use io_oauth::rfc8628::{
//!     auth::Oauth20DeviceAuthSuccessParams, token_await::*,
//! };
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
//! [`TimeNow`]: io_free::time::TimeNow
//! [`TimeSleep`]: io_free::time::TimeSleep

use core::{error::Error, fmt, time::Duration};

use alloc::borrow::Cow;

use io_free::{
    io::Io,
    net::NetError,
    time::{TimeInterrupted, TimeIo},
    vocab::Yields,
};
use io_http::coroutine::{HttpSend, HttpSendError, HttpSendParams, http_send_error};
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
                let interrupted = matches!(
                    err,
                    HttpSendError::Connect(NetError::Interrupted)
                        | HttpSendError::Net(NetError::Interrupted)
                );

                if interrupted || http_send_error(&err).is_none() {
                    return Err(Oauth20DeviceAccessTokenRequestError::from(err).into());
                }

                debug!("device access token poll lost, poll again later");
                interval = interval.max(interval.saturating_mul(2).min(BACKOFF_MAX));
            }
            Err(err) => return Err(err.into()),
        }

        trace!("interval: {interval:?}");
        elapsed = io.now().await.saturating_sub(start);
    }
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

    use alloc::{
        string::{String, ToString},
        vec,
        vec::Vec,
    };

    use io_free::net::NetError;
    use io_http::coroutine::{HttpOutput, HttpSendError};

    use crate::{
        rfc6749::issue_access_token::{Oauth20AccessTokenErrorCode, Oauth20AccessTokenResponse},
        rfc8628::{
            auth::Oauth20DeviceAuthSuccessParams, token::Oauth20DeviceAccessTokenRequestError,
            token_await::*,
        },
        script::{TIMED_IO, TimedRun, fail, ok, post, script_timed, send, wire},
    };

    const PENDING: &[u8] = br#"{"error":"authorization_pending"}"#;
    const SLOW_DOWN: &[u8] = br#"{"error":"slow_down"}"#;
    const TOKEN: &[u8] = br#"{"access_token":"token"}"#;

    type Awaited = Result<Oauth20AccessTokenResponse, Oauth20DeviceAccessTokenAwaitError>;

    fn device(expires_in: usize, interval: usize) -> Oauth20DeviceAuthSuccessParams {
        Oauth20DeviceAuthSuccessParams {
            device_code: "device".into(),
            user_code: String::new(),
            verification_uri: String::new(),
            verification_uri_complete: None,
            expires_in,
            interval,
        }
    }

    fn wait(
        device: &Oauth20DeviceAuthSuccessParams,
        replies: Vec<HttpOutput<'static>>,
        interrupt: Option<usize>,
    ) -> TimedRun<Awaited> {
        let send = post("https://example.test/token");

        let params = Oauth20DeviceAccessTokenAwaitParams {
            client_id: "client".into(),
            device,
        };

        let coroutine = oauth20_device_access_token_await(TIMED_IO, send, params);
        script_timed(coroutine, replies, interrupt)
    }

    fn lost() -> HttpOutput<'static> {
        fail(HttpSendError::Net(NetError::Eof))
    }

    fn secs(sleeps: &[Duration]) -> Vec<u64> {
        sleeps.iter().map(Duration::as_secs).collect()
    }

    #[test]
    fn a_pending_authorization_polls_again_until_the_token_comes() {
        let run = wait(&device(1800, 5), vec![send(400, PENDING), ok(TOKEN)], None);

        assert!(matches!(run.output, Ok(Ok(_))), "{:?}", run.output);
        assert_eq!(secs(&run.sleeps), [5, 5]);
        assert_eq!(run.requests.len(), 2);

        for request in &run.requests {
            let wire = wire(request);
            assert!(
                wire.contains("client_id=client&device_code=device"),
                "{wire}"
            );
        }
    }

    #[test]
    fn a_slow_down_adds_five_seconds_to_the_next_sleep() {
        let run = wait(
            &device(1800, 5),
            vec![send(400, SLOW_DOWN), ok(TOKEN)],
            None,
        );

        assert!(matches!(run.output, Ok(Ok(_))), "{:?}", run.output);
        assert_eq!(secs(&run.sleeps), [5, 10]);
    }

    #[test]
    fn an_expired_device_code_ends_the_poll_without_sleeping_past_its_lifetime() {
        let replies = vec![send(400, PENDING), send(400, PENDING)];
        let run = wait(&device(12, 5), replies, None);

        assert!(matches!(
            run.output,
            Err(Oauth20DeviceAccessTokenAwaitError::DeviceCodeExpired)
        ));
        assert_eq!(secs(&run.sleeps), [5, 5, 2]);
    }

    #[test]
    fn a_network_failure_doubles_the_next_sleep_and_polls_again() {
        let run = wait(&device(1800, 5), vec![lost(), ok(TOKEN)], None);

        assert!(matches!(run.output, Ok(Ok(_))), "{:?}", run.output);
        assert_eq!(secs(&run.sleeps), [5, 10]);
        assert_eq!(run.requests.len(), 2);
    }

    #[test]
    fn repeated_network_failures_stop_doubling_at_one_minute() {
        let replies = vec![lost(), lost(), lost(), lost(), lost(), ok(TOKEN)];
        let run = wait(&device(1800, 5), replies, None);

        assert!(matches!(run.output, Ok(Ok(_))), "{:?}", run.output);
        assert_eq!(secs(&run.sleeps), [5, 10, 20, 40, 60, 60]);
    }

    #[test]
    fn a_network_failure_never_lowers_an_interval_past_one_minute() {
        let replies = vec![send(400, SLOW_DOWN), lost(), ok(TOKEN)];
        let run = wait(&device(1800, 60), replies, None);

        assert!(matches!(run.output, Ok(Ok(_))), "{:?}", run.output);
        assert_eq!(secs(&run.sleeps), [60, 65, 65]);
    }

    #[test]
    fn network_failures_until_the_lifetime_end_with_an_expired_device_code() {
        let run = wait(&device(12, 5), vec![lost()], None);

        assert!(matches!(
            run.output,
            Err(Oauth20DeviceAccessTokenAwaitError::DeviceCodeExpired)
        ));
        assert_eq!(secs(&run.sleeps), [5, 7]);
    }

    #[test]
    fn an_interrupted_sleep_ends_the_poll() {
        let run = wait(&device(1800, 5), vec![send(400, PENDING)], Some(1));

        let Err(err @ Oauth20DeviceAccessTokenAwaitError::Interrupted(_)) = run.output else {
            panic!("expected an interruption, got {:?}", run.output);
        };

        assert_eq!(
            err.to_string(),
            "OAuth 2.0 device access token wait interrupted"
        );
        assert_eq!(secs(&run.sleeps), [5, 5]);
        assert_eq!(run.requests.len(), 1);
    }

    #[test]
    fn an_interrupted_exchange_ends_the_poll() {
        let interrupted = fail(HttpSendError::Net(NetError::Interrupted));
        let run = wait(&device(1800, 5), vec![interrupted], None);

        assert!(matches!(
            run.output,
            Err(Oauth20DeviceAccessTokenAwaitError::Request(
                Oauth20DeviceAccessTokenRequestError::SendHttpRequest(HttpSendError::Net(
                    NetError::Interrupted
                ))
            ))
        ));
        assert_eq!(secs(&run.sleeps), [5]);
    }

    #[test]
    fn a_refusal_ends_the_poll() {
        let refused = fail(HttpSendError::UrlUnsupportedScheme("ftp".to_string()));
        let run = wait(&device(1800, 5), vec![refused], None);

        assert!(matches!(
            run.output,
            Err(Oauth20DeviceAccessTokenAwaitError::Request(
                Oauth20DeviceAccessTokenRequestError::SendHttpRequest(
                    HttpSendError::UrlUnsupportedScheme(_)
                )
            ))
        ));

        let run = wait(&device(1800, 5), vec![send(503, b"")], None);

        assert!(matches!(
            run.output,
            Err(Oauth20DeviceAccessTokenAwaitError::Request(
                Oauth20DeviceAccessTokenRequestError::Status(503)
            ))
        ));
        assert_eq!(secs(&run.sleeps), [5]);
    }

    #[test]
    fn a_denied_authorization_ends_the_poll() {
        let denied = send(400, br#"{"error":"access_denied"}"#);
        let run = wait(&device(1800, 5), vec![denied], None);

        let Ok(Err(params)) = run.output else {
            panic!("expected error params, got {:?}", run.output);
        };

        assert!(matches!(
            params.error,
            Oauth20AccessTokenErrorCode::AccessDenied
        ));
    }
}

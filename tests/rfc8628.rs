//! # RFC 8628
//!
//! The device authorization request, the token poll and the wait polling to
//! the end, driven by hand on the scripted host over a clock no test waits
//! on.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

mod auth {
    use alloc::vec;

    use io_oauth::rfc8628::auth::*;

    use crate::scripted::{IO, post, script, send};

    #[test]
    fn an_error_status_without_oauth_body_returns_its_status() {
        let params = Oauth20DeviceAuthRequestParams {
            client_id: "client".into(),
            scope: Default::default(),
        };

        let coroutine =
            oauth20_device_auth_request(IO, post("https://example.test/device"), params);
        let result = script(coroutine, vec![send(503, b"")]).output;

        assert!(matches!(
            result,
            Err(Oauth20DeviceAuthRequestError::Status(503))
        ));
    }
}

mod token {
    use alloc::vec;

    use io_oauth::rfc8628::token::*;

    use crate::scripted::{IO, post, script, send};

    #[test]
    fn an_error_status_without_oauth_body_returns_its_status() {
        let params = Oauth20DeviceAccessTokenRequestParams {
            client_id: "client".into(),
            device_code: "device".into(),
        };

        let http = post("https://example.test/token");
        let coroutine = oauth20_device_access_token_request(IO, http, params);
        let result = script(coroutine, vec![send(503, b"")]).output;

        assert!(matches!(
            result,
            Err(Oauth20DeviceAccessTokenRequestError::Status(503))
        ));
    }
}

mod token_await {
    use core::time::Duration;

    use alloc::{
        string::{String, ToString},
        vec,
        vec::Vec,
    };

    use io_http::coroutine::{HttpOutput, HttpSendError};
    use io_net::NetError;

    use io_oauth::{
        rfc6749::issue_access_token::{Oauth20AccessTokenErrorCode, Oauth20AccessTokenResponse},
        rfc8628::{
            auth::Oauth20DeviceAuthSuccessParams, token::Oauth20DeviceAccessTokenRequestError,
            token_await::*,
        },
    };

    use crate::scripted::{TIMED_IO, TimedRun, fail, ok, post, script_timed, send, wire};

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
        wait_from(Duration::ZERO, device, replies, interrupt)
    }

    /// Runs the wait on a clock reading `start` when it begins.
    fn wait_from(
        start: Duration,
        device: &Oauth20DeviceAuthSuccessParams,
        replies: Vec<HttpOutput<'static>>,
        interrupt: Option<usize>,
    ) -> TimedRun<Awaited> {
        let http = post("https://example.test/token");

        let params = Oauth20DeviceAccessTokenAwaitParams {
            client_id: "client".into(),
            device,
        };

        let coroutine = oauth20_device_access_token_await(TIMED_IO, http, params);
        script_timed(coroutine, replies, interrupt, start)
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

    /// A code lifetime past what the clock holds, on a clock far from its
    /// origin, polls as any other.
    #[test]
    fn a_device_lifetime_beyond_the_clock_range_does_not_panic() {
        let start = Duration::MAX - Duration::from_secs(1);
        let run = wait_from(start, &device(usize::MAX, 0), vec![ok(TOKEN)], None);

        assert!(matches!(run.output, Ok(Ok(_))), "{:?}", run.output);
        assert_eq!(secs(&run.sleeps), [1]);
    }
}

//! # RFC 8628
//!
//! The device authorization request, the token poll and the wait polling to
//! the end, run on the scripted host over a clock no test waits on.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

mod auth {
    use core::time::Duration;

    use alloc::{format, vec};

    use io_oauth::rfc8628::auth::*;

    use crate::scripted::{
        IO, SECRET_URL, assert_redirect_redacted, logged, post, script, secret_redirect,
    };

    #[test]
    fn an_error_status_without_oauth_body_returns_its_status() {
        let send = post("https://example.test/device");

        let params = Oauth20DeviceAuthRequestParams {
            client_id: "client".into(),
            scope: Default::default(),
        };

        let coroutine = oauth20_device_auth_request(IO, send, params);
        let result = script(coroutine, vec![crate::scripted::send(503, b"")]).output;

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

mod token {
    use core::time::Duration;

    use alloc::vec;

    use io_oauth::{rfc6749::issue_access_token::Oauth20AccessTokenResponse, rfc8628::token::*};

    use crate::scripted::{
        IO, SECRET_URL, assert_redirect_redacted, logged, post, script, secret_redirect,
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
            vec![crate::scripted::send(status, body.as_bytes())],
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

mod token_await {
    use core::time::Duration;

    use alloc::{
        string::{String, ToString},
        vec,
        vec::Vec,
    };

    use io_free::net::NetError;
    use io_http::coroutine::{HttpOutput, HttpSendError};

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

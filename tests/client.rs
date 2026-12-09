//! # OAuth 2.0 commands
//!
//! The commands of `Oauth20Run` and `Oauth20RunAsync` on test catalogues
//! over scripted net and time modules: the session's credentials and
//! connections, the device wait on the catalogue's clock, the network told
//! from a refusal, and the errors and `Debug` showing no secret.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

use core::{
    error::Error,
    fmt,
    future::Future,
    marker::PhantomData,
    pin::pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

use alloc::{boxed::Box, format, string::String, string::ToString, vec, vec::Vec};

use io_free::{
    net::{
        Handle, NetError,
        connect::{NetEndpoint, NetProfile},
    },
    time::TimeInterrupted,
};
use io_http::coroutine::HttpSendError;
use io_oauth::{
    client::{Oauth20Run, Oauth20RunAsync, Oauth20Session, error::Oauth20ClientError},
    rfc6749::{
        access_token_request::{Oauth20AccessTokenRequestError, Oauth20AccessTokenRequestParams},
        client_credentials::Oauth20ClientCredentialsRequestParams,
        refresh_access_token::Oauth20AccessTokenRefreshParams,
    },
    rfc7009::revoke::{Oauth20TokenRevokeError, Oauth20TokenRevokeParams},
    rfc7523::{
        auth_grant::Oauth20JwtBearerGrantRequestParams,
        client_auth::Oauth20JwtBearerClientCredentialsRequestParams,
    },
    rfc7591::register::{Oauth20ClientRegisterError, Oauth20ClientRegisterParams},
    rfc8628::{
        auth::Oauth20DeviceAuthSuccessParams, token::Oauth20DeviceAccessTokenRequestParams,
        token_await::Oauth20DeviceAccessTokenAwaitError,
    },
};
use secrecy::SecretString;
use url::Url;

use crate::scripted::net::Step;

const TOKEN: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n{\"access_token\":\"t\"}";

const PENDING: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 33\r\n\r\n\
{\"error\":\"authorization_pending\"}";

mod blocking {
    io_free::app! {
        net: crate::scripted::net;
        time: crate::scripted::time;
    }
}

mod futures {
    io_free::app_async! {
        net: crate::scripted::net;
        time: crate::scripted::time;
    }
}

fn new_session(token_endpoint: &str) -> Oauth20Session {
    Oauth20Session::new(token_endpoint.parse().unwrap(), "client")
}

fn tcp() -> Step {
    let host = "example.test".into();
    Step::Connect(NetEndpoint::Tcp { host, port: 80 })
}

fn alive() -> Step {
    Step::TimedOut(Some(Duration::ZERO))
}

fn device(expires_in: usize, interval: usize) -> Oauth20DeviceAuthSuccessParams {
    Oauth20DeviceAuthSuccessParams {
        device_code: SecretString::from("device"),
        user_code: String::new(),
        verification_uri: String::new(),
        verification_uri_complete: None,
        expires_in,
        interval,
    }
}

/// Whether `request`, as written, carries an `Authorization` header.
fn has_authorization(request: &str) -> bool {
    request
        .to_ascii_lowercase()
        .contains("\r\nauthorization: basic ")
}

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());

    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
    }
}

fn assert_send<T: Send>(_: &T) {}

trait DisplayProbeFallback {
    fn is_display(&self) -> bool {
        false
    }
}

struct DisplayProbe<T>(PhantomData<T>);

impl<T: fmt::Display> DisplayProbe<T> {
    fn is_display(&self) -> bool {
        true
    }
}

impl<T> DisplayProbeFallback for DisplayProbe<T> {}

#[test]
fn params_carrying_a_secret_are_not_display() {
    assert!(DisplayProbe::<Oauth20ClientCredentialsRequestParams>(PhantomData).is_display());

    assert!(!DisplayProbe::<Oauth20AccessTokenRequestParams>(PhantomData).is_display());
    assert!(!DisplayProbe::<Oauth20AccessTokenRefreshParams>(PhantomData).is_display());
    assert!(!DisplayProbe::<Oauth20DeviceAccessTokenRequestParams>(PhantomData).is_display());
    assert!(!DisplayProbe::<Oauth20TokenRevokeParams>(PhantomData).is_display());
    assert!(!DisplayProbe::<Oauth20JwtBearerGrantRequestParams>(PhantomData).is_display());
    assert!(
        !DisplayProbe::<Oauth20JwtBearerClientCredentialsRequestParams>(PhantomData).is_display()
    );
}

/// Returns the `Authorization` value the session sends for the pair.
fn authorization(client_id: &str, client_secret: &str) -> String {
    let endpoint: Url = "https://example.test/token".parse().unwrap();
    let mut session = Oauth20Session::new(endpoint.clone(), client_id);
    session.client_secret = Some(client_secret.into());

    let send = session.post(&endpoint);
    let header = send
        .request
        .headers
        .into_iter()
        .find(|(name, _)| name == "Authorization");

    header.unwrap().1
}

#[test]
fn basic_credentials_are_form_encoded() {
    assert_eq!(
        authorization("client:id", "se+cr%t"),
        "Basic Y2xpZW50JTNBaWQ6c2UlMkJjciUyNXQ="
    );
}

#[test]
fn basic_credentials_keep_unreserved_characters() {
    assert_eq!(
        authorization("client-id.1_a", "aB3~x-y.z_w"),
        "Basic Y2xpZW50LWlkLjFfYTphQjN+eC15Lnpfdw=="
    );
}

/// Two commands lent one session share its connection, opened with the
/// session's profile and offering `http/1.1` through ALPN, each carrying
/// the client's credentials.
#[test]
fn exchanges_to_one_origin_share_a_connection() {
    let mut app = blocking::App::new(&());
    let mut session = new_session("https://example.test/token");
    session.client_secret = Some("secret".into());
    session.profile = NetProfile(1);

    app.modules.net.script([
        Step::Connect(NetEndpoint::Tls {
            host: "example.test".into(),
            port: 443,
            alpn: vec!["http/1.1".into()],
        }),
        Step::AnyWrite,
        Step::Read(TOKEN),
        alive(),
        Step::AnyWrite,
        Step::Read(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
    ]);

    let params = Oauth20AccessTokenRefreshParams::new("client", "r");
    let refreshed = app.oauth20_access_token_refresh(&mut session, params);
    assert!(matches!(refreshed, Ok(Ok(_))), "{refreshed:?}");

    let revoke: Url = "https://example.test/revoke".parse().unwrap();
    let params = Oauth20TokenRevokeParams::new("client", "t");
    let revoked = app.oauth20_token_revoke(&mut session, &revoke, params);
    assert!(matches!(revoked, Ok(Ok(()))), "{revoked:?}");

    let [refresh, revoke] = &app.modules.net.written()[..] else {
        panic!("expected two requests");
    };

    assert!(refresh.starts_with("POST /token HTTP/1.1\r\n"), "{refresh}");
    assert!(has_authorization(refresh), "{refresh}");
    assert!(revoke.starts_with("POST /revoke HTTP/1.1\r\n"), "{revoke}");
    assert!(has_authorization(revoke), "{revoke}");
    assert_eq!(app.modules.net.connects[0].profile, NetProfile(1));
    app.modules.net.done();
}

#[test]
fn a_registration_carries_no_client_credentials() {
    let mut app = blocking::App::new(&());
    let mut session = new_session("http://example.test/token");
    session.client_secret = Some("secret".into());

    app.modules.net.script([
        tcp(),
        Step::AnyWrite,
        Step::Read(b"HTTP/1.1 201 Created\r\nContent-Length: 22\r\n\r\n{\"client_id\":\"issued\"}"),
    ]);

    let endpoint: Url = "http://example.test/register".parse().unwrap();
    let params = Oauth20ClientRegisterParams {
        client_name: Some(String::from("app")),
        ..Default::default()
    };

    let registered = app.oauth20_client_register(&mut session, &endpoint, &params);
    assert!(matches!(registered, Ok(Ok(_))), "{registered:?}");

    let [register] = &app.modules.net.written()[..] else {
        panic!("expected one request");
    };

    assert!(register.starts_with("POST /register HTTP/1.1\r\n"));
    assert!(!register.to_ascii_lowercase().contains("\r\nauthorization:"));
    app.modules.net.done();
}

/// Every `POST`, a session's or a registration's, names its host with the
/// scheme's default port, as io-oauth 0.8.0 did.
#[test]
fn each_post_names_its_host_with_the_default_port() {
    let mut app = blocking::App::new(&());
    let mut session = new_session("https://example.test/token");

    app.modules.net.script([
        Step::Connect(NetEndpoint::Tls {
            host: "example.test".into(),
            port: 443,
            alpn: vec!["http/1.1".into()],
        }),
        Step::AnyWrite,
        Step::Read(TOKEN),
    ]);

    let params = Oauth20AccessTokenRefreshParams::new("client", "r");
    let refreshed = app.oauth20_access_token_refresh(&mut session, params);
    assert!(matches!(refreshed, Ok(Ok(_))), "{refreshed:?}");

    let [refresh] = &app.modules.net.written()[..] else {
        panic!("expected one request");
    };

    let head = "POST /token HTTP/1.1\r\nHost: example.test:443\r\n";
    assert!(refresh.starts_with(head), "{refresh}");

    let mut app = blocking::App::new(&());
    let mut session = new_session("http://example.test/token");

    app.modules.net.script([
        tcp(),
        Step::AnyWrite,
        Step::Read(b"HTTP/1.1 201 Created\r\nContent-Length: 22\r\n\r\n{\"client_id\":\"issued\"}"),
    ]);

    let endpoint: Url = "http://example.test/register".parse().unwrap();
    let params = Oauth20ClientRegisterParams::default();
    let registered = app.oauth20_client_register(&mut session, &endpoint, &params);
    assert!(matches!(registered, Ok(Ok(_))), "{registered:?}");

    let [register] = &app.modules.net.written()[..] else {
        panic!("expected one request");
    };

    let head = "POST /register HTTP/1.1\r\nHost: example.test:80\r\n";
    assert!(register.starts_with(head), "{register}");
}

/// The commands run as `Send` futures on an asynchronous catalogue, the
/// registration posting none of the credentials the refresh carries.
#[test]
fn commands_run_on_an_async_catalogue() {
    let mut app = futures::App::new(&());
    let mut session = new_session("http://example.test/token");
    session.client_secret = Some("secret".into());

    app.modules.net.script([
        tcp(),
        Step::AnyWrite,
        Step::Read(TOKEN),
        alive(),
        Step::AnyWrite,
        Step::Read(b"HTTP/1.1 201 Created\r\nContent-Length: 22\r\n\r\n{\"client_id\":\"issued\"}"),
    ]);

    let params = Oauth20AccessTokenRefreshParams::new("client", "r");
    let refreshing = app.oauth20_access_token_refresh(&mut session, params);
    assert_send(&refreshing);
    let refreshed = block_on(refreshing);
    assert!(matches!(refreshed, Ok(Ok(_))), "{refreshed:?}");

    let endpoint: Url = "http://example.test/register".parse().unwrap();
    let params = Oauth20ClientRegisterParams::default();
    let registered = block_on(app.oauth20_client_register(&mut session, &endpoint, &params));
    assert!(matches!(registered, Ok(Ok(_))), "{registered:?}");

    let [refresh, register] = &app.modules.net.written()[..] else {
        panic!("expected two requests");
    };

    assert!(has_authorization(refresh), "{refresh}");
    assert!(!has_authorization(register), "{register}");
    app.modules.net.done();
}

/// A first poll answered `authorization_pending` on a connection kept
/// alive: the second poll closes it and opens a new one.
#[test]
fn each_device_poll_opens_a_fresh_connection() {
    let mut app = blocking::App::new(&());
    let mut session = new_session("http://example.test/token");

    app.modules.net.script([
        tcp(),
        Step::AnyWrite,
        Step::Read(PENDING),
        Step::Close(Handle(0)),
        tcp(),
        Step::AnyWrite,
        Step::Read(TOKEN),
    ]);

    let device = device(60, 1);
    let token = app.oauth20_device_access_token_await(&mut session, &device);

    assert!(matches!(token, Ok(Ok(_))), "{token:?}");
    assert_eq!(app.modules.time.sleeps, [Duration::from_secs(1); 2]);
    app.modules.net.done();
}

/// A sleep the time module interrupts ends the wait before any poll.
#[test]
fn an_interrupted_device_wait_ends_before_its_first_poll() {
    let mut app = blocking::App::new(&());
    let mut session = new_session("http://example.test/token");
    app.modules.time.interrupt = Some(0);

    let device = device(1800, 5);
    let token = app.oauth20_device_access_token_await(&mut session, &device);

    assert!(
        matches!(
            token,
            Err(Oauth20ClientError::DeviceAccessTokenAwaitInterrupted(_))
        ),
        "{token:?}"
    );
    assert!(app.modules.net.connects.is_empty());
}

/// A code lifetime past what the clock holds, on a clock far from its
/// origin, polls as any other.
#[test]
fn a_device_lifetime_beyond_the_clock_range_does_not_panic() {
    let mut app = blocking::App::new(&());
    let mut session = new_session("http://example.test/token");
    app.modules.time.now = Duration::MAX - Duration::from_secs(1);

    app.modules
        .net
        .script([tcp(), Step::AnyWrite, Step::Read(TOKEN)]);

    let device = device(usize::MAX, 0);
    let token = app.oauth20_device_access_token_await(&mut session, &device);

    assert!(matches!(token, Ok(Ok(_))), "{token:?}");
    app.modules.net.done();
}

/// The same network failure reads the same whatever the exchange, and
/// a refusal, before or after any byte, reads as none.
#[test]
fn http_send_error_tells_the_network_from_a_refusal() {
    let mut app = blocking::App::new(&());
    let mut session = new_session("http://example.test/token");
    app.modules.net.script([Step::Fail(NetError::Eof)]);

    let params = Oauth20AccessTokenRefreshParams::new("client", "r");
    let err = app.oauth20_access_token_refresh(&mut session, params);
    let err = err.unwrap_err();
    assert!(
        matches!(err.http_send_error(), Some(HttpSendError::Connect(_))),
        "{err:?}"
    );

    let lost = HttpSendError::Net(NetError::Eof);
    let err = Oauth20ClientError::from(Oauth20TokenRevokeError::SendHttpRevoke(lost));
    assert!(matches!(
        err.http_send_error(),
        Some(HttpSendError::Net(NetError::Eof))
    ));

    let mut ftp = new_session("ftp://example.test/token");
    let params = Oauth20AccessTokenRefreshParams::new("client", "r");
    let err = app.oauth20_access_token_refresh(&mut ftp, params);
    let err = err.unwrap_err();
    assert!(err.http_send_error().is_none(), "{err:?}");

    assert!(
        Oauth20ClientError::DeviceCodeExpired
            .http_send_error()
            .is_none()
    );
    let refused = Oauth20ClientError::HttpSend(HttpSendError::UrlMissingHost);
    assert!(refused.http_send_error().is_none());
    app.modules.net.done();
}

/// The session's `Debug` shows neither its secret nor the credentials of
/// its endpoint.
#[test]
fn session_debug_hides_its_secrets() {
    let mut session = new_session("https://alice:hunter2@example.test/token?key=s3cr3t");
    session.client_secret = Some("p4ssw0rd".into());

    let debug = format!("{session:?}");
    assert!(debug.contains("[REDACTED]@example.test/token?key=[REDACTED]"));
    assert!(debug.contains("\"client\""), "{debug}");

    for secret in ["alice", "hunter2", "s3cr3t", "p4ssw0rd"] {
        assert!(!debug.contains(secret), "{secret} in {debug}");
    }
}

/// The top message of each chain says its own level once: none
/// repeats the message of an error its `source` chain returns
/// (GUIDELINES crate-009).
#[test]
fn no_error_message_repeats_its_source() {
    let json = || serde_json::from_str::<u8>("x").unwrap_err();
    let lost = || HttpSendError::Connect(NetError::Eof);

    #[allow(unused_mut)]
    let mut errors: Vec<Box<dyn Error>> = vec![
        Box::new(Oauth20ClientRegisterError::SerializeParams(json())),
        Box::new(Oauth20ClientError::from(
            Oauth20ClientRegisterError::SerializeParams(json()),
        )),
        Box::new(Oauth20AccessTokenRequestError::SendHttpRequest(lost())),
        Box::new(Oauth20ClientError::from(
            Oauth20AccessTokenRequestError::SendHttpRequest(lost()),
        )),
        Box::new(Oauth20DeviceAccessTokenAwaitError::Interrupted(
            TimeInterrupted,
        )),
        Box::new(Oauth20ClientError::from(
            Oauth20DeviceAccessTokenAwaitError::Interrupted(TimeInterrupted),
        )),
    ];

    #[cfg(feature = "jwt-bearer")]
    {
        use io_oauth::rfc7523::assertion::{Oauth20JwtBearerKey, Oauth20JwtBearerSignError};

        let key = Oauth20JwtBearerKey::from_pkcs8_der(b"not a key").unwrap_err();
        errors.push(Box::new(key));
        errors.push(Box::new(Oauth20JwtBearerSignError::Serialize(json())));
    }

    for err in errors {
        let top = err.to_string();
        let mut cur = err.source();

        while let Some(source) = cur {
            assert!(
                !top.contains(&source.to_string()),
                "{top:?} repeats {source}"
            );
            cur = source.source();
        }
    }
}

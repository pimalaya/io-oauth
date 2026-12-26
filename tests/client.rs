//! # OAuth 2.0 commands
//!
//! The commands of `Oauth20Run` and `Oauth20RunAsync` on test catalogues
//! over scripted net and time modules, kept until owner questions Q1 (the
//! device wait's fresh connection) and Q3 (the async commands) of the
//! two-level-tests change are ruled.

#![cfg(feature = "client")]

extern crate alloc;

#[path = "scripted/net.rs"]
mod net;
#[path = "scripted/time.rs"]
mod time;

use core::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

use alloc::string::String;

use io_free::buffer::Handle;
use io_net::connect::NetEndpoint;
use io_oauth::{
    client::{Oauth20Run, Oauth20RunAsync, Oauth20Session},
    rfc6749::refresh_access_token::Oauth20AccessTokenRefreshParams,
    rfc7591::register::Oauth20ClientRegisterParams,
    rfc8628::auth::Oauth20DeviceAuthSuccessParams,
};
use secrecy::SecretString;
use url::Url;

use crate::net::Step;

const TOKEN: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n{\"access_token\":\"t\"}";

const PENDING: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 33\r\n\r\n\
{\"error\":\"authorization_pending\"}";

mod blocking {
    use io_free::app;

    app! {
        net: crate::net;
        time: crate::time;
    }
}

mod futures {
    use io_free::app_async;

    app_async! {
        net: crate::net;
        time: crate::time;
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

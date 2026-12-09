//! # OAuth 2.0 redirect listener
//!
//! The local listener waiting for the authorization redirect, against
//! local sockets: stray, forged and silent connections skipped, the
//! redirect returned.

#![cfg(all(feature = "client", feature = "std"))]

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    thread,
    time::Duration,
};

use io_oauth::{client::redirect::oauth20_redirect_await_on, rfc6749::state::Oauth20State};
use url::{Position, Url};

/// Sends `stray` on a first connection, the redirect on a second one,
/// and returns the path and query the wait ended on.
fn await_redirect_after(stray: &'static [u8], state: Option<&'static [u8]>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let redirect_uri: Url = format!("http://127.0.0.1:{port}/cb").parse().unwrap();
    let state = state.map(|state| Oauth20State::try_from(state).unwrap());
    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        let redirected = oauth20_redirect_await_on(&listener, &redirect_uri, state.as_ref());
        tx.send(redirected)
    });

    let mut first = TcpStream::connect(("127.0.0.1", port)).unwrap();
    first.write_all(stray).unwrap();

    let mut second = TcpStream::connect(("127.0.0.1", port)).unwrap();
    second
        .write_all(b"GET /cb?code=c&state=s HTTP/1.1\r\nHost: x\r\n\r\n")
        .unwrap();

    let redirected = rx
        .recv_timeout(Duration::from_secs(15))
        .expect("the wait should end on the second connection")
        .unwrap();

    drop(first);
    String::from(&redirected[Position::BeforePath..])
}

#[test]
fn a_request_to_another_path_is_skipped() {
    let redirected = await_redirect_after(b"GET /favicon.ico HTTP/1.1\r\n\r\n", None);
    assert_eq!(redirected, "/cb?code=c&state=s");
}

#[test]
fn a_request_without_code_or_error_is_skipped() {
    let redirected = await_redirect_after(b"GET /cb?state=s HTTP/1.1\r\n\r\n", None);
    assert_eq!(redirected, "/cb?code=c&state=s");
}

#[test]
fn a_request_that_is_not_a_get_is_skipped() {
    let stray = b"POST /cb?code=x&state=y HTTP/1.1\r\n\r\n";
    let redirected = await_redirect_after(stray, None);
    assert_eq!(redirected, "/cb?code=c&state=s");
}

#[test]
fn a_target_outside_origin_form_is_skipped() {
    let stray = b"GET @x.test/cb?code=x&state=y HTTP/1.1\r\n\r\n";
    let redirected = await_redirect_after(stray, None);
    assert_eq!(redirected, "/cb?code=c&state=s");
}

#[test]
fn a_request_line_over_the_cap_is_skipped() {
    let redirected = await_redirect_after(&[b'A'; 16 * 1024], None);
    assert_eq!(redirected, "/cb?code=c&state=s");
}

#[test]
fn a_silent_connection_is_dropped_after_the_read_timeout() {
    let redirected = await_redirect_after(b"", None);
    assert_eq!(redirected, "/cb?code=c&state=s");
}

#[test]
fn a_request_echoing_another_state_is_skipped() {
    let stray = b"GET /cb?code=x&state=forged HTTP/1.1\r\n\r\n";
    let redirected = await_redirect_after(stray, Some(b"s"));
    assert_eq!(redirected, "/cb?code=c&state=s");
}

#[test]
fn a_request_echoing_no_state_is_skipped() {
    let stray = b"GET /cb?error=access_denied HTTP/1.1\r\n\r\n";
    let redirected = await_redirect_after(stray, Some(b"s"));
    assert_eq!(redirected, "/cb?code=c&state=s");
}

#[test]
fn a_redirect_carrying_an_error_is_not_answered_as_a_success() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let redirect_uri: Url = format!("http://127.0.0.1:{port}/cb").parse().unwrap();

    let browser = thread::spawn(move || {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .write_all(b"GET /cb?error=access_denied&state=s HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        answer
    });

    let state = Oauth20State::try_from(&b"s"[..]).unwrap();
    let redirected = oauth20_redirect_await_on(&listener, &redirect_uri, Some(&state)).unwrap();
    let answer = browser.join().unwrap();

    assert_eq!(
        &redirected[Position::BeforePath..],
        "/cb?error=access_denied&state=s"
    );
    assert!(answer.starts_with("HTTP/1.0 200 OK"));
    assert!(!answer.contains("succeeded"), "{answer}");
}

#[test]
fn a_caller_bound_listener_returns_the_redirect() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let redirect_uri: Url = format!("http://127.0.0.1:{port}/cb").parse().unwrap();

    let browser = thread::spawn(move || {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .write_all(b"GET /cb?code=c&state=s HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        answer
    });

    let redirected = oauth20_redirect_await_on(&listener, &redirect_uri, None).unwrap();
    assert_eq!(
        redirected.as_str(),
        format!("http://127.0.0.1:{port}/cb?code=c&state=s")
    );
    assert!(browser.join().unwrap().starts_with("HTTP/1.0 200 OK"));
}

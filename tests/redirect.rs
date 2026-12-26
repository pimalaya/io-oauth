//! # OAuth 2.0 redirect listener
//!
//! The local listener waiting for the authorization redirect, against a
//! local socket: the redirect returned and answered. The browser is played
//! by raw writes on a `TcpStream` until owner question Q2 of the
//! two-level-tests change is ruled.

#![cfg(all(feature = "client", feature = "std"))]

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    thread,
};

use io_oauth::client::redirect::oauth20_redirect_await_on;
use url::Url;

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

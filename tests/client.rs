//! # OAuth 2.0 client
//!
//! The std client against local sockets: its redirect listener, its device
//! wait, its timeouts and connection reuse, and a client of its own on the
//! client traits.

#![cfg(feature = "std")]

extern crate alloc;

use core::{
    error::Error,
    fmt,
    future::Future,
    marker::PhantomData,
    pin::pin,
    task::{Context, Poll, Waker},
};

use alloc::{format, string::String, vec::Vec};

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, atomic::AtomicBool, mpsc},
    thread,
    time::Duration,
};

use io_free::{
    buffer::ReadBufferNone,
    net::NetError,
    pump::{Pump, PumpState},
    time::TimeInterrupted,
};
use io_http::{
    client::HttpClientError,
    coroutine::{Http, HttpOutput, HttpSendError, HttpSendParams, HttpYield, http_send},
    rfc9110::{response::HttpResponse, status::HttpStatusCode},
};
use io_oauth::{
    client::{
        IO, Oauth20Client, Oauth20ClientAsync, error::Oauth20ClientError, oauth20_post,
        redirect::oauth20_redirect_await_on, std::Oauth20ClientStd,
    },
    rfc6749::{
        access_token_request::{Oauth20AccessTokenRequestError, Oauth20AccessTokenRequestParams},
        client_credentials::Oauth20ClientCredentialsRequestParams,
        refresh_access_token::{Oauth20AccessTokenRefreshError, Oauth20AccessTokenRefreshParams},
        state::Oauth20State,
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
use pimalaya_stream::{net::NetHost, time::TimeHost};
use secrecy::SecretString;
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

/// Reads one request whose body ends with `end`, and gives it whole.
fn read_request(stream: &mut TcpStream, end: &[u8]) -> Vec<u8> {
    let mut request = Vec::new();
    let mut buf = [0u8; 1024];

    while !request.ends_with(end) {
        let n = stream.read(&mut buf).unwrap();
        assert_ne!(n, 0, "the client closed before its request ended");
        request.extend_from_slice(&buf[..n]);
    }

    request
}

/// Answers `body` with a 200, keeping the connection alive.
fn write_token(stream: &mut TcpStream, body: &str) {
    let len = body.len();
    let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n{body}");
    stream.write_all(response.as_bytes()).unwrap();
}

fn client(token_endpoint: Url) -> Oauth20ClientStd {
    Oauth20ClientStd::new(NetHost::default(), token_endpoint, "client")
}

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

/// Returns the `Authorization` value the client sends for the pair.
fn authorization(client_id: &str, client_secret: &str) -> String {
    let endpoint: Url = "https://example.test/token".parse().unwrap();
    let mut client = Oauth20ClientStd::new(NetHost::default(), endpoint.clone(), client_id);
    client.client_secret = Some(client_secret.into());

    let send = client.post(&endpoint);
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
fn a_device_lifetime_beyond_the_clock_range_does_not_panic() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let token_endpoint: Url = format!("http://127.0.0.1:{port}/token").parse().unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        read_request(&mut stream, b"device_code=device");
        write_token(
            &mut stream,
            r#"{"access_token":"token","token_type":"Bearer"}"#,
        );
    });

    let device = Oauth20DeviceAuthSuccessParams {
        device_code: SecretString::from("device"),
        user_code: String::new(),
        verification_uri: String::new(),
        verification_uri_complete: None,
        expires_in: usize::MAX,
        interval: 0,
    };

    let response = client(token_endpoint).device_access_token_await(&device);

    assert!(matches!(response, Ok(Ok(_))));
    server.join().unwrap();
}

#[test]
fn a_device_interval_beyond_the_lifetime_does_not_outlast_it() {
    let token_endpoint: Url = "http://127.0.0.1:1/token".parse().unwrap();
    let (tx, rx) = mpsc::channel();

    let device = Oauth20DeviceAuthSuccessParams {
        device_code: SecretString::from("device"),
        user_code: String::new(),
        verification_uri: String::new(),
        verification_uri_complete: None,
        expires_in: 1,
        interval: usize::MAX,
    };

    thread::spawn(move || tx.send(client(token_endpoint).device_access_token_await(&device)));

    let response = rx
        .recv_timeout(Duration::from_secs(15))
        .expect("the wait should end with the device code lifetime");

    assert!(matches!(
        response,
        Err(Oauth20ClientError::DeviceCodeExpired)
    ));
}

#[test]
fn each_device_poll_opens_a_fresh_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let token_endpoint: Url = format!("http://127.0.0.1:{port}/token").parse().unwrap();
    let token = r#"{"access_token":"token"}"#;

    let server = thread::spawn(move || {
        let (mut first, _) = listener.accept().unwrap();
        read_request(&mut first, b"device_code=device");
        let pending = r#"{"error":"authorization_pending"}"#;
        let len = pending.len();
        let head = format!("HTTP/1.1 400 Bad Request\r\nContent-Length: {len}\r\n\r\n");
        first.write_all(head.as_bytes()).unwrap();
        first.write_all(pending.as_bytes()).unwrap();

        first
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut byte = [0u8];

        if first.read(&mut byte).unwrap_or(0) == 1 {
            read_request(&mut first, b"device_code=device");
            write_token(&mut first, token);
            return false;
        }

        let (mut second, _) = listener.accept().unwrap();
        read_request(&mut second, b"device_code=device");
        write_token(&mut second, token);
        true
    });

    let device = Oauth20DeviceAuthSuccessParams {
        device_code: SecretString::from("device"),
        user_code: String::new(),
        verification_uri: String::new(),
        verification_uri_complete: None,
        expires_in: 60,
        interval: 1,
    };

    let response = client(token_endpoint).device_access_token_await(&device);

    assert!(matches!(response, Ok(Ok(_))));
    assert!(
        server.join().unwrap(),
        "the second poll reused the first connection"
    );
}

/// A flag raised on the client's time host ends the wait at its first
/// sleep, before any poll.
#[test]
fn an_interrupted_device_wait_ends_before_its_first_poll() {
    let token_endpoint: Url = "http://127.0.0.1:1/token".parse().unwrap();
    let mut client = client(token_endpoint);
    let flag = Arc::new(AtomicBool::new(true));
    client.time = TimeHost::interruptible(flag, Duration::from_millis(10));

    let device = Oauth20DeviceAuthSuccessParams {
        device_code: SecretString::from("device"),
        user_code: String::new(),
        verification_uri: String::new(),
        verification_uri_complete: None,
        expires_in: 1800,
        interval: 5,
    };

    let response = client.device_access_token_await(&device);

    assert!(
        matches!(
            response,
            Err(Oauth20ClientError::DeviceAccessTokenAwaitInterrupted(_))
        ),
        "{response:?}"
    );
}

#[test]
fn an_exchange_fails_on_a_silent_server() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let token_endpoint: Url = format!("http://127.0.0.1:{port}/token").parse().unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        read_request(&mut stream, b"refresh_token=r");
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest);
    });

    let mut client = client(token_endpoint);
    client.http().read_timeout = Some(Duration::from_millis(100));

    let params = Oauth20AccessTokenRefreshParams::new("client", "r");
    let refreshed = client.access_token_refresh(params);

    let Err(Oauth20ClientError::AccessTokenRefresh(err)) = refreshed else {
        panic!("expected a refresh error, got {refreshed:?}");
    };

    assert!(
        matches!(
            err,
            Oauth20AccessTokenRefreshError::SendHttpRefresh(HttpSendError::Net(NetError::TimedOut))
        ),
        "{err:?}"
    );

    drop(client);
    server.join().unwrap();
}

/// An endpoint accepting the connection and never answering the
/// ClientHello fails the exchange once the read timeout passed: the
/// handshake is bounded as the reads are.
#[test]
fn a_silent_tls_endpoint_fails_after_the_read_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let token_endpoint: Url = format!("https://127.0.0.1:{port}/token").parse().unwrap();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest);
    });

    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        let mut client = client(token_endpoint);
        client.http().read_timeout = Some(Duration::from_millis(100));
        let params = Oauth20AccessTokenRefreshParams::new("client", "r");
        let _ = tx.send(client.access_token_refresh(params));
    });

    let refreshed = rx.recv_timeout(Duration::from_secs(2));
    let refreshed = refreshed.expect("still blocked 2 s after a 100 ms read timeout");

    let Err(Oauth20ClientError::AccessTokenRefresh(err)) = refreshed else {
        panic!("expected a refresh error, got {refreshed:?}");
    };

    assert!(
        matches!(
            err,
            Oauth20AccessTokenRefreshError::SendHttpRefresh(HttpSendError::Connect(
                NetError::TimedOut
            ))
        ),
        "{err:?}"
    );
}

#[test]
fn exchanges_to_one_origin_share_a_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let token_endpoint: Url = format!("http://127.0.0.1:{port}/token").parse().unwrap();
    let revoke_endpoint: Url = format!("http://127.0.0.1:{port}/revoke").parse().unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let refresh = read_request(&mut stream, b"refresh_token=r");
        write_token(&mut stream, r#"{"access_token":"t"}"#);
        let revoke = read_request(&mut stream, b"client_id=client");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
        (refresh, revoke)
    });

    let mut client = client(token_endpoint);
    client.client_secret = Some("secret".into());

    let params = Oauth20AccessTokenRefreshParams::new("client", "r");
    assert!(matches!(client.access_token_refresh(params), Ok(Ok(_))));

    let params = Oauth20TokenRevokeParams::new("client", "t");
    assert!(matches!(
        client.token_revoke(&revoke_endpoint, params),
        Ok(Ok(()))
    ));

    let (refresh, revoke) = server.join().unwrap();
    let refresh = String::from_utf8(refresh).unwrap();
    let revoke = String::from_utf8(revoke).unwrap();

    assert!(refresh.starts_with("POST /token HTTP/1.1\r\n"), "{refresh}");
    assert!(refresh.contains("\r\nAuthorization: Basic "), "{refresh}");
    assert!(revoke.starts_with("POST /revoke HTTP/1.1\r\n"), "{revoke}");
}

#[test]
fn a_registration_carries_no_client_credentials() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let token_endpoint: Url = format!("http://127.0.0.1:{port}/token").parse().unwrap();
    let register_endpoint: Url = format!("http://127.0.0.1:{port}/register").parse().unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let register = read_request(&mut stream, b"}");
        let body = r#"{"client_id":"issued"}"#;
        let len = body.len();
        let response = format!("HTTP/1.1 201 Created\r\nContent-Length: {len}\r\n\r\n{body}");
        stream.write_all(response.as_bytes()).unwrap();
        register
    });

    let mut client = client(token_endpoint);
    client.client_secret = Some("secret".into());

    let params = Oauth20ClientRegisterParams {
        client_name: Some(String::from("app")),
        ..Default::default()
    };

    let registered = client.client_register(&register_endpoint, &params);
    assert!(matches!(registered, Ok(Ok(_))), "{registered:?}");

    let register = String::from_utf8(server.join().unwrap()).unwrap();
    assert!(
        register.starts_with("POST /register HTTP/1.1\r\n"),
        "{register}"
    );
    assert!(
        !register.to_ascii_lowercase().contains("\r\nauthorization:"),
        "{register}"
    );
}

/// A client of its own, answering every exchange with a token and
/// keeping what was sent, as an application host would.
struct Canned {
    token_endpoint: Url,
    sent: Vec<HttpSendParams>,
    authorization: Option<&'static str>,
}

impl Canned {
    /// The `POST` to `endpoint`, carrying the client's `Authorization`
    /// value when it holds one.
    fn authorized(&self, endpoint: &Url) -> HttpSendParams {
        let mut send = oauth20_post(endpoint);

        if let Some(authorization) = self.authorization {
            send.request = send.request.header("Authorization", authorization);
        }

        send
    }

    fn answer<F, T, E>(&mut self, coroutine: F) -> Result<T, Oauth20ClientError>
    where
        F: Future<Output = Result<T, E>>,
        Oauth20ClientError: From<E>,
    {
        let coroutine = pin!(coroutine);
        let mut pump = Pump::<Http, _, _>::new(coroutine, ReadBufferNone::default());

        loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: HttpYield::Send(params),
                    answer,
                } => {
                    self.sent.push(params);

                    let response = HttpResponse {
                        status: HttpStatusCode(200),
                        version: String::from("HTTP/1.1"),
                        headers: Vec::new(),
                        body: br#"{"access_token":"t","client_id":"c"}"#.to_vec(),
                    };

                    answer.reply(HttpOutput::Send(Ok(response)));
                }
                PumpState::Yielded { .. } => panic!("unexpected streaming request"),
                PumpState::Complete(output) => return Ok(output?),
            }
        }
    }
}

impl Oauth20Client for Canned {
    fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, Oauth20ClientError>
    where
        F: Future<Output = Result<T, E>>,
        Oauth20ClientError: From<E>,
    {
        self.answer(coroutine)
    }

    fn token_endpoint(&self) -> &Url {
        &self.token_endpoint
    }

    fn post(&self, endpoint: &Url) -> HttpSendParams {
        self.authorized(endpoint)
    }
}

impl Oauth20ClientAsync for Canned {
    fn run<F, T, E>(
        &mut self,
        coroutine: F,
    ) -> impl Future<Output = Result<T, Oauth20ClientError>> + Send
    where
        F: Future<Output = Result<T, E>> + Send,
        T: Send,
        E: Send,
        Oauth20ClientError: From<E>,
    {
        let output = self.answer(coroutine);
        async move { output }
    }

    fn token_endpoint(&self) -> &Url {
        &self.token_endpoint
    }

    fn post(&self, endpoint: &Url) -> HttpSendParams {
        self.authorized(endpoint)
    }
}

fn assert_send<T: Send>(_: &T) {}

/// Whether `sent` carries an `Authorization` header.
fn has_authorization(sent: &HttpSendParams) -> bool {
    sent.request
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("Authorization"))
}

#[test]
fn a_registration_posts_none_of_the_credentials_post_adds() {
    let mut client = Canned {
        token_endpoint: "https://example.test/token".parse().unwrap(),
        sent: Vec::new(),
        authorization: Some("Basic Y2xpZW50OnNlY3JldA=="),
    };

    let endpoint: Url = "https://register.test/register".parse().unwrap();
    let params = Oauth20ClientRegisterParams::default();

    let blocking = Oauth20Client::client_register(&mut client, &endpoint, &params);
    assert!(matches!(blocking, Ok(Ok(_))), "{blocking:?}");

    let future = Oauth20ClientAsync::client_register(&mut client, &endpoint, &params);
    let mut context = Context::from_waker(Waker::noop());
    let polled = pin!(future).poll(&mut context);
    assert!(matches!(polled, Poll::Ready(Ok(Ok(_)))), "{polled:?}");

    let params = Oauth20AccessTokenRefreshParams::new("client", "r");
    let refreshed = Oauth20Client::access_token_refresh(&mut client, params);
    assert!(matches!(refreshed, Ok(Ok(_))), "{refreshed:?}");

    let [blocking, future, refresh] = &client.sent[..] else {
        panic!("expected three exchanges, got {}", client.sent.len());
    };

    assert!(!has_authorization(blocking), "{blocking:?}");
    assert!(!has_authorization(future), "{future:?}");
    assert!(has_authorization(refresh), "{refresh:?}");
}

#[test]
fn a_client_of_its_own_runs_the_exchanges() {
    let mut client = Canned {
        token_endpoint: "https://example.test/token".parse().unwrap(),
        sent: Vec::new(),
        authorization: None,
    };

    let params = Oauth20AccessTokenRefreshParams::new("client", "r");
    let blocking = Oauth20Client::access_token_refresh(&mut client, params);
    assert!(matches!(blocking, Ok(Ok(_))));

    let params = Oauth20AccessTokenRefreshParams::new("client", "r");
    let future = Oauth20ClientAsync::access_token_refresh(&mut client, params);
    assert_send(&future);

    let mut context = Context::from_waker(Waker::noop());
    let polled = pin!(future).poll(&mut context);
    assert!(matches!(polled, Poll::Ready(Ok(Ok(_)))));

    let probe = oauth20_post(&client.token_endpoint.clone());
    let probed = Oauth20Client::run(&mut client, http_send(IO, probe));
    assert_eq!(*probed.unwrap().status, 200);

    assert_eq!(client.sent.len(), 3);

    for sent in &client.sent {
        assert_eq!(sent.request.url.as_str(), "https://example.test/token");
        assert!(
            !sent
                .request
                .headers
                .iter()
                .any(|(name, _)| name == "Authorization")
        );
    }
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

/// The same network failure reads the same whatever the exchange, and
/// a refusal, before or after any byte, reads as none.
#[test]
fn http_send_error_tells_the_network_from_a_refusal() {
    let token_endpoint: Url = "http://127.0.0.1:1/token".parse().unwrap();
    let params = Oauth20AccessTokenRefreshParams::new("client", "r");
    let err = client(token_endpoint).access_token_refresh(params);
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

    let ftp: Url = "ftp://example.test/token".parse().unwrap();
    let params = Oauth20AccessTokenRefreshParams::new("client", "r");
    let err = client(ftp).access_token_refresh(params).unwrap_err();
    assert!(err.http_send_error().is_none(), "{err:?}");

    let transport = HttpClientError::Send(HttpSendError::Net(NetError::Interrupted));
    let err = Oauth20ClientError::Transport(Box::new(transport));
    assert!(matches!(
        err.http_send_error(),
        Some(HttpSendError::Net(NetError::Interrupted))
    ));

    assert!(
        Oauth20ClientError::DeviceCodeExpired
            .http_send_error()
            .is_none()
    );
    let refused = Oauth20ClientError::HttpSend(HttpSendError::UrlMissingHost);
    assert!(refused.http_send_error().is_none());
}

/// The std client offers `http/1.1` through ALPN, and its `Debug`
/// shows neither its secret nor the credentials of its endpoint.
#[test]
fn std_client_offers_http11_and_debug_hides_its_secrets() {
    let endpoint: Url = "https://alice:hunter2@example.test/token?key=s3cr3t"
        .parse()
        .unwrap();
    let mut client = client(endpoint);
    client.client_secret = Some("p4ssw0rd".into());

    assert_eq!(client.http().layer().alpn, ["http/1.1"]);

    let debug = format!("{client:?}");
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
    use alloc::{boxed::Box, string::ToString, vec};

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

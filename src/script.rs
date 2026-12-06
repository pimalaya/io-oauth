//! Scripted hosts for tests.
//!
//! [`script`] answers each [`HttpSend`] of a coroutine over io-http's
//! [`Http`] vocabulary with the next canned reply, and keeps what was
//! sent. [`layer`] runs a coroutine through io-http's layer over a host
//! answering no network request, for the exchanges the layer refuses
//! before any connection. [`logged`] captures the lines a test logs, and
//! [`assert_redirect_redacted`] checks that a redirect to a URL holding
//! secrets shows none of them.
//!
//! [`HttpSend`]: io_http::coroutine::HttpSend

use core::{cell::RefCell, error::Error, future::Future, pin::pin};

use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use io_free::{
    buffer::{ReadBuffer, ReadBuffers},
    io::Io,
    net::Net,
    pump::{Pump, PumpState},
};
use io_http::{
    coroutine::{Http, HttpOutput, HttpSendError, HttpSendParams, HttpYield},
    layer::{HttpLayer, http_layer},
    rfc9110::{request::HttpRequest, response::HttpResponse, status::HttpStatusCode},
};
use log::{LevelFilter, Log, Metadata, Record};
use url::Url;

/// The vocabulary token the coroutines under test run with.
pub(crate) const IO: Io<Http> = Io::new();

/// A `POST` to `url`, with the default profile and body bound.
pub(crate) fn post(url: &str) -> HttpSendParams {
    HttpSendParams::new(HttpRequest {
        method: String::from("POST"),
        url: Url::parse(url).unwrap(),
        headers: Vec::new(),
        body: Vec::new(),
    })
}

/// A response of `status` carrying `headers` and `body`.
pub(crate) fn response(status: u16, headers: &[(&str, &str)], body: &str) -> HttpResponse {
    HttpResponse {
        status: HttpStatusCode(status),
        version: String::from("HTTP/1.1"),
        headers: headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect(),
        body: body.as_bytes().to_vec(),
    }
}

/// Runs `coroutine`, answering each exchange with the next of `replies`,
/// and gives its output and the exchanges it sent.
///
/// Panics when the coroutine sends more exchanges than there are replies,
/// or fewer.
pub(crate) fn script<F: Future>(
    coroutine: F,
    replies: Vec<Result<HttpResponse, HttpSendError>>,
) -> (F::Output, Vec<HttpSendParams>) {
    let coroutine = pin!(coroutine);
    let mut pump = Pump::<Http, _, _>::new(coroutine, ReadBuffer::new(1, 1));
    let mut replies = replies.into_iter();
    let mut sent = Vec::new();

    let output = loop {
        match pump.resume() {
            PumpState::Yielded {
                request: HttpYield::Send(params),
                answer,
            } => {
                let reply = replies.next().expect("no reply left for the exchange");
                sent.push(params);
                answer.reply(HttpOutput::Send(reply));
            }
            PumpState::Yielded { .. } => panic!("unexpected streaming request"),
            PumpState::Complete(output) => break output,
        }
    };

    assert!(replies.next().is_none(), "replies never asked");
    (output, sent)
}

/// Runs `coroutine` through io-http's layer over a host answering no
/// network request.
pub(crate) fn layer<F: Future>(coroutine: F) -> F::Output {
    let inner = pin!(coroutine);
    let mut layer = HttpLayer::default();
    let outer = pin!(http_layer(Io::<Net>::new(), inner, &mut layer));
    let mut buffers = ReadBuffers::new(64, 64);
    let mut pump = Pump::<Net, _, _>::new(outer, &mut buffers);

    match pump.resume() {
        PumpState::Yielded { .. } => panic!("unexpected network request"),
        PumpState::Complete(output) => output,
    }
}

/// An endpoint holding a userinfo and a token in its query.
pub(crate) const SECRET_URL: &str = "https://alice:hunter2@example.test/token?token=s3cr3t";

/// The secrets of [`SECRET_URL`] and [`secret_redirect`].
const SECRETS: [&str; 4] = ["alice", "hunter2", "s3cr3t", "frag"];

/// A redirect to a URL holding a userinfo, a token in its query and a
/// fragment.
pub(crate) fn secret_redirect() -> Vec<Result<HttpResponse, HttpSendError>> {
    let location = "https://alice:hunter2@other.test/x?token=s3cr3t#frag";
    vec![Ok(response(302, &[("Location", location)], ""))]
}

/// Asserts that `err`, the error of a coroutine sent to [`SECRET_URL`]
/// and answered [`secret_redirect`], shows the redirect target in its
/// `Display` and its `Debug` with no secret, and that `logs` holds the
/// request URL with no secret either.
pub(crate) fn assert_redirect_redacted(err: &impl Error, logs: &str) {
    let display = err.to_string();
    let debug = format!("{err:?}");
    let target = "https://[REDACTED]@other.test/x?token=[REDACTED]";

    assert!(display.ends_with(target), "display: {display}");
    assert!(debug.contains(&format!("\"{target}\"")), "debug: {debug}");
    assert!(logs.contains("url: https://[REDACTED]@example.test/token?token=[REDACTED]"));

    for secret in SECRETS {
        assert!(!display.contains(secret), "{secret} in display: {display}");
        assert!(!debug.contains(secret), "{secret} in debug: {debug}");
        assert!(!logs.contains(secret), "{secret} in logs: {logs}");
    }
}

std::thread_local! {
    /// The log lines of the running thread, captured by [`logged`].
    static LINES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// The logger [`logged`] installs, keeping each line in [`LINES`].
struct Capture;

impl Log for Capture {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &Record<'_>) {
        LINES.with_borrow_mut(|lines| lines.push(record.args().to_string()));
    }

    fn flush(&self) {}
}

/// Runs `f`, and gives its output and the lines it logged on this thread,
/// at every level.
pub(crate) fn logged<T>(f: impl FnOnce() -> T) -> (T, String) {
    let _ = log::set_logger(&Capture);
    log::set_max_level(LevelFilter::Trace);
    LINES.with_borrow_mut(Vec::clear);

    let output = f();
    let lines = LINES.with_borrow_mut(core::mem::take);
    (output, lines.join("\n"))
}

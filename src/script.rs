//! Scripted hosts for tests, of the shape every HTTP crate of the family
//! shares.
//!
//! [`script`] answers each request a coroutine over io-http's [`Http`]
//! vocabulary asks with the next canned reply, of its kind, and keeps what
//! was asked in a [`Run`]. [`script_timed`] does the same for a coroutine
//! asking the time too, over a clock no test waits on. [`layer`] runs a
//! coroutine through io-http's layer over a host answering no network
//! request, for the exchanges the layer refuses before any connection.
//! [`logged`] captures the lines a test logs, and
//! [`assert_redirect_redacted`] checks that a redirect to a URL holding
//! secrets shows none of them.

use core::{cell::RefCell, error::Error, future::Future, pin::pin, time::Duration};

use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use io_free::{
    buffer::{ReadBufferNone, ReadBuffers},
    io::Io,
    net::Net,
    pump::{Pump, PumpState},
    time::{TimeInterrupted, TimeNow, TimeSleep},
    vocab,
};
use io_http::{
    coroutine::{Http, HttpOutput, HttpSend, HttpSendError, HttpSendParams, HttpYield},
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

/// What a scripted run gave.
pub(crate) struct Run<T> {
    /// The output of the coroutine.
    pub output: T,
    /// The requests the coroutine asked, in order.
    pub asked: Vec<HttpYield>,
}

impl<T> Run<T> {
    /// The requests sent with `HttpSend` or `HttpStreamOpen`, in order.
    pub fn requests(&self) -> Vec<&HttpRequest> {
        self.asked
            .iter()
            .filter_map(|ask| match ask {
                HttpYield::Send(params) | HttpYield::StreamOpen(params) => Some(&params.request),
                _ => None,
            })
            .collect()
    }

    /// The one request sent, as it goes on the wire in HTTP/1.1.
    pub fn wire(&self) -> String {
        let requests = self.requests();
        assert_eq!(requests.len(), 1, "expected one request");
        wire(requests[0])
    }
}

/// Runs `coroutine` against `replies`, each request answered with the next
/// reply, of its kind, then checks every reply was asked.
///
/// A `RedirectDecide` whose next reply is of another kind is answered with
/// what the coroutine proposed, as io-http's layer answers it, the reply
/// left for the next request: a test scripts a host's decision with a
/// `RedirectDecide` reply only when it decides otherwise.
pub(crate) fn script<F: Future>(coroutine: F, replies: Vec<HttpOutput<'static>>) -> Run<F::Output> {
    let coroutine = pin!(coroutine);
    let mut pump = Pump::<Http, _, _>::new(coroutine, ReadBufferNone::default());
    let mut replies = replies.into_iter().peekable();
    let mut asked = Vec::new();

    let output = loop {
        match pump.resume() {
            PumpState::Yielded { request, answer } => {
                let reply = match (&request, replies.peek()) {
                    (HttpYield::RedirectDecide(_), Some(HttpOutput::RedirectDecide(_))) => {
                        replies.next()
                    }
                    (HttpYield::RedirectDecide(params), _) => {
                        Some(HttpOutput::RedirectDecide(params.proposed))
                    }
                    _ => replies.next(),
                };

                let reply = match (&request, reply) {
                    (HttpYield::Send(_), Some(reply @ HttpOutput::Send(_)))
                    | (HttpYield::StreamOpen(_), Some(reply @ HttpOutput::StreamOpen(_)))
                    | (HttpYield::StreamRead(_), Some(reply @ HttpOutput::StreamRead(_)))
                    | (HttpYield::StreamClose(_), Some(reply @ HttpOutput::StreamClose(_)))
                    | (HttpYield::RedirectDecide(_), Some(reply @ HttpOutput::RedirectDecide(_))) => {
                        reply
                    }
                    (ask, reply) => panic!("expected {}, got {}", kind(reply.as_ref()), name(ask)),
                };

                asked.push(request);
                answer.reply(reply);
            }
            PumpState::Complete(output) => break output,
        }
    };

    let left = replies.count();
    assert_eq!(left, 0, "{left} replies never asked");

    Run { output, asked }
}

/// A reply to `HttpSend`: a response of `status` carrying `body`.
pub(crate) fn send(status: u16, body: &[u8]) -> HttpOutput<'static> {
    HttpOutput::Send(Ok(response(status, &[], body)))
}

/// A reply to `HttpSend`: a 200 response carrying `body`.
pub(crate) fn ok(body: &[u8]) -> HttpOutput<'static> {
    send(200, body)
}

/// A reply to `HttpSend`: the exchange failed with `err`.
pub(crate) fn fail(err: HttpSendError) -> HttpOutput<'static> {
    HttpOutput::Send(Err(err))
}

/// A reply to `HttpSend`: a response of `status` carrying `headers` and no
/// body.
pub(crate) fn send_with(status: u16, headers: &[(&str, &str)]) -> HttpOutput<'static> {
    HttpOutput::Send(Ok(response(status, headers, b"")))
}

/// A response of `status` carrying `headers` and `body`.
pub(crate) fn response(status: u16, headers: &[(&str, &str)], body: &[u8]) -> HttpResponse {
    HttpResponse {
        status: HttpStatusCode(status),
        version: "HTTP/1.1".into(),
        headers: headers
            .iter()
            .map(|(name, value)| (name.to_lowercase(), String::from(*value)))
            .collect(),
        body: body.to_vec(),
    }
}

/// `request` as it goes on the wire in HTTP/1.1.
pub(crate) fn wire(request: &HttpRequest) -> String {
    let bytes = request.to_http_11_vec().expect("serialisable request");
    String::from_utf8(bytes).expect("UTF-8 request")
}

fn name(ask: &HttpYield) -> String {
    match ask {
        HttpYield::Send(params) => format!("Send({:?})", params.request),
        HttpYield::StreamOpen(params) => format!("StreamOpen({:?})", params.request),
        HttpYield::StreamRead(stream) => format!("StreamRead({stream:?})"),
        HttpYield::StreamClose(stream) => format!("StreamClose({stream:?})"),
        HttpYield::RedirectDecide(params) => format!("RedirectDecide({params:?})"),
    }
}

fn kind(reply: Option<&HttpOutput<'static>>) -> &'static str {
    match reply {
        Some(HttpOutput::Send(_)) => "Send",
        Some(HttpOutput::StreamOpen(_)) => "StreamOpen",
        Some(HttpOutput::StreamRead(_)) => "StreamRead",
        Some(HttpOutput::StreamClose(_)) => "StreamClose",
        Some(HttpOutput::RedirectDecide(_)) => "RedirectDecide",
        _ => "nothing",
    }
}

vocab! {
    Timed, TimedYield, TimedOutput {
        Send(HttpSend),
        Now(TimeNow),
        Sleep(TimeSleep),
    }
}

/// The vocabulary token the coroutines asking the time run with.
pub(crate) const TIMED_IO: Io<Timed> = Io::new();

/// What a scripted run over [`Timed`] gave.
pub(crate) struct TimedRun<T> {
    /// The output of the coroutine.
    pub output: T,
    /// The requests sent with `HttpSend`, in order.
    pub requests: Vec<HttpRequest>,
    /// The sleeps asked, in order, the interrupted one included.
    pub sleeps: Vec<Duration>,
}

/// Runs `coroutine` against `replies`, each `HttpSend` answered with the
/// next one, then checks every reply was asked.
///
/// The clock starts at zero and moves by the sleeps asked alone, none
/// slept for real. The sleep of rank `interrupt` is answered
/// [`TimeInterrupted`], the clock left where it was.
pub(crate) fn script_timed<F: Future>(
    coroutine: F,
    replies: Vec<HttpOutput<'static>>,
    interrupt: Option<usize>,
) -> TimedRun<F::Output> {
    let coroutine = pin!(coroutine);
    let mut pump = Pump::<Timed, _, _>::new(coroutine, ReadBufferNone::default());
    let mut replies = replies.into_iter();
    let mut requests = Vec::new();
    let mut sleeps = Vec::new();
    let mut now = Duration::ZERO;

    let output = loop {
        match pump.resume() {
            PumpState::Yielded { request, answer } => match request {
                TimedYield::Send(params) => {
                    let reply = match replies.next() {
                        Some(HttpOutput::Send(reply)) => reply,
                        reply => panic!("expected {}, got Send", kind(reply.as_ref())),
                    };

                    requests.push(params.request);
                    answer.reply(TimedOutput::Send(reply));
                }
                TimedYield::Now(()) => answer.reply(TimedOutput::Now(now)),
                TimedYield::Sleep(duration) => {
                    let slept = if interrupt == Some(sleeps.len()) {
                        Err(TimeInterrupted)
                    } else {
                        now += duration;
                        Ok(())
                    };

                    sleeps.push(duration);
                    answer.reply(TimedOutput::Sleep(slept));
                }
            },
            PumpState::Complete(output) => break output,
        }
    };

    let left = replies.count();
    assert_eq!(left, 0, "{left} replies never asked");

    TimedRun {
        output,
        requests,
        sleeps,
    }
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
pub(crate) fn secret_redirect() -> Vec<HttpOutput<'static>> {
    let location = "https://alice:hunter2@other.test/x?token=s3cr3t#frag";
    vec![send_with(302, &[("Location", location)])]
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

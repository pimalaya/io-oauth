//! # Hand driver
//!
//! Drives the coroutines of the tests by hand, with no socket and no host,
//! of the shape every HTTP crate of the family shares. [`script`] resumes a
//! coroutine over io-http's [`Http`] vocabulary, answers each request with
//! the next canned reply, of its kind, and keeps what was asked in a
//! [`Run`]; [`script_timed`] does the same for a coroutine asking the time
//! too, over a clock no test waits on.

#![allow(dead_code)]

use core::{future::Future, pin::pin, time::Duration};

use alloc::{format, string::String, vec::Vec};

use io_free::{
    buffer::ReadBufferNone,
    io::Io,
    pump::{Pump, PumpState},
    vocab,
};
use io_http::{
    coroutine::{Http, HttpOutput, HttpSend, HttpSendError, HttpSendParams, HttpYield},
    rfc9110::{request::HttpRequest, response::HttpResponse, status::HttpStatusCode},
};
use io_time::{TimeInterrupted, TimeNow, TimeSleep};
use url::Url;

/// The vocabulary token the coroutines under test run with.
pub const IO: Io<Http> = Io::new();

/// The vocabulary token the coroutines asking the time run with.
pub const TIMED_IO: Io<Timed> = Io::new();

vocab! {
    Timed, TimedYield, TimedOutput {
        Send(HttpSend),
        Now(TimeNow),
        Sleep(TimeSleep),
    }
}

/// What a scripted run gave.
pub struct Run<T> {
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
}

/// What a scripted run over [`Timed`] gave.
pub struct TimedRun<T> {
    /// The output of the coroutine.
    pub output: T,
    /// The requests sent with `HttpSend`, in order.
    pub requests: Vec<HttpRequest>,
    /// The sleeps asked, in order, the interrupted one included.
    pub sleeps: Vec<Duration>,
}

/// A `POST` to `url`, with the default profile and body bound.
pub fn post(url: &str) -> HttpSendParams {
    HttpSendParams::new(HttpRequest {
        method: String::from("POST"),
        url: Url::parse(url).unwrap(),
        headers: Vec::new(),
        body: Vec::new(),
    })
}

/// Runs `coroutine` against `replies`, each request answered with the next
/// reply, of its kind, then checks every reply was asked.
///
/// A `RedirectDecide` whose next reply is of another kind is answered with
/// what the coroutine proposed, as io-http's layer answers it, the reply
/// left for the next request: a test scripts a host's decision with a
/// `RedirectDecide` reply only when it decides otherwise.
pub fn script<F: Future>(coroutine: F, replies: Vec<HttpOutput<'static>>) -> Run<F::Output> {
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
pub fn send(status: u16, body: &[u8]) -> HttpOutput<'static> {
    HttpOutput::Send(Ok(response(status, &[], body)))
}

/// A reply to `HttpSend`: a 200 response carrying `body`.
pub fn ok(body: &[u8]) -> HttpOutput<'static> {
    send(200, body)
}

/// A reply to `HttpSend`: the exchange failed with `err`.
pub fn fail(err: HttpSendError) -> HttpOutput<'static> {
    HttpOutput::Send(Err(err))
}

/// A reply to `HttpSend`: a response of `status` carrying `headers` and no
/// body.
pub fn send_with(status: u16, headers: &[(&str, &str)]) -> HttpOutput<'static> {
    HttpOutput::Send(Ok(response(status, headers, b"")))
}

/// A response of `status` carrying `headers` and `body`.
pub fn response(status: u16, headers: &[(&str, &str)], body: &[u8]) -> HttpResponse {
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
pub fn wire(request: &HttpRequest) -> String {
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

/// Runs `coroutine` against `replies`, each `HttpSend` answered with the
/// next one, then checks every reply was asked.
///
/// The clock starts at `start` and moves by the sleeps asked alone, none
/// slept for real. The sleep of rank `interrupt` is answered
/// [`TimeInterrupted`], the clock left where it was.
pub fn script_timed<F: Future>(
    coroutine: F,
    replies: Vec<HttpOutput<'static>>,
    interrupt: Option<usize>,
    start: Duration,
) -> TimedRun<F::Output> {
    let coroutine = pin!(coroutine);
    let mut pump = Pump::<Timed, _, _>::new(coroutine, ReadBufferNone::default());
    let mut replies = replies.into_iter();
    let mut requests = Vec::new();
    let mut sleeps = Vec::new();
    let mut now = start;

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

//! # Scripted net module
//!
//! [`NetScripted`], a net module for test catalogues: each stream request
//! is checked against the next [`Step`] and answered as it says. A request
//! with no step left panics, as a host giving up mid-command.

use core::time::Duration;

use alloc::{
    collections::VecDeque,
    format,
    string::{String, ToString},
    vec::Vec,
};

use io_free::{
    app::{self, Serve, ServeAsync},
    buffer::HostBuffers,
    net::{
        Handle, Net, NetClose, NetError, NetIo, NetRead, NetWrite, NetYield,
        connect::{NetConnect, NetConnectTo, NetEndpoint},
    },
    pump::Answer,
    slot,
    vocab::Yields,
};

/// One request the session must ask, and how the module answers it.
#[derive(Clone, Debug)]
pub enum Step {
    /// The session writes a request, whatever its bytes.
    AnyWrite,
    /// The session reads; the module hands these bytes, none meaning the
    /// end of the stream.
    Read(&'static [u8]),
    /// The session connects to this endpoint; the module replies with the
    /// next handle, counting from 0.
    Connect(NetEndpoint),
    /// The session closes this handle.
    Close(Handle),
    /// The session asks a read, a write or a connect; the module fails it
    /// with this error.
    Fail(NetError),
    /// The session reads asking this timeout; the module answers
    /// `TimedOut`.
    TimedOut(Option<Duration>),
}

/// The steps left, and what the module saw.
#[derive(Debug, Default)]
pub struct NetScripted {
    /// The requests to come, in order.
    pub steps: VecDeque<Step>,
    /// The bytes of each write, in order.
    pub writes: Vec<Vec<u8>>,
    /// Every connection opened, the first answered with `Handle(0)`.
    pub connects: Vec<NetConnectTo>,
}

impl NetScripted {
    /// Adds `steps` to the script.
    pub fn script(&mut self, steps: impl IntoIterator<Item = Step>) {
        self.steps.extend(steps);
    }

    /// Checks every step was asked.
    pub fn done(&self) {
        assert!(self.steps.is_empty(), "steps never asked: {:?}", self.steps);
    }

    /// The writes as text, in order.
    pub fn written(&self) -> Vec<String> {
        let text = |bytes: &Vec<u8>| String::from_utf8_lossy(bytes).into_owned();
        self.writes.iter().map(text).collect()
    }
}

impl app::Module<'_> for NetScripted {
    type Vocab = Net;
    type View = ();

    fn new((): ()) -> Self {
        Self::default()
    }
}

impl<V: NetIo> Serve<Net, V> for NetScripted {
    fn serve<B: HostBuffers>(&mut self, ask: NetYield, mut answer: Answer<'_, V, B>) {
        let kind = describe(&ask);
        let step = self.steps.pop_front();
        let step = step.unwrap_or_else(|| panic!("no step left for {kind}"));

        match (ask, step) {
            (NetYield::Write(params), Step::AnyWrite) => {
                self.writes.push(params.bytes.to_vec());
                answer.reply(<V as Yields<NetWrite>>::reply(Ok(())));
            }
            (NetYield::Write(_), Step::Fail(err)) => answer.fail::<NetWrite>(err),
            (NetYield::Read(params), Step::Read(bytes)) => {
                let handle = params.handle;
                let mut rest = bytes;

                loop {
                    let spare = answer.spare(handle).expect("read buffer full");
                    let n = spare.len().min(rest.len());
                    spare[..n].copy_from_slice(&rest[..n]);
                    rest = &rest[n..];

                    if rest.is_empty() {
                        break answer.filled(handle, n);
                    }

                    answer.buffers().filled(handle, n);
                }
            }
            (NetYield::Read(_), Step::Fail(err)) => answer.fail::<NetRead>(err),
            (NetYield::Read(params), Step::TimedOut(expected)) => {
                assert_eq!(params.timeout, expected, "unexpected read timeout");
                answer.fail::<NetRead>(NetError::TimedOut);
            }
            (NetYield::Connect(to), Step::Connect(expected)) => {
                assert_eq!(to.endpoint, expected, "unexpected endpoint");
                let handle = Handle(self.connects.len() as u32);
                self.connects.push(to);
                answer.reply(<V as Yields<NetConnect>>::reply(Ok(handle)));
            }
            (NetYield::Connect(_), Step::Fail(err)) => answer.fail::<NetConnect>(err),
            (NetYield::Close(handle), Step::Close(expected)) => {
                assert_eq!(handle, expected, "unexpected close");
                answer.buffers().remove(handle);
                answer.reply(<V as Yields<NetClose>>::reply(Ok(())));
            }
            (_, step) => panic!("expected {step:?}, got {kind}"),
        }
    }
}

impl<V: NetIo> ServeAsync<Net, V> for NetScripted {
    async fn serve<B: HostBuffers>(&mut self, ask: NetYield, answer: Answer<'_, V, B>) {
        Serve::serve(self, ask, answer)
    }
}

/// The module a test catalogue reads.
pub type Module<'a> = NetScripted;

/// Its slot.
pub type Slot = slot::Net;

fn describe(ask: &NetYield) -> String {
    match ask {
        NetYield::Write(params) => format!("Write({})", String::from_utf8_lossy(&params.bytes)),
        NetYield::Read(_) => String::from("Read"),
        NetYield::Connect(connect) => format!("Connect({connect:?})"),
        NetYield::Close(handle) => format!("Close({handle:?})"),
        _ => "another network request".to_string(),
    }
}

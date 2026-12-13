//! # Scripted time module
//!
//! [`TimeScripted`], a time module for test catalogues: a clock moving by
//! the sleeps asked alone, none slept for real, and a sleep it may
//! interrupt.

use core::time::Duration;

use alloc::vec::Vec;

use io_free::{
    app::{self, Serve, ServeAsync},
    buffer::HostBuffers,
    pump::Answer,
    vocab::Yields,
};
use io_time::{Time, TimeInterrupted, TimeIo, TimeNow, TimeSleep, TimeSlot, TimeYield};

/// The clock, and the sleeps asked.
#[derive(Debug, Default)]
pub struct TimeScripted {
    /// What the clock reads.
    pub now: Duration,
    /// The sleeps asked, in order, the interrupted one included.
    pub sleeps: Vec<Duration>,
    /// The rank of the sleep answered [`TimeInterrupted`], the clock left
    /// where it was.
    pub interrupt: Option<usize>,
}

impl app::Module<'_> for TimeScripted {
    type Vocab = Time;
    type View = ();

    fn new((): ()) -> Self {
        Self::default()
    }
}

impl<V: TimeIo> Serve<Time, V> for TimeScripted {
    fn serve<B: HostBuffers>(&mut self, ask: TimeYield, answer: Answer<'_, V, B>) {
        match ask {
            TimeYield::Now(()) => answer.reply(<V as Yields<TimeNow>>::reply(self.now)),
            TimeYield::Sleep(duration) => {
                let slept = if self.interrupt == Some(self.sleeps.len()) {
                    Err(TimeInterrupted)
                } else {
                    self.now = self.now.saturating_add(duration);
                    Ok(())
                };

                self.sleeps.push(duration);
                answer.reply(<V as Yields<TimeSleep>>::reply(slept));
            }
        }
    }
}

impl<V: TimeIo> ServeAsync<Time, V> for TimeScripted {
    async fn serve<B: HostBuffers>(&mut self, ask: TimeYield, answer: Answer<'_, V, B>) {
        Serve::serve(self, ask, answer)
    }
}

/// The module a test catalogue reads.
pub type Module<'a> = TimeScripted;

/// Its slot.
pub type Slot = TimeSlot;

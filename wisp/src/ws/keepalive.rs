//! Periodic websocket pings for the tokio transports.

use std::{pin::Pin, task::Context, time::Duration};

use futures::Sink;

use crate::timer::{Sleep, Timer};

enum State {
	/// Waiting for the sleep to elapse.
	Idle,
	/// A ping is due but the websocket has not taken it yet.
	Send,
	/// A ping was queued and has not been flushed yet.
	Flush,
}

/// Sends a ping on a websocket every `interval`, from wherever the transport is polled.
pub(crate) struct Keepalive {
	sleep: Pin<Box<dyn Sleep>>,
	interval: Duration,
	state: State,
}

impl Keepalive {
	/// Panics if `interval` is zero.
	pub fn new(timer: &dyn Timer, interval: Duration) -> Self {
		assert!(!interval.is_zero(), "keepalive interval must be nonzero");
		Self {
			sleep: timer.sleep(interval),
			interval,
			state: State::Idle,
		}
	}

	/// Sends and flushes a ping on `sink` if one is due.
	///
	/// Never waits: whatever is not done yet is picked up by the next call, and `cx` is woken
	/// when that call can make progress (by the sleep, or by `sink` once it can take or flush
	/// the ping).
	pub fn poll<S, M>(
		&mut self,
		cx: &mut Context<'_>,
		sink: &mut S,
		ping: fn() -> M,
	) -> Result<(), S::Error>
	where
		S: Sink<M> + Unpin,
	{
		loop {
			match self.state {
				State::Idle => {
					// polling again after a reset is what registers the sleep for the next ping
					if self.sleep.as_mut().poll_elapsed(cx).is_pending() {
						return Ok(());
					}
					self.sleep.as_mut().reset(self.interval);
					self.state = State::Send;
				}
				State::Send => {
					if Pin::new(&mut *sink).poll_ready(cx)?.is_pending() {
						return Ok(());
					}
					Pin::new(&mut *sink).start_send(ping())?;
					self.state = State::Flush;
				}
				State::Flush => {
					if Pin::new(&mut *sink).poll_flush(cx)?.is_pending() {
						return Ok(());
					}
					self.state = State::Idle;
				}
			}
		}
	}
}

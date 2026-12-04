//! Runtime-agnostic timers.
//!
//! The multiplexor never depends on a specific async runtime for time. Instead, a [`Timer`] is
//! passed in through [`MuxOptions`](crate::MuxOptions) and used to create [`Sleep`]s that are
//! polled from inside the multiplexor.

use std::{
	pin::Pin,
	task::{Context, Poll},
	time::Duration,
};

/// A factory for [`Sleep`]s.
pub trait Timer: Send + Sync {
	/// Start a new sleep that elapses `duration` from now.
	fn sleep(&self, duration: Duration) -> Pin<Box<dyn Sleep>>;
}

/// A single resettable deadline created by a [`Timer`].
pub trait Sleep: Send {
	/// Poll whether the deadline has passed.
	///
	/// Once this returns `Poll::Ready`, it must keep returning `Poll::Ready` until the next call
	/// to [`reset`](Sleep::reset).
	fn poll_elapsed(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()>;

	/// Re-arm the deadline to elapse `duration` from now.
	fn reset(self: Pin<&mut Self>, duration: Duration);
}

#[cfg(feature = "tokio")]
mod tokio_timer {
	use std::{
		future::Future,
		pin::Pin,
		task::{Context, Poll},
		time::Duration,
	};

	use tokio::time::Instant;

	use super::{Sleep, Timer};

	/// A [`Timer`] backed by `tokio::time`.
	#[derive(Copy, Clone, Debug, Default)]
	pub struct TokioTimer;

	impl Timer for TokioTimer {
		fn sleep(&self, duration: Duration) -> Pin<Box<dyn Sleep>> {
			Box::pin(tokio::time::sleep(duration))
		}
	}

	impl Sleep for tokio::time::Sleep {
		fn poll_elapsed(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
			self.poll(cx)
		}

		fn reset(self: Pin<&mut Self>, duration: Duration) {
			// mirrors `tokio::time::sleep`'s overflow handling (roughly 30 years out)
			let now = Instant::now();
			let deadline = now
				.checked_add(duration)
				.unwrap_or_else(|| now + Duration::from_hours(24 * 365 * 30));
			tokio::time::Sleep::reset(self, deadline);
		}
	}
}
#[cfg(feature = "tokio")]
pub use tokio_timer::TokioTimer;

use std::{sync::Arc, time::Duration};

use crate::{Role, WispError, packet::CloseReason, timer::Timer};

/// What to do when a stream's incoming queue is full.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum FlowControlBehavior {
	/// Return an error from the mux task
	Error,
	/// Drop the overflowing packets
	Drop,
	/// Stop reading from the transport
	Pause,
	/// Close the offending stream
	CloseStream(CloseReason),
}

/// Multiplexor tunables.
///
/// Start from [`MuxOptions::client`] or [`MuxOptions::server`] and adjust with the `with_*`
/// builder methods.
#[derive(Clone)]
#[non_exhaustive]
pub struct MuxOptions {
	/// Timer used for the handshake timeout.
	pub timer: Option<Arc<dyn Timer>>,
	/// Handshake timeout. Requires [`timer`](Self::timer) to be set.
	pub handshake_timeout: Option<Duration>,

	/// Flow control buffer size advertised to the client, in packets.
	///
	/// Server only: the client uses the buffer size the server advertises.
	pub buffer_size: u32,
	/// Capacity of each stream's incoming queue, as a multiple of the negotiated buffer size.
	pub stream_queue_multiplier: usize,
	/// Percentage of the buffer size a stream must read before a CONTINUE packet is sent.
	pub continue_threshold_percent: u8,
	/// What to do when a flow-controlled stream's incoming queue is full.
	pub flow_enabled_behavior: FlowControlBehavior,
	/// What to do when a non-flow-controlled stream's incoming queue is full.
	pub flow_disabled_behavior: FlowControlBehavior,

	/// Maximum number of packets read from the transport per poll of the mux task.
	pub read_budget: usize,
	/// Maximum number of packets written to the transport per poll of the mux task.
	pub write_budget: usize,
	/// Stream writes wait once this many bytes are queued for the transport.
	pub send_high_water_mark: usize,
	/// Waiting stream writes resume once the queued bytes drop to this many.
	pub send_low_water_mark: usize,
}

impl MuxOptions {
	fn base() -> Self {
		Self {
			timer: None,
			handshake_timeout: None,

			buffer_size: 128,
			stream_queue_multiplier: 4,
			continue_threshold_percent: 90,
			flow_enabled_behavior: FlowControlBehavior::Pause,
			flow_disabled_behavior: FlowControlBehavior::Drop,

			read_budget: 16,
			write_budget: 16,
			send_high_water_mark: 256 * 1024,
			send_low_water_mark: 64 * 1024,
		}
	}

	/// Default options for a client multiplexor.
	pub fn client() -> Self {
		Self::base()
	}

	/// Default options for a server multiplexor.
	///
	/// Flow-controlled streams that overflow their queue are closed with
	/// [`CloseReason::ServerStreamThrottled`].
	pub fn server() -> Self {
		Self {
			flow_enabled_behavior: FlowControlBehavior::CloseStream(
				CloseReason::ServerStreamThrottled,
			),
			..Self::base()
		}
	}

	/// Set the timer used for the handshake timeout.
	#[must_use]
	pub fn with_timer(mut self, timer: Arc<dyn Timer>) -> Self {
		self.timer = Some(timer);
		self
	}

	/// Set the handshake timeout. Requires a timer to be set with [`with_timer`](Self::with_timer).
	#[must_use]
	pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
		self.handshake_timeout = Some(timeout);
		self
	}

	/// Set the flow control buffer size advertised to the client, in packets. Server only.
	#[must_use]
	pub fn with_buffer_size(mut self, buffer_size: u32) -> Self {
		self.buffer_size = buffer_size;
		self
	}

	/// Set each stream's incoming queue capacity, as a multiple of the negotiated buffer size.
	#[must_use]
	pub fn with_stream_queue_multiplier(mut self, multiplier: usize) -> Self {
		self.stream_queue_multiplier = multiplier;
		self
	}

	/// Set the percentage of the buffer size a stream must read before a CONTINUE packet is sent.
	#[must_use]
	pub fn with_continue_threshold_percent(mut self, percent: u8) -> Self {
		self.continue_threshold_percent = percent;
		self
	}

	/// Set what to do when a flow-controlled stream's incoming queue is full.
	#[must_use]
	pub fn with_flow_enabled_behavior(mut self, behavior: FlowControlBehavior) -> Self {
		self.flow_enabled_behavior = behavior;
		self
	}

	/// Set what to do when a non-flow-controlled stream's incoming queue is full.
	#[must_use]
	pub fn with_flow_disabled_behavior(mut self, behavior: FlowControlBehavior) -> Self {
		self.flow_disabled_behavior = behavior;
		self
	}

	/// Set the maximum number of packets read from the transport per poll of the mux task.
	#[must_use]
	pub fn with_read_budget(mut self, budget: usize) -> Self {
		self.read_budget = budget;
		self
	}

	/// Set the maximum number of packets written to the transport per poll of the mux task.
	#[must_use]
	pub fn with_write_budget(mut self, budget: usize) -> Self {
		self.write_budget = budget;
		self
	}

	/// Set the queued-byte thresholds at which stream writes wait (`high`) and resume (`low`).
	#[must_use]
	pub fn with_send_water_marks(mut self, high: usize, low: usize) -> Self {
		self.send_high_water_mark = high;
		self.send_low_water_mark = low;
		self
	}

	pub(crate) fn validate(&self, role: Role) -> Result<(), WispError> {
		let err = |msg| Err(WispError::InvalidMuxOptions(msg));

		if self.handshake_timeout.is_some() && self.timer.is_none() {
			return err("handshake_timeout requires a timer");
		}
		if self.read_budget == 0 || self.write_budget == 0 {
			return err("read_budget and write_budget must be nonzero");
		}
		if self.stream_queue_multiplier == 0 {
			return err("stream_queue_multiplier must be nonzero");
		}
		if self.send_low_water_mark > self.send_high_water_mark {
			return err("send_low_water_mark must not exceed send_high_water_mark");
		}
		if self.continue_threshold_percent > 100 {
			return err("continue_threshold_percent must be at most 100");
		}
		if role == Role::Server && self.buffer_size == 0 {
			return err("buffer_size must be nonzero on the server");
		}

		Ok(())
	}
}

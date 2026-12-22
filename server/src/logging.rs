//! Log lines written from more than one place, and keeping repeated ones down.
//!
//! What a client chose (hosts, paths, user names) and what an outside service sent is quoted, so
//! that it can not break a line or pass for another field.

use std::{fmt, sync::Mutex, time::Duration};

use log::{debug, info};
use tokio::time::Instant;
use wisp_mux::packet::StreamType;

use crate::{
	registry::{ClientEntry, ClientKind, StreamHandle},
	stats::{format_packet, format_stream_type},
	summary,
	upstream::ConnectError,
};

/// Target of the log of every stream. It names what each user connects to, so it is at debug
/// level to be off unless asked for, as in `RUST_LOG=info,access=debug`.
const ACCESS: &str = "access";

/// Lets one log through per period and counts the ones it holds back, for failures that repeat as
/// fast as clients come in.
pub struct RateLimit {
	period: Duration,
	state: Mutex<RateLimitState>,
}

struct RateLimitState {
	last: Option<Instant>,
	held: u64,
}

/// How many logs were held back since the last one, to put at the end of the next.
#[derive(Debug, PartialEq, Eq)]
pub struct Held(u64);

impl fmt::Display for Held {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self.0 {
			0 => Ok(()),
			held => write!(f, " ({held} more since this was last logged)"),
		}
	}
}

impl RateLimit {
	pub const fn new(period: Duration) -> Self {
		Self {
			period,
			state: Mutex::new(RateLimitState {
				last: None,
				held: 0,
			}),
		}
	}

	/// `Some` if it is time to log again.
	pub fn pass(&self) -> Option<Held> {
		let mut state = self.state.lock().expect("rate limit lock was poisoned");
		let now = Instant::now();
		if state
			.last
			.is_some_and(|last| now.duration_since(last) < self.period)
		{
			state.held += 1;
			return None;
		}
		state.last = Some(now);
		Some(Held(std::mem::take(&mut state.held)))
	}
}

/// The fields that tell whose a log line is.
struct Client<'a>(&'a ClientEntry);

impl fmt::Display for Client<'_> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "client={}", self.0.id)?;
		// not known before the handshake is over
		if let Some(user) = self.0.user() {
			write!(f, " user={:?}", user.id.to_string())?;
		}
		match self.0.ip {
			Some(ip) => write!(f, " ip={ip}"),
			None => write!(f, " peer={:?}", self.0.peer.to_string()),
		}
	}
}

fn kind(client: &ClientEntry) -> &'static str {
	match client.kind {
		ClientKind::Wisp => "wisp",
		ClientKind::Wispnet => "wispnet",
		ClientKind::WsProxy { .. } => "wsproxy",
	}
}

/// `details` are more fields, on what was agreed on in the handshake.
pub fn client_connected(client: &ClientEntry, details: fmt::Arguments<'_>) {
	info!(
		"{} client connected: {} {details}",
		kind(client),
		Client(client)
	);
}

/// To be called once the client's streams are closed, so that all their traffic is counted.
pub fn client_disconnected(client: &ClientEntry, reason: &str) {
	let secs = client.since.elapsed().as_secs();
	let (kind, fields) = (kind(client), Client(client));
	if matches!(client.kind, ClientKind::Wispnet) {
		// it serves streams instead of opening them, and those are counted for who opened them
		info!("{kind} client disconnected: {fields} secs={secs} reason={reason:?}");
	} else {
		let (up, down) = client.traffic();
		info!(
			"{kind} client disconnected: {fields} secs={secs} streams={} up={up} down={down} reason={reason:?}",
			client.opened(),
		);
	}
}

/// A client whose handshake failed, which includes failing to authenticate.
pub fn handshake_failed(client: &ClientEntry, err: &anyhow::Error) {
	info!(
		"{} handshake failed: {} reason={:?}",
		kind(client),
		Client(client),
		format!("{err:#}")
	);
}

/// A client that is not let in, or is disconnected, for its user being blocked.
pub fn client_blocked(client: &ClientEntry, reason: &str) {
	info!(
		"{} client blocked: {} reason={reason:?}",
		kind(client),
		Client(client)
	);
}

pub fn stream_closed(stream: &StreamHandle, reason: &impl fmt::Display) {
	let entry = stream.entry();
	debug!(
		target: ACCESS,
		"stream closed: stream={} {} type={} requested={:?} resolved={:?} secs={} up={} down={} reason={:?}",
		stream.id(),
		Client(stream.owner()),
		format_stream_type(entry.requested.stream_type),
		format_packet(&entry.requested),
		format_packet(&entry.resolved),
		entry.since.elapsed().as_secs(),
		entry.traffic.get().0,
		entry.traffic.get().1,
		reason.to_string()
	);
}

/// Logs and counts a stream that could not be opened.
pub fn stream_failed(
	client: &ClientEntry,
	stream_type: StreamType,
	requested: &str,
	err: &ConnectError,
) {
	summary::count_failure(err);
	debug!(
		target: ACCESS,
		"stream failed: {} type={} requested={requested:?} reason={:?}",
		Client(client),
		format_stream_type(stream_type),
		err.to_string()
	);
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::registry::tests::client;

	#[tokio::test(start_paused = true)]
	async fn rate_limit_counts_what_it_holds_back() {
		let limit = RateLimit::new(Duration::from_secs(10));
		assert_eq!(limit.pass(), Some(Held(0)));
		assert_eq!(limit.pass(), None);
		assert_eq!(limit.pass(), None);

		tokio::time::advance(Duration::from_secs(10)).await;
		let held = limit.pass().unwrap();
		assert_eq!(held, Held(2));
		assert_eq!(held.to_string(), " (2 more since this was last logged)");

		tokio::time::advance(Duration::from_secs(10)).await;
		assert_eq!(limit.pass().unwrap().to_string(), "");
	}

	#[test]
	fn user_names_can_not_forge_fields() {
		let guard = client("a\" ip=1.2.3.4\nb");
		let line = Client(guard.entry()).to_string();
		assert!(!line.contains('\n'), "{line}");
		assert!(
			line.ends_with(r#" user="user:a\" ip=1.2.3.4\nb" ip=127.0.0.1"#),
			"{line}"
		);
	}
}

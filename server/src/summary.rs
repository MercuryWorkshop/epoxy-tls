//! What the whole server is doing, logged every so often, for a log service to make metrics of.

use std::{
	sync::atomic::{AtomicU64, Ordering::Relaxed},
	time::Duration,
};

use log::info;
use tokio::time::{interval_at, Instant, MissedTickBehavior};

use crate::{registry, upstream::ConnectError};

const PERIOD: Duration = Duration::from_secs(60);

/// Since the last summary.
static NEW_CLIENTS: AtomicU64 = AtomicU64::new(0);
static NEW_STREAMS: AtomicU64 = AtomicU64::new(0);
static FAILED_STREAMS: AtomicU64 = AtomicU64::new(0);
static BLOCKED_STREAMS: AtomicU64 = AtomicU64::new(0);

pub fn count_client() {
	NEW_CLIENTS.fetch_add(1, Relaxed);
}

pub fn count_stream() {
	NEW_STREAMS.fetch_add(1, Relaxed);
}

pub fn count_failure(err: &ConnectError) {
	let counter = match err {
		ConnectError::Blocked => &BLOCKED_STREAMS,
		ConnectError::Invalid | ConnectError::Unreachable | ConnectError::Failed(_) => {
			&FAILED_STREAMS
		}
	};
	counter.fetch_add(1, Relaxed);
}

/// Logs a summary, given all traffic as of the last one. Returns all traffic as of this one.
fn log_summary(last: (u64, u64)) -> (u64, u64) {
	let (clients, mut total) = registry::snapshot();
	let mut streams = 0;
	for client in &clients {
		let (up, down) = client.traffic();
		total.0 += up;
		total.1 += down;
		streams += client.stream_count();
	}

	info!(
		"summary: clients={} streams={streams} new_clients={} new_streams={} failed_streams={} blocked_streams={} up={} down={}",
		clients.len(),
		NEW_CLIENTS.swap(0, Relaxed),
		NEW_STREAMS.swap(0, Relaxed),
		FAILED_STREAMS.swap(0, Relaxed),
		BLOCKED_STREAMS.swap(0, Relaxed),
		total.0.saturating_sub(last.0),
		total.1.saturating_sub(last.1),
	);
	total
}

/// Starts logging a summary every minute, also when nothing happens, so that its absence means
/// something is wrong.
pub fn spawn() {
	tokio::spawn(async {
		let mut tick = interval_at(Instant::now() + PERIOD, PERIOD);
		tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
		let mut total = (0, 0);
		loop {
			tick.tick().await;
			total = log_summary(total);
		}
	});
}

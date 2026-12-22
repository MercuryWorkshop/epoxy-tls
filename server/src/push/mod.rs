//! Pushing per-user usage to an outside service on an interval, and disconnecting the users it
//! says are over quota. See the README for the endpoints.
//!
//! Batches are sent one at a time: a batch is sealed (its id, sequence number and body fixed)
//! and sent until the receiver takes it, while newer usage collects for the next one. A batch
//! that has to be sent again is sent byte for byte the same, so a receiver that applies each
//! batch id once never counts usage twice.

mod http;
pub mod ledger;
pub mod wire;

use std::{
	future::Future,
	mem,
	sync::Arc,
	time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use hyper::StatusCode;
use log::{debug, error, info, warn};
use tokio::{
	select,
	sync::{mpsc, oneshot},
	time::{interval_at, timeout, Instant, MissedTickBehavior},
};
use uuid::Uuid;

pub use self::http::{auth_header, is_https, parse_url};
use self::{
	http::{CheckTarget, PushTarget, Receiver},
	ledger::{Ledger, Open, Sample},
	wire::{Batch, Disconnect, PushResponse, UserUsage, VERSION},
};
use crate::{
	config::StatsPushConfig,
	quota::{self, Checker, Quota, Settings},
	registry::{self, Departed},
};

/// A batch ready to send, which never changes.
pub struct Sealed {
	pub id: Uuid,
	pub seq: u64,
	pub body: Bytes,
	users: usize,
	totals: (u64, u64),
}

/// How sending a batch went.
pub enum Delivery {
	/// The receiver has it.
	Acked(Option<PushResponse>),
	/// The receiver will never take it.
	Rejected(StatusCode),
	/// It has to be sent again.
	Retry(anyhow::Error),
}

pub trait Deliver: Send + Sync {
	fn deliver(&self, batch: &Sealed) -> impl Future<Output = Delivery> + Send;
}

/// Where usage is read from.
type Source = Box<dyn FnMut() -> (Vec<Sample>, Vec<Departed>) + Send>;

fn registry_source() -> (Vec<Sample>, Vec<Departed>) {
	let (live, departed) = registry::usage_snapshot();
	let samples = live
		.iter()
		.map(|client| Sample {
			id: client.id,
			user: client.user().map(|x| x.id.clone()),
			traffic: client.traffic(),
		})
		.collect();
	(samples, departed)
}

fn now_ms() -> u64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.map_or(0, |x| u64::try_from(x.as_millis()).unwrap_or(u64::MAX))
}

struct State<D> {
	deliver: D,
	source: Source,
	server: String,
	instance: Uuid,
	next_seq: u64,
	/// Where the next batch's period starts: the end of the last one.
	period_start_ms: u64,
	ledger: Ledger,
	open: Open,
	inflight: Option<Sealed>,
}

impl<D: Deliver> State<D> {
	fn new(deliver: D, source: Source, server: String) -> Self {
		Self {
			deliver,
			source,
			server,
			instance: Uuid::new_v4(),
			next_seq: 0,
			period_start_ms: now_ms(),
			ledger: Ledger::default(),
			open: Open::default(),
			inflight: None,
		}
	}

	/// Adds the usage since the last call to the open batch.
	fn collect(&mut self) {
		let (live, departed) = (self.source)();
		self.ledger.collect(live, departed, &mut self.open);
		self.open.end_ms = now_ms();
	}

	/// Fixes the open usage into a batch, unless there is none.
	fn seal(&mut self) -> Option<Sealed> {
		if self.open.users.is_empty() {
			return None;
		}
		let open = mem::take(&mut self.open);

		let mut users: Vec<UserUsage> = open
			.users
			.iter()
			.map(|(id, traffic)| UserUsage::new(id, *traffic))
			.collect();
		users.sort_unstable_by(|a, b| a.user.cmp(&b.user));
		let totals = users
			.iter()
			.fold((0, 0), |(up, down), x| (up + x.up, down + x.down));

		let batch = Batch {
			version: VERSION,
			id: Uuid::new_v4(),
			server: &self.server,
			instance: self.instance,
			seq: self.next_seq,
			period_start_ms: self.period_start_ms,
			period_end_ms: open.end_ms,
			users,
		};
		let sealed = Sealed {
			id: batch.id,
			seq: batch.seq,
			body: serde_json::to_vec(&batch)
				.expect("usage batches always serialize")
				.into(),
			users: batch.users.len(),
			totals,
		};

		self.next_seq += 1;
		self.period_start_ms = open.end_ms;
		Some(sealed)
	}

	/// Sends the batch in flight, then whatever has collected since, until the receiver fails
	/// to take one. Returns the users the receiver asked to disconnect.
	async fn push(&mut self) -> Vec<Disconnect> {
		let mut disconnects = Vec::new();
		loop {
			if self.inflight.is_none() {
				self.inflight = self.seal();
			}
			let Some(batch) = &self.inflight else {
				break;
			};

			match self.deliver.deliver(batch).await {
				Delivery::Acked(res) => {
					debug!(
						"pushed usage batch {} (seq {}): {} users, {} bytes up, {} bytes down",
						batch.id, batch.seq, batch.users, batch.totals.0, batch.totals.1
					);
					if let Some(res) = res {
						disconnects.extend(res.disconnects());
					}
					self.inflight = None;
				}
				Delivery::Rejected(status) => {
					error!(
						"the usage receiver rejected batch {} (seq {}) with {status}; dropping its usage ({} bytes up, {} bytes down)",
						batch.id, batch.seq, batch.totals.0, batch.totals.1
					);
					self.inflight = None;
				}
				Delivery::Retry(err) => {
					warn!(
						"failed to push usage batch {} (seq {}), trying again next interval: {err:#}",
						batch.id, batch.seq
					);
					break;
				}
			}
		}
		disconnects
	}
}

/// Asks the pusher to send what is left before the process exits.
pub struct PushHandle {
	tx: mpsc::Sender<oneshot::Sender<()>>,
	/// How long the last push may take, counting a push already under way.
	limit: Duration,
}

impl PushHandle {
	pub async fn shutdown(self) {
		let (done_tx, done_rx) = oneshot::channel();
		if self.tx.send(done_tx).await.is_ok() {
			let _ = timeout(self.limit, done_rx).await;
		}
	}
}

async fn run<D: Deliver>(
	mut state: State<D>,
	quota: &'static Quota,
	period: Duration,
	shutdown_timeout: Duration,
	mut rx: mpsc::Receiver<oneshot::Sender<()>>,
) {
	let mut tick = interval_at(Instant::now() + period, period);
	tick.set_missed_tick_behavior(MissedTickBehavior::Delay);

	loop {
		select! {
			_ = tick.tick() => {
				state.collect();
				let disconnects = state.push().await;
				quota.disconnect(disconnects);
				quota.sweep();
			}
			done = rx.recv() => {
				let last = async {
					state.collect();
					state.push().await;
				};
				if timeout(shutdown_timeout, last).await.is_err() || state.inflight.is_some() {
					error!(
						"could not push the last usage before shutting down; it is lost{}",
						state.inflight.as_ref().map_or_else(String::new, |batch| format!(
							" (batch {}, seq {}: {} bytes up, {} bytes down)",
							batch.id, batch.seq, batch.totals.0, batch.totals.1
						))
					);
				}
				if let Some(done) = done {
					let _ = done.send(());
				}
				return;
			}
		}
	}
}

/// Starts pushing usage and checking new connections' quotas.
pub fn spawn(cfg: &'static StatsPushConfig) -> anyhow::Result<PushHandle> {
	let url = parse_url(&cfg.url)?;
	let check_url = cfg.check_url.as_deref().map(parse_url).transpose()?;
	let tls = is_https(&url) || check_url.as_ref().is_some_and(is_https);
	let receiver = Arc::new(Receiver::new(
		cfg.token.as_deref(),
		cfg.token_header.as_deref(),
		tls,
	)?);

	info!(
		"pushing usage to {} every {}s{}",
		url.host().unwrap_or_default(),
		cfg.interval,
		if check_url.is_some() {
			", checking new connections' quotas"
		} else {
			""
		}
	);

	let checker = check_url.map(|uri| {
		Box::new(CheckTarget {
			receiver: receiver.clone(),
			uri,
			server: cfg.server_name.clone(),
		}) as Box<dyn Checker>
	});
	let quota = quota::install(Quota::new(checker, Settings::from(cfg)));
	registry::track_departures();

	let state = State::new(
		PushTarget {
			receiver,
			uri: url,
			timeout: Duration::from_secs(cfg.timeout),
		},
		Box::new(registry_source),
		cfg.server_name.clone(),
	);
	let (tx, rx) = mpsc::channel(1);
	tokio::spawn(run(
		state,
		quota,
		Duration::from_secs(cfg.interval),
		Duration::from_secs(cfg.shutdown_timeout),
		rx,
	));

	Ok(PushHandle {
		tx,
		limit: Duration::from_secs(cfg.timeout.saturating_add(cfg.shutdown_timeout)),
	})
}

#[cfg(test)]
mod tests {
	use std::{
		collections::VecDeque,
		sync::{Arc, Mutex},
	};

	use anyhow::anyhow;
	use serde_json::Value;

	use super::*;
	use crate::{config::CheckErrorPolicy, user::UserId};

	/// Answers batches as scripted (acked once the script runs out), keeping what it was sent.
	#[derive(Default)]
	struct Fake {
		script: Mutex<VecDeque<Delivery>>,
		sent: Mutex<Vec<(Uuid, u64, Bytes)>>,
	}

	impl Deliver for Arc<Fake> {
		fn deliver(&self, batch: &Sealed) -> impl Future<Output = Delivery> + Send {
			self.sent
				.lock()
				.unwrap()
				.push((batch.id, batch.seq, batch.body.clone()));
			std::future::ready(
				self.script
					.lock()
					.unwrap()
					.pop_front()
					.unwrap_or(Delivery::Acked(None)),
			)
		}
	}

	impl Fake {
		fn script(&self, delivery: Delivery) {
			self.script.lock().unwrap().push_back(delivery);
		}

		fn sent(&self) -> Vec<(Uuid, u64, Bytes)> {
			self.sent.lock().unwrap().clone()
		}

		fn bodies(&self) -> Vec<Value> {
			self.sent()
				.iter()
				.map(|x| serde_json::from_slice(&x.2).unwrap())
				.collect()
		}
	}

	/// Usage handed to the pusher one collect at a time.
	type Feed = Arc<Mutex<VecDeque<Vec<(UserId, (u64, u64))>>>>;

	/// A source where each fed tick is a client that came and went with that much traffic.
	fn source(feed: &Feed) -> Source {
		let feed = feed.clone();
		Box::new(move || {
			let tick = feed.lock().unwrap().pop_front().unwrap_or_default();
			let departed = tick
				.into_iter()
				.map(|(user, traffic)| Departed {
					id: Uuid::new_v4(),
					user: Some(user),
					traffic,
				})
				.collect();
			(Vec::new(), departed)
		})
	}

	fn alice() -> UserId {
		UserId::Password("alice".into())
	}

	fn bob() -> UserId {
		UserId::Password("bob".into())
	}

	fn state() -> (State<Arc<Fake>>, Arc<Fake>, Feed) {
		let fake = Arc::new(Fake::default());
		let feed = Feed::default();
		(
			State::new(fake.clone(), source(&feed), "eu-1".into()),
			fake,
			feed,
		)
	}

	fn feed(feed: &Feed, tick: Vec<(UserId, (u64, u64))>) {
		feed.lock().unwrap().push_back(tick);
	}

	#[tokio::test]
	async fn batch_body() {
		let (mut state, fake, usage) = state();
		feed(
			&usage,
			vec![(bob(), (1, 2)), (alice(), (3, 4)), (alice(), (5, 6))],
		);
		state.collect();
		assert_eq!(state.push().await, []);

		let body = &fake.bodies()[0];
		assert_eq!(body["version"], 1);
		assert_eq!(body["server"], "eu-1");
		assert_eq!(body["instance"], state.instance.to_string());
		assert_eq!(body["batch_id"], fake.sent()[0].0.to_string());
		assert_eq!(body["seq"], 0);
		assert_eq!(
			body["users"],
			serde_json::json!([
				{"user": "user:alice", "type": "password", "name": "alice", "up": 8, "down": 10},
				{"user": "user:bob", "type": "password", "name": "bob", "up": 1, "down": 2},
			])
		);
	}

	#[tokio::test]
	async fn nothing_to_send_sends_nothing() {
		let (mut state, fake, _) = state();
		state.collect();
		state.push().await;
		assert_eq!(fake.sent(), []);
	}

	#[tokio::test]
	async fn retries_resend_the_same_batch_then_what_collected_meanwhile() {
		let (mut state, fake, usage) = state();
		fake.script(Delivery::Retry(anyhow!("down")));
		fake.script(Delivery::Retry(anyhow!("still down")));

		feed(&usage, vec![(alice(), (10, 10))]);
		state.collect();
		state.push().await;
		feed(&usage, vec![(alice(), (1, 1))]);
		state.collect();
		state.push().await;
		feed(&usage, vec![(bob(), (2, 2))]);
		state.collect();
		// the first batch finally goes through, and the outage's usage right after it
		state.push().await;

		let sent = fake.sent();
		assert_eq!(sent.len(), 4);
		assert_eq!(sent[0], sent[1]);
		assert_eq!(sent[0], sent[2]);
		assert_eq!(sent[3].1, 1);
		assert_ne!(sent[3].0, sent[0].0);

		let bodies = fake.bodies();
		assert_eq!(bodies[0]["users"][0]["up"], 10);
		assert_eq!(bodies[3]["users"].as_array().unwrap().len(), 2);
		assert_eq!(bodies[3]["users"][0]["up"], 1);
		assert_eq!(bodies[3]["users"][1]["up"], 2);
		assert!(state.inflight.is_none());
	}

	#[tokio::test]
	async fn rejected_batches_are_dropped() {
		let (mut state, fake, usage) = state();
		fake.script(Delivery::Rejected(StatusCode::UNPROCESSABLE_ENTITY));
		feed(&usage, vec![(alice(), (1, 1))]);
		state.collect();
		state.push().await;
		feed(&usage, vec![(bob(), (1, 1))]);
		state.collect();
		state.push().await;

		let bodies = fake.bodies();
		assert_eq!(bodies.len(), 2);
		assert_eq!(bodies[1]["seq"], 1);
		assert_eq!(bodies[1]["users"][0]["user"], "user:bob");
	}

	#[tokio::test]
	async fn seqs_and_periods_follow_on() {
		let (mut state, fake, usage) = state();
		let start = state.period_start_ms;
		for _ in 0..3 {
			feed(&usage, vec![(alice(), (1, 1))]);
			state.collect();
			state.push().await;
			// an idle interval in between
			state.collect();
			state.push().await;
		}

		let bodies = fake.bodies();
		assert_eq!(bodies.len(), 3);
		assert_eq!(bodies[0]["period_start_ms"], start);
		for (seq, pair) in bodies.windows(2).enumerate() {
			assert_eq!(pair[0]["seq"], seq);
			assert_eq!(pair[1]["seq"], seq + 1);
			assert_eq!(pair[1]["period_start_ms"], pair[0]["period_end_ms"]);
		}
	}

	#[tokio::test]
	async fn disconnects_come_back_from_acks() {
		let (mut state, fake, usage) = state();
		fake.script(Delivery::Acked(Some(
			serde_json::from_str(r#"{"disconnect": [{"user": "user:alice", "cache_secs": 9}]}"#)
				.unwrap(),
		)));
		feed(&usage, vec![(alice(), (1, 1))]);
		state.collect();
		assert_eq!(
			state.push().await,
			[Disconnect {
				user: alice(),
				reason: registry::DEFAULT_KICK_REASON.into(),
				cache_secs: Some(9),
			}]
		);
	}

	fn quota() -> &'static Quota {
		Box::leak(Box::new(Quota::new(
			None,
			Settings {
				check_timeout: Duration::from_secs(1),
				allowed_cache: Duration::from_secs(1),
				blocked_cache: Duration::from_secs(1),
				on_error: CheckErrorPolicy::Allow,
			},
		)))
	}

	#[tokio::test(start_paused = true)]
	async fn shutdown_sends_the_batch_in_flight_then_the_rest() {
		let (state, fake, usage) = state();
		fake.script(Delivery::Retry(anyhow!("down")));
		feed(&usage, vec![(alice(), (1, 1))]);
		feed(&usage, vec![(bob(), (2, 2))]);

		let (tx, rx) = mpsc::channel(1);
		let handle = PushHandle {
			tx,
			limit: Duration::from_secs(10),
		};
		let period = Duration::from_secs(60);
		tokio::spawn(run(state, quota(), period, Duration::from_secs(5), rx));

		// the first push fails
		tokio::time::sleep(period + Duration::from_secs(1)).await;
		assert_eq!(fake.sent().len(), 1);

		handle.shutdown().await;
		let sent = fake.sent();
		assert_eq!(sent.len(), 3);
		assert_eq!(sent[0], sent[1]);
		assert_eq!(fake.bodies()[2]["users"][0]["user"], "user:bob");
	}
}

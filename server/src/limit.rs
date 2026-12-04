//! Byte counting and rate limiting.

use std::{
	future::Future,
	io,
	pin::Pin,
	sync::{
		atomic::{AtomicU64, Ordering::Relaxed},
		Arc,
	},
	task::{ready, Context, Poll},
	time::Duration,
};

use pin_project_lite::pin_project;
use tokio::{
	io::AsyncWrite,
	time::{sleep_until, Instant, Sleep},
};

use crate::registry::StreamEntry;

const NANOS_PER_SEC: u64 = 1_000_000_000;

/// A rate limit shared by any number of streams. Lock-free (GCRA): `next_free` is when the
/// bucket would be empty. Transfers are charged once done, and nothing may start while that runs
/// more than `burst` past now, so the debt of one transfer is paid by whichever comes next.
pub struct Limiter {
	start: Instant,
	bytes_per_sec: u64,
	burst_ns: u64,
	next_free: AtomicU64,
}

impl Limiter {
	/// `bytes_per_sec` sustained, with one second's worth allowed in a burst.
	pub fn new(bytes_per_sec: u64) -> Self {
		Self {
			start: Instant::now(),
			bytes_per_sec: bytes_per_sec.max(1),
			burst_ns: NANOS_PER_SEC,
			next_free: AtomicU64::new(0),
		}
	}

	fn now(&self) -> u64 {
		u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX)
	}

	/// Accounts for `n` bytes already transferred.
	pub fn charge(&self, n: usize) {
		let now = self.now();
		let cost =
			u64::try_from(n as u128 * u128::from(NANOS_PER_SEC) / u128::from(self.bytes_per_sec))
				.unwrap_or(u64::MAX);

		self.next_free
			.update(Relaxed, Relaxed, |x| x.max(now).saturating_add(cost));
	}

	/// How long to wait before the next transfer may start, if at all.
	pub fn delay(&self) -> Option<Duration> {
		let wait = self
			.next_free
			.load(Relaxed)
			.saturating_sub(self.now().saturating_add(self.burst_ns));
		(wait > 0).then(|| Duration::from_nanos(wait))
	}

	/// Whether the full burst is available again, so a new limiter would behave the same.
	pub fn is_idle(&self) -> bool {
		self.next_free.load(Relaxed) <= self.now()
	}
}

#[derive(Debug, Clone, Copy)]
pub enum Dir {
	/// Client → upstream.
	Up,
	/// Upstream → client.
	Down,
}

/// One direction of one stream: counts its bytes and applies its user's limit.
#[derive(Clone)]
pub struct Lane {
	stream: Arc<StreamEntry>,
	dir: Dir,
	limiter: Option<Arc<Limiter>>,
}

impl Lane {
	pub fn new(stream: Arc<StreamEntry>, dir: Dir, limiter: Option<Arc<Limiter>>) -> Self {
		Self {
			stream,
			dir,
			limiter,
		}
	}

	fn counter(&self) -> &AtomicU64 {
		match self.dir {
			Dir::Up => &self.stream.traffic.up,
			Dir::Down => &self.stream.traffic.down,
		}
	}

	/// Counts `n` transferred bytes and charges them to the limit, if any.
	pub fn add(&self, n: usize) {
		self.counter().fetch_add(n as u64, Relaxed);
		if let Some(limiter) = &self.limiter {
			limiter.charge(n);
		}
	}

	/// How long to wait before transferring, if at all.
	pub fn delay(&self) -> Option<Duration> {
		self.limiter.as_ref()?.delay()
	}

	/// Waits until the limit, if any, lets a transfer start. Call before each transfer, then
	/// [`add`](Self::add) what it moved.
	pub async fn ready(&self) {
		// others sharing the limiter may charge more while this sleeps
		while let Some(wait) = self.delay() {
			tokio::time::sleep(wait).await;
		}
	}
}

pin_project! {
	/// A writer that counts and limits what passes through it. Each write waits until the limit
	/// lets it start, then is charged for what it wrote.
	pub struct Metered<W> {
		#[pin]
		inner: W,
		lane: Lane,
		sleep: Option<Pin<Box<Sleep>>>,
	}
}

impl<W: AsyncWrite> Metered<W> {
	pub fn new(inner: W, lane: Lane) -> Self {
		Self {
			inner,
			lane,
			sleep: None,
		}
	}

	fn poll_metered(
		self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		write: impl FnOnce(Pin<&mut W>, &mut Context<'_>) -> Poll<io::Result<usize>>,
	) -> Poll<io::Result<usize>> {
		let this = self.project();

		// others sharing the limiter may charge more while this sleeps
		while let Some(wait) = this.lane.delay() {
			let deadline = Instant::now() + wait;
			let sleep = match this.sleep {
				Some(sleep) => {
					sleep.as_mut().reset(deadline);
					sleep
				}
				None => this.sleep.insert(Box::pin(sleep_until(deadline))),
			};
			ready!(sleep.as_mut().poll(cx));
		}

		let n = ready!(write(this.inner, cx))?;
		this.lane.add(n);
		Poll::Ready(Ok(n))
	}
}

impl<W: AsyncWrite> AsyncWrite for Metered<W> {
	fn poll_write(
		self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		buf: &[u8],
	) -> Poll<io::Result<usize>> {
		self.poll_metered(cx, |inner, cx| inner.poll_write(cx, buf))
	}

	fn poll_write_vectored(
		self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		bufs: &[io::IoSlice<'_>],
	) -> Poll<io::Result<usize>> {
		self.poll_metered(cx, |inner, cx| inner.poll_write_vectored(cx, bufs))
	}

	fn is_write_vectored(&self) -> bool {
		self.inner.is_write_vectored()
	}

	fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		self.project().inner.poll_flush(cx)
	}

	fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		self.project().inner.poll_shutdown(cx)
	}
}

#[cfg(test)]
mod tests {
	use std::time::Instant as StdInstant;

	use tokio::io::AsyncWriteExt;
	use wisp_mux::packet::{ConnectPacket, StreamType};

	use super::*;
	use crate::registry::Traffic;

	const RATE: u64 = 100_000;

	fn entry() -> Arc<StreamEntry> {
		let packet = ConnectPacket {
			stream_type: StreamType::Tcp,
			host: "test".into(),
			port: 0,
		};
		Arc::new(StreamEntry {
			requested: packet.clone(),
			resolved: packet,
			since: StdInstant::now(),
			traffic: Traffic::default(),
		})
	}

	fn assert_near(actual: Duration, expected_ms: u64) {
		let expected = Duration::from_millis(expected_ms);
		let slack = Duration::from_millis(50);
		assert!(
			actual + slack >= expected && actual <= expected + slack,
			"expected ~{expected:?}, got {actual:?}"
		);
	}

	#[tokio::test(start_paused = true)]
	async fn unlimited_lane_only_counts() {
		let stream = entry();
		let lane = Lane::new(stream.clone(), Dir::Down, None);
		lane.add(1 << 30);
		assert_eq!(lane.delay(), None);
		assert_eq!(stream.traffic.get(), (0, 1 << 30));
	}

	#[tokio::test(start_paused = true)]
	async fn burst_then_rate() {
		let limiter = Limiter::new(RATE);
		limiter.charge(usize::try_from(RATE).unwrap());
		assert_eq!(limiter.delay(), None);
		// one byte at 100 kB/s costs 10us
		limiter.charge(1);
		assert_eq!(limiter.delay(), Some(Duration::from_micros(10)));
	}

	#[tokio::test(start_paused = true)]
	async fn idle_does_not_accrue_beyond_burst() {
		let limiter = Limiter::new(RATE);
		limiter.charge(usize::try_from(RATE).unwrap());
		tokio::time::advance(Duration::from_secs(5)).await;
		limiter.charge(usize::try_from(RATE).unwrap());
		assert_eq!(limiter.delay(), None);
		limiter.charge(1);
		assert_eq!(limiter.delay(), Some(Duration::from_micros(10)));
	}

	#[tokio::test(start_paused = true)]
	async fn idle_once_debt_is_paid() {
		let limiter = Limiter::new(RATE);
		assert!(limiter.is_idle());
		limiter.charge(usize::try_from(RATE * 3).unwrap());
		assert!(!limiter.is_idle());
		tokio::time::advance(Duration::from_millis(2900)).await;
		assert!(!limiter.is_idle());
		tokio::time::advance(Duration::from_millis(100)).await;
		assert!(limiter.is_idle());
	}

	#[tokio::test(start_paused = true)]
	async fn metered_writer_sustains_rate() {
		let stream = entry();
		let limiter = Arc::new(Limiter::new(RATE));
		let mut writer = Metered::new(
			tokio::io::sink(),
			Lane::new(stream.clone(), Dir::Up, Some(limiter)),
		);

		let start = Instant::now();
		let chunk = [0u8; 1000];
		// 10 seconds' worth; the first second is burst
		for _ in 0..1000 {
			writer.write_all(&chunk).await.unwrap();
		}
		assert_near(start.elapsed(), 9000);
		assert_eq!(stream.traffic.get(), (1_000_000, 0));
	}

	#[tokio::test(start_paused = true)]
	async fn shared_limiter_splits_rate() {
		let limiter = Arc::new(Limiter::new(RATE));
		let run = |limiter: Arc<Limiter>| async move {
			let mut writer = Metered::new(
				tokio::io::sink(),
				Lane::new(entry(), Dir::Up, Some(limiter)),
			);
			for _ in 0..500 {
				writer.write_all(&[0u8; 1000]).await.unwrap();
			}
		};

		let start = Instant::now();
		tokio::join!(run(limiter.clone()), run(limiter.clone()));
		// 1 MB total through one 100 kB/s limit
		assert_near(start.elapsed(), 9000);
	}

	#[tokio::test(start_paused = true)]
	async fn new_writer_waits_out_debt() {
		let limiter = Arc::new(Limiter::new(RATE));
		// another stream of the same user went 2 seconds' worth past the burst
		limiter.charge(usize::try_from(RATE * 3).unwrap());

		let mut writer = Metered::new(
			tokio::io::sink(),
			Lane::new(entry(), Dir::Up, Some(limiter)),
		);
		let start = Instant::now();
		writer.write_all(&[0u8; 1]).await.unwrap();
		assert_near(start.elapsed(), 2000);
	}

	#[tokio::test(start_paused = true)]
	async fn single_write_streams_are_limited() {
		let limiter = Arc::new(Limiter::new(RATE));
		let start = Instant::now();
		// 10 seconds' worth, each stream writing once and closing; the first second is burst
		for _ in 0..100 {
			let mut writer = Metered::new(
				tokio::io::sink(),
				Lane::new(entry(), Dir::Up, Some(limiter.clone())),
			);
			writer.write_all(&[0u8; 10_000]).await.unwrap();
		}
		assert_near(start.elapsed(), 8900);
	}

	#[tokio::test(start_paused = true)]
	async fn lane_ready_waits_out_debt() {
		let limiter = Arc::new(Limiter::new(RATE));
		let lane = Lane::new(entry(), Dir::Down, Some(limiter));
		let start = Instant::now();
		for _ in 0..100 {
			lane.ready().await;
			lane.add(10_000);
		}
		assert_near(start.elapsed(), 8900);
	}
}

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
/// bucket would be empty, and callers wait for whatever runs more than `burst` past now.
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

	/// Accounts for `n` bytes already transferred; returns how long to wait before the next
	/// transfer.
	pub fn charge(&self, n: usize) -> Option<Duration> {
		let now = u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX);
		let cost =
			u64::try_from(n as u128 * u128::from(NANOS_PER_SEC) / u128::from(self.bytes_per_sec))
				.unwrap_or(u64::MAX);

		let advance = |next_free: u64| next_free.max(now).saturating_add(cost);
		let prev = self.next_free.update(Relaxed, Relaxed, advance);

		let wait = advance(prev).saturating_sub(now.saturating_add(self.burst_ns));
		(wait > 0).then(|| Duration::from_nanos(wait))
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

	/// Counts `n` transferred bytes; returns how long to wait before transferring more.
	pub fn add(&self, n: usize) -> Option<Duration> {
		self.counter().fetch_add(n as u64, Relaxed);
		self.limiter.as_ref()?.charge(n)
	}

	/// Counts `n` transferred bytes and waits out the limit, if any.
	pub async fn record(&self, n: usize) {
		if let Some(wait) = self.add(n) {
			tokio::time::sleep(wait).await;
		}
	}
}

pin_project! {
	/// A writer that counts and limits what passes through it. The write that exceeds the limit
	/// goes through; the next one waits.
	pub struct Metered<W> {
		#[pin]
		inner: W,
		lane: Lane,
		sleep: Option<Pin<Box<Sleep>>>,
		armed: bool,
	}
}

impl<W: AsyncWrite> Metered<W> {
	pub fn new(inner: W, lane: Lane) -> Self {
		Self {
			inner,
			lane,
			sleep: None,
			armed: false,
		}
	}

	fn poll_metered(
		self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		write: impl FnOnce(Pin<&mut W>, &mut Context<'_>) -> Poll<io::Result<usize>>,
	) -> Poll<io::Result<usize>> {
		let this = self.project();

		if *this.armed {
			if let Some(sleep) = this.sleep.as_mut() {
				ready!(sleep.as_mut().poll(cx));
			}
			*this.armed = false;
		}

		let n = ready!(write(this.inner, cx))?;

		if let Some(wait) = this.lane.add(n) {
			let deadline = Instant::now() + wait;
			match this.sleep {
				Some(sleep) => sleep.as_mut().reset(deadline),
				None => *this.sleep = Some(Box::pin(sleep_until(deadline))),
			}
			*this.armed = true;
		}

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
		assert_eq!(lane.add(1 << 30), None);
		assert_eq!(stream.traffic.get(), (0, 1 << 30));
	}

	#[tokio::test(start_paused = true)]
	async fn burst_then_rate() {
		let limiter = Limiter::new(RATE);
		assert_eq!(limiter.charge(usize::try_from(RATE).unwrap()), None);
		// one byte at 100 kB/s costs 10us
		assert_eq!(limiter.charge(1), Some(Duration::from_micros(10)));
	}

	#[tokio::test(start_paused = true)]
	async fn idle_does_not_accrue_beyond_burst() {
		let limiter = Limiter::new(RATE);
		assert_eq!(limiter.charge(usize::try_from(RATE).unwrap()), None);
		tokio::time::advance(Duration::from_secs(5)).await;
		assert_eq!(limiter.charge(usize::try_from(RATE).unwrap()), None);
		assert_eq!(limiter.charge(1), Some(Duration::from_micros(10)));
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
}

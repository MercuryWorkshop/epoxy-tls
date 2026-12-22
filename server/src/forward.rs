//! Moving bytes between a client-facing stream and its upstream.

use std::{
	collections::VecDeque,
	fmt,
	future::{poll_fn, Future},
	io::{self, ErrorKind, IoSlice},
	pin::{pin, Pin},
	task::Poll,
};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_util::{Sink, SinkExt, Stream, StreamExt, TryStreamExt};
use tokio::{
	io::AsyncWrite,
	net::{tcp::OwnedReadHalf, TcpStream},
	select,
};
use wisp_mux::{packet::CloseReason, stream::MuxStream};

use crate::{
	limit::{Lane, Metered},
	registry::{Kick, StreamHandle},
	upstream::{UdpUpstream, UpstreamKind},
	CONFIG,
};

/// How forwarding ended.
pub enum ForwardEnd {
	/// One side closed cleanly.
	Done,
	/// The upstream closed with this reason (wispnet).
	Closed(CloseReason),
	Failed(anyhow::Error),
	/// The client was kicked, for this reason.
	Kicked(Kick),
}

impl fmt::Display for ForwardEnd {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Done => f.write_str("closed"),
			Self::Closed(reason) => write!(f, "closed by the wispnet server: {reason}"),
			Self::Failed(err) => write!(f, "{err:#}"),
			Self::Kicked(kick) => write!(f, "kicked: {kick}"),
		}
	}
}

impl<E: Into<anyhow::Error>> From<Result<(), E>> for ForwardEnd {
	fn from(res: Result<(), E>) -> Self {
		match res {
			Ok(()) => Self::Done,
			Err(err) => Self::Failed(err.into()),
		}
	}
}

/// The client-facing side of one proxied stream. Each forward uses `messages`, then `finish`.
pub trait Frontend: Send {
	/// Whether what the sink of [`messages`](Self::messages) is given stays with it until it is
	/// flushed. A frontend that gets everything on its way by itself is not asked to flush
	/// when a stream upstream goes quiet.
	const NEEDS_FLUSH: bool;

	/// What the client sends, one item for each packet or frame of it, and a sink for what
	/// goes to the client, which is sent as it is given.
	fn messages(
		&mut self,
	) -> (
		impl Stream<Item = anyhow::Result<Bytes>> + Send + Unpin + '_,
		impl Sink<Bytes, Error = anyhow::Error> + Send + Unpin + '_,
	);

	/// Closes the client side, reporting how forwarding ended.
	fn finish(self, end: &ForwardEnd) -> impl Future<Output = ()> + Send;
}

/// Forwards until either side ends, counting and limiting through the stream's lanes, then
/// closes the frontend. Returns how it ended.
// these are not async themselves, so their futures are not nested in another that holds the
// same arguments
pub fn forward<'a, F: Frontend + 'a>(
	kind: UpstreamKind,
	frontend: F,
	stream: &'a StreamHandle,
) -> impl Future<Output = ForwardEnd> + Send + 'a {
	forward_until(kind, frontend, || (stream.lanes(), std::future::pending()))
}

/// [`forward`], also ending once the client is kicked, for a frontend that is the client's
/// whole connection. (A wisp stream ends with its connection instead.)
pub fn forward_until_kicked<'a, F: Frontend + 'a>(
	kind: UpstreamKind,
	frontend: F,
	stream: &'a StreamHandle,
) -> impl Future<Output = ForwardEnd> + Send + 'a {
	forward_until(kind, frontend, || (stream.lanes(), stream.kicked()))
}

/// [`forward`], with the lanes and the future that resolves once the client is kicked made by
/// `setup`. They are made in place rather than passed in, which would hold them twice.
async fn forward_until<F: Frontend, K: Future<Output = Kick>>(
	kind: UpstreamKind,
	mut frontend: F,
	setup: impl FnOnce() -> ((Lane, Lane), K),
) -> ForwardEnd {
	let ((up, down), kicked) = setup();
	let mut kicked = pin!(kicked);
	// raced in each arm rather than around the match, which would hold `kind` twice
	macro_rules! until_kicked {
		($work:expr) => {
			select! {
				biased;
				end = $work => end,
				reason = &mut kicked => ForwardEnd::Kicked(reason),
			}
		};
	}

	let end = match kind {
		UpstreamKind::Tcp(tcp) => {
			let opts = TcpOptions {
				max_read: CONFIG.stream.buffer_size,
				reset_on_close: CONFIG.stream.reset_on_close,
			};
			until_kicked!(forward_tcp(&mut frontend, tcp, up, down, opts))
		}
		UpstreamKind::Udp(udp) => until_kicked!(forward_udp(&mut frontend, &udp, &up, &down)),
		UpstreamKind::Wispnet { stream, .. } => {
			until_kicked!(forward_wispnet(&mut frontend, stream, &up, &down))
		}
		#[cfg(feature = "twisp")]
		UpstreamKind::Pty(..) => ForwardEnd::Failed(anyhow::anyhow!("twisp is only supported over wisp")),
	};

	frontend.finish(&end).await;
	end
}

/// The stream settings a TCP forward goes by.
#[derive(Clone, Copy)]
struct TcpOptions {
	/// `stream.buffer_size`
	max_read: usize,
	/// `stream.reset_on_close`
	reset_on_close: bool,
}

async fn forward_tcp<F: Frontend>(
	frontend: &mut F,
	tcp: TcpStream,
	up: Lane,
	down: Lane,
	opts: TcpOptions,
) -> ForwardEnd {
	let (mut client_rx, mut client_tx) = frontend.messages();

	let (tcp_rx, tcp_tx) = tcp.into_split();
	let mut tcp_tx = Metered::new(tcp_tx, up);

	let (res, client_ended) = select! {
		x = upload(&mut client_rx, &mut tcp_tx) => (x, true),
		x = download(&tcp_rx, &mut client_tx, F::NEEDS_FLUSH, opts.max_read, &down) => {
			(x, false)
		}
	};

	if client_ended && res.is_ok() && opts.reset_on_close && all_delivered(tcp_rx.as_ref()) {
		// The client is done with the stream and the upstream has everything it sent, so the
		// socket is closed with a reset: closed normally from this end first, it would stay in
		// TIME_WAIT for a minute, holding its local port.
		let _ = tcp_rx.as_ref().set_zero_linger();
	}
	// the write half goes first: its drop ends the stream for the upstream, before any reset
	drop(tcp_tx);
	drop(tcp_rx);

	res.into()
}

#[cfg(target_os = "linux")]
nix::ioctl_read_bad!(unacknowledged_bytes, nix::libc::TIOCOUTQ, nix::libc::c_int);

/// Whether the other end has acknowledged everything written to `tcp`, so that nothing is lost
/// if the socket is reset now.
#[cfg(target_os = "linux")]
fn all_delivered(tcp: &TcpStream) -> bool {
	use std::os::fd::AsRawFd;

	let mut pending = 0;
	// SAFETY: the fd stays open for as long as `tcp` is borrowed, and the request writes one int
	unsafe { unacknowledged_bytes(tcp.as_raw_fd(), &raw mut pending) }.is_ok() && pending == 0
}

#[cfg(not(target_os = "linux"))]
fn all_delivered(_: &TcpStream) -> bool {
	false
}

/// Most packets that go to an upstream in one write.
const UPLOAD_BATCH: usize = 32;
/// Bytes from which on no more packets are added to a write.
const UPLOAD_BATCH_BYTES: usize = 256 * 1024;

/// Moves what the client sends to a TCP upstream. All the packets that are there when the
/// upstream is written to go out in one vectored write, without being copied together: under
/// load that is one write for a batch of packets instead of one for each.
async fn upload(
	client: &mut (impl Stream<Item = anyhow::Result<Bytes>> + Unpin),
	tcp: &mut (impl AsyncWrite + Unpin),
) -> anyhow::Result<()> {
	let mut batch = VecDeque::with_capacity(UPLOAD_BATCH);
	loop {
		// waits for a packet, and takes the ones behind it that have arrived as well
		let mut bytes = 0;
		let mut end = None;
		poll_fn(|cx| {
			while batch.len() < UPLOAD_BATCH && bytes < UPLOAD_BATCH_BYTES {
				match client.poll_next_unpin(cx) {
					Poll::Ready(Some(Ok(data))) => {
						if !data.is_empty() {
							bytes += data.len();
							batch.push_back(data);
						}
					}
					Poll::Ready(Some(Err(err))) => {
						end = Some(Err(err));
						break;
					}
					Poll::Ready(None) => {
						end = Some(Ok(()));
						break;
					}
					Poll::Pending => break,
				}
			}
			if batch.is_empty() && end.is_none() {
				Poll::Pending
			} else {
				Poll::Ready(())
			}
		})
		.await;

		// what came before the end of the stream, or an error on it, still goes out
		write_all_vectored(tcp, &mut batch).await?;
		if let Some(end) = end {
			return end;
		}
	}
}

/// Writes all of `batch`, none of it empty, with as few writes as `tcp` takes it in.
async fn write_all_vectored(
	tcp: &mut (impl AsyncWrite + Unpin),
	batch: &mut VecDeque<Bytes>,
) -> io::Result<()> {
	while !batch.is_empty() {
		// the slices are put together in the poll, so that they are not kept between polls
		let mut written = poll_fn(|cx| {
			let mut slices = [IoSlice::new(&[]); UPLOAD_BATCH];
			let mut count = 0;
			for (slice, data) in slices.iter_mut().zip(batch.iter()) {
				*slice = IoSlice::new(data);
				count += 1;
			}
			Pin::new(&mut *tcp).poll_write_vectored(cx, &slices[..count])
		})
		.await?;
		if written == 0 {
			return Err(ErrorKind::WriteZero.into());
		}

		while let Some(first) = batch.front_mut() {
			if first.len() > written {
				first.advance(written);
				break;
			}
			written -= first.len();
			batch.pop_front();
		}
	}
	Ok(())
}

/// Size of the first read from an upstream. Reads double from here while they come back full.
const MIN_READ: usize = 4 * 1024;

/// Moves bytes from a TCP upstream to the client, each read as one item for the client's sink,
/// which is flushed when the upstream has nothing more if it `needs_flush`.
///
/// Reads grow up to `max_read` bytes while the upstream keeps them full, so a busy stream moves
/// a lot per read and per packet. A quiet one holds no buffer at all.
async fn download(
	tcp: &OwnedReadHalf,
	client: &mut (impl Sink<Bytes, Error = anyhow::Error> + Unpin),
	needs_flush: bool,
	max_read: usize,
	lane: &Lane,
) -> anyhow::Result<()> {
	let max_read = max_read.max(1);
	let min_read = MIN_READ.min(max_read);

	let mut want = min_read;
	let mut buf = BytesMut::new();
	loop {
		// nothing is taken from the upstream while the user is over their limit
		lane.ready().await;
		poll_fn(|cx| client.poll_ready_unpin(cx)).await?;

		// the room left in the last allocation, that allocation again once everything cut from
		// it is gone, or else a new one
		buf.reserve(want);
		match tcp.try_read_buf(&mut (&mut buf).limit(want)) {
			Ok(0) => return Ok(()),
			Ok(n) => {
				client.start_send_unpin(buf.split().freeze())?;
				lane.add(n);
				if n == want {
					want = (want * 2).min(max_read);
				}
			}
			Err(err) if err.kind() == ErrorKind::WouldBlock => {
				buf = BytesMut::new();
				want = min_read;

				// nothing more for now: see what was queued on its way while waiting
				let mut flushed = !needs_flush;
				poll_fn(|cx| {
					if !flushed {
						flushed = client.poll_flush_unpin(cx)?.is_ready();
					}
					tcp.as_ref()
						.poll_read_ready(cx)
						.map_err(anyhow::Error::from)
				})
				.await?;
			}
			Err(err) => return Err(err.into()),
		}
	}
}

async fn forward_udp(
	frontend: &mut impl Frontend,
	udp: &UdpUpstream,
	up: &Lane,
	down: &Lane,
) -> ForwardEnd {
	let (rx, tx) = frontend.messages();

	// independent directions, so waiting on one limit never stalls the other. boxed once per
	// stream because the socks5 datagram futures hold 64k buffers
	let res = select! {
		x = Box::pin(client_to_udp(rx, udp, up)) => x,
		x = Box::pin(udp_to_client(udp, tx, down)) => x,
	};
	res.into()
}

async fn client_to_udp(
	mut rx: impl Stream<Item = anyhow::Result<Bytes>> + Unpin,
	udp: &UdpUpstream,
	lane: &Lane,
) -> anyhow::Result<()> {
	loop {
		lane.ready().await;
		let Some(data) = rx.next().await.transpose()? else {
			return Ok(());
		};
		udp.send(&data).await?;
		lane.add(data.len());
	}
}

// see UdpUpstream: its recv future is large but this whole loop is boxed once per stream
#[allow(clippy::large_futures)]
async fn udp_to_client(
	udp: &UdpUpstream,
	mut tx: impl Sink<Bytes, Error = anyhow::Error> + Unpin,
	lane: &Lane,
) -> anyhow::Result<()> {
	let mut buf = vec![0u8; 65507];
	loop {
		lane.ready().await;
		let n = udp.recv(&mut buf).await?;
		tx.send(Bytes::copy_from_slice(&buf[..n])).await?;
		lane.add(n);
	}
}

async fn forward_wispnet(
	frontend: &mut impl Frontend,
	stream: MuxStream,
	up: &Lane,
	down: &Lane,
) -> ForwardEnd {
	let (rx, tx) = frontend.messages();
	let (mut wisp_rx, mut wisp_tx) = stream.into_split();
	let mut wisp_closer = wisp_tx.get_close_handle();

	let res = select! {
		x = pump(rx, (&mut wisp_tx).sink_map_err(anyhow::Error::from), up) => x,
		x = pump((&mut wisp_rx).map_err(anyhow::Error::from), tx, down) => {
			// the wispnet side ended; pass its reason on to the client
			if let (Ok(()), Some(reason)) = (&x, wisp_rx.get_close_reason()) {
				return ForwardEnd::Closed(reason);
			}
			x
		}
	};

	let reason = if res.is_ok() {
		CloseReason::Voluntary
	} else {
		CloseReason::Unexpected
	};
	let _ = wisp_closer.close(reason).await;
	res.into()
}

async fn pump(
	mut from: impl Stream<Item = anyhow::Result<Bytes>> + Unpin,
	mut to: impl Sink<Bytes, Error = anyhow::Error> + Unpin,
	lane: &Lane,
) -> anyhow::Result<()> {
	loop {
		lane.ready().await;
		let Some(data) = from.next().await.transpose()? else {
			return Ok(());
		};
		let n = data.len();
		to.send(data).await?;
		lane.add(n);
	}
}

#[cfg(test)]
mod tests {
	use std::{
		convert::Infallible,
		sync::Arc,
		task::Context,
		time::{Duration, Instant},
	};

	use futures_util::stream;
	use tokio::{
		io::{AsyncReadExt, AsyncWriteExt},
		net::TcpListener,
		sync::{mpsc, oneshot},
	};
	use wisp_mux::packet::{ConnectPacket, StreamType};

	use super::*;
	use crate::{
		limit::Dir,
		registry::{StreamEntry, Traffic},
	};

	/// A frontend fed by a channel that keeps what it is given.
	struct TestFrontend {
		from_client: mpsc::UnboundedReceiver<anyhow::Result<Bytes>>,
		to_client: Vec<Bytes>,
	}

	impl TestFrontend {
		fn new() -> (mpsc::UnboundedSender<anyhow::Result<Bytes>>, Self) {
			let (to_server, from_client) = mpsc::unbounded_channel();
			(
				to_server,
				Self {
					from_client,
					to_client: Vec::new(),
				},
			)
		}

		fn received(&self) -> Vec<u8> {
			self.to_client.concat()
		}
	}

	impl Frontend for TestFrontend {
		const NEEDS_FLUSH: bool = true;

		fn messages(
			&mut self,
		) -> (
			impl Stream<Item = anyhow::Result<Bytes>> + Send + Unpin + '_,
			impl Sink<Bytes, Error = anyhow::Error> + Send + Unpin + '_,
		) {
			let from_client = &mut self.from_client;
			(
				stream::poll_fn(move |cx| from_client.poll_recv(cx)),
				(&mut self.to_client).sink_map_err(|err: Infallible| match err {}),
			)
		}

		async fn finish(self, _: &ForwardEnd) {}
	}

	fn lanes() -> (Arc<StreamEntry>, Lane, Lane) {
		let packet = ConnectPacket {
			stream_type: StreamType::Tcp,
			host: "test".into(),
			port: 0,
		};
		let entry = Arc::new(StreamEntry {
			requested: packet.clone(),
			resolved: packet,
			since: Instant::now(),
			traffic: Traffic::default(),
		});
		(
			entry.clone(),
			Lane::new(entry.clone(), Dir::Up, None),
			Lane::new(entry, Dir::Down, None),
		)
	}

	/// A connected pair: the upstream as the server holds it, and the far end of it. The near
	/// end has room for a few megabytes, so that writing them does not wait for the far end.
	async fn upstream() -> (TcpStream, TcpStream) {
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let socket = tokio::net::TcpSocket::new_v4().unwrap();
		socket.set_send_buffer_size(4 * 1024 * 1024).unwrap();
		let near = socket
			.connect(listener.local_addr().unwrap())
			.await
			.unwrap();
		let (far, _) = listener.accept().await.unwrap();
		(near, far)
	}

	fn pattern(len: usize) -> Vec<u8> {
		(0..=250).cycle().take(len).collect()
	}

	const OPTS: TcpOptions = TcpOptions {
		max_read: 64 * 1024,
		reset_on_close: false,
	};

	#[tokio::test]
	async fn download_reads_grow_while_they_come_back_full() {
		const MAX_READ: usize = 16 * 1024;
		let data = pattern(60_000);

		let (near, mut far) = upstream().await;
		// all of it is waiting before the first read, so every read comes back full
		far.write_all(&data).await.unwrap();
		far.shutdown().await.unwrap();
		tokio::time::sleep(Duration::from_millis(50)).await;

		let (entry, _, down) = lanes();
		let (tcp_rx, _tcp_tx) = near.into_split();
		let mut items: Vec<Bytes> = Vec::new();
		let mut client = (&mut items).sink_map_err(|err: Infallible| match err {});
		download(&tcp_rx, &mut client, true, MAX_READ, &down)
			.await
			.unwrap();

		assert_eq!(items.concat(), data);
		assert_eq!(items[0].len(), MIN_READ);
		assert_eq!(items[1].len(), 2 * MIN_READ);
		assert!(items.iter().all(|x| !x.is_empty() && x.len() <= MAX_READ));
		assert!(items.iter().any(|x| x.len() == MAX_READ));
		assert_eq!(entry.traffic.get(), (0, 60_000));
	}

	/// Counts the flushes a sink is asked for.
	struct CountFlushes<S> {
		sink: S,
		flushes: usize,
	}

	impl<S: Sink<Bytes, Error = anyhow::Error> + Unpin> Sink<Bytes> for CountFlushes<S> {
		type Error = anyhow::Error;

		fn poll_ready(
			mut self: Pin<&mut Self>,
			cx: &mut Context<'_>,
		) -> Poll<Result<(), Self::Error>> {
			self.sink.poll_ready_unpin(cx)
		}

		fn start_send(mut self: Pin<&mut Self>, item: Bytes) -> Result<(), Self::Error> {
			self.sink.start_send_unpin(item)
		}

		fn poll_flush(
			mut self: Pin<&mut Self>,
			cx: &mut Context<'_>,
		) -> Poll<Result<(), Self::Error>> {
			self.flushes += 1;
			self.sink.poll_flush_unpin(cx)
		}

		fn poll_close(
			mut self: Pin<&mut Self>,
			cx: &mut Context<'_>,
		) -> Poll<Result<(), Self::Error>> {
			self.sink.poll_close_unpin(cx)
		}
	}

	/// How often the sink is flushed while the upstream sends twice with a pause in between.
	async fn flushes_over_a_pause(needs_flush: bool) -> usize {
		let (near, mut far) = upstream().await;
		let far_end = tokio::spawn(async move {
			far.write_all(b"one").await.unwrap();
			tokio::time::sleep(Duration::from_millis(50)).await;
			far.write_all(b"two").await.unwrap();
			far.shutdown().await.unwrap();
		});

		let (_, _, down) = lanes();
		let (tcp_rx, _tcp_tx) = near.into_split();
		let mut items: Vec<Bytes> = Vec::new();
		let mut client = CountFlushes {
			sink: (&mut items).sink_map_err(|err: Infallible| match err {}),
			flushes: 0,
		};
		download(&tcp_rx, &mut client, needs_flush, 64 * 1024, &down)
			.await
			.unwrap();
		far_end.await.unwrap();

		let flushes = client.flushes;
		assert_eq!(items.concat(), b"onetwo");
		flushes
	}

	#[tokio::test]
	async fn download_flushes_a_quiet_upstreams_data_only_where_needed() {
		assert!(flushes_over_a_pause(true).await >= 1);
		assert_eq!(flushes_over_a_pause(false).await, 0);
	}

	#[tokio::test]
	async fn forwards_both_ways_and_ends_with_the_upstream() {
		let (near, mut far) = upstream().await;
		let (to_server, mut frontend) = TestFrontend::new();
		let (entry, up, down) = lanes();

		let far_end = tokio::spawn(async move {
			let mut request = [0u8; 5];
			far.read_exact(&mut request).await.unwrap();
			far.write_all(b"response").await.unwrap();
			far.shutdown().await.unwrap();
			let mut rest = Vec::new();
			far.read_to_end(&mut rest).await.map(|_| request)
		});

		to_server.send(Ok(Bytes::from_static(b"hello"))).unwrap();
		let end = forward_tcp(&mut frontend, near, up, down, OPTS).await;
		assert!(matches!(end, ForwardEnd::Done));
		assert_eq!(far_end.await.unwrap().unwrap(), *b"hello");
		assert_eq!(frontend.received(), b"response");
		assert_eq!(entry.traffic.get(), (5, 8));
	}

	/// A frontend that reports how forwarding ended.
	struct EndFrontend(TestFrontend, Option<oneshot::Sender<String>>);

	impl Frontend for EndFrontend {
		const NEEDS_FLUSH: bool = true;

		fn messages(
			&mut self,
		) -> (
			impl Stream<Item = anyhow::Result<Bytes>> + Send + Unpin + '_,
			impl Sink<Bytes, Error = anyhow::Error> + Send + Unpin + '_,
		) {
			self.0.messages()
		}

		async fn finish(mut self, end: &ForwardEnd) {
			let _ = self.1.take().unwrap().send(end.to_string());
		}
	}

	#[tokio::test]
	async fn kicking_ends_a_forward() {
		let (near, mut far) = upstream().await;
		let (_to_server, frontend) = TestFrontend::new();
		let (end_tx, end_rx) = oneshot::channel();
		let (_, up, down) = lanes();
		let (kick_tx, kick_rx) = oneshot::channel::<Kick>();

		let forwarding = tokio::spawn(forward_until(
			UpstreamKind::Tcp(near),
			EndFrontend(frontend, Some(end_tx)),
			move || ((up, down), async move { kick_rx.await.unwrap() }),
		));
		tokio::time::sleep(Duration::from_millis(20)).await;
		assert!(!forwarding.is_finished());

		kick_tx.send(Kick::Blocked("over quota".into())).unwrap();
		assert_eq!(end_rx.await.unwrap(), "kicked: over quota");
		assert!(matches!(forwarding.await.unwrap(), ForwardEnd::Kicked(_)));
		// the upstream is closed too
		let mut rest = Vec::new();
		far.read_to_end(&mut rest).await.unwrap();
	}

	#[tokio::test]
	async fn upload_keeps_the_order_of_many_packets() {
		let (near, mut far) = upstream().await;
		let (to_server, mut frontend) = TestFrontend::new();
		let (entry, up, down) = lanes();

		// more than one batch, in sizes from nothing to more than a read of the far end
		let mut sent = Vec::new();
		for i in 0..(UPLOAD_BATCH * 5) {
			let packet = pattern((i * 7919) % 20_000);
			sent.extend_from_slice(&packet);
			to_server.send(Ok(Bytes::from(packet))).unwrap();
		}
		drop(to_server);

		let far_end = tokio::spawn(async move {
			let mut got = Vec::new();
			far.read_to_end(&mut got).await.map(|_| got)
		});
		let end = forward_tcp(&mut frontend, near, up, down, OPTS).await;
		assert!(matches!(end, ForwardEnd::Done));

		let got = far_end.await.unwrap().unwrap();
		assert_eq!(got.len(), sent.len());
		assert!(got == sent);
		assert_eq!(entry.traffic.get().0, sent.len() as u64);
	}

	#[tokio::test]
	async fn upload_sends_what_came_before_an_error() {
		let (near, mut far) = upstream().await;
		let (to_server, mut frontend) = TestFrontend::new();
		let (_, up, down) = lanes();

		to_server.send(Ok(Bytes::from_static(b"one "))).unwrap();
		to_server.send(Ok(Bytes::from_static(b"two"))).unwrap();
		to_server
			.send(Err(anyhow::anyhow!("client broke")))
			.unwrap();

		let end = forward_tcp(&mut frontend, near, up, down, OPTS).await;
		assert!(matches!(end, ForwardEnd::Failed(_)));

		let mut got = Vec::new();
		far.read_to_end(&mut got).await.unwrap();
		assert_eq!(got, b"one two");
	}

	/// Takes a few bytes on each write, whatever it is offered.
	struct Trickle {
		written: Vec<u8>,
		writes: usize,
		per_write: usize,
	}

	impl AsyncWrite for Trickle {
		fn poll_write(
			self: Pin<&mut Self>,
			cx: &mut Context<'_>,
			buf: &[u8],
		) -> Poll<io::Result<usize>> {
			self.poll_write_vectored(cx, &[IoSlice::new(buf)])
		}

		fn poll_write_vectored(
			mut self: Pin<&mut Self>,
			_: &mut Context<'_>,
			bufs: &[IoSlice<'_>],
		) -> Poll<io::Result<usize>> {
			let mut room = self.per_write;
			for buf in bufs {
				let n = buf.len().min(room);
				self.written.extend_from_slice(&buf[..n]);
				room -= n;
			}
			self.writes += 1;
			Poll::Ready(Ok(self.per_write - room))
		}

		fn is_write_vectored(&self) -> bool {
			true
		}

		fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
			Poll::Ready(Ok(()))
		}

		fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
			Poll::Ready(Ok(()))
		}
	}

	#[tokio::test]
	async fn a_batch_goes_out_in_one_write_and_survives_short_ones() {
		let packets: Vec<Bytes> = (1..=10).map(|i| Bytes::from(pattern(i * 3))).collect();
		let all = packets.concat();

		// everything fits: one write for the ten packets
		let mut tcp = Trickle {
			written: Vec::new(),
			writes: 0,
			per_write: usize::MAX,
		};
		let mut batch: VecDeque<Bytes> = packets.iter().cloned().collect();
		write_all_vectored(&mut tcp, &mut batch).await.unwrap();
		assert_eq!((tcp.writes, &tcp.written), (1, &all));

		// writes that end in the middle of a packet, and of the batch
		for per_write in [1, 7, 50] {
			let mut tcp = Trickle {
				written: Vec::new(),
				writes: 0,
				per_write,
			};
			let mut batch: VecDeque<Bytes> = packets.iter().cloned().collect();
			write_all_vectored(&mut tcp, &mut batch).await.unwrap();
			assert_eq!(tcp.written, all);
			assert_eq!(tcp.writes, all.len().div_ceil(per_write));
		}
	}

	#[tokio::test]
	async fn upload_takes_what_has_arrived_into_one_write() {
		let mut tcp = Trickle {
			written: Vec::new(),
			writes: 0,
			per_write: usize::MAX,
		};
		let count = u8::try_from(UPLOAD_BATCH + 3).unwrap();
		let packets: Vec<anyhow::Result<Bytes>> =
			(0..count).map(|i| Ok(Bytes::from(vec![i; 100]))).collect();
		let mut client = stream::iter(packets);

		upload(&mut client, &mut tcp).await.unwrap();
		// a full batch, then the three that were left
		assert_eq!(tcp.writes, 2);
		assert!(tcp
			.written
			.chunks(100)
			.zip(0..count)
			.all(|(x, i)| x == [i; 100]));
		assert_eq!(tcp.written.len(), usize::from(count) * 100);
	}

	/// What the far end of the upstream reads, and the error left on its socket, after the
	/// client has sent `data` and closed. With `far_end_reads` unset the far end only starts
	/// reading once the forward is over.
	async fn far_end_after_client_close(
		reset_on_close: bool,
		data: Vec<u8>,
		far_end_reads: bool,
	) -> (Vec<u8>, Option<std::io::Error>) {
		let (near, mut far) = upstream().await;
		let (to_server, mut frontend) = TestFrontend::new();
		let (_, up, down) = lanes();
		let opts = TcpOptions {
			reset_on_close,
			..OPTS
		};

		let mut got = Vec::new();
		let client = async {
			to_server.send(Ok(Bytes::from(data.clone()))).unwrap();
			if far_end_reads {
				while got.len() < data.len() {
					far.read_buf(&mut got).await.unwrap();
				}
				// let the acknowledgement of the last read get back
				tokio::time::sleep(Duration::from_millis(50)).await;
			}
			drop(to_server);
		};
		let (end, ()) = tokio::join!(forward_tcp(&mut frontend, near, up, down, opts), client);
		assert!(matches!(end, ForwardEnd::Done));

		far.read_to_end(&mut got).await.unwrap();
		tokio::time::sleep(Duration::from_millis(50)).await;
		(got, far.take_error().unwrap())
	}

	#[tokio::test]
	async fn client_close_ends_the_upstream_normally_by_default() {
		let (got, err) = far_end_after_client_close(false, b"hello".to_vec(), true).await;
		assert_eq!(got, b"hello");
		assert!(err.is_none());
	}

	#[cfg(target_os = "linux")]
	#[tokio::test]
	async fn client_close_resets_the_upstream_when_asked() {
		// the far end still reads everything and the end of the stream, then finds the reset
		let (got, err) = far_end_after_client_close(true, b"hello".to_vec(), true).await;
		assert_eq!(got, b"hello");
		assert_eq!(err.unwrap().kind(), ErrorKind::BrokenPipe);
	}

	#[tokio::test]
	async fn no_reset_while_the_upstream_has_not_got_everything() {
		// far more than the far end takes without reading: most of it is still on its way when
		// the client closes, and a reset would throw that away
		let data = pattern(1024 * 1024);
		let (got, err) = far_end_after_client_close(true, data.clone(), false).await;
		assert_eq!(got.len(), data.len());
		assert!(got == data);
		assert!(err.is_none());
	}
}

//! Moving bytes between a client-facing stream and its upstream.

use std::future::Future;

use bytes::Bytes;
use futures_util::{Sink, SinkExt, Stream, StreamExt, TryStreamExt};
use tokio::{
	io::{AsyncBufRead, AsyncWrite, BufReader},
	net::TcpStream,
	select,
};
use wisp_mux::{packet::CloseReason, stream::MuxStream};

use crate::{
	limit::{Lane, Metered},
	registry::StreamHandle,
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
}

impl<E: Into<anyhow::Error>> From<Result<(), E>> for ForwardEnd {
	fn from(res: Result<(), E>) -> Self {
		match res {
			Ok(()) => Self::Done,
			Err(err) => Self::Failed(err.into()),
		}
	}
}

/// The client-facing side of one proxied stream. Each forward uses exactly one of `bytes` or
/// `messages`, then `finish`.
pub trait Frontend: Send {
	/// A byte-stream view, for stream upstreams (TCP).
	fn bytes(
		&mut self,
	) -> (
		impl AsyncBufRead + Send + Unpin + '_,
		impl AsyncWrite + Send + Unpin + '_,
	);

	/// A message view, for datagram and wispnet upstreams.
	fn messages(
		&mut self,
	) -> (
		impl Stream<Item = anyhow::Result<Bytes>> + Send + Unpin + '_,
		impl Sink<Bytes, Error = anyhow::Error> + Send + Unpin + '_,
	);

	/// Closes the client side, reporting how forwarding ended.
	fn finish(self, end: ForwardEnd) -> impl Future<Output = ()> + Send;
}

/// Forwards until either side ends, counting and limiting through the stream's lanes, then
/// closes the frontend.
pub async fn forward<F: Frontend>(kind: UpstreamKind, mut frontend: F, stream: &StreamHandle) {
	let (up, down) = stream.lanes();

	let end = match kind {
		UpstreamKind::Tcp(tcp) => forward_tcp(&mut frontend, tcp, up, down).await,
		UpstreamKind::Udp(udp) => forward_udp(&mut frontend, &udp, &up, &down).await,
		UpstreamKind::Wispnet { stream, .. } => {
			forward_wispnet(&mut frontend, stream, &up, &down).await
		}
		#[cfg(feature = "twisp")]
		UpstreamKind::Pty(..) => {
			ForwardEnd::Failed(anyhow::anyhow!("twisp is only supported over wisp"))
		}
	};

	frontend.finish(end).await;
}

async fn forward_tcp(
	frontend: &mut impl Frontend,
	tcp: TcpStream,
	up: Lane,
	down: Lane,
) -> ForwardEnd {
	let (mut client_rx, client_tx) = frontend.bytes();
	let mut client_tx = Metered::new(client_tx, down);

	let (tcp_rx, tcp_tx) = tcp.into_split();
	let mut tcp_rx = BufReader::with_capacity(CONFIG.stream.buffer_size, tcp_rx);
	let mut tcp_tx = Metered::new(tcp_tx, up);

	let res = select! {
		x = tokio::io::copy_buf(&mut client_rx, &mut tcp_tx) => x,
		x = tokio::io::copy(&mut tcp_rx, &mut client_tx) => x,
	};
	res.map(|_| ()).into()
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
	while let Some(data) = rx.next().await.transpose()? {
		udp.send(&data).await?;
		lane.record(data.len()).await;
	}
	Ok(())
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
		let n = udp.recv(&mut buf).await?;
		tx.send(Bytes::copy_from_slice(&buf[..n])).await?;
		lane.record(n).await;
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
	while let Some(data) = from.next().await.transpose()? {
		let n = data.len();
		to.send(data).await?;
		lane.record(n).await;
	}
	Ok(())
}

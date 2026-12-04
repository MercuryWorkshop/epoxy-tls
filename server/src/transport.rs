//! Wire transports a wisp connection can run over.

use std::{
	io::Cursor,
	pin::Pin,
	task::{Context, Poll},
	time::Duration,
};

use bytes::{Bytes, BytesMut};
use futures_util::{future::Either, Sink, SinkExt, Stream, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use tokio_websockets::{Config, Limits, WebSocketStream};
use wisp_mux::{
	timer::TokioTimer,
	ws::{Payload, TokioWebsocketsTransport},
	WispError,
};

use crate::{
	listener::ServerStream,
	read_ahead::ReadAhead,
	util_chain::{chain, Chain},
	CONFIG,
};

/// Most bytes taken from a busy websocket connection in one read.
const READ_AHEAD: usize = 64 * 1024;

/// Bytes of frames queued for a websocket before they are written out in the middle of queueing
/// more. Whatever is queued is written when the queueing is done in any case; this bounds how
/// much goes into one write, where the websocket implementation's own 8 KiB would mean one write
/// for every packet.
const FLUSH_THRESHOLD: usize = 256 * 1024;

/// An upgraded connection: bytes hyper had already buffered, then the raw stream.
pub type WsIo = Chain<Cursor<Bytes>, ReadAhead<ServerStream>>;
pub type WsStream = WebSocketStream<WsIo>;
pub type WsTransport = TokioWebsocketsTransport<WsIo>;
pub type LdTransport<S = ServerStream> = MapErr<Framed<S, LengthDelimitedCodec>>;

/// Everything `ServerMux`/`ClientMux` is run over.
pub type WispTransport = Either<WsTransport, LdTransport>;

/// Wraps an upgraded connection for [`websocket`]: `buffered` is what the HTTP server had read
/// past the upgrade request.
pub fn ws_io(buffered: Bytes, stream: ServerStream) -> WsIo {
	chain(Cursor::new(buffered), ReadAhead::new(stream, READ_AHEAD))
}

/// Serves the server side of a websocket with the configured message size limit.
pub fn websocket<S: AsyncRead + AsyncWrite + Unpin>(io: S) -> WebSocketStream<S> {
	tokio_websockets::ServerBuilder::new()
		.config(Config::default().flush_threshold(FLUSH_THRESHOLD))
		.limits(Limits::default().max_payload_len(Some(CONFIG.server.max_message_size)))
		.serve(io)
}

/// Wraps a websocket for a wisp multiplexor, pinging the client as configured.
pub fn wisp_websocket(ws: WsStream) -> WsTransport {
	let transport = TokioWebsocketsTransport::new(ws);
	match CONFIG.server.websocket_keepalive {
		Some(secs) => transport.with_keepalive(&TokioTimer, Duration::from_secs(secs)),
		None => transport,
	}
}

/// Little-endian u32 length-prefixed frames.
pub fn length_delimited<S: AsyncRead + AsyncWrite>(io: S) -> LdTransport<S> {
	let codec = LengthDelimitedCodec::builder()
		.little_endian()
		.max_frame_length(usize::MAX)
		.new_codec();
	MapErr(Framed::new(io, codec))
}

/// Adapts an io-error byte stream/sink to wisp's error and payload types.
pub struct MapErr<T>(pub T);

fn wisp_err(err: std::io::Error) -> WispError {
	WispError::WsImplError(Box::new(err))
}

impl<T: Stream<Item = Result<BytesMut, std::io::Error>> + Unpin> Stream for MapErr<T> {
	type Item = Result<Payload, WispError>;

	fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
		self.0
			.poll_next_unpin(cx)
			.map_err(wisp_err)
			.map_ok(BytesMut::freeze)
	}
}

impl<T: Sink<Payload, Error = std::io::Error> + Unpin> Sink<Payload> for MapErr<T> {
	type Error = WispError;

	fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		self.0.poll_ready_unpin(cx).map_err(wisp_err)
	}

	fn start_send(mut self: Pin<&mut Self>, item: Payload) -> Result<(), Self::Error> {
		self.0.start_send_unpin(item).map_err(wisp_err)
	}

	fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		self.0.poll_flush_unpin(cx).map_err(wisp_err)
	}

	fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		self.0.poll_close_unpin(cx).map_err(wisp_err)
	}
}

#[cfg(test)]
mod tests {
	use futures_util::{SinkExt, StreamExt};
	use wisp_mux::{packet::StreamType, ClientMux, MuxOptions, ServerMux};

	use super::*;

	#[tokio::test]
	async fn length_delimited_carries_wisp() {
		let (a, b) = tokio::io::duplex(64 * 1024);
		let (server, client) = tokio::join!(
			ServerMux::new(length_delimited(a), None, vec![], MuxOptions::server()),
			ClientMux::new(length_delimited(b), None, vec![], MuxOptions::client()),
		);
		let (server, server_fut) = server.unwrap();
		let (client, client_fut) = client.unwrap();
		tokio::spawn(server_fut);
		tokio::spawn(client_fut);

		let mut stream = client
			.new_stream(StreamType::Tcp, "example.com".into(), 80)
			.await
			.unwrap();
		let (connect, mut accepted) = server.wait_for_stream().await.unwrap();
		assert_eq!(connect.host, "example.com");
		assert_eq!(connect.port, 80);

		stream.send(Bytes::from_static(b"hello")).await.unwrap();
		let data = accepted.next().await.unwrap().unwrap();
		assert_eq!(&data[..], b"hello");
	}

	#[tokio::test(start_paused = true)]
	async fn websocket_keepalive_pings() {
		let (a, b) = tokio::io::duplex(64 * 1024);
		let mut server = TokioWebsocketsTransport::new(websocket(a))
			.with_keepalive(&TokioTimer, Duration::from_secs(30));
		let mut client = tokio_websockets::ClientBuilder::new().take_over(b);

		// the server only reads, like an idle multiplexor; the client's pongs are skipped
		let server = tokio::spawn(async move { server.next().await.unwrap().unwrap() });

		let start = tokio::time::Instant::now();
		for n in 1..=3 {
			let msg = client.next().await.unwrap().unwrap();
			assert!(msg.is_ping());
			assert_eq!(start.elapsed(), Duration::from_secs(30 * n));
		}

		client
			.send(tokio_websockets::Message::binary("hello"))
			.await
			.unwrap();
		assert_eq!(&server.await.unwrap()[..], b"hello");
	}
}

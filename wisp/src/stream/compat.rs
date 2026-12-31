use std::{
	io,
	pin::Pin,
	task::{Context, Poll, ready},
};

use futures::{
	AsyncBufRead, AsyncRead, AsyncWrite, SinkExt, Stream, StreamExt, TryStreamExt,
	stream::IntoAsyncRead,
};
use pin_project::pin_project;

use crate::{packet::CloseReason, ws::Payload};

use super::{MuxStream, MuxStreamRead, MuxStreamWrite};

struct MapToIo(MuxStreamRead);

impl Stream for MapToIo {
	type Item = Result<Payload, std::io::Error>;

	fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
		self.0.poll_next_unpin(cx).map_err(std::io::Error::other)
	}
}

// TODO: don't use `futures` for this so get_close_reason etc can be implemented
#[pin_project]
pub struct MuxStreamAsyncRead {
	#[pin]
	inner: IntoAsyncRead<MapToIo>,
}

impl MuxStreamAsyncRead {
	pub(crate) fn new(inner: MuxStreamRead) -> Self {
		Self {
			inner: MapToIo(inner).into_async_read(),
		}
	}
}

impl AsyncRead for MuxStreamAsyncRead {
	fn poll_read(
		self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		buf: &mut [u8],
	) -> Poll<io::Result<usize>> {
		self.project().inner.poll_read(cx, buf)
	}

	fn poll_read_vectored(
		self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		bufs: &mut [io::IoSliceMut<'_>],
	) -> Poll<io::Result<usize>> {
		self.project().inner.poll_read_vectored(cx, bufs)
	}
}

impl AsyncBufRead for MuxStreamAsyncRead {
	fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
		self.project().inner.poll_fill_buf(cx)
	}

	fn consume(self: Pin<&mut Self>, amt: usize) {
		self.project().inner.consume(amt);
	}
}

/// Packet type and stream id.
const HEADER_SIZE: usize = 5;
/// epoxy-server refuses websocket messages over 64 KB by default (`max_message_size`) and closes the
/// connection, so a packet has to fit in that with its header.
const MAX_DATA_SIZE: usize = 64 * 1024 - HEADER_SIZE;

pub struct MuxStreamAsyncWrite {
	inner: MuxStreamWrite,
}

impl MuxStreamAsyncWrite {
	pub(crate) fn new(inner: MuxStreamWrite) -> Self {
		Self { inner }
	}

	/// Get the stream's close reason, if it was closed.
	pub fn get_close_reason(&self) -> Option<CloseReason> {
		self.inner.get_close_reason()
	}
}

impl AsyncWrite for MuxStreamAsyncWrite {
	fn poll_write(
		mut self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		buf: &[u8],
	) -> Poll<io::Result<usize>> {
		ready!(self.inner.poll_ready_unpin(cx)).map_err(io::Error::other)?;
		let buf = &buf[..buf.len().min(MAX_DATA_SIZE)];
		self.inner
			.start_send_ref(buf.into())
			.map_err(io::Error::other)?;
		Poll::Ready(Ok(buf.len()))
	}

	fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		self.inner.poll_flush_unpin(cx).map_err(io::Error::other)
	}

	fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		self.inner.poll_close_unpin(cx).map_err(io::Error::other)
	}
}

#[pin_project]
pub struct MuxStreamAsyncRW {
	#[pin]
	read: MuxStreamAsyncRead,
	#[pin]
	write: MuxStreamAsyncWrite,
}

impl MuxStreamAsyncRW {
	pub(crate) fn new(old: MuxStream) -> Self {
		Self {
			read: MuxStreamAsyncRead::new(old.read),
			write: MuxStreamAsyncWrite::new(old.write),
		}
	}

	pub fn into_split(self) -> (MuxStreamAsyncRead, MuxStreamAsyncWrite) {
		(self.read, self.write)
	}

	/// Get the stream's close reason, if it was closed.
	pub fn get_close_reason(&self) -> Option<CloseReason> {
		self.write.get_close_reason()
	}
}

impl AsyncRead for MuxStreamAsyncRW {
	fn poll_read(
		self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		buf: &mut [u8],
	) -> Poll<io::Result<usize>> {
		self.project().read.poll_read(cx, buf)
	}

	fn poll_read_vectored(
		self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		bufs: &mut [io::IoSliceMut<'_>],
	) -> Poll<io::Result<usize>> {
		self.project().read.poll_read_vectored(cx, bufs)
	}
}

impl AsyncBufRead for MuxStreamAsyncRW {
	fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
		self.project().read.poll_fill_buf(cx)
	}

	fn consume(self: Pin<&mut Self>, amt: usize) {
		self.project().read.consume(amt);
	}
}

impl AsyncWrite for MuxStreamAsyncRW {
	fn poll_write(
		self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		buf: &[u8],
	) -> Poll<io::Result<usize>> {
		self.project().write.poll_write(cx, buf)
	}

	fn poll_write_vectored(
		self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		bufs: &[io::IoSlice<'_>],
	) -> Poll<io::Result<usize>> {
		self.project().write.poll_write_vectored(cx, bufs)
	}

	fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		self.project().write.poll_flush(cx)
	}

	fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		self.project().write.poll_close(cx)
	}
}

#[cfg(all(test, feature = "tokio-tungstenite"))]
mod tests {
	use futures::{AsyncWriteExt, SinkExt, StreamExt};
	use tokio_tungstenite::{
		WebSocketStream,
		tungstenite::{Message, protocol::Role},
	};

	use super::HEADER_SIZE;
	use crate::{
		ClientMux,
		mux::MuxOptions,
		packet::{Packet, StreamType},
		ws::TokioTungsteniteTransport,
	};

	#[tokio::test]
	async fn large_write_is_split() {
		let (a, b) = tokio::io::duplex(64 * 1024);
		let client = TokioTungsteniteTransport::new(
			WebSocketStream::from_raw_socket(a, Role::Client, None).await,
		);
		let mut server = WebSocketStream::from_raw_socket(b, Role::Server, None).await;

		server
			.send(Message::binary(Packet::new_continue(0, 128).encode()))
			.await
			.unwrap();
		let (mux, fut) = ClientMux::new(client, None, Vec::new(), MuxOptions::client())
			.await
			.unwrap();
		tokio::spawn(fut);
		let stream = mux
			.new_stream(StreamType::Tcp, "localhost".to_string(), 80)
			.await
			.unwrap();
		server.next().await.unwrap().unwrap();

		let data: Vec<u8> = (0..200_000u32).map(|x| x as u8).collect();
		let sent = data.clone();
		tokio::spawn(async move {
			let mut write = stream.into_async_rw();
			write.write_all(&sent).await.unwrap();
			write.flush().await.unwrap();
		});

		let mut received = Vec::new();
		while received.len() < data.len() {
			let msg = server.next().await.unwrap().unwrap().into_data();
			assert!(msg.len() <= 64 * 1024);
			received.extend_from_slice(&msg[HEADER_SIZE..]);
		}
		assert_eq!(received, data);
	}
}

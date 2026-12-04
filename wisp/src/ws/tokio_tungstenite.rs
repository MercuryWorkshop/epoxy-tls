use std::{
	pin::Pin,
	task::{Context, Poll, ready},
	time::Duration,
};

use bytes::Bytes;
use futures::{Sink, SinkExt, Stream, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::{WebSocketStream, tungstenite::Message};

use crate::{WispError, timer::Timer};

use super::{Payload, keepalive::Keepalive};

/// A [`Transport`](super::Transport) over a tokio-tungstenite [`WebSocketStream`].
pub struct TokioTungsteniteTransport<S: AsyncRead + AsyncWrite + Unpin> {
	ws: WebSocketStream<S>,
	keepalive: Option<Keepalive>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> TokioTungsteniteTransport<S> {
	pub fn new(ws: WebSocketStream<S>) -> Self {
		Self {
			ws,
			keepalive: None,
		}
	}

	/// Send a ping every `interval`, timed by `timer`, so that proxies and peers that close idle
	/// connections keep this one open. Pings are sent while the transport is polled, which the
	/// multiplexor does for as long as it runs.
	///
	/// `timer` is asked for a sleep right away, so this has to be called where it can make one.
	///
	/// # Panics
	///
	/// Panics if `interval` is zero.
	#[must_use]
	pub fn with_keepalive(mut self, timer: &dyn Timer, interval: Duration) -> Self {
		self.keepalive = Some(Keepalive::new(timer, interval));
		self
	}

	pub fn get_ref(&self) -> &WebSocketStream<S> {
		&self.ws
	}

	pub fn get_mut(&mut self) -> &mut WebSocketStream<S> {
		&mut self.ws
	}

	pub fn into_inner(self) -> WebSocketStream<S> {
		self.ws
	}

	fn poll_keepalive(&mut self, cx: &mut Context<'_>) -> Result<(), WispError> {
		match &mut self.keepalive {
			Some(keepalive) => keepalive
				.poll(cx, &mut self.ws, || Message::Ping(Bytes::new()))
				.map_err(map_err),
			None => Ok(()),
		}
	}
}

fn map_err(x: tokio_tungstenite::tungstenite::Error) -> WispError {
	if matches!(x, tokio_tungstenite::tungstenite::Error::AlreadyClosed) {
		WispError::WsImplSocketClosed
	} else {
		WispError::WsImplError(Box::new(x))
	}
}

impl<S: AsyncRead + AsyncWrite + Unpin> Stream for TokioTungsteniteTransport<S> {
	type Item = Result<Payload, WispError>;

	fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
		if let Err(x) = self.poll_keepalive(cx) {
			return Poll::Ready(Some(Err(x)));
		}

		loop {
			match ready!(self.ws.poll_next_unpin(cx)) {
				Some(Ok(x)) if x.is_binary() => return Poll::Ready(Some(Ok(x.into_data()))),
				Some(Ok(x)) if x.is_close() => return Poll::Ready(None),
				Some(Ok(_)) => {}
				Some(Err(x)) => return Poll::Ready(Some(Err(map_err(x)))),
				None => return Poll::Ready(None),
			}
		}
	}
}

impl<S: AsyncRead + AsyncWrite + Unpin> Sink<Payload> for TokioTungsteniteTransport<S> {
	type Error = WispError;

	fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		// also polled here since the multiplexor stops reading while a stream's queue is full
		self.poll_keepalive(cx)?;
		self.ws.poll_ready_unpin(cx).map_err(map_err)
	}

	fn start_send(mut self: Pin<&mut Self>, item: Payload) -> Result<(), Self::Error> {
		self.ws
			.start_send_unpin(Message::binary(item))
			.map_err(map_err)
	}

	fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		self.ws.poll_flush_unpin(cx).map_err(map_err)
	}

	fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		self.ws.poll_flush_unpin(cx).map_err(map_err)
	}
}

#[cfg(test)]
mod tests {
	use std::time::Duration;

	use futures::{SinkExt, StreamExt};
	use tokio::time::Instant;
	use tokio_tungstenite::{
		WebSocketStream,
		tungstenite::{Message, protocol::Role},
	};

	use super::TokioTungsteniteTransport;
	use crate::timer::TokioTimer;

	#[tokio::test(start_paused = true)]
	async fn keepalive_pings() {
		let (a, b) = tokio::io::duplex(64 * 1024);
		let mut server = TokioTungsteniteTransport::new(
			WebSocketStream::from_raw_socket(a, Role::Server, None).await,
		)
		.with_keepalive(&TokioTimer, Duration::from_secs(30));
		let mut client = WebSocketStream::from_raw_socket(b, Role::Client, None).await;

		// the server only reads, like an idle multiplexor; the client's pongs are skipped
		let server = tokio::spawn(async move { server.next().await.unwrap().unwrap() });

		let start = Instant::now();
		for n in 1..=3 {
			let msg = client.next().await.unwrap().unwrap();
			assert!(msg.is_ping());
			assert_eq!(start.elapsed(), Duration::from_secs(30 * n));
		}

		client.send(Message::binary("hello")).await.unwrap();
		assert_eq!(&server.await.unwrap()[..], b"hello");
	}
}

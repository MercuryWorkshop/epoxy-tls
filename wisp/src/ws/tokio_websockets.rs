use std::{
	pin::Pin,
	task::{Context, Poll, ready},
	time::Duration,
};

use bytes::Bytes;
use futures::{Sink, SinkExt, Stream, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_websockets::{Message, WebSocketStream};

use crate::{WispError, timer::Timer};

use super::{Payload, keepalive::Keepalive};

/// A [`Transport`](super::Transport) over a tokio-websockets [`WebSocketStream`].
pub struct TokioWebsocketsTransport<S: AsyncRead + AsyncWrite + Unpin> {
	ws: WebSocketStream<S>,
	keepalive: Option<Keepalive>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> TokioWebsocketsTransport<S> {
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
				.poll(cx, &mut self.ws, || Message::ping(Bytes::new()))
				.map_err(map_err),
			None => Ok(()),
		}
	}
}

fn map_err(x: tokio_websockets::Error) -> WispError {
	if matches!(x, tokio_websockets::Error::AlreadyClosed) {
		WispError::WsImplSocketClosed
	} else {
		WispError::WsImplError(Box::new(x))
	}
}

impl<S: AsyncRead + AsyncWrite + Unpin> Stream for TokioWebsocketsTransport<S> {
	type Item = Result<Payload, WispError>;

	fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
		if let Err(x) = self.poll_keepalive(cx) {
			return Poll::Ready(Some(Err(x)));
		}

		loop {
			match ready!(self.ws.poll_next_unpin(cx)) {
				Some(Ok(x)) if x.is_binary() => {
					return Poll::Ready(Some(Ok(x.into_payload().into())));
				}
				Some(Ok(x)) if x.is_close() => return Poll::Ready(None),
				Some(Ok(_)) => {}
				Some(Err(x)) => return Poll::Ready(Some(Err(map_err(x)))),
				None => return Poll::Ready(None),
			}
		}
	}
}

impl<S: AsyncRead + AsyncWrite + Unpin> Sink<Payload> for TokioWebsocketsTransport<S> {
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
		self.ws.poll_close_unpin(cx).map_err(map_err)
	}
}

impl<S: AsyncRead + AsyncWrite + Unpin> Sink<Message> for TokioWebsocketsTransport<S> {
	type Error = tokio_websockets::Error;

	fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		self.ws.poll_ready_unpin(cx)
	}

	fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
		self.ws.start_send_unpin(item)
	}

	fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		self.ws.poll_flush_unpin(cx)
	}

	fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		self.ws.poll_close_unpin(cx)
	}
}

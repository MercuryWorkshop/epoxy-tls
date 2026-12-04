use std::ops::Deref;

use bytes::{Bytes, BytesMut};
use futures::{Sink, Stream, StreamExt};

use crate::WispError;

mod unfold;
pub use unfold::*;

#[cfg(any(feature = "tokio-websockets", feature = "tokio-tungstenite"))]
mod keepalive;

#[cfg(feature = "tokio-websockets")]
mod tokio_websockets;
#[cfg(feature = "tokio-websockets")]
pub use self::tokio_websockets::*;

#[cfg(feature = "tokio-tungstenite")]
mod tokio_tungstenite;
#[cfg(feature = "tokio-tungstenite")]
pub use self::tokio_tungstenite::*;

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum PayloadRef<'a> {
	Owned(Payload),
	Borrowed(&'a [u8]),
}

impl PayloadRef<'_> {
	pub fn into_owned(self) -> Payload {
		match self {
			Self::Owned(x) => x,
			Self::Borrowed(x) => BytesMut::from(x).freeze(),
		}
	}
}

impl From<Payload> for PayloadRef<'static> {
	fn from(value: Payload) -> Self {
		Self::Owned(value)
	}
}
impl<'a> From<&'a [u8]> for PayloadRef<'a> {
	fn from(value: &'a [u8]) -> Self {
		Self::Borrowed(value)
	}
}

impl Deref for PayloadRef<'_> {
	type Target = [u8];
	fn deref(&self) -> &Self::Target {
		match self {
			Self::Owned(x) => x,
			Self::Borrowed(x) => x,
		}
	}
}

pub type Payload = Bytes;
pub type PayloadMut = BytesMut;

/// A message-oriented transport the multiplexor can run over. Implemented for every type with
/// the right `Stream` and `Sink` impls.
pub trait Transport:
	Stream<Item = Result<Payload, WispError>>
	+ Sink<Payload, Error = WispError>
	+ Send
	+ Unpin
	+ 'static
{
}

impl<T> Transport for T where
	T: Stream<Item = Result<Payload, WispError>>
		+ Sink<Payload, Error = WispError>
		+ Send
		+ Unpin
		+ 'static
{
}

pub(crate) trait TransportExt: Transport {
	async fn next_erroring(&mut self) -> Result<Payload, WispError> {
		self.next().await.ok_or(WispError::WsImplSocketClosed)?
	}
}
impl<S: Transport> TransportExt for S {}

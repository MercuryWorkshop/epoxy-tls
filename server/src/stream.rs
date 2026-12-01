use bytes::BytesMut;
use futures_util::{SinkExt, StreamExt};
use tokio_websockets::{CloseCode, Message, Payload};

use crate::transport::WsStream;

pub enum WebSocketFrame {
	Data(BytesMut),
	Close,
	Ignore,
}

pub struct WebSocketStreamWrapper(pub WsStream);

impl WebSocketStreamWrapper {
	pub async fn read(&mut self) -> Option<Result<WebSocketFrame, tokio_websockets::Error>> {
		let frame = self.0.next().await?;
		match frame {
			Ok(frame) if frame.is_binary() || frame.is_text() => {
				Some(Ok(WebSocketFrame::Data(frame.into_payload().into())))
			}
			Ok(frame) if frame.is_close() => Some(Ok(WebSocketFrame::Close)),
			Ok(_) => Some(Ok(WebSocketFrame::Ignore)),
			Err(err) => Some(Err(err)),
		}
	}

	pub async fn write(&mut self, data: impl Into<Payload>) -> Result<(), tokio_websockets::Error> {
		self.0.send(Message::binary(data)).await
	}

	pub async fn close(
		&mut self,
		code: CloseCode,
		reason: &str,
	) -> Result<(), tokio_websockets::Error> {
		self.0.send(Message::close(Some(code), reason)).await?;
		self.0.close().await
	}
}

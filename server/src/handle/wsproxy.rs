//! Legacy wsproxy: one websocket per TCP/UDP connection, target in the URL path.

use std::{future::ready, sync::Arc};

use bytes::Bytes;
use futures_util::{
	stream::{SplitSink, SplitStream},
	Sink, SinkExt, Stream, StreamExt, TryStreamExt,
};
use log::trace;
use tokio_websockets::{CloseCode, Message};
use wisp_mux::packet::{ConnectPacket, StreamType};

use crate::{
	forward::{forward_until_kicked, ForwardEnd, Frontend},
	logging, quota,
	registry::{ClientEntry, Kick},
	stats::format_packet,
	transport::WsStream,
	upstream::{self, ConnectError},
	CONFIG,
};

impl ConnectError {
	fn ws_close(&self) -> (CloseCode, &'static str) {
		match self {
			Self::Blocked => (CloseCode::POLICY_VIOLATION, "host is blocked"),
			Self::Invalid => (
				CloseCode::POLICY_VIOLATION,
				"invalid host/port/type combination",
			),
			Self::Unreachable => (
				CloseCode::INTERNAL_SERVER_ERROR,
				"host did not resolve to any addrs",
			),
			Self::Failed(_) => (
				CloseCode::INTERNAL_SERVER_ERROR,
				"failed to connect to host",
			),
		}
	}
}

/// Close reasons are limited to 123 bytes; longer ones would panic.
fn truncate_reason(reason: &str) -> &str {
	let mut end = reason.len().min(123);
	while !reason.is_char_boundary(end) {
		end -= 1;
	}
	&reason[..end]
}

/// A websocket as the client side of a forward.
struct WsFrontend {
	tx: SplitSink<WsStream, Message>,
	rx: SplitStream<WsStream>,
}

impl WsFrontend {
	fn new(ws: WsStream) -> Self {
		let (tx, rx) = ws.split();
		Self { tx, rx }
	}

	async fn close(mut self, code: CloseCode, reason: &str) {
		let _ = self
			.tx
			.send(Message::close(Some(code), truncate_reason(reason)))
			.await;
		let _ = self.tx.close().await;
	}

	/// Binary and text frames as data; a close frame ends the stream.
	fn data(
		rx: &mut SplitStream<WsStream>,
	) -> impl Stream<Item = anyhow::Result<Bytes>> + Send + Unpin + '_ {
		rx.map_err(anyhow::Error::from)
			.try_take_while(|msg| ready(Ok(!msg.is_close())))
			.try_filter_map(|msg| {
				ready(Ok(
					(msg.is_binary() || msg.is_text()).then(|| Bytes::from(msg.into_payload()))
				))
			})
	}

	fn sink(
		tx: &mut SplitSink<WsStream, Message>,
	) -> impl Sink<Bytes, Error = anyhow::Error> + Send + Unpin + '_ {
		tx.with(|data: Bytes| ready(Ok::<_, anyhow::Error>(Message::binary(data))))
	}
}

impl Frontend for WsFrontend {
	const NEEDS_FLUSH: bool = true;

	fn messages(
		&mut self,
	) -> (
		impl Stream<Item = anyhow::Result<Bytes>> + Send + Unpin + '_,
		impl Sink<Bytes, Error = anyhow::Error> + Send + Unpin + '_,
	) {
		(Self::data(&mut self.rx), Self::sink(&mut self.tx))
	}

	async fn finish(self, end: &ForwardEnd) {
		let (code, reason) = match end {
			ForwardEnd::Failed(err) => (CloseCode::NORMAL_CLOSURE, err.to_string()),
			ForwardEnd::Done | ForwardEnd::Closed(_) => (CloseCode::NORMAL_CLOSURE, String::new()),
			ForwardEnd::Kicked(Kick::Blocked(reason)) => {
				(CloseCode::POLICY_VIOLATION, reason.to_string())
			}
			ForwardEnd::Kicked(kick @ Kick::Shutdown) => (CloseCode::GOING_AWAY, kick.to_string()),
		};
		self.close(code, &reason).await;
	}
}

/// `.../host:port` → connect packet.
fn parse_target(path: &str, udp: bool) -> Result<ConnectPacket, &'static str> {
	let target = path.rsplit('/').next().ok_or("invalid path")?;
	let mut parts = target.split(':');
	let host = parts
		.next()
		.filter(|x| !x.is_empty())
		.ok_or("invalid host")?;
	let port = parts
		.next()
		.and_then(|x| x.parse().ok())
		.ok_or("invalid port")?;

	Ok(ConnectPacket {
		stream_type: if udp {
			StreamType::Udp
		} else {
			StreamType::Tcp
		},
		host: host.to_string(),
		port,
	})
}

pub async fn handle_wsproxy(
	ws: WsStream,
	client: Arc<ClientEntry>,
	path: String,
	udp: bool,
) -> anyhow::Result<()> {
	client.attach_user(None);
	let frontend = WsFrontend::new(ws);
	let stream_type = if udp {
		StreamType::Udp
	} else {
		StreamType::Tcp
	};

	if let Err(reason) = quota::admit(&client).await {
		frontend.close(CloseCode::POLICY_VIOLATION, &reason).await;
		return Ok(());
	}

	if udp && !CONFIG.stream.allow_wsproxy_udp {
		logging::stream_failed(&client, stream_type, &path, &ConnectError::Blocked);
		frontend
			.close(CloseCode::POLICY_VIOLATION, "udp is blocked")
			.await;
		return Ok(());
	}

	let connect = match parse_target(&path, udp) {
		Ok(connect) => connect,
		Err(reason) => {
			logging::stream_failed(&client, stream_type, &path, &ConnectError::Invalid);
			frontend.close(CloseCode::POLICY_VIOLATION, reason).await;
			return Ok(());
		}
	};

	let upstream = match upstream::connect(connect.clone()).await {
		Ok(upstream) => upstream,
		Err(err) => {
			logging::stream_failed(&client, stream_type, &format_packet(&connect), &err);
			let (code, reason) = err.ws_close();
			frontend.close(code, reason).await;
			return Ok(());
		}
	};

	let handle = client.open_stream(connect, &upstream);
	trace!(
		"new wsproxy client {} connected: (stream {}) {:?} {:?}",
		client.id,
		handle.id(),
		handle.entry().requested,
		upstream.resolved
	);

	let end = forward_until_kicked(upstream.kind, frontend, &handle).await;
	// the client is this one stream, so there is nothing else to say about it
	logging::stream_closed(&handle, &end);
	if let ForwardEnd::Kicked(Kick::Blocked(reason)) = &end {
		logging::client_blocked(&client, reason);
	}

	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn parse_targets() {
		let packet = parse_target("/1.2.3.4:80", false).unwrap();
		assert_eq!((packet.host.as_str(), packet.port), ("1.2.3.4", 80));
		assert_eq!(packet.stream_type, StreamType::Tcp);

		let packet = parse_target("/prefix/example.com:53", true).unwrap();
		assert_eq!((packet.host.as_str(), packet.port), ("example.com", 53));
		assert_eq!(packet.stream_type, StreamType::Udp);

		assert_eq!(parse_target("/1.2.3.4", false).err(), Some("invalid port"));
		assert_eq!(parse_target("/:80", false).err(), Some("invalid host"));
		assert_eq!(
			parse_target("/h:notaport", false).err(),
			Some("invalid port")
		);
	}

	#[test]
	fn close_reasons_fit() {
		let long = "é".repeat(100);
		let reason = truncate_reason(&long);
		assert!(reason.len() <= 123);
		assert!(reason.chars().all(|c| c == 'é'));
		assert_eq!(truncate_reason("short"), "short");
	}
}

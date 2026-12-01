use std::{str::FromStr, sync::Arc};

use futures_util::{SinkExt, StreamExt};
use log::debug;
use tokio::{
	io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
	select,
};
use tokio_websockets::CloseCode;
use wisp_mux::packet::{CloseReason, ConnectPacket, StreamType};

use crate::{
	stream::{WebSocketFrame, WebSocketStreamWrapper},
	registry::ClientEntry,
	upstream::{self, ConnectError, UpstreamKind},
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
			Self::Failed(_) => (CloseCode::INTERNAL_SERVER_ERROR, "failed to connect to host"),
		}
	}
}

// TODO rewrite this whole thing
//      isn't even cancel safe i think
#[allow(clippy::too_many_lines)]
pub async fn handle_wsproxy(
	mut ws: WebSocketStreamWrapper,
	client: Arc<ClientEntry>,
	path: String,
	udp: bool,
) -> anyhow::Result<()> {
	client.attach_user(None);

	if udp && !CONFIG.stream.allow_wsproxy_udp {
		let _ = ws
			.close(CloseCode::POLICY_VIOLATION, "udp is blocked")
			.await;
		return Ok(());
	}

	let Some(vec) = path
		.split('/')
		.next_back()
		.map(|x| x.split(':').collect::<Vec<_>>())
	else {
		let _ = ws.close(CloseCode::POLICY_VIOLATION, "invalid path").await;
		return Ok(());
	};
	let Some(host) = vec.first().map(ToString::to_string) else {
		let _ = ws.close(CloseCode::POLICY_VIOLATION, "invalid host").await;
		return Ok(());
	};
	let Some(port) = vec.get(1).and_then(|x| FromStr::from_str(x).ok()) else {
		let _ = ws.close(CloseCode::POLICY_VIOLATION, "invalid port").await;
		return Ok(());
	};

	let connect = ConnectPacket {
		stream_type: if udp {
			StreamType::Udp
		} else {
			StreamType::Tcp
		},
		host,
		port,
	};

	let requested = connect.clone();
	let upstream = match upstream::connect(connect).await {
		Ok(upstream) => upstream,
		Err(err) => {
			debug!("failed to connect wsproxy client {}: {err}", client.id);
			let (code, reason) = err.ws_close();
			let _ = ws.close(code, reason).await;
			return Ok(());
		}
	};

	let handle = client.open_stream(requested, &upstream);
	debug!(
		"new wsproxy client {} connected: (stream {}) {:?} {:?}",
		client.id,
		handle.id(),
		handle.entry().requested,
		upstream.resolved
	);

	match upstream.kind {
		UpstreamKind::Tcp(stream) => {
			let mut stream = BufReader::new(stream);
			let ret: anyhow::Result<()> = async {
				loop {
					select! {
						x = ws.read() => {
							match x.transpose()? {
								Some(WebSocketFrame::Data(data)) => {
									stream.write_all(&data).await?;
								}
								Some(WebSocketFrame::Close) => {
									stream.shutdown().await?;
								}
								Some(WebSocketFrame::Ignore) => {}
								None => break Ok(()),
							}
						}
						x = stream.fill_buf() => {
							let x = x?;
							ws.write(x.to_vec()).await?;
							let len = x.len();
							stream.consume(len);
						}
					}
				}
			}
			.await;
			match ret {
				Ok(()) => {
					let _ = ws.close(CloseCode::NORMAL_CLOSURE, "").await;
				}
				Err(x) => {
					let _ = ws.close(CloseCode::NORMAL_CLOSURE, &x.to_string()).await;
				}
			}
		}
		UpstreamKind::Udp(stream) => {
			let ret: anyhow::Result<()> = async {
				let mut data = vec![0u8; 65507];
				loop {
					select! {
						x = ws.read() => {
							match x.transpose()? {
								Some(WebSocketFrame::Data(data)) => {
									stream.send(&data).await?;
								}
								Some(WebSocketFrame::Close | WebSocketFrame::Ignore) => {}
								None => break Ok(()),
							}
						}
						size = stream.recv(&mut data) => {
							ws.write(data[..size?].to_vec()).await?;
						}
					}
				}
			}
			.await;
			match ret {
				Ok(()) => {
					let _ = ws.close(CloseCode::NORMAL_CLOSURE, "").await;
				}
				Err(x) => {
					let _ = ws.close(CloseCode::NORMAL_CLOSURE, &x.to_string()).await;
				}
			}
		}
		#[cfg(feature = "twisp")]
		UpstreamKind::Pty(_, _) => {
			let _ = ws
				.close(CloseCode::POLICY_VIOLATION, "twisp is not supported")
				.await;
		}
		UpstreamKind::Wispnet { mut stream, .. } => {
			let ret: anyhow::Result<()> = async {
				loop {
					select! {
						x = ws.read() => {
							match x.transpose()? {
								Some(WebSocketFrame::Data(data)) => {
									stream.send(data.into()).await?;
								}
								Some(WebSocketFrame::Close) => {
									stream.close(CloseReason::Voluntary).await?;
								}
								Some(WebSocketFrame::Ignore) => {}
								None => break,
							}
						}
						x = stream.next() => {
							let Some(x) = x else {
								break;
							};
							ws.write(x?).await?;
						}
					}
				}
				Ok(())
			}
			.await;

			match ret {
				Ok(()) => {
					let _ = ws.close(CloseCode::NORMAL_CLOSURE, "").await;
				}
				Err(x) => {
					let _ = ws.close(CloseCode::NORMAL_CLOSURE, &x.to_string()).await;
				}
			}
		}
	}

	debug!(
		"wsproxy client {} disconnected (stream {})",
		client.id,
		handle.id()
	);

	Ok(())
}

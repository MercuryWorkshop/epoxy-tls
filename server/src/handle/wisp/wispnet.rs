use std::{
	collections::HashMap,
	sync::{
		atomic::{AtomicU32, Ordering},
		Arc, LazyLock,
	},
};

use anyhow::{Context, Result};
use async_trait::async_trait;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_util::SinkExt;
use tokio::{select, sync::Mutex};
use wisp_mux::{
	extensions::{
		AnyProtocolExtension, ProtocolExtension, ProtocolExtensionBuilder, ProtocolExtensionListExt,
	},
	packet::{CloseReason, ConnectPacket},
	ws::Transport,
	ClientMux, MuxOptions, Role, WispError, WispV2Handshake,
};

use crate::{
	logging, quota,
	registry::ClientEntry,
	transport::WispTransport,
	upstream::{ConnectError, Upstream, UpstreamKind},
	CONFIG,
};

struct WispnetClient {
	mux: ClientMux,
	client: Arc<ClientEntry>,
	private: bool,
}

static WISPNET_SERVERS: LazyLock<Mutex<HashMap<u32, WispnetClient>>> =
	LazyLock::new(|| Mutex::new(HashMap::new()));
static WISPNET_IDS: AtomicU32 = AtomicU32::new(0);

// payload:
// client (acting like wisp server) sends a bool saying if it wants to be private or not
// server (acting like wisp client) sends a u32 client id
//
// packets:
// client sends a 0xF1 on stream id 0 with no body to probe
// server sends back a 0xF1 on stream id 0 with a body of a bunch of u32s for each public client

struct WispnetServerProtocolExtensionBuilder(u32);
impl WispnetServerProtocolExtensionBuilder {
	const ID: u8 = 0xF1;
}

#[async_trait]
impl ProtocolExtensionBuilder for WispnetServerProtocolExtensionBuilder {
	fn get_id(&self) -> u8 {
		Self::ID
	}

	fn build_from_bytes(
		&mut self,
		mut bytes: Bytes,
		_: Role,
	) -> Result<AnyProtocolExtension, WispError> {
		if bytes.remaining() < 1 {
			return Err(WispError::PacketTooSmall);
		};
		Ok(WispnetServerProtocolExtension(self.0, bytes.get_u8() != 0).into())
	}

	fn build_to_extension(&mut self, _: Role) -> Result<AnyProtocolExtension, WispError> {
		Ok(WispnetServerProtocolExtension(self.0, false).into())
	}
}

#[derive(Debug, Copy, Clone)]
struct WispnetServerProtocolExtension(u32, pub bool);
impl WispnetServerProtocolExtension {
	const ID: u8 = 0xF1;
}

#[async_trait]
impl ProtocolExtension for WispnetServerProtocolExtension {
	fn get_id(&self) -> u8 {
		Self::ID
	}
	fn get_supported_packets(&self) -> &'static [u8] {
		&[Self::ID]
	}
	fn get_congestion_stream_types(&self) -> &'static [u8] {
		&[]
	}
	fn encode(&self) -> Bytes {
		let mut out = BytesMut::new();
		out.put_u32_le(self.0);
		out.freeze()
	}

	async fn handle_handshake(
		&mut self,
		_: &mut dyn Transport,
	) -> Result<Option<(CloseReason, WispError)>, WispError> {
		Ok(None)
	}

	async fn handle_packet(
		&mut self,
		packet_type: u8,
		_stream_id: u32,
		_packet: Bytes,
		transport: &mut dyn Transport,
	) -> Result<(), WispError> {
		if packet_type == Self::ID {
			let mut out = BytesMut::new();
			out.put_u8(Self::ID);
			out.put_u32_le(0);

			let locked = WISPNET_SERVERS.lock().await;
			for client in locked.iter() {
				if !client.1.private {
					out.put_u32_le(*client.0);
				}
			}
			drop(locked);

			transport.send(out.into()).await?;
		}
		Ok(())
	}

	fn box_clone(&self) -> Box<dyn ProtocolExtension + Sync + Send> {
		Box::new(*self)
	}
}

pub async fn route_wispnet(server: u32, packet: ConnectPacket) -> Result<Upstream, ConnectError> {
	let servers = WISPNET_SERVERS.lock().await;
	let server = servers.get(&server).ok_or(ConnectError::Unreachable)?;
	let stream = server
		.mux
		.new_stream(packet.stream_type, packet.host.clone(), packet.port)
		.await
		.context("failed to connect to wispnet server")?;
	Ok(Upstream {
		resolved: packet,
		kind: UpstreamKind::Wispnet {
			stream,
			server: server.client.clone(),
		},
	})
}

pub async fn handle_wispnet(stream: WispTransport, client: Arc<ClientEntry>) -> Result<()> {
	client.attach_user(None);
	if quota::admit(&client).await.is_err() {
		return Ok(());
	}

	let net_id = WISPNET_IDS.fetch_add(1, Ordering::SeqCst);

	let extensions = vec![WispnetServerProtocolExtensionBuilder(net_id).into()];
	let handshake = Some(WispV2Handshake::new(extensions));
	let required = vec![WispnetServerProtocolExtension::ID];

	let (mux, mut fut) = Box::pin(ClientMux::new(
		stream,
		handshake,
		required,
		CONFIG.wisp.mux_options(MuxOptions::client()),
	))
	.await
	.context("failed to create client multiplexor")?;

	let is_private = mux
		.get_extensions()
		.find_extension::<WispnetServerProtocolExtension>()
		.context("failed to find wispnet extension")?
		.1;

	logging::client_connected(
		&client,
		format_args!("server={net_id} private={is_private}"),
	);
	WISPNET_SERVERS.lock().await.insert(
		net_id,
		WispnetClient {
			mux,
			client: client.clone(),
			private: is_private,
		},
	);

	// probably the only time someone would do this
	let ret = select! {
		ret = &mut fut => ret,
		kick = client.kicked() => {
			let server = WISPNET_SERVERS.lock().await.remove(&net_id);
			// the multiplexor has to keep running to send the close
			let close = async {
				if let Some(server) = server {
					let _ = server.mux.close_with_reason(kick.close_reason()).await;
				}
			};
			tokio::join!(close, &mut fut).1
		}
	};
	WISPNET_SERVERS.lock().await.remove(&net_id);

	let reason = if client.is_kicked() {
		format!("kicked: {}", client.kick_reason())
	} else {
		ret.map_or_else(|err| err.to_string(), |()| "closed".to_string())
	};
	logging::client_disconnected(&client, &reason);

	Ok(())
}

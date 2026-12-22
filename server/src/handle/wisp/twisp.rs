use std::{
	collections::HashMap,
	os::fd::{AsRawFd, RawFd},
	sync::Arc,
};

use async_trait::async_trait;
use bytes::{Buf, Bytes};
use pty_process::{Pty, Size};
use tokio::{io::copy, process::Child, select, sync::Mutex};
use tokio_util::compat::{FuturesAsyncReadCompatExt, FuturesAsyncWriteCompatExt};
use wisp_mux::{
	extensions::{
		AnyProtocolExtension, AnyProtocolExtensionBuilder, ProtocolExtension,
		ProtocolExtensionBuilder,
	},
	packet::CloseReason,
	stream::MuxStream,
	ws::Transport,
	WispError,
};

use crate::{limit::Metered, registry::StreamHandle};

pub type TwispMap = Arc<Mutex<HashMap<u32, RawFd>>>;

pub const STREAM_TYPE: u8 = 0x03;

#[derive(Debug, Clone)]
pub struct TWispServerProtocolExtension(TwispMap);

impl TWispServerProtocolExtension {
	const ID: u8 = 0xF0;
}

#[async_trait]
impl ProtocolExtension for TWispServerProtocolExtension {
	fn get_id(&self) -> u8 {
		Self::ID
	}

	fn get_supported_packets(&self) -> &'static [u8] {
		// Resize PTY
		&[0xF0]
	}

	fn get_congestion_stream_types(&self) -> &'static [u8] {
		&[0x03]
	}

	fn encode(&self) -> Bytes {
		Bytes::new()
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
		stream_id: u32,
		mut packet: Bytes,
		_transport: &mut dyn Transport,
	) -> Result<(), WispError> {
		if packet_type == 0xF0 {
			if packet.remaining() < 2 + 2 {
				return Err(WispError::PacketTooSmall);
			}
			let row = packet.get_u16_le();
			let col = packet.get_u16_le();

			if let Some(pty) = self.0.lock().await.get(&stream_id) {
				let _ = set_term_size(*pty, Size::new(row, col));
			}
		}
		Ok(())
	}

	fn box_clone(&self) -> Box<dyn ProtocolExtension + Sync + Send> {
		Box::new(self.clone())
	}
}

pub struct TWispServerProtocolExtensionBuilder(TwispMap);

impl ProtocolExtensionBuilder for TWispServerProtocolExtensionBuilder {
	fn get_id(&self) -> u8 {
		TWispServerProtocolExtension::ID
	}

	fn build_from_bytes(
		&mut self,
		_: Bytes,
		_: wisp_mux::Role,
	) -> std::result::Result<AnyProtocolExtension, WispError> {
		Ok(TWispServerProtocolExtension(self.0.clone()).into())
	}

	fn build_to_extension(&mut self, _: wisp_mux::Role) -> Result<AnyProtocolExtension, WispError> {
		Ok(TWispServerProtocolExtension(self.0.clone()).into())
	}
}

fn set_term_size(fd: RawFd, size: Size) -> anyhow::Result<()> {
	let size = libc::winsize::from(size);
	let ret = unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, std::ptr::addr_of!(size)) };
	if ret == -1 {
		Err(nix::errno::Errno::from_raw(
			std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
		)
		.into())
	} else {
		Ok(())
	}
}

pub fn new_map() -> TwispMap {
	Arc::new(Mutex::new(HashMap::new()))
}

pub fn new_ext(map: TwispMap) -> AnyProtocolExtensionBuilder {
	TWispServerProtocolExtensionBuilder(map).into()
}

/// Runs a twisp process for a mux stream until either side ends, then closes the stream. Returns
/// how it ended.
pub async fn serve(
	stream: MuxStream,
	mut cmd: Child,
	mut pty: Pty,
	map: &TwispMap,
	handle: &StreamHandle,
) -> std::io::Result<()> {
	let id = stream.get_stream_id();
	let mut closer = stream.get_close_handle();
	let (up, down) = handle.lanes();

	map.lock().await.insert(id, pty.as_raw_fd());
	let ret = async {
		let (rx, tx) = stream.into_async_rw().into_split();
		let mut rx = rx.compat();
		let mut tx = Metered::new(tx.compat_write(), down);
		let (mut pty_rx, pty_tx) = pty.split();
		let mut pty_tx = Metered::new(pty_tx, up);

		select! {
			x = copy(&mut pty_rx, &mut tx) => x.map(|_| ()),
			x = copy(&mut rx, &mut pty_tx) => x.map(|_| ()),
			x = cmd.wait() => x.map(|_| ()),
		}
	}
	.await;
	map.lock().await.remove(&id);
	let _ = cmd.kill().await;

	let reason = if ret.is_ok() {
		CloseReason::Voluntary
	} else {
		CloseReason::Unexpected
	};
	let _ = closer.close(reason).await;
	ret
}

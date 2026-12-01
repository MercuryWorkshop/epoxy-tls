#[cfg(feature = "twisp")]
pub mod twisp;
pub mod utils;
pub mod wispnet;

use std::sync::Arc;
#[cfg(feature = "speed-limit")]
use std::time::Duration;

use anyhow::Context;
use cfg_if::cfg_if;
use event_listener::Event;
use futures_util::{FutureExt, StreamExt};
use log::{debug, trace};
use tokio::{
	io::{AsyncWriteExt, BufReader},
	net::TcpStream,
	select,
	task::JoinSet,
};
use tokio_util::compat::{FuturesAsyncReadCompatExt, FuturesAsyncWriteCompatExt};
use wisp_mux::{
	extensions::{password::PasswordProtocolExtension, ProtocolExtensionListExt},
	packet::{CloseReason, ConnectPacket},
	stream::MuxStream,
	MuxOptions, ServerMux,
};

use crate::{
	registry::ClientEntry,
	transport::WispTransport,
	upstream::{self, ConnectError, UpstreamKind},
	CONFIG,
};

async fn copy_fast(
	mux: MuxStream,
	tcp: TcpStream,
	#[cfg(feature = "speed-limit")] read_limit: async_speed_limit::Limiter<
		async_speed_limit::clock::StandardClock,
	>,
	#[cfg(feature = "speed-limit")] write_limit: async_speed_limit::Limiter<
		async_speed_limit::clock::StandardClock,
	>,
) -> std::io::Result<()> {
	let (muxrx, muxtx) = mux.into_async_rw().into_split();
	let mut muxrx = muxrx.compat();
	let mut muxtx = muxtx.compat_write();

	let (tcprx, tcptx) = tcp.into_split();

	#[cfg(feature = "speed-limit")]
	let tcprx = read_limit.limit(tcprx);
	#[cfg(feature = "speed-limit")]
	let mut tcptx = write_limit.limit(tcptx);
	#[cfg(not(feature = "speed-limit"))]
	let mut tcptx = tcptx;

	let mut tcprx = BufReader::with_capacity(CONFIG.stream.buffer_size, tcprx);

	select! {
		x = tokio::io::copy_buf(&mut muxrx, &mut tcptx) => x?,
		x = tokio::io::copy(&mut tcprx, &mut muxtx) => x?,
	};

	Ok(())
}

impl ConnectError {
	fn close_reason(&self) -> CloseReason {
		match self {
			Self::Blocked => CloseReason::ServerStreamBlockedAddress,
			Self::Invalid => CloseReason::ServerStreamInvalidInfo,
			Self::Unreachable | Self::Failed(_) => CloseReason::ServerStreamUnreachable,
		}
	}
}

async fn forward_stream(
	muxstream: MuxStream,
	stream: UpstreamKind,
	#[cfg(feature = "twisp")] twisp_map: twisp::TwispMap,
	#[cfg(feature = "speed-limit")] read_limit: async_speed_limit::Limiter<
		async_speed_limit::clock::StandardClock,
	>,
	#[cfg(feature = "speed-limit")] write_limit: async_speed_limit::Limiter<
		async_speed_limit::clock::StandardClock,
	>,
) {
	match stream {
		UpstreamKind::Tcp(stream) => {
			let mut closer = muxstream.get_close_handle();

			let ret: anyhow::Result<()> = async {
				copy_fast(
					muxstream,
					stream,
					#[cfg(feature = "speed-limit")]
					read_limit,
					#[cfg(feature = "speed-limit")]
					write_limit,
				)
				.await?;
				Ok(())
			}
			.await;

			match ret {
				Ok(()) => {
					let _ = closer.close(CloseReason::Voluntary).await;
				}
				Err(_) => {
					let _ = closer.close(CloseReason::Unexpected).await;
				}
			}
		}
		UpstreamKind::Udp(stream) => {
			let mut closer = muxstream.get_close_handle();
			let (mut read, write) = muxstream.into_split();
			let mut write = write.into_async_write().compat_write();

			let ret: anyhow::Result<()> = async move {
				let mut data = vec![0u8; 65507];
				loop {
					select! {
						size = stream.recv(&mut data) => {
							let size = size?;
							write.write_all(&data[..size]).await?;
						}
						data = read.next() => {
							if let Some(data) = data.transpose()? {
								stream.send(&data).await?;
							} else {
								break Ok(());
							}
						}
					}
				}
			}
			.await;

			match ret {
				Ok(()) => {
					let _ = closer.close(CloseReason::Voluntary).await;
				}
				Err(_) => {
					let _ = closer.close(CloseReason::Unexpected).await;
				}
			}
		}
		#[cfg(feature = "twisp")]
		UpstreamKind::Pty(cmd, pty) => {
			let mut closer = muxstream.get_close_handle();
			let id = muxstream.get_stream_id();
			let (mut rx, mut tx) = muxstream.into_async_rw().into_split();

			match twisp::handle_twisp(id, &mut rx, &mut tx, twisp_map.clone(), pty, cmd).await {
				Ok(()) => {
					let _ = closer.close(CloseReason::Voluntary).await;
				}
				Err(_) => {
					let _ = closer.close(CloseReason::Unexpected).await;
				}
			}
		}
		UpstreamKind::Wispnet { stream, .. } => {
			Box::pin(wispnet::handle_stream(
				muxstream,
				stream,
				#[cfg(feature = "speed-limit")]
				read_limit,
				#[cfg(feature = "speed-limit")]
				write_limit,
			))
			.await;
		}
	}
}

async fn handle_stream(
	connect: ConnectPacket,
	mut muxstream: MuxStream,
	client: Arc<ClientEntry>,
	event: Arc<Event>,
	#[cfg(feature = "twisp")] twisp_map: twisp::TwispMap,
	#[cfg(feature = "speed-limit")] read_limit: async_speed_limit::Limiter<
		async_speed_limit::clock::StandardClock,
	>,
	#[cfg(feature = "speed-limit")] write_limit: async_speed_limit::Limiter<
		async_speed_limit::clock::StandardClock,
	>,
) {
	let requested = connect.clone();
	let upstream = match upstream::connect(connect).await {
		Ok(upstream) => upstream,
		Err(err) => {
			debug!("failed to connect stream for client {}: {err}", client.id);
			let _ = muxstream.close(err.close_reason()).await;
			return;
		}
	};

	let handle = client.open_stream(requested, &upstream);
	debug!(
		"new stream {} for client {}: {:?} {:?}",
		handle.id(),
		client.id,
		handle.entry().requested,
		upstream.resolved
	);

	let forward_fut = forward_stream(
		muxstream,
		upstream.kind,
		#[cfg(feature = "twisp")]
		twisp_map,
		#[cfg(feature = "speed-limit")]
		read_limit,
		#[cfg(feature = "speed-limit")]
		write_limit,
	);

	select! {
		x = forward_fut => x,
		x = event.listen() => x,
	};

	debug!("stream {} disconnected for client {}", handle.id(), client.id);
}

/// The authenticated password-extension user, if any. Invalid credentials fail the handshake.
fn password_user(mux: &ServerMux) -> Option<String> {
	match mux
		.get_extensions()
		.find_extension::<PasswordProtocolExtension>()?
	{
		PasswordProtocolExtension::ServerAfterClientInfo {
			chosen_user,
			valid: true,
			..
		} => Some(chosen_user.clone()),
		_ => None,
	}
}

pub async fn handle_wisp(
	stream: WispTransport,
	is_v2: bool,
	client: Arc<ClientEntry>,
) -> anyhow::Result<()> {
	cfg_if! {
		if #[cfg(feature = "twisp")] {
			let twisp_map = twisp::new_map();
			let (extensions, required) = CONFIG.wisp.to_opts().await?;

			let extensions = extensions.map(|x| x.with_extension(twisp::new_ext(twisp_map.clone())));
		} else {
			let (extensions, required) = CONFIG.wisp.to_opts().await?;
		}
	}

	#[cfg(feature = "speed-limit")]
	let read_limiter = async_speed_limit::Limiter::builder(CONFIG.wisp.read_limit)
		.refill(Duration::from_secs(1))
		.clock(async_speed_limit::clock::StandardClock)
		.build();
	#[cfg(feature = "speed-limit")]
	let write_limiter = async_speed_limit::Limiter::builder(CONFIG.wisp.write_limit)
		.refill(Duration::from_secs(1))
		.clock(async_speed_limit::clock::StandardClock)
		.build();

	let (mux, fut) = Box::pin(ServerMux::new(
		stream,
		if is_v2 { extensions } else { None },
		required,
		CONFIG.wisp.mux_options(MuxOptions::server()),
	))
	.await
	.context("failed to create server multiplexor")?;
	client.attach_user(password_user(&mux));
	let mux = Arc::new(mux);
	let id = client.id;

	debug!(
		"new wisp client {id} (user {:?}) connected with extensions {:?}, downgraded {:?}",
		client.user().map(|x| x.id.to_string()),
		mux.get_extension_ids(),
		mux.was_downgraded()
	);

	let mut set: JoinSet<()> = JoinSet::new();
	let event: Arc<Event> = Event::new().into();

	set.spawn(fut.map(move |x| debug!("wisp client {id} multiplexor result {x:?}")));

	while let Some((connect, stream)) = mux.wait_for_stream().await {
		set.spawn(handle_stream(
			connect,
			stream,
			client.clone(),
			event.clone(),
			#[cfg(feature = "twisp")]
			twisp_map.clone(),
			#[cfg(feature = "speed-limit")]
			read_limiter.clone(),
			#[cfg(feature = "speed-limit")]
			write_limiter.clone(),
		));
	}

	debug!("shutting down wisp client {id}");

	let _ = mux.close().await;
	event.notify(usize::MAX);

	trace!("waiting for tasks to close for wisp client {id}");

	while set.join_next().await.is_some() {}

	debug!("wisp client {id} disconnected");

	Ok(())
}

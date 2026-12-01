#[cfg(feature = "twisp")]
pub mod twisp;
pub mod utils;
pub mod wispnet;

use std::sync::Arc;

use anyhow::Context;
use event_listener::Event;
use futures_util::{FutureExt, Sink, SinkExt, Stream, TryStreamExt};
use log::{debug, trace};
use tokio::{
	io::{AsyncBufRead, AsyncWrite},
	select,
	task::JoinSet,
};
use tokio_util::compat::{FuturesAsyncReadCompatExt, FuturesAsyncWriteCompatExt};
use wisp_mux::{
	extensions::{password::PasswordProtocolExtension, ProtocolExtensionListExt},
	packet::{CloseReason, ConnectPacket},
	stream::{MuxStream, MuxStreamCloser},
	MuxOptions, ServerMux,
};

use crate::{
	forward::{forward, ForwardEnd, Frontend},
	registry::ClientEntry,
	transport::WispTransport,
	upstream::{self, ConnectError},
	CONFIG,
};

/// State shared by every stream of one wisp connection.
pub struct WispCtx {
	pub client: Arc<ClientEntry>,
	/// Notified when the connection is shutting down.
	pub shutdown: Event,
	#[cfg(feature = "twisp")]
	pub twisp: twisp::TwispMap,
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

/// A wisp stream as the client side of a forward.
struct WispFrontend {
	stream: Option<MuxStream>,
	closer: MuxStreamCloser,
}

impl WispFrontend {
	fn new(stream: MuxStream) -> Self {
		Self {
			closer: stream.get_close_handle(),
			stream: Some(stream),
		}
	}

	fn take(&mut self) -> MuxStream {
		self.stream.take().expect("wisp frontend was already split")
	}
}

impl Frontend for WispFrontend {
	fn bytes(
		&mut self,
	) -> (
		impl AsyncBufRead + Send + Unpin + '_,
		impl AsyncWrite + Send + Unpin + '_,
	) {
		let (rx, tx) = self.take().into_async_rw().into_split();
		(rx.compat(), tx.compat_write())
	}

	fn messages(
		&mut self,
	) -> (
		impl Stream<Item = anyhow::Result<bytes::Bytes>> + Send + Unpin + '_,
		impl Sink<bytes::Bytes, Error = anyhow::Error> + Send + Unpin + '_,
	) {
		let (rx, tx) = self.take().into_split();
		(
			rx.map_err(anyhow::Error::from),
			tx.sink_map_err(anyhow::Error::from),
		)
	}

	async fn finish(mut self, end: ForwardEnd) {
		let reason = match end {
			ForwardEnd::Done => CloseReason::Voluntary,
			ForwardEnd::Closed(reason) => reason,
			ForwardEnd::Failed(_) => CloseReason::Unexpected,
		};
		let _ = self.closer.close(reason).await;
	}
}

async fn serve_mux_stream(ctx: Arc<WispCtx>, connect: ConnectPacket, mut stream: MuxStream) {
	let client = &ctx.client;

	let requested = connect.clone();
	let upstream = match upstream::connect(connect).await {
		Ok(upstream) => upstream,
		Err(err) => {
			debug!("failed to connect stream for client {}: {err}", client.id);
			let _ = stream.close(err.close_reason()).await;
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

	let work = async {
		match upstream.kind {
			#[cfg(feature = "twisp")]
			upstream::UpstreamKind::Pty(child, pty) => {
				twisp::serve(stream, child, pty, &ctx.twisp, &handle).await;
			}
			kind => forward(kind, WispFrontend::new(stream), &handle).await,
		}
	};

	select! {
		() = work => {},
		() = ctx.shutdown.listen() => {},
	}

	debug!(
		"stream {} disconnected for client {}",
		handle.id(),
		client.id
	);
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
	let (extensions, required) = CONFIG.wisp.to_opts().await?;
	#[cfg(feature = "twisp")]
	let twisp_map = twisp::new_map();
	#[cfg(feature = "twisp")]
	let extensions = extensions.map(|x| x.with_extension(twisp::new_ext(twisp_map.clone())));

	let (mux, fut) = Box::pin(ServerMux::new(
		stream,
		if is_v2 { extensions } else { None },
		required,
		CONFIG.wisp.mux_options(MuxOptions::server()),
	))
	.await
	.context("failed to create server multiplexor")?;

	client.attach_user(password_user(&mux));
	let id = client.id;

	debug!(
		"new wisp client {id} (user {:?}) connected with extensions {:?}, downgraded {:?}",
		client.user().map(|x| x.id.to_string()),
		mux.get_extension_ids(),
		mux.was_downgraded()
	);

	let ctx = Arc::new(WispCtx {
		client,
		shutdown: Event::new(),
		#[cfg(feature = "twisp")]
		twisp: twisp_map,
	});

	let mut set: JoinSet<()> = JoinSet::new();
	set.spawn(fut.map(move |x| debug!("wisp client {id} multiplexor result {x:?}")));

	while let Some((connect, stream)) = mux.wait_for_stream().await {
		set.spawn(serve_mux_stream(ctx.clone(), connect, stream));
	}

	debug!("shutting down wisp client {id}");

	let _ = mux.close().await;
	ctx.shutdown.notify(usize::MAX);

	trace!("waiting for tasks to close for wisp client {id}");

	while set.join_next().await.is_some() {}

	debug!("wisp client {id} disconnected");

	Ok(())
}

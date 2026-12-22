#[cfg(feature = "twisp")]
pub mod twisp;
pub mod utils;
pub mod wispnet;

use std::{
	sync::{Arc, OnceLock},
	time::Duration,
};

use anyhow::Context;
use event_listener::Event;
use futures_util::{FutureExt, Sink, SinkExt, Stream, TryStreamExt};
use log::{error, trace};
use tokio::select;
use wisp_mux::{
	extensions::{password::PasswordProtocolExtension, ProtocolExtensionListExt},
	packet::{CloseReason, ConnectPacket},
	stream::{MuxStream, MuxStreamCloser},
	MuxOptions, ServerMux,
};

use crate::{
	forward::{forward, ForwardEnd, Frontend},
	logging::{self, RateLimit},
	quota,
	registry::{ClientEntry, Kick},
	stats::format_packet,
	task_set::TaskSet,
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

impl Kick {
	fn close_reason(&self) -> CloseReason {
		match self {
			Self::Blocked(_) => CloseReason::ServerStreamThrottled,
			Self::Shutdown => CloseReason::Voluntary,
		}
	}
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
	// the multiplexor writes out what is queued for it without being asked
	const NEEDS_FLUSH: bool = false;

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

	async fn finish(mut self, end: &ForwardEnd) {
		let reason = match end {
			ForwardEnd::Done => CloseReason::Voluntary,
			ForwardEnd::Closed(reason) => *reason,
			ForwardEnd::Failed(_) => CloseReason::Unexpected,
			ForwardEnd::Kicked(kick) => kick.close_reason(),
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
			logging::stream_failed(
				client,
				requested.stream_type,
				&format_packet(&requested),
				&err,
			);
			let _ = stream.close(err.close_reason()).await;
			return;
		}
	};

	let handle = client.open_stream(requested, &upstream);
	trace!(
		"new stream {} for client {}: {:?} {:?}",
		handle.id(),
		client.id,
		handle.entry().requested,
		upstream.resolved
	);

	let work = async {
		match upstream.kind {
			#[cfg(feature = "twisp")]
			upstream::UpstreamKind::Pty(child, pty) => twisp::serve(stream, child, pty, &ctx.twisp, &handle)
				.await
				.into(),
			kind => forward(kind, WispFrontend::new(stream), &handle).await,
		}
	};

	select! {
		end = work => logging::stream_closed(&handle, &end),
		() = ctx.shutdown.listen() => logging::stream_closed(&handle, &"client disconnected"),
	}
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
	let (extensions, required) = match CONFIG.wisp.to_opts().await {
		Ok(opts) => opts,
		// not the client's fault, unlike the errors this returns
		Err(err) => {
			static LIMIT: RateLimit = RateLimit::new(Duration::from_secs(10));
			if let Some(held) = LIMIT.pass() {
				error!("failed to set up the wisp extensions, turning clients away: {err:#}{held}");
			}
			return Ok(());
		}
	};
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

	logging::client_connected(
		&client,
		format_args!(
			"extensions={:?} downgraded={}",
			mux.get_extension_ids(),
			mux.was_downgraded()
		),
	);

	let ctx = Arc::new(WispCtx {
		client: client.clone(),
		shutdown: Event::new(),
		#[cfg(feature = "twisp")]
		twisp: twisp_map,
	});

	// the multiplexor and every stream run in this task: see `TaskSet`
	let mut set = TaskSet::new();
	let result = Arc::new(OnceLock::new());
	let mux_result = result.clone();
	set.spawn(fut.map(move |x| {
		let _ = mux_result.set(x);
	}));

	let spawner = set.spawner();
	set.spawn(async move {
		// identity is settled by now; no stream is accepted before the quota check
		let kicked = quota::admit(&ctx.client).await.is_err()
			|| loop {
				select! {
					biased;
					_ = ctx.client.kicked() => break true,
					stream = mux.wait_for_stream() => match stream {
						Some((connect, stream)) => {
							spawner.spawn(serve_mux_stream(ctx.clone(), connect, stream));
						}
						None => break false,
					},
				}
			};

		if kicked {
			let kick = ctx.client.kick_reason();
			let _ = mux.close_with_reason(kick.close_reason()).await;
		} else {
			let _ = mux.close().await;
		}
		ctx.shutdown.notify(usize::MAX);

		trace!("waiting for streams to close for wisp client {id}");
	});

	set.run().await;

	let reason = if client.is_kicked() {
		format!("kicked: {}", client.kick_reason())
	} else {
		match result.get() {
			Some(Err(err)) => err.to_string(),
			Some(Ok(())) | None => "closed".to_string(),
		}
	};
	logging::client_disconnected(&client, &reason);

	Ok(())
}

#![doc(html_no_source)]
#![feature(ip)]
#![deny(clippy::todo)]
#![allow(unexpected_cfgs)]

use std::{
	fs::read_to_string,
	future::{pending, Future},
	io::{self, ErrorKind},
	net::IpAddr,
	pin::Pin,
	process::ExitCode,
	sync::{LazyLock, Once},
	time::Duration,
};

use anyhow::{anyhow, Context, Result};
use clap::Parser;
use config::{
	validate_config_cache, BindAddr, Cli, Config, RuntimeFlavor, StatsEndpoint, VERSION_STRING,
};
use futures_util::{future::select_all, FutureExt, TryFutureExt};
use handle::{handle_wisp, handle_wsproxy, wisp::wispnet::handle_wispnet};
use hickory_resolver::{
	config::{NameServerConfig, ResolverConfig},
	net::runtime::TokioRuntimeProvider,
	TokioResolver,
};
use listener::{PeerAddr, ServerListener, ServerStream};
use log::{debug, error, info, trace, warn};
use logging::RateLimit;
use push::PushHandle;
use route::{route_stats, RouteResult, Routed};
use stats::generate_stats;
use tokio::{
	runtime, select,
	signal::unix::{signal, SignalKind},
	sync::oneshot,
	time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;

pub mod config;
#[doc(hidden)]
mod forward;
#[doc(hidden)]
mod handle;
#[doc(hidden)]
mod limit;
#[doc(hidden)]
mod listener;
#[doc(hidden)]
mod logging;
#[doc(hidden)]
mod probe;
#[doc(hidden)]
mod push;
#[doc(hidden)]
mod quota;
#[doc(hidden)]
mod read_ahead;
#[doc(hidden)]
mod registry;
#[doc(hidden)]
mod route;
#[doc(hidden)]
mod stats;
#[doc(hidden)]
mod summary;
#[doc(hidden)]
mod task_set;
#[doc(hidden)]
mod transport;
#[doc(hidden)]
mod upgrade;
#[doc(hidden)]
mod upstream;
#[doc(hidden)]
mod user;
#[doc(hidden)]
mod util_chain;

#[doc(hidden)]
#[derive(Debug)]
pub enum Resolver {
	Hickory(TokioResolver),
	System,
}

impl Resolver {
	pub async fn resolve(&self, host: String) -> anyhow::Result<Box<dyn Iterator<Item = IpAddr>>> {
		match self {
			Self::Hickory(resolver) => Ok(Box::new(
				resolver
					.lookup_ip(host)
					.await?
					.iter()
					.collect::<Vec<_>>()
					.into_iter(),
			)),
			Self::System => Ok(Box::new(
				tokio::net::lookup_host(host + ":0").await?.map(|x| x.ip()),
			)),
		}
	}

	pub fn clear_cache(&self) {
		match self {
			Self::Hickory(resolver) => resolver.clear_cache(),
			Self::System => {}
		}
	}
}

#[doc(hidden)]
pub static CLI: LazyLock<Cli> = LazyLock::new(|| {
	if cfg!(test) {
		// the test harness's own arguments would not parse
		Cli::parse_from(["epoxy-server"])
	} else {
		Cli::parse()
	}
});

#[doc(hidden)]
pub static CONFIG: LazyLock<Config> = LazyLock::new(|| {
	if let Some(path) = &CLI.config {
		Config::de(
			&read_to_string(path)
				.context("failed to read config")
				.unwrap(),
		)
		.context("failed to parse config")
		.unwrap()
	} else {
		Config::default()
	}
});

#[doc(hidden)]
pub static RESOLVER: LazyLock<Resolver> = LazyLock::new(|| {
	if CONFIG.stream.dns_servers.is_empty() {
		match TokioResolver::builder_tokio() {
			Ok(builder) => Resolver::Hickory(builder.build().unwrap()),
			Err(err) => {
				warn!("unable to read system dns configuration. using system dns resolver with no caching: {err:#}");
				Resolver::System
			}
		}
	} else {
		Resolver::Hickory(
			TokioResolver::builder_with_config(
				ResolverConfig::from_parts(
					None,
					Vec::new(),
					CONFIG
						.stream
						.dns_servers
						.iter()
						.copied()
						.map(NameServerConfig::udp_and_tcp)
						.collect(),
				),
				TokioRuntimeProvider::default(),
			)
			.build()
			.unwrap(),
		)
	}
});

/// Cancelled on SIGUSR2, which closes the listener (every thread's, in thread-per-core mode) and
/// shows the server as shutting down in the stats.
#[doc(hidden)]
static STOP_ACCEPTING: LazyLock<CancellationToken> = LazyLock::new(CancellationToken::new);

#[doc(hidden)]
#[global_allocator]
static JEMALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// How long to wait before accepting again after failing to. The likely cause is having no file
/// descriptors left, and trying again fails at once until some client disconnects.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

#[doc(hidden)]
fn main() -> Result<ExitCode> {
	if CLI.default_config {
		println!("{}", Config::default().ser()?);
		return Ok(ExitCode::SUCCESS);
	}

	env_logger::builder()
		.filter_level(CONFIG.server.log_level)
		.parse_default_env()
		.init();

	Ok(match run() {
		Ok(()) => ExitCode::SUCCESS,
		Err(err) => {
			error!("exiting: {err:#}");
			ExitCode::FAILURE
		}
	})
}

#[doc(hidden)]
fn run() -> Result<()> {
	let mut builder: runtime::Builder = match CONFIG.server.runtime {
		RuntimeFlavor::SingleThread => runtime::Builder::new_current_thread(),
		RuntimeFlavor::MultiThread => runtime::Builder::new_multi_thread(),
		#[cfg(tokio_unstable)]
		RuntimeFlavor::MultiThreadAlt => runtime::Builder::new_multi_thread_alt(),

		// threadpercore has completely different runtime setup
		RuntimeFlavor::ThreadPerCore => return threadpercore_main(),
	};

	builder.enable_all();
	let rt = builder.build()?;

	let res = rt.block_on(async move { tokio::spawn(async_main()).await? });
	// a blocking task, such as a read of a file transport, may never finish
	rt.shutdown_background();
	res
}

#[doc(hidden)]
async fn async_init() -> Result<()> {
	#[cfg(feature = "tokio-console")]
	console_subscriber::init();

	info!(
		"starting epoxy-server {} ({VERSION_STRING})",
		env!("CARGO_PKG_VERSION")
	);

	validate_config_cache().await?;

	trace!("CLI: {:?}", *CLI);
	// serialized, which leaves the secrets out
	trace!("CONFIG: {:?}", CONFIG.ser());
	trace!("RESOLVER: {:?}", *RESOLVER);
	Ok(())
}

#[doc(hidden)]
fn threadpercore_main() -> Result<()> {
	let rt = runtime::Builder::new_current_thread()
		.enable_all()
		.build()?;

	rt.block_on(async_init())?;

	let cores = std::thread::available_parallelism()?.get();

	let mut threads = Vec::with_capacity(cores);

	for _ in 1..cores {
		threads.push(Box::pin(
			threadpercore_init_thread(listen_wisp())
				.map_err(|x| anyhow!(x))
				.map(|x| x?),
		) as Pin<Box<dyn Future<Output = Result<()>>>>);
	}

	let res = rt.block_on(async move {
		let push = spawn_aux()?;

		threads.push(Box::pin(
			tokio::spawn(listen_wisp())
				.map_err(|x| anyhow!(x))
				.map(|x| x?),
		));
		threads.push(Box::pin(shutdown(push).map(Ok)));

		select_all(threads).await.0
	});
	rt.shutdown_background();
	res
}

#[doc(hidden)]
fn threadpercore_init_thread<T: Send + 'static>(
	func: impl Future<Output = Result<T>> + Sync + Send + 'static,
) -> oneshot::Receiver<Result<T>> {
	let (tx, rx) = oneshot::channel();
	std::thread::spawn(move || {
		let ret = (|| {
			let rt = runtime::Builder::new_current_thread()
				.enable_all()
				.build()?;

			debug!("created threadpercore thread");

			rt.block_on(func)
		})();

		let _ = tx.send(ret.context("thread per core thread failed"));
	});
	rx
}

#[doc(hidden)]
async fn async_main() -> Result<()> {
	async_init().await?;
	let push = spawn_aux()?;
	select! {
		res = listen_wisp() => res,
		() = shutdown(push) => Ok(()),
	}
}

/// How the server was asked to shut down.
#[doc(hidden)]
enum Shutdown {
	/// SIGTERM or SIGINT: push the last usage, if it is pushed, and exit.
	Now,
	/// SIGUSR2: stop accepting, disconnect every client, then push the last usage and exit.
	Graceful,
}

/// Resolves on SIGUSR2, SIGTERM or SIGINT.
#[doc(hidden)]
async fn shutdown_signal() -> Shutdown {
	let mut usr2 = signal(SignalKind::user_defined2()).unwrap();
	let mut term = signal(SignalKind::terminate()).unwrap();
	let mut int = signal(SignalKind::interrupt()).unwrap();
	select! {
		_ = usr2.recv() => Shutdown::Graceful,
		_ = term.recv() => Shutdown::Now,
		_ = int.recv() => Shutdown::Now,
	}
}

/// Waits for a shutdown signal, then shuts down, short of exiting.
#[doc(hidden)]
async fn shutdown(push: Option<PushHandle>) {
	match shutdown_signal().await {
		Shutdown::Now => info!(
			"shutting down with {} clients connected",
			registry::connected()
		),
		Shutdown::Graceful => {
			STOP_ACCEPTING.cancel();
			let clients = registry::shut_down();
			info!("shutting down gracefully: stopped accepting, disconnecting {clients} clients");

			let limit = CONFIG.server.graceful_shutdown_timeout;
			if timeout(Duration::from_secs(limit), registry::emptied())
				.await
				.is_ok()
			{
				info!("all clients disconnected");
			} else {
				warn!(
					"{} clients were still connected after {limit}s; exiting anyway",
					registry::connected()
				);
			}
		}
	}

	if let Some(push) = push {
		info!("pushing the last usage");
		push.shutdown().await;
	}
}

/// Starts the stats signal handler, the periodic summary, and the separate stats listener, health
/// probe and usage pusher, if configured.
#[doc(hidden)]
fn spawn_aux() -> Result<Option<PushHandle>> {
	tokio::spawn(listen_stats_cli());
	summary::spawn();

	if let Some(probe) = &CONFIG.server.health_probe {
		probe::spawn(probe).context("failed to start the health probe")?;
	}

	if let Some(bind_addr) = CONFIG
		.server
		.stats_endpoint
		.as_ref()
		.and_then(StatsEndpoint::get_bindaddr)
	{
		tokio::spawn(async move {
			if let Err(err) = listen_stats(bind_addr).await {
				error!("stats server failed: {err:#}");
			}
		});
	}

	CONFIG
		.server
		.stats_push
		.as_ref()
		.map(push::spawn)
		.transpose()
		.context("failed to start pushing usage")
}

#[doc(hidden)]
async fn listen_stats_cli() {
	let mut sig = signal(SignalKind::user_defined1()).unwrap();
	while sig.recv().await.is_some() {
		match generate_stats(false) {
			Ok(stats) => info!("stats: {stats}"),
			Err(err) => error!("error while creating stats: {err:#}"),
		}
	}
}

#[doc(hidden)]
async fn listen_stats(bind_addr: BindAddr) -> Result<()> {
	let listener = ServerListener::new(&bind_addr)
		.await
		.with_context(|| format!("failed to bind to address {} for stats server", bind_addr.1))?;
	info!("stats server listening on {bind_addr:?}");

	accept_loop(listener, |stream, _| route_stats(stream)).await
}

/// Accepts clients until SIGUSR2, then closes the listener. Only returns if it fails: the
/// clients it accepted are served on its runtime, which in thread-per-core mode is its own and
/// has to keep running until the process exits.
#[doc(hidden)]
async fn listen_wisp() -> Result<()> {
	// logged once, not for every thread in thread-per-core mode
	static LISTENING: Once = Once::new();

	let listener = ServerListener::new(&CONFIG.server.bind)
		.await
		.with_context(|| format!("failed to bind to address {}", CONFIG.server.bind.1))?;

	LISTENING.call_once(|| {
		info!(
			"listening on {:?} with runtime flavor {:?} and socket transport {:?}",
			CONFIG.server.bind, CONFIG.server.runtime, CONFIG.server.transport
		);
	});

	select! {
		res = accept_loop(listener, serve_client) => return res,
		() = STOP_ACCEPTING.cancelled() => {},
	}
	pending().await
}

/// Whether accepting failed because of the client, and not the listener.
#[doc(hidden)]
fn is_client_gone(err: &anyhow::Error) -> bool {
	err.downcast_ref::<io::Error>().is_some_and(|x| {
		matches!(
			x.kind(),
			ErrorKind::ConnectionAborted
				| ErrorKind::ConnectionReset
				| ErrorKind::ConnectionRefused
		)
	})
}

/// Accepts forever, running `handler` (after any TLS handshake) in its own task per connection.
#[doc(hidden)]
async fn accept_loop<F, Fut>(mut listener: ServerListener, handler: F) -> Result<()>
where
	F: Fn(ServerStream, PeerAddr) -> Fut + Clone + Send + 'static,
	Fut: Future<Output = Result<()>> + Send + 'static,
{
	static LIMIT: RateLimit = RateLimit::new(Duration::from_secs(10));

	loop {
		let incoming = match listener.accept().await {
			Ok(incoming) => incoming,
			Err(err) if is_client_gone(&err) => {
				debug!("client disconnected before it was accepted: {err:#}");
				continue;
			}
			Err(err) => {
				if let Some(held) = LIMIT.pass() {
					error!("error while accepting clients: {err:#}{held}");
				}
				sleep(ACCEPT_BACKOFF).await;
				continue;
			}
		};

		let handler = handler.clone();
		tokio::spawn(async move {
			let peer = incoming.peer().clone();
			let res = async move {
				let (stream, peer) = incoming.into_stream().await?;
				handler(stream, peer).await
			};
			if let Err(err) = res.await {
				// anything that finds the port gets here: scanners, health checks, plain
				// HTTP to a TLS port
				debug!("error while serving connection from {peer}: {err:#}");
			}
		});
	}
}

#[doc(hidden)]
async fn serve_client(stream: ServerStream, peer: PeerAddr) -> Result<()> {
	let Some(RouteResult { routed, real_ip }) = Box::pin(route::route(stream)).await? else {
		return Ok(());
	};

	let guard = registry::register_client(routed.client_kind(), peer, real_ip);
	let client = guard.entry().clone();
	trace!(
		"routed client {} from {} ({:?}): {}",
		client.id,
		client.peer,
		client.ip,
		client.kind
	);

	let res = match routed {
		Routed::Wisp { transport, v2 } => {
			Box::pin(handle_wisp(transport, v2, client.clone())).await
		}
		Routed::Wispnet { transport } => Box::pin(handle_wispnet(transport, client.clone())).await,
		Routed::WsProxy { ws, path, udp } => {
			Box::pin(handle_wsproxy(ws, client.clone(), path, udp)).await
		}
	};
	if let Err(err) = res {
		logging::handshake_failed(&client, &err);
	}
	Ok(())
}

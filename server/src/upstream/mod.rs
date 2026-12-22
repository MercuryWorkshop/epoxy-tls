//! Turning a connect request into a connected upstream.

pub mod policy;

use std::{
	fmt,
	net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
	str::FromStr,
	sync::Arc,
	time::Duration,
};

use anyhow::Context;
use base64::{prelude::BASE64_STANDARD, Engine};
use fast_socks5::{
	client::{Socks5Datagram, Socks5Stream},
	util::target_addr::TargetAddr,
	Socks5Command,
};
use log::{trace, warn};
use tokio::net::{TcpStream, UdpSocket};
use wisp_mux::{
	packet::{ConnectPacket, StreamType},
	stream::MuxStream,
};

use crate::{handle::wisp::wispnet, logging::RateLimit, registry::ClientEntry, CONFIG, RESOLVER};

/// Why a connect request could not be served.
#[derive(Debug)]
pub enum ConnectError {
	/// Policy forbids this destination.
	Blocked,
	/// The request is malformed or for an unsupported stream type.
	Invalid,
	/// The host did not resolve to any usable address.
	Unreachable,
	/// Resolving or connecting failed.
	Failed(anyhow::Error),
}

impl fmt::Display for ConnectError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Blocked => write!(f, "destination is blocked"),
			Self::Invalid => write!(f, "invalid destination"),
			Self::Unreachable => write!(f, "destination did not resolve to any addresses"),
			Self::Failed(err) => write!(f, "failed to connect: {err:#}"),
		}
	}
}

impl From<anyhow::Error> for ConnectError {
	fn from(err: anyhow::Error) -> Self {
		Self::Failed(err)
	}
}

/// A connected destination.
pub struct Upstream {
	/// What was actually connected to (the resolved address for TCP/UDP).
	pub resolved: ConnectPacket,
	pub kind: UpstreamKind,
}

pub enum UpstreamKind {
	Tcp(TcpStream),
	Udp(UdpUpstream),
	#[cfg(feature = "twisp")]
	Pty(tokio::process::Child, pty_process::Pty),
	/// A stream on another client's wispnet server.
	Wispnet {
		stream: MuxStream,
		server: Arc<ClientEntry>,
	},
}

pub enum UdpUpstream {
	Direct(UdpSocket),
	Socks5(Socks5Datagram<TcpStream>, TargetAddr),
}

// fast-socks5's datagram futures hold a 64k buffer. Boxing them would allocate that per datagram,
// so they stay inline in the (already boxed) task instead.
#[allow(clippy::large_futures)]
impl UdpUpstream {
	pub async fn send(&self, buf: &[u8]) -> anyhow::Result<()> {
		match self {
			Self::Direct(socket) => {
				socket.send(buf).await?;
			}
			Self::Socks5(socket, target) => {
				socket.send_to(buf, target.clone()).await?;
			}
		}
		Ok(())
	}

	pub async fn recv(&self, buf: &mut [u8]) -> anyhow::Result<usize> {
		match self {
			Self::Direct(socket) => Ok(socket.recv(buf).await?),
			Self::Socks5(socket, target) => {
				let (size, from) = socket.recv_from(buf).await?;
				if from != *target {
					anyhow::bail!("target changed while forwarding udp to {target} over socks5");
				}
				Ok(size)
			}
		}
	}
}

/// The wispnet server id from a `<base64 id>.wisp` host, if wispnet is enabled.
fn wispnet_server(packet: &ConnectPacket) -> Result<Option<u32>, ConnectError> {
	if !CONFIG.wisp.has_wispnet() || !packet.host.ends_with(".wisp") {
		return Ok(None);
	}
	let Some(encoded) = packet.host.split(".wisp").next() else {
		return Ok(None);
	};
	let decoded = BASE64_STANDARD
		.decode(encoded)
		.map_err(|_| ConnectError::Invalid)?;
	let id = std::str::from_utf8(&decoded)
		.ok()
		.and_then(|x| u32::from_str(x).ok())
		.ok_or(ConnectError::Invalid)?;
	Ok(Some(id))
}

/// Applies policy, resolves, and connects.
pub async fn connect(packet: ConnectPacket) -> Result<Upstream, ConnectError> {
	if let Some(server) = wispnet_server(&packet)? {
		trace!("routing {packet:?} through wispnet");
		return wispnet::route_wispnet(server, packet).await;
	}

	policy::packet_allowed(&packet)?;

	if let StreamType::Other(_) = packet.stream_type {
		// policy only lets twisp through
		return connect_other(packet);
	}

	let addr = if let Ok(addr) = IpAddr::from_str(&packet.host) {
		policy::pick_addr([addr], &CONFIG.stream, CONFIG.server.resolve_ipv6)?
	} else {
		let addrs = RESOLVER
			.resolve(packet.host.clone())
			.await
			.context("failed to resolve hostname")?;
		policy::pick_addr(addrs, &CONFIG.stream, CONFIG.server.resolve_ipv6)?
	};

	let target = SocketAddr::new(addr, packet.port);
	let kind = match packet.stream_type {
		StreamType::Tcp => UpstreamKind::Tcp(connect_tcp(target).await?),
		StreamType::Udp => UpstreamKind::Udp(connect_udp(target).await?),
		StreamType::Other(_) => return Err(ConnectError::Invalid),
	};

	Ok(Upstream {
		resolved: ConnectPacket {
			stream_type: packet.stream_type,
			host: addr.to_string(),
			port: packet.port,
		},
		kind,
	})
}

/// A step of connecting to a TCP upstream, for telling where it failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpStep {
	/// Connecting to the destination directly.
	Connect,
	/// Connecting to the SOCKS5 proxy.
	Socks5Connect,
	/// Agreeing on (no) authentication with the proxy.
	Socks5Handshake,
	/// Having the proxy connect to the destination.
	Socks5Request,
}

/// Warns that the SOCKS5 proxy itself is failing, and so every stream, not just one destination.
fn warn_socks5(err: &anyhow::Error) {
	static LIMIT: RateLimit = RateLimit::new(Duration::from_secs(60));
	if let Some(held) = LIMIT.pass() {
		warn!("the socks5 proxy is failing: {err:#}{held}");
	}
}

async fn connect_tcp(target: SocketAddr) -> anyhow::Result<TcpStream> {
	let mut last = TcpStep::Connect;
	let res = connect_tcp_via(target, CONFIG.stream.socks5_server(), |step| last = step).await;
	if let (Err(err), TcpStep::Socks5Connect | TcpStep::Socks5Handshake) = (&res, last) {
		warn_socks5(err);
	}
	res
}

/// Connects to `target`, through the SOCKS5 proxy `socks5` if there is one, calling `step` as each
/// step starts. An error belongs to the last step started.
pub async fn connect_tcp_via(
	target: SocketAddr,
	socks5: Option<SocketAddr>,
	mut step: impl FnMut(TcpStep),
) -> anyhow::Result<TcpStream> {
	let stream = if let Some(socks5) = socks5 {
		step(TcpStep::Socks5Connect);
		let stream = TcpStream::connect(socks5)
			.await
			.with_context(|| format!("failed to connect to socks5 {socks5}"))?;

		step(TcpStep::Socks5Handshake);
		let mut stream =
			Socks5Stream::use_stream(stream, None, fast_socks5::client::Config::default())
				.await
				.with_context(|| format!("failed to handshake with socks5 {socks5}"))?;

		step(TcpStep::Socks5Request);
		stream
			.request(Socks5Command::TCPConnect, TargetAddr::Ip(target))
			.await
			.with_context(|| format!("failed to connect to {target} over socks5 {socks5}"))?;
		stream.get_socket()
	} else {
		step(TcpStep::Connect);
		TcpStream::connect(target)
			.await
			.with_context(|| format!("failed to connect to {target}"))?
	};

	if CONFIG.stream.tcp_nodelay {
		stream
			.set_nodelay(true)
			.context("failed to set tcp nodelay")?;
	}

	Ok(stream)
}

fn unspecified(v4: bool) -> SocketAddr {
	if v4 {
		SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)
	} else {
		SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0)
	}
}

async fn connect_udp(target: SocketAddr) -> anyhow::Result<UdpUpstream> {
	if let Some(socks5) = CONFIG.stream.socks5_server() {
		let backing = TcpStream::connect(socks5)
			.await
			.with_context(|| format!("failed to connect to socks5 {socks5}"))
			.inspect_err(warn_socks5)?;
		let socket = Socks5Datagram::bind(backing, unspecified(socks5.is_ipv4()))
			.await
			.with_context(|| format!("failed to set up udp over socks5 {socks5}"))
			// no target is involved yet, so this is the proxy failing as well
			.inspect_err(warn_socks5)?;
		Ok(UdpUpstream::Socks5(socket, TargetAddr::Ip(target)))
	} else {
		let socket = UdpSocket::bind(unspecified(target.is_ipv4())).await?;
		socket
			.connect(target)
			.await
			.with_context(|| format!("failed to connect to {target}"))?;
		Ok(UdpUpstream::Direct(socket))
	}
}

#[cfg(feature = "twisp")]
fn connect_other(packet: ConnectPacket) -> Result<Upstream, ConnectError> {
	let cmdline = shell_words::split(&packet.host).map_err(|_| ConnectError::Invalid)?;
	let (program, args) = cmdline.split_first().ok_or(ConnectError::Invalid)?;

	let spawn = || -> std::io::Result<_> {
		let pty = pty_process::Pty::new().map_err(std::io::Error::other)?;
		let pts = pty.pts().map_err(std::io::Error::other)?;
		let child = pty_process::Command::new(program)
			.args(args)
			.spawn(&pts)
			.map_err(std::io::Error::other)?;
		Ok((child, pty))
	};
	let (child, pty) = spawn().context("failed to spawn twisp process")?;

	Ok(Upstream {
		resolved: packet,
		kind: UpstreamKind::Pty(child, pty),
	})
}

#[cfg(not(feature = "twisp"))]
fn connect_other(_: ConnectPacket) -> Result<Upstream, ConnectError> {
	Err(ConnectError::Invalid)
}

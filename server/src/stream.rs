use std::{
	net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
	str::FromStr,
};

use anyhow::Context;
use base64::{prelude::BASE64_STANDARD, Engine};
use bytes::BytesMut;
use fast_socks5::{
	client::{Socks5Datagram, Socks5Stream},
	util::target_addr::TargetAddr,
};
use futures_util::{SinkExt, StreamExt};
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use log::debug;
use tokio::net::{TcpStream, UdpSocket};
use tokio_websockets::{CloseCode, Message, Payload, WebSocketStream};
use wisp_mux::{
	packet::{ConnectPacket, StreamType},
	stream::MuxStream,
};

use crate::{
	upstream::{policy, ConnectError},
	CONFIG, RESOLVER,
};

pub enum ClientStream {
	Tcp(TcpStream),
	Udp(UdpSocket),
	UdpSocks5(Socks5Datagram<TcpStream>, TargetAddr),
	#[cfg(feature = "twisp")]
	Pty(tokio::process::Child, pty_process::Pty),
	Wispnet(MuxStream, String),

	NoResolvedAddrs,
	Blocked,
	Invalid,
}

pub enum ResolvedPacket {
	Valid(ConnectPacket),
	ValidWispnet(u32, ConnectPacket),
	NoResolvedAddrs,
	Blocked,
	Invalid,
}

impl From<ConnectError> for ResolvedPacket {
	fn from(err: ConnectError) -> Self {
		match err {
			ConnectError::Blocked => Self::Blocked,
			ConnectError::Invalid => Self::Invalid,
			ConnectError::Unreachable | ConnectError::Failed(_) => Self::NoResolvedAddrs,
		}
	}
}

impl ClientStream {
	pub async fn resolve(packet: ConnectPacket) -> anyhow::Result<ResolvedPacket> {
		if CONFIG.wisp.has_wispnet() && packet.host.ends_with(".wisp") {
			if let Some(wispnet_server) = packet.host.split(".wisp").next() {
				debug!("routing {:?} through wispnet", packet);
				let decoded = BASE64_STANDARD
					.decode(wispnet_server)
					.context("failed to decode wispnet server")?;
				let server_id = u32::from_str(
					&String::from_utf8(decoded).context("wispnet server was not a string")?,
				)
				.context("failed to parse wispnet server from string")?;
				return Ok(ResolvedPacket::ValidWispnet(server_id, packet));
			}
		}

		if let Err(err) = policy::packet_allowed(&packet) {
			return Ok(err.into());
		}

		// twisp: the "host" is a command line, nothing to resolve
		if matches!(packet.stream_type, StreamType::Other(_)) {
			return Ok(ResolvedPacket::Valid(packet));
		}

		let picked = if let Ok(addr) = IpAddr::from_str(&packet.host) {
			policy::pick_addr([addr], &CONFIG.stream, CONFIG.server.resolve_ipv6)
		} else {
			let addrs = RESOLVER
				.resolve(packet.host)
				.await
				.context("failed to resolve hostname")?;
			policy::pick_addr(addrs, &CONFIG.stream, CONFIG.server.resolve_ipv6)
		};

		Ok(match picked {
			Ok(addr) => ResolvedPacket::Valid(ConnectPacket {
				stream_type: packet.stream_type,
				host: addr.to_string(),
				port: packet.port,
			}),
			Err(err) => err.into(),
		})
	}

	pub async fn connect(packet: ConnectPacket) -> anyhow::Result<Self> {
		match packet.stream_type {
			StreamType::Tcp => {
				let ipaddr =
					IpAddr::from_str(&packet.host).context("failed to parse hostname as ipaddr")?;

				let stream = if let Some(socks5_server) = CONFIG.stream.socks5_server() {
					Socks5Stream::connect(
						socks5_server,
						ipaddr.to_string(),
						packet.port,
						Default::default(),
					)
					.await
					.with_context(|| {
						format!(
							"failed to connect to host {} over socks5 {}",
							packet.host, socks5_server
						)
					})?
					.get_socket()
				} else {
					TcpStream::connect(SocketAddr::new(ipaddr, packet.port))
						.await
						.with_context(|| format!("failed to connect to host {}", packet.host))?
				};

				if CONFIG.stream.tcp_nodelay {
					stream
						.set_nodelay(true)
						.context("failed to set tcp nodelay")?;
				}

				Ok(ClientStream::Tcp(stream))
			}
			StreamType::Udp => {
				if !CONFIG.stream.allow_udp {
					return Ok(ClientStream::Blocked);
				}

				let ipaddr =
					IpAddr::from_str(&packet.host).context("failed to parse hostname as ipaddr")?;

				if let Some(socks5_server) = CONFIG.stream.socks5_server() {
					let bind_addr = if socks5_server.is_ipv4() {
						SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)
					} else {
						SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0)
					};
					let backing = TcpStream::connect(socks5_server).await.with_context(|| {
						format!("failed to connect to socks5 {}", socks5_server)
					})?;
					let dgram = Socks5Datagram::bind(backing, bind_addr)
						.await
						.with_context(|| {
							format!(
								"failed to connect to host {} over socks5 {}",
								packet.host, socks5_server
							)
						})?;

					Ok(ClientStream::UdpSocks5(
						dgram,
						TargetAddr::Ip(SocketAddr::new(ipaddr, packet.port)),
					))
				} else {
					let bind_addr = if ipaddr.is_ipv4() {
						SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)
					} else {
						SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0)
					};

					let stream = UdpSocket::bind(bind_addr).await?;

					stream
						.connect(SocketAddr::new(ipaddr, packet.port))
						.await
						.with_context(|| format!("failed to connect to host {}", packet.host))?;

					Ok(ClientStream::Udp(stream))
				}
			}
			#[cfg(feature = "twisp")]
			StreamType::Other(crate::handle::wisp::twisp::STREAM_TYPE) => {
				if !CONFIG.stream.allow_twisp {
					return Ok(ClientStream::Blocked);
				}

				let cmdline: Vec<std::ffi::OsString> = shell_words::split(&packet.host)?
					.into_iter()
					.map(Into::into)
					.collect();
				let pty = pty_process::Pty::new()?;

				let cmd = pty_process::Command::new(&cmdline[0])
					.args(&cmdline[1..])
					.spawn(&pty.pts()?)?;

				Ok(ClientStream::Pty(cmd, pty))
			}
			StreamType::Other(_) => Ok(ClientStream::Invalid),
		}
	}
}

pub enum WebSocketFrame {
	Data(BytesMut),
	Close,
	Ignore,
}

pub struct WebSocketStreamWrapper(pub WebSocketStream<TokioIo<Upgraded>>);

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

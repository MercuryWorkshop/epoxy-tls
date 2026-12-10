use std::{
	fmt,
	io::{self, BufReader, Cursor},
	net::{IpAddr, SocketAddr},
	os::fd::AsFd,
	path::PathBuf,
	pin::Pin,
	str::FromStr,
	sync::Arc,
	task::{Context, Poll},
};

use anyhow::Context as _;
use rustls_pemfile::{certs, private_key};
use tokio::{
	fs::{remove_file, try_exists, File},
	io::{AsyncRead, AsyncWrite, Join, ReadBuf},
	net::{TcpListener, TcpSocket, TcpStream, UnixListener, UnixStream},
};
use tokio_rustls::{rustls, server::TlsStream, TlsAcceptor};
use tokio_util::either::Either;

use crate::{
	config::{BindAddr, SocketType},
	CONFIG,
};

/// An accepted connection before TLS.
pub enum RawStream {
	Tcp(TcpStream),
	Unix(UnixStream),
	/// A file "connection": reads from and writes to the same path.
	File(Join<File, File>),
}

/// An accepted connection, after TLS if the listener uses it.
pub type ServerStream = Either<RawStream, TlsStream<RawStream>>;

macro_rules! each {
	($self:expr, $x:ident => $body:expr) => {
		match $self {
			RawStream::Tcp($x) => $body,
			RawStream::Unix($x) => $body,
			RawStream::File($x) => $body,
		}
	};
}

impl AsyncRead for RawStream {
	fn poll_read(
		self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		buf: &mut ReadBuf<'_>,
	) -> Poll<io::Result<()>> {
		each!(self.get_mut(), x => Pin::new(x).poll_read(cx, buf))
	}
}

impl AsyncWrite for RawStream {
	fn poll_write(
		self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		buf: &[u8],
	) -> Poll<io::Result<usize>> {
		each!(self.get_mut(), x => Pin::new(x).poll_write(cx, buf))
	}

	fn poll_write_vectored(
		self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		bufs: &[io::IoSlice<'_>],
	) -> Poll<io::Result<usize>> {
		each!(self.get_mut(), x => Pin::new(x).poll_write_vectored(cx, bufs))
	}

	fn is_write_vectored(&self) -> bool {
		each!(self, x => x.is_write_vectored())
	}

	fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		each!(self.get_mut(), x => Pin::new(x).poll_flush(cx))
	}

	fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		each!(self.get_mut(), x => Pin::new(x).poll_shutdown(cx))
	}
}

/// Where a connection came from.
#[derive(Debug, Clone)]
pub enum PeerAddr {
	Tcp(SocketAddr),
	Unix(Option<PathBuf>),
	File(PathBuf),
}

impl PeerAddr {
	pub fn ip(&self) -> Option<IpAddr> {
		match self {
			Self::Tcp(addr) => Some(addr.ip()),
			Self::Unix(_) | Self::File(_) => None,
		}
	}
}

impl fmt::Display for PeerAddr {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Tcp(addr) => write!(f, "{addr}"),
			Self::Unix(Some(path)) => write!(f, "unix:{}", path.display()),
			Self::Unix(None) => write!(f, "unix:(unnamed)"),
			Self::File(path) => write!(f, "file:{}", path.display()),
		}
	}
}

/// A connection that has been accepted but whose TLS handshake (if any) has not run yet, so the
/// accept loop never waits on a client.
pub struct Incoming {
	raw: RawStream,
	tls: Option<TlsAcceptor>,
	peer: PeerAddr,
}

impl Incoming {
	pub fn peer(&self) -> &PeerAddr {
		&self.peer
	}

	pub async fn into_stream(self) -> anyhow::Result<(ServerStream, PeerAddr)> {
		let stream = match self.tls {
			Some(tls) => Either::Right(tls.accept(self.raw).await.context("tls handshake failed")?),
			None => Either::Left(self.raw),
		};
		Ok((stream, self.peer))
	}
}

enum RawListener {
	Tcp(TcpListener),
	Unix(UnixListener),
	File(Option<PathBuf>),
}

pub struct ServerListener {
	raw: RawListener,
	tls: Option<TlsAcceptor>,
}

fn set_raw_mode(file: &File) -> anyhow::Result<()> {
	use nix::sys::termios::{cfmakeraw, tcgetattr, tcsetattr, SetArg};

	let mut termios = tcgetattr(file.as_fd()).context("failed to get termios")?;
	cfmakeraw(&mut termios);
	tcsetattr(file.as_fd(), SetArg::TCSANOW, &termios).context("failed to set raw mode")?;
	Ok(())
}

impl ServerListener {
	async fn bind_tcp(bind: &BindAddr) -> anyhow::Result<TcpListener> {
		if CONFIG.server.runtime.is_thread_per_core() {
			let listener = TcpSocket::new_v4()?;
			listener
				.set_reuseaddr(true)
				.context("failed to set SO_REUSEADDR")?;
			listener
				.set_reuseport(true)
				.context("failed to set SO_REUSEPORT")?;
			listener
				.bind(SocketAddr::from_str(&bind.1)?)
				.with_context(|| format!("failed to bind to tcp address `{}`", bind.1))?;
			Ok(listener.listen(64)?)
		} else {
			TcpListener::bind(&bind.1)
				.await
				.with_context(|| format!("failed to bind to tcp address `{}`", bind.1))
		}
	}

	async fn bind_unix(bind: &BindAddr) -> anyhow::Result<UnixListener> {
		if try_exists(&bind.1).await? {
			remove_file(&bind.1).await?;
		}
		UnixListener::bind(&bind.1)
			.with_context(|| format!("failed to bind to unix socket at `{}`", bind.1))
	}

	async fn create_tls() -> anyhow::Result<TlsAcceptor> {
		let tls_keypair = CONFIG
			.server
			.tls_keypair
			.as_ref()
			.context("no tls keypair provided")?;

		let mut public = BufReader::new(Cursor::new(
			tokio::fs::read(&tls_keypair[0])
				.await
				.context("failed to read public key")?,
		));
		let public = certs(&mut public)
			.collect::<Result<Vec<_>, _>>()
			.context("failed to parse public key")?;
		let mut private = BufReader::new(Cursor::new(
			tokio::fs::read(&tls_keypair[1])
				.await
				.context("failed to read private key")?,
		));
		let private = private_key(&mut private)
			.context("failed to parse private key")?
			.context("no private key found")?;

		let cfg = Arc::new(
			rustls::ServerConfig::builder()
				.with_no_client_auth()
				.with_single_cert(public, private)
				.context("failed to create server config")?,
		);

		Ok(TlsAcceptor::from(cfg))
	}

	pub async fn new(bind: &BindAddr) -> anyhow::Result<Self> {
		let raw = match bind.0 {
			SocketType::Tcp | SocketType::TlsTcp => RawListener::Tcp(Self::bind_tcp(bind).await?),
			SocketType::Unix | SocketType::TlsUnix => {
				RawListener::Unix(Self::bind_unix(bind).await?)
			}
			SocketType::File => RawListener::File(Some(bind.1.clone().into())),
		};
		let tls = if matches!(bind.0, SocketType::TlsTcp | SocketType::TlsUnix) {
			Some(Self::create_tls().await?)
		} else {
			None
		};
		Ok(Self { raw, tls })
	}

	async fn open_file(path: PathBuf) -> anyhow::Result<(RawStream, PeerAddr)> {
		let rx = File::options()
			.read(true)
			.write(false)
			.open(&path)
			.await
			.context("failed to open read file")?;
		let tx = File::options()
			.read(false)
			.write(true)
			.open(&path)
			.await
			.context("failed to open write file")?;

		if CONFIG.server.file_raw_mode {
			set_raw_mode(&rx).context("read file")?;
			set_raw_mode(&tx).context("write file")?;
		}

		Ok((
			RawStream::File(tokio::io::join(rx, tx)),
			PeerAddr::File(path),
		))
	}

	pub async fn accept(&mut self) -> anyhow::Result<Incoming> {
		let (raw, peer) = match &mut self.raw {
			RawListener::Tcp(listener) => {
				let (stream, addr) = listener
					.accept()
					.await
					.context("failed to accept tcp connection")?;
				if CONFIG.server.tcp_nodelay {
					stream
						.set_nodelay(true)
						.context("failed to set tcp nodelay")?;
				}
				(RawStream::Tcp(stream), PeerAddr::Tcp(addr))
			}
			RawListener::Unix(listener) => {
				let (stream, addr) = listener
					.accept()
					.await
					.context("failed to accept unix socket connection")?;
				let path = addr.as_pathname().map(ToOwned::to_owned);
				(RawStream::Unix(stream), PeerAddr::Unix(path))
			}
			// a file is a single connection, "accepted" once
			RawListener::File(path) => match path.take() {
				Some(path) => Self::open_file(path).await?,
				None => std::future::pending().await,
			},
		};

		Ok(Incoming {
			raw,
			tls: self.tls.clone(),
			peer,
		})
	}
}

//! Fetching a URL through the forwarding path every so often, so the stats can show whether
//! streams can get out: the resolver, the SOCKS5 proxy if there is one, and the network beyond.

use std::{
	fmt,
	net::{IpAddr, SocketAddr},
	pin::pin,
	sync::{Arc, Mutex, MutexGuard},
	time::{Duration, Instant},
};

use anyhow::{bail, Context};
use bytes::Bytes;
use futures_util::future::{select, Either};
use http_body_util::Empty;
use hyper::{
	header::{CONNECTION, HOST, USER_AGENT},
	http::uri::PathAndQuery,
	Request, StatusCode, Uri,
};
use hyper_rustls::ConfigBuilderExt;
use hyper_util::rt::TokioIo;
use log::{debug, info, warn};
use serde::{Serialize, Serializer};
use tokio::{
	io::{AsyncRead, AsyncWrite},
	time::{interval, timeout, MissedTickBehavior},
};
use tokio_rustls::{
	rustls::{self, pki_types::ServerName},
	TlsConnector,
};

use crate::{
	config::HealthProbeConfig,
	push::{is_https, parse_url},
	upstream::{connect_tcp_via, TcpStep},
	CONFIG, RESOLVER,
};

/// A step of a probe, in the order they happen. Only one of `Connect` and the `Socks5*` steps
/// happen, and `Dns` and `Tls` are skipped for an IP address and plain http.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
	Dns,
	Connect,
	Socks5Connect,
	Socks5Handshake,
	Socks5Request,
	Tls,
	Http,
}

impl Stage {
	fn name(self) -> &'static str {
		match self {
			Self::Dns => "dns",
			Self::Connect => "connect",
			Self::Socks5Connect => "socks5_connect",
			Self::Socks5Handshake => "socks5_handshake",
			Self::Socks5Request => "socks5_request",
			Self::Tls => "tls",
			Self::Http => "http",
		}
	}
}

impl From<TcpStep> for Stage {
	fn from(step: TcpStep) -> Self {
		match step {
			TcpStep::Connect => Self::Connect,
			TcpStep::Socks5Connect => Self::Socks5Connect,
			TcpStep::Socks5Handshake => Self::Socks5Handshake,
			TcpStep::Socks5Request => Self::Socks5Request,
		}
	}
}

impl fmt::Display for Stage {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str(self.name())
	}
}

impl Serialize for Stage {
	fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
		serializer.serialize_str(self.name())
	}
}

fn millis(duration: Duration) -> u64 {
	u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[derive(Debug, Clone, Serialize)]
struct StageReport {
	stage: Stage,
	ms: u64,
	#[serde(skip_serializing_if = "Option::is_none")]
	error: Option<String>,
}

/// Times the stages of one probe.
#[derive(Default)]
struct Recorder {
	stages: Vec<StageReport>,
	current: Option<(Stage, Instant)>,
	addr: Option<SocketAddr>,
	http_status: Option<u16>,
}

impl Recorder {
	/// Ends the current stage, which succeeded, and starts `stage`.
	fn begin(&mut self, stage: Stage) {
		self.end(None);
		self.current = Some((stage, Instant::now()));
	}

	/// Ends the current stage, failed with `error` if there is one.
	fn end(&mut self, error: Option<String>) {
		if let Some((stage, start)) = self.current.take() {
			self.stages.push(StageReport {
				stage,
				ms: millis(start.elapsed()),
				error,
			});
		}
	}
}

/// The outcome of one probe.
#[derive(Debug, Clone)]
struct Report {
	at: Instant,
	ok: bool,
	ms: u64,
	addr: Option<SocketAddr>,
	http_status: Option<u16>,
	/// The stages that started, the last of which failed unless `ok`.
	stages: Vec<StageReport>,
}

/// Where probes go, worked out from the URL once.
struct Target {
	/// What to resolve, unless the URL has an IP address.
	host: String,
	ip: Option<IpAddr>,
	port: u16,
	host_header: String,
	path: String,
	/// For https.
	tls: Option<(TlsConnector, ServerName<'static>)>,
}

impl Target {
	/// `tls` is used for https URLs, which need it.
	fn new(uri: &Uri, tls: Option<Arc<rustls::ClientConfig>>) -> anyhow::Result<Self> {
		// bracketed if IPv6
		let authority_host = uri.host().context("the URL has no host")?;
		let host = authority_host
			.strip_prefix('[')
			.and_then(|x| x.strip_suffix(']'))
			.unwrap_or(authority_host);

		let tls = if is_https(uri) {
			let config = tls.context("https needs a TLS config")?;
			let name = ServerName::try_from(host.to_string())
				.context("the URL's host is not a valid TLS server name")?;
			Some((TlsConnector::from(config), name))
		} else {
			None
		};

		Ok(Self {
			host: host.to_string(),
			ip: host.parse().ok(),
			port: uri
				.port_u16()
				.unwrap_or(if tls.is_some() { 443 } else { 80 }),
			host_header: match uri.port() {
				Some(port) => format!("{authority_host}:{port}"),
				None => authority_host.to_string(),
			},
			path: uri
				.path_and_query()
				.map_or("/", PathAndQuery::as_str)
				.to_string(),
			tls,
		})
	}
}

fn tls_config() -> anyhow::Result<Arc<rustls::ClientConfig>> {
	let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
		rustls::crypto::ring::default_provider(),
	))
	.with_safe_default_protocol_versions()?
	.with_native_roots()
	.context("failed to load the system's root certificates")?
	.with_no_client_auth();
	config.alpn_protocols = vec![b"http/1.1".to_vec()];
	Ok(Arc::new(config))
}

/// Probes `target`, through the SOCKS5 proxy `socks5` if there is one, giving up after `limit`.
async fn probe(target: &Target, socks5: Option<SocketAddr>, limit: Duration) -> Report {
	let at = Instant::now();
	let mut rec = Recorder::default();
	let error = match timeout(limit, steps(target, socks5, &mut rec)).await {
		Ok(Ok(())) => None,
		Ok(Err(err)) => Some(format!("{err:#}")),
		Err(_) => Some(format!("timed out after {limit:?}")),
	};
	let ok = error.is_none();
	rec.end(error);
	Report {
		at,
		ok,
		ms: millis(at.elapsed()),
		addr: rec.addr,
		http_status: rec.http_status,
		stages: rec.stages,
	}
}

/// Every stage is begun before anything in it can fail, so an error belongs to the last one.
async fn steps(
	target: &Target,
	socks5: Option<SocketAddr>,
	rec: &mut Recorder,
) -> anyhow::Result<()> {
	let ip = if let Some(ip) = target.ip {
		ip
	} else {
		rec.begin(Stage::Dns);
		let resolve_ipv6 = CONFIG.server.resolve_ipv6;
		RESOLVER
			.resolve(target.host.clone())
			.await
			.with_context(|| format!("failed to resolve {}", target.host))?
			.map(|x| x.to_canonical())
			.find(|x| resolve_ipv6 || x.is_ipv4())
			.with_context(|| format!("{} did not resolve to any usable addresses", target.host))?
	};
	let addr = SocketAddr::new(ip, target.port);
	rec.addr = Some(addr);

	let tcp = connect_tcp_via(addr, socks5, |step| rec.begin(step.into())).await?;

	let status = if let Some((connector, name)) = &target.tls {
		rec.begin(Stage::Tls);
		let tls = connector
			.connect(name.clone(), tcp)
			.await
			.context("TLS handshake failed")?;
		rec.begin(Stage::Http);
		// rustls's and hyper's state together are large
		Box::pin(get(tls, target)).await?
	} else {
		rec.begin(Stage::Http);
		get(tcp, target).await?
	};

	rec.http_status = Some(status.as_u16());
	if !(status.is_success() || status.is_redirection()) {
		bail!("unexpected status {status}");
	}
	Ok(())
}

/// Sends a `GET` and returns the answer's status, without reading the body.
async fn get<S: AsyncRead + AsyncWrite + Unpin>(
	io: S,
	target: &Target,
) -> anyhow::Result<StatusCode> {
	let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
	let req = Request::get(target.path.as_str())
		.header(HOST, &target.host_header)
		.header(
			USER_AGENT,
			concat!("epoxy-server/", env!("CARGO_PKG_VERSION")),
		)
		.header(CONNECTION, "close")
		.body(Empty::<Bytes>::new())?;

	// The connection can end in the same poll that hands over the answer. Once it has ended and
	// been dropped, the answer is either there or replaced by an error.
	let res = match select(pin!(sender.send_request(req)), Box::pin(conn)).await {
		Either::Left((res, _)) => res,
		Either::Right((_, res)) => res.await,
	};
	Ok(res.context("request failed")?.status())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Health {
	/// No probe has finished yet.
	Pending,
	/// The last probe succeeded.
	Ok,
	/// The last probe failed.
	Failing,
}

#[derive(Debug, Serialize)]
struct LastProbe {
	secs_ago: u64,
	/// How long the whole probe took.
	ms: u64,
	/// The address connected to, once known.
	addr: Option<SocketAddr>,
	http_status: Option<u16>,
	stages: Vec<StageReport>,
}

/// The probe's part of the stats.
#[derive(Debug, Serialize)]
pub struct ProbeStats {
	status: Health,
	consecutive_failures: u64,
	last_success_secs_ago: Option<u64>,
	last: Option<LastProbe>,
}

#[derive(Default)]
struct State {
	last: Option<Report>,
	last_success: Option<Instant>,
	consecutive_failures: u64,
}

impl State {
	fn record(&mut self, report: Report) {
		if report.ok {
			if self.consecutive_failures > 0 {
				info!(
					"health probe succeeded after {} failed ones",
					self.consecutive_failures
				);
			} else {
				debug!("health probe succeeded in {}ms", report.ms);
			}
			self.consecutive_failures = 0;
			self.last_success = Some(report.at);
		} else {
			self.consecutive_failures += 1;
			if let Some(StageReport {
				stage,
				error: Some(error),
				..
			}) = report.stages.last()
			{
				warn!("health probe failed at {stage}: {error}");
			}
		}
		self.last = Some(report);
	}

	fn stats(&self, now: Instant) -> ProbeStats {
		let secs_ago = |at: Instant| now.saturating_duration_since(at).as_secs();
		ProbeStats {
			status: match &self.last {
				None => Health::Pending,
				Some(report) if report.ok => Health::Ok,
				Some(_) => Health::Failing,
			},
			consecutive_failures: self.consecutive_failures,
			last_success_secs_ago: self.last_success.map(secs_ago),
			last: self.last.as_ref().map(|report| LastProbe {
				secs_ago: secs_ago(report.at),
				ms: report.ms,
				addr: report.addr,
				http_status: report.http_status,
				stages: report.stages.clone(),
			}),
		}
	}
}

/// `None` unless the probe was started.
static STATE: Mutex<Option<State>> = Mutex::new(None);

fn state() -> MutexGuard<'static, Option<State>> {
	STATE.lock().expect("health probe state lock was poisoned")
}

/// The latest probe results, or `None` if the probe is not configured.
pub fn stats() -> Option<ProbeStats> {
	state().as_ref().map(|x| x.stats(Instant::now()))
}

/// Starts probing `cfg.url`, at once and then every `cfg.interval` seconds.
pub fn spawn(cfg: &'static HealthProbeConfig) -> anyhow::Result<()> {
	let uri = parse_url(&cfg.url)?;
	let tls = is_https(&uri).then(tls_config).transpose()?;
	let target = Target::new(&uri, tls)?;
	let period = Duration::from_secs(cfg.interval);
	let limit = Duration::from_secs(cfg.timeout);

	*state() = Some(State::default());
	tokio::spawn(async move {
		let mut tick = interval(period);
		tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
		loop {
			tick.tick().await;
			let report = probe(&target, CONFIG.stream.socks5_server(), limit).await;
			if let Some(state) = state().as_mut() {
				state.record(report);
			}
		}
	});
	Ok(())
}

#[cfg(test)]
mod tests {
	use std::future::Future;

	use tokio::{
		io::{AsyncReadExt, AsyncWriteExt},
		net::{TcpListener, TcpStream},
		sync::oneshot,
	};

	use super::*;

	const LIMIT: Duration = Duration::from_secs(5);

	/// Accepts one connection on a free port and hands it to `serve`.
	async fn serve_once<F, Fut>(serve: F) -> SocketAddr
	where
		F: FnOnce(TcpStream) -> Fut + Send + 'static,
		Fut: Future<Output = ()> + Send,
	{
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let addr = listener.local_addr().unwrap();
		tokio::spawn(async move {
			let (stream, _) = listener.accept().await.unwrap();
			serve(stream).await;
		});
		addr
	}

	async fn read_head(stream: &mut TcpStream) -> String {
		let mut head = Vec::new();
		let mut buf = [0; 1024];
		while !head.windows(4).any(|x| x == b"\r\n\r\n") {
			let n = stream.read(&mut buf).await.unwrap();
			assert_ne!(n, 0, "closed before the end of the request head");
			head.extend_from_slice(&buf[..n]);
		}
		String::from_utf8(head).unwrap()
	}

	/// Answers one request with `answer`, and sends on the request head.
	async fn http_server(answer: &'static str) -> (SocketAddr, oneshot::Receiver<String>) {
		let (tx, rx) = oneshot::channel();
		let addr = serve_once(move |mut stream| async move {
			let head = read_head(&mut stream).await;
			stream.write_all(answer.as_bytes()).await.unwrap();
			let _ = tx.send(head);
		})
		.await;
		(addr, rx)
	}

	/// A free port nothing listens on.
	async fn closed_port() -> SocketAddr {
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		listener.local_addr().unwrap()
	}

	/// A no-auth SOCKS5 proxy for one connection, which answers its connect request with
	/// `reply` and, if that is success, relays it.
	async fn socks5_proxy(reply: u8) -> SocketAddr {
		serve_once(move |mut client| async move {
			let mut greeting = [0; 2];
			client.read_exact(&mut greeting).await.unwrap();
			let mut methods = vec![0; greeting[1].into()];
			client.read_exact(&mut methods).await.unwrap();
			assert!(methods.contains(&0), "no-auth not offered: {methods:?}");
			client.write_all(&[5, 0]).await.unwrap();

			let mut head = [0; 4];
			client.read_exact(&mut head).await.unwrap();
			assert_eq!(head, [5, 1, 0, 1], "not an IPv4 connect request");
			let mut ip = [0; 4];
			client.read_exact(&mut ip).await.unwrap();
			let port = client.read_u16().await.unwrap();

			client
				.write_all(&[5, reply, 0, 1, 0, 0, 0, 0, 0, 0])
				.await
				.unwrap();
			if reply == 0 {
				let mut upstream = TcpStream::connect(SocketAddr::from((ip, port)))
					.await
					.unwrap();
				let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
			}
		})
		.await
	}

	fn target(url: &str) -> Target {
		Target::new(&parse_url(url).unwrap(), None).unwrap()
	}

	fn stages(report: &Report) -> Vec<Stage> {
		report.stages.iter().map(|x| x.stage).collect()
	}

	/// The failed stage and its error.
	fn failure(report: &Report) -> (Stage, &str) {
		assert!(!report.ok, "{report:?}");
		let last = report.stages.last().unwrap();
		(last.stage, last.error.as_deref().unwrap())
	}

	#[test]
	fn target_from_url() {
		let t = target("http://example.com/a?b=c");
		assert_eq!(
			(
				t.host.as_str(),
				t.ip,
				t.port,
				t.host_header.as_str(),
				t.path.as_str()
			),
			("example.com", None, 80, "example.com", "/a?b=c")
		);
		assert!(t.tls.is_none());

		let t = target("http://[::1]:8080");
		assert_eq!(t.ip, Some("::1".parse().unwrap()));
		assert_eq!(
			(t.port, t.host_header.as_str(), t.path.as_str()),
			(8080, "[::1]:8080", "/")
		);

		assert!(Target::new(&parse_url("https://example.com/").unwrap(), None).is_err());
	}

	#[tokio::test]
	async fn direct() {
		let (addr, head) = http_server("HTTP/1.1 204 No Content\r\n\r\n").await;
		let report = probe(
			&target(&format!("http://{addr}/generate_204?x=1")),
			None,
			LIMIT,
		)
		.await;

		assert!(report.ok, "{report:?}");
		assert_eq!(stages(&report), [Stage::Connect, Stage::Http]);
		assert_eq!((report.addr, report.http_status), (Some(addr), Some(204)));

		let head = head.await.unwrap().to_lowercase();
		assert!(
			head.starts_with("get /generate_204?x=1 http/1.1\r\n"),
			"{head}"
		);
		assert!(head.contains(&format!("host: {addr}\r\n")), "{head}");
	}

	#[tokio::test]
	async fn redirect_is_ok_but_server_error_is_not() {
		let (addr, _) =
			http_server("HTTP/1.1 302 Found\r\nlocation: /\r\ncontent-length: 0\r\n\r\n").await;
		assert!(
			probe(&target(&format!("http://{addr}/")), None, LIMIT)
				.await
				.ok
		);

		let (addr, _) =
			http_server("HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n").await;
		let report = probe(&target(&format!("http://{addr}/")), None, LIMIT).await;
		let (stage, error) = failure(&report);
		assert_eq!(stage, Stage::Http);
		assert!(error.contains("503"), "{error}");
		assert_eq!(report.http_status, Some(503));
	}

	#[tokio::test]
	async fn refused() {
		let addr = closed_port().await;
		let report = probe(&target(&format!("http://{addr}/")), None, LIMIT).await;
		assert_eq!(failure(&report).0, Stage::Connect);
		assert_eq!(report.http_status, None);
	}

	#[tokio::test]
	async fn timeout_belongs_to_the_stage_it_cut_short() {
		let addr = serve_once(|mut stream| async move {
			read_head(&mut stream).await;
			std::future::pending::<()>().await;
		})
		.await;
		let report = probe(
			&target(&format!("http://{addr}/")),
			None,
			Duration::from_millis(200),
		)
		.await;
		let (stage, error) = failure(&report);
		assert_eq!(stage, Stage::Http);
		assert!(error.contains("timed out"), "{error}");
	}

	#[tokio::test]
	async fn tls_failure() {
		let addr = serve_once(|mut stream| async move {
			let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
		})
		.await;
		let config = rustls::ClientConfig::builder_with_provider(Arc::new(
			rustls::crypto::ring::default_provider(),
		))
		.with_safe_default_protocol_versions()
		.unwrap()
		.with_root_certificates(rustls::RootCertStore::empty())
		.with_no_client_auth();
		let target = Target::new(
			&parse_url(&format!("https://{addr}/")).unwrap(),
			Some(Arc::new(config)),
		)
		.unwrap();

		let report = probe(&target, None, LIMIT).await;
		assert_eq!(stages(&report), [Stage::Connect, Stage::Tls]);
		assert_eq!(failure(&report).0, Stage::Tls);
	}

	#[tokio::test]
	async fn through_socks5() {
		let (addr, head) = http_server("HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").await;
		let proxy = socks5_proxy(0).await;
		let report = probe(&target(&format!("http://{addr}/")), Some(proxy), LIMIT).await;

		assert!(report.ok, "{report:?}");
		assert_eq!(
			stages(&report),
			[
				Stage::Socks5Connect,
				Stage::Socks5Handshake,
				Stage::Socks5Request,
				Stage::Http
			]
		);
		assert_eq!(report.addr, Some(addr));
		assert!(head.await.is_ok());
	}

	#[tokio::test]
	async fn socks5_down() {
		let proxy = closed_port().await;
		let report = probe(&target("http://127.0.0.1:1/"), Some(proxy), LIMIT).await;
		let (stage, error) = failure(&report);
		assert_eq!(stage, Stage::Socks5Connect);
		assert!(error.contains(&proxy.to_string()), "{error}");
	}

	#[tokio::test]
	async fn socks5_up_but_destination_unreachable() {
		// 4: host unreachable
		let proxy = socks5_proxy(4).await;
		let report = probe(&target("http://127.0.0.1:1/"), Some(proxy), LIMIT).await;
		let (stage, error) = failure(&report);
		assert_eq!(stage, Stage::Socks5Request);
		assert!(error.to_lowercase().contains("unreachable"), "{error}");
	}

	fn report(ok: bool, at: Instant) -> Report {
		Report {
			at,
			ok,
			ms: 5,
			addr: None,
			http_status: None,
			stages: vec![StageReport {
				stage: Stage::Connect,
				ms: 5,
				error: (!ok).then(|| "refused".to_string()),
			}],
		}
	}

	#[test]
	fn state_tracks_failures() {
		let start = Instant::now();
		let mut tracked = State::default();
		let stats = tracked.stats(start);
		assert_eq!(stats.status, Health::Pending);
		assert!(stats.last.is_none() && stats.last_success_secs_ago.is_none());

		tracked.record(report(true, start));
		tracked.record(report(false, start + Duration::from_secs(60)));
		tracked.record(report(false, start + Duration::from_secs(120)));
		let stats = tracked.stats(start + Duration::from_secs(130));
		assert_eq!(stats.status, Health::Failing);
		assert_eq!(stats.consecutive_failures, 2);
		assert_eq!(stats.last_success_secs_ago, Some(130));
		assert_eq!(stats.last.as_ref().unwrap().secs_ago, 10);

		let json = serde_json::to_value(&stats).unwrap();
		assert_eq!(json["status"], "failing");
		assert_eq!(json["last"]["stages"][0]["stage"], "connect");
		assert_eq!(json["last"]["stages"][0]["error"], "refused");

		tracked.record(report(true, start + Duration::from_secs(180)));
		let stats = tracked.stats(start + Duration::from_secs(180));
		assert_eq!(stats.status, Health::Ok);
		assert_eq!(stats.consecutive_failures, 0);
		assert_eq!(stats.last_success_secs_ago, Some(0));
		let json = serde_json::to_value(&stats).unwrap();
		assert!(json["last"]["stages"][0].get("error").is_none());
	}
}

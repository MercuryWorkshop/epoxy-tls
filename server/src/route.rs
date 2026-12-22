//! Deciding what an accepted connection is: wisp, wispnet, wsproxy, or plain HTTP.

use std::{
	net::{IpAddr, SocketAddr},
	sync::{Arc, Mutex},
};

use anyhow::{anyhow, Context};
use bytes::Bytes;
use futures_util::future::Either;
use http_body_util::Full;
use hyper::{
	body::Incoming,
	header::{HeaderName, SEC_WEBSOCKET_PROTOCOL},
	server::conn::http1::Builder,
	service::service_fn,
	upgrade::OnUpgrade,
	HeaderMap, Request, Response, StatusCode,
};
use hyper_util::rt::TokioIo;
use log::{error, trace};

use crate::{
	config::{RealIpHeader, SocketTransport, StatsEndpoint},
	generate_stats,
	listener::ServerStream,
	registry::ClientKind,
	transport::{self, WispTransport, WsStream},
	upgrade::{is_upgrade_request, upgrade},
	CONFIG,
};

pub enum Routed {
	Wisp {
		transport: WispTransport,
		v2: bool,
	},
	Wispnet {
		transport: WispTransport,
	},
	WsProxy {
		ws: WsStream,
		path: String,
		udp: bool,
	},
}

impl Routed {
	pub fn client_kind(&self) -> ClientKind {
		match self {
			Self::Wisp { .. } => ClientKind::Wisp,
			Self::Wispnet { .. } => ClientKind::Wispnet,
			Self::WsProxy { path, udp, .. } => ClientKind::WsProxy {
				path: path.clone(),
				udp: *udp,
			},
		}
	}
}

pub struct RouteResult {
	pub routed: Routed,
	/// Client address from proxy headers, if enabled and present.
	pub real_ip: Option<IpAddr>,
}

/// Reads one connection until it is either upgraded to a wisp/wsproxy client or closed. Plain
/// HTTP requests (stats, `non_ws_response`) are answered here and yield `None`.
pub async fn route(stream: ServerStream) -> anyhow::Result<Option<RouteResult>> {
	match CONFIG.server.transport {
		SocketTransport::WebSocket => Box::pin(route_http(stream)).await,
		SocketTransport::LengthDelimitedLe => Ok(Some(RouteResult {
			routed: Routed::Wisp {
				transport: Either::Right(transport::length_delimited(stream)),
				v2: true,
			},
			real_ip: None,
		})),
	}
}

pub async fn route_stats(stream: ServerStream) -> anyhow::Result<()> {
	Builder::new()
		.serve_connection(
			TokioIo::new(stream),
			service_fn(|_| std::future::ready(send_stats())),
		)
		.await?;
	Ok(())
}

enum UpgradeKind {
	Wisp { v2: bool, wispnet: bool },
	WsProxy { path: String, udp: bool },
}

struct Pending {
	upgrade: OnUpgrade,
	kind: UpgradeKind,
	real_ip: Option<IpAddr>,
}

/// Where the HTTP service leaves an accepted upgrade for [`route_http`] to pick up.
type Slot = Arc<Mutex<Option<Pending>>>;

async fn route_http(stream: ServerStream) -> anyhow::Result<Option<RouteResult>> {
	let slot = Slot::default();
	let service_slot = slot.clone();

	// resolves once the connection closes or right after it is handed off for an upgrade
	Builder::new()
		.serve_connection(
			TokioIo::new(stream),
			service_fn(move |req| std::future::ready(respond(req, &service_slot))),
		)
		.with_upgrades()
		.await?;

	let Some(Pending {
		upgrade,
		kind,
		real_ip,
	}) = slot.lock().expect("route slot was poisoned").take()
	else {
		return Ok(None);
	};

	let io = upgrade
		.await
		.context("failed to await upgrade")?
		.downcast::<TokioIo<ServerStream>>()
		.map_err(|_| anyhow!("upgraded connection was not a ServerStream"))?;
	let ws = transport::websocket(transport::ws_io(io.read_buf, io.io.into_inner()));

	let routed = match kind {
		UpgradeKind::Wisp { wispnet: true, .. } => Routed::Wispnet {
			transport: Either::Left(transport::wisp_websocket(ws)),
		},
		UpgradeKind::Wisp { v2, .. } => Routed::Wisp {
			transport: Either::Left(transport::wisp_websocket(ws)),
			v2,
		},
		UpgradeKind::WsProxy { path, udp } => Routed::WsProxy { ws, path, udp },
	};

	Ok(Some(RouteResult { routed, real_ip }))
}

type Body = Full<Bytes>;

fn respond(mut req: Request<Incoming>, slot: &Slot) -> anyhow::Result<Response<Body>> {
	if !is_upgrade_request(&req) {
		let stats_endpoint = CONFIG
			.server
			.stats_endpoint
			.as_ref()
			.and_then(StatsEndpoint::get_endpoint);
		if stats_endpoint.is_some_and(|x| req.uri().path() == x) {
			return send_stats();
		}

		trace!("sent non_ws_response to http client");
		return non_ws_resp();
	}

	trace!(
		"received request {} {:?} with headers {:?}",
		req.method(),
		req.uri(),
		header_names(req.headers())
	);

	let path = req.uri().path();
	let query = req.uri().query().unwrap_or_default();
	let protocol = req.headers().get(SEC_WEBSOCKET_PROTOCOL).cloned();

	let kind = if path.ends_with(&(CONFIG.wisp.prefix.clone() + "/")) {
		UpgradeKind::Wisp {
			v2: protocol.is_some(),
			wispnet: CONFIG.wisp.has_wispnet() && query == "net",
		}
	} else if CONFIG.wisp.allow_wsproxy {
		UpgradeKind::WsProxy {
			path: path.to_string(),
			udp: query == "udp",
		}
	} else {
		trace!("sent non_ws_response to http client");
		return non_ws_resp();
	};

	let real_ip = if CONFIG.server.use_real_ip_headers {
		real_ip(
			req.headers(),
			CONFIG.server.real_ip_header,
			CONFIG.server.real_ip_trusted_hops,
		)
	} else {
		None
	};

	let (resp, upgrade) = upgrade(&mut req)?;
	// replace body of Empty<Bytes> with Full<Bytes>
	let mut resp = Response::from_parts(resp.into_parts().0, Body::new(Bytes::new()));
	if let (UpgradeKind::Wisp { .. }, Some(protocol)) = (&kind, protocol) {
		resp.headers_mut().append(SEC_WEBSOCKET_PROTOCOL, protocol);
	}

	*slot.lock().expect("route slot was poisoned") = Some(Pending {
		upgrade,
		kind,
		real_ip,
	});

	Ok(resp)
}

/// The names of the headers alone, for logs: the values can be credentials. (The `Debug` of
/// `HeaderMap::keys` has the values too.)
fn header_names(headers: &HeaderMap) -> Vec<&str> {
	headers.keys().map(HeaderName::as_str).collect()
}

fn parse_ip(value: &str) -> Option<IpAddr> {
	let value = value.trim();
	value
		.parse::<IpAddr>()
		.ok()
		.or_else(|| value.parse::<SocketAddr>().ok().map(|x| x.ip()))
}

/// The client address according to the proxy header `header`. For `X-Forwarded-For`, the entry
/// `trusted_hops` positions from the right (0 = the address the proxy in front of us appended):
/// anything further left came from the client.
pub fn real_ip(headers: &HeaderMap, header: RealIpHeader, trusted_hops: usize) -> Option<IpAddr> {
	match header {
		RealIpHeader::XRealIp => headers
			.get("x-real-ip")
			.and_then(|x| x.to_str().ok())
			.and_then(parse_ip),
		RealIpHeader::XForwardedFor => {
			// repeated headers form one list
			let forwarded: Vec<&str> = headers
				.get_all("x-forwarded-for")
				.iter()
				.filter_map(|x| x.to_str().ok())
				.flat_map(|x| x.split(','))
				.map(str::trim)
				.filter(|x| !x.is_empty())
				.collect();

			forwarded
				.iter()
				.rev()
				.nth(trusted_hops)
				.and_then(|x| parse_ip(x))
		}
	}
}

fn non_ws_resp() -> anyhow::Result<Response<Body>> {
	Ok(Response::builder()
		.status(StatusCode::OK)
		.body(Body::new(CONFIG.server.non_ws_response.as_bytes().into()))?)
}

fn send_stats() -> anyhow::Result<Response<Body>> {
	match generate_stats(true) {
		Ok(x) => {
			trace!("sent server stats to http client");
			Ok(Response::builder()
				.status(StatusCode::OK)
				.body(Body::new(x.into()))?)
		}
		Err(x) => {
			error!("failed to send stats to http client: {x:#}");
			Ok(Response::builder()
				.status(StatusCode::INTERNAL_SERVER_ERROR)
				.body(Body::new(x.to_string().into()))?)
		}
	}
}

#[cfg(test)]
mod tests {
	use hyper::header::HeaderValue;
	use tokio::{
		io::{AsyncReadExt, AsyncWriteExt},
		net::{TcpListener, TcpStream},
	};

	use super::*;
	use crate::listener::RawStream;

	fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
		let mut map = HeaderMap::new();
		for (k, v) in pairs {
			map.append(*k, HeaderValue::from_static(v));
		}
		map
	}

	fn ip(s: &str) -> IpAddr {
		s.parse().unwrap()
	}

	const XFF: RealIpHeader = RealIpHeader::XForwardedFor;
	const XRI: RealIpHeader = RealIpHeader::XRealIp;

	#[test]
	fn header_values_are_not_logged() {
		let h = headers(&[("authorization", "Bearer secret"), ("host", "x")]);
		assert_eq!(
			format!("{:?}", header_names(&h)),
			r#"["authorization", "host"]"#
		);
	}

	#[test]
	fn real_ip_hops() {
		let h = headers(&[("x-forwarded-for", "198.51.100.1, 203.0.113.9 ,10.0.0.1")]);
		assert_eq!(real_ip(&h, XFF, 0), Some(ip("10.0.0.1")));
		assert_eq!(real_ip(&h, XFF, 1), Some(ip("203.0.113.9")));
		assert_eq!(real_ip(&h, XFF, 2), Some(ip("198.51.100.1")));
		assert_eq!(real_ip(&h, XFF, 5), None);
	}

	#[test]
	fn real_ip_repeated_headers_and_ports() {
		let h = headers(&[
			("x-forwarded-for", "198.51.100.1"),
			("x-forwarded-for", "[2001:db8::1]:443"),
		]);
		assert_eq!(real_ip(&h, XFF, 0), Some(ip("2001:db8::1")));
		assert_eq!(real_ip(&h, XFF, 1), Some(ip("198.51.100.1")));
	}

	#[test]
	fn real_ip_uses_only_the_configured_header() {
		// a client-sent X-Real-IP must not override the proxy-appended X-Forwarded-For entry
		let h = headers(&[
			("x-real-ip", "127.0.0.1"),
			("x-forwarded-for", "203.0.113.7, 198.51.100.1"),
		]);
		assert_eq!(real_ip(&h, XFF, 0), Some(ip("198.51.100.1")));
		assert_eq!(real_ip(&h, XRI, 0), Some(ip("127.0.0.1")));

		let h = headers(&[("x-real-ip", "203.0.113.7")]);
		assert_eq!(real_ip(&h, XFF, 0), None);
		let h = headers(&[("x-forwarded-for", "203.0.113.7")]);
		assert_eq!(real_ip(&h, XRI, 0), None);
	}

	#[test]
	fn real_ip_ignores_garbage() {
		let h = headers(&[("x-real-ip", "nonsense"), ("x-forwarded-for", "garbage")]);
		assert_eq!(real_ip(&h, XFF, 0), None);
		assert_eq!(real_ip(&h, XRI, 0), None);
	}

	async fn pair() -> (ServerStream, TcpStream) {
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let client = TcpStream::connect(listener.local_addr().unwrap())
			.await
			.unwrap();
		let (server, _) = listener.accept().await.unwrap();
		(
			tokio_util::either::Either::Left(RawStream::Tcp(server)),
			client,
		)
	}

	async fn route_ws(uri: &'static str) -> Routed {
		let (server, client) = pair().await;
		let routed = tokio::spawn(route(server));
		let (_client, _) = tokio_websockets::ClientBuilder::new()
			.uri(uri)
			.unwrap()
			.connect_on(client)
			.await
			.unwrap();
		routed.await.unwrap().unwrap().unwrap().routed
	}

	#[tokio::test]
	async fn routes_websockets() {
		assert!(matches!(
			route_ws("ws://localhost/").await,
			Routed::Wisp { .. }
		));
		// wispnet is not enabled by default
		assert!(matches!(
			route_ws("ws://localhost/?net").await,
			Routed::Wisp { .. }
		));
		assert!(matches!(
			route_ws("ws://localhost/1.2.3.4:80").await,
			Routed::WsProxy { path, udp: false, .. } if path == "/1.2.3.4:80"
		));
		assert!(matches!(
			route_ws("ws://localhost/1.2.3.4:80?udp").await,
			Routed::WsProxy { udp: true, .. }
		));
	}

	#[tokio::test]
	async fn plain_http_yields_none() {
		let (server, mut client) = pair().await;
		let routed = tokio::spawn(route(server));
		client
			.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
			.await
			.unwrap();
		let mut resp = String::new();
		client.read_to_string(&mut resp).await.unwrap();
		assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
		assert!(resp.ends_with(&CONFIG.server.non_ws_response), "{resp}");
		assert!(routed.await.unwrap().unwrap().is_none());
	}
}

use std::{fmt::Display, future::Future, io::Cursor};

use anyhow::Context;
use bytes::Bytes;
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use http_body_util::Full;
use hyper::{
	body::Incoming, header::SEC_WEBSOCKET_PROTOCOL, server::conn::http1::Builder,
	service::service_fn, upgrade::OnUpgrade, HeaderMap, Request, Response, StatusCode,
};
use hyper_util::rt::TokioIo;
use log::{debug, error, trace};
use tokio_util::codec::{FramedRead, FramedWrite, LengthDelimitedCodec};
use tokio_websockets::Limits;
use wisp_mux::ws::{Payload, TokioWebsocketsTransport, Transport};

use crate::{
	config::SocketTransport,
	generate_stats,
	listener::{ServerStream, ServerStreamExt, ServerStreamRead, ServerStreamWrite},
	stream::WebSocketStreamWrapper,
	upgrade::{is_upgrade_request, upgrade},
	util_chain::{chain, Chain},
	util_map_err::MapErr,
	CONFIG,
};

type WebSocketTransport = TokioWebsocketsTransport<Chain<Cursor<Bytes>, ServerStream>>;

enum WispTransport {
	WebSocket(WebSocketTransport),
	LengthDelimited(LengthDelimitedTransport),
}

pub struct WispResult(WispTransport);

impl WispResult {
	fn websocket(transport: WebSocketTransport) -> Self {
		Self(WispTransport::WebSocket(transport))
	}

	fn length_delimited(transport: LengthDelimitedTransport) -> Self {
		Self(WispTransport::LengthDelimited(transport))
	}
}

type LengthDelimitedRead = MapErr<FramedRead<ServerStreamRead, LengthDelimitedCodec>>;
type LengthDelimitedWrite = MapErr<FramedWrite<ServerStreamWrite, LengthDelimitedCodec>>;

struct LengthDelimitedTransport(LengthDelimitedRead, LengthDelimitedWrite);

impl Stream for LengthDelimitedTransport {
	type Item = Result<Payload, wisp_mux::WispError>;

	fn poll_next(
		mut self: std::pin::Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
	) -> std::task::Poll<Option<Self::Item>> {
		self.0.poll_next_unpin(cx)
	}
}

impl Sink<Payload> for LengthDelimitedTransport {
	type Error = wisp_mux::WispError;

	fn poll_ready(
		mut self: std::pin::Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
	) -> std::task::Poll<Result<(), Self::Error>> {
		self.1.poll_ready_unpin(cx)
	}

	fn start_send(mut self: std::pin::Pin<&mut Self>, item: Payload) -> Result<(), Self::Error> {
		std::pin::Pin::new(&mut self.1).start_send(item)
	}

	fn poll_flush(
		mut self: std::pin::Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
	) -> std::task::Poll<Result<(), Self::Error>> {
		self.1.poll_flush_unpin(cx)
	}

	fn poll_close(
		mut self: std::pin::Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
	) -> std::task::Poll<Result<(), Self::Error>> {
		self.1.poll_close_unpin(cx)
	}
}

impl Stream for WispResult {
	type Item = Result<Payload, wisp_mux::WispError>;

	fn poll_next(
		self: std::pin::Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
	) -> std::task::Poll<Option<Self::Item>> {
		match &mut self.get_mut().0 {
			WispTransport::WebSocket(transport) => std::pin::Pin::new(transport).poll_next(cx),
			WispTransport::LengthDelimited(transport) => {
				std::pin::Pin::new(transport).poll_next(cx)
			}
		}
	}
}

impl Sink<Payload> for WispResult {
	type Error = wisp_mux::WispError;

	fn poll_ready(
		self: std::pin::Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
	) -> std::task::Poll<Result<(), Self::Error>> {
		match &mut self.get_mut().0 {
			WispTransport::WebSocket(transport) => {
				Sink::<Payload>::poll_ready(std::pin::Pin::new(transport), cx)
			}
			WispTransport::LengthDelimited(transport) => {
				std::pin::Pin::new(transport).poll_ready(cx)
			}
		}
	}

	fn start_send(self: std::pin::Pin<&mut Self>, item: Payload) -> Result<(), Self::Error> {
		match &mut self.get_mut().0 {
			WispTransport::WebSocket(transport) => std::pin::Pin::new(transport).start_send(item),
			WispTransport::LengthDelimited(transport) => {
				std::pin::Pin::new(transport).start_send(item)
			}
		}
	}

	fn poll_flush(
		self: std::pin::Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
	) -> std::task::Poll<Result<(), Self::Error>> {
		match &mut self.get_mut().0 {
			WispTransport::WebSocket(transport) => {
				Sink::<Payload>::poll_flush(std::pin::Pin::new(transport), cx)
			}
			WispTransport::LengthDelimited(transport) => {
				std::pin::Pin::new(transport).poll_flush(cx)
			}
		}
	}

	fn poll_close(
		self: std::pin::Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
	) -> std::task::Poll<Result<(), Self::Error>> {
		match &mut self.get_mut().0 {
			WispTransport::WebSocket(transport) => {
				Sink::<Payload>::poll_close(std::pin::Pin::new(transport), cx)
			}
			WispTransport::LengthDelimited(transport) => {
				std::pin::Pin::new(transport).poll_close(cx)
			}
		}
	}
}

impl Transport for WispResult {}

pub enum ServerRouteResult {
	Wisp {
		stream: WispResult,
		has_ws_protocol: bool,
	},
	Wispnet {
		stream: WispResult,
	},
	WsProxy {
		stream: WebSocketStreamWrapper,
		path: String,
		udp: bool,
	},
}

impl Display for ServerRouteResult {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Wisp { .. } => write!(f, "Wisp"),
			Self::Wispnet { .. } => write!(f, "Wispnet"),
			Self::WsProxy { path, udp, .. } => write!(f, "WsProxy path {path:?} udp {udp:?}"),
		}
	}
}

type Body = Full<Bytes>;
fn non_ws_resp() -> anyhow::Result<Response<Body>> {
	Ok(Response::builder()
		.status(StatusCode::OK)
		.body(Body::new(CONFIG.server.non_ws_response.as_bytes().into()))?)
}

async fn send_stats() -> anyhow::Result<Response<Body>> {
	match generate_stats().await {
		Ok(x) => {
			debug!("sent server stats to http client");
			Ok(Response::builder()
				.status(StatusCode::OK)
				.body(Body::new(x.into()))?)
		}
		Err(x) => {
			error!("failed to send stats to http client: {:?}", x);
			Ok(Response::builder()
				.status(StatusCode::INTERNAL_SERVER_ERROR)
				.body(Body::new(x.to_string().into()))?)
		}
	}
}

fn get_header(headers: &HeaderMap, header: &str) -> Option<String> {
	headers
		.get(header)
		.and_then(|x| x.to_str().ok())
		.map(ToString::to_string)
}

enum HttpUpgradeResult {
	Wisp {
		has_ws_protocol: bool,
		is_wispnet: bool,
	},
	WsProxy {
		path: String,
		udp: bool,
	},
}

async fn ws_upgrade<F, R>(
	mut req: Request<Incoming>,
	stats_endpoint: Option<String>,
	callback: F,
) -> anyhow::Result<Response<Body>>
where
	F: FnOnce(OnUpgrade, HttpUpgradeResult, Option<String>) -> R + Send + 'static,
	R: Future<Output = anyhow::Result<()>> + Send,
{
	let is_upgrade = is_upgrade_request(&req);

	if !is_upgrade {
		if let Some(stats_endpoint) = stats_endpoint {
			if req.uri().path() == stats_endpoint {
				return send_stats().await;
			}
		}

		debug!("sent non_ws_response to http client");
		return non_ws_resp();
	}

	trace!("recieved request {:?}", req);

	let (resp, fut) = upgrade(&mut req)?;
	// replace body of Empty<Bytes> with Full<Bytes>
	let mut resp = Response::from_parts(resp.into_parts().0, Body::new(Bytes::new()));

	let headers = req.headers();
	let ip_header = if CONFIG.server.use_real_ip_headers {
		get_header(headers, "x-real-ip").or_else(|| get_header(headers, "x-forwarded-for"))
	} else {
		None
	};

	let ws_protocol = headers.get(SEC_WEBSOCKET_PROTOCOL);
	let req_path = req.uri().path().to_string();

	if req_path.ends_with(&(CONFIG.wisp.prefix.clone() + "/")) {
		let has_ws_protocol = ws_protocol.is_some();
		let is_wispnet =
			CONFIG.wisp.has_wispnet() && req.uri().query().unwrap_or_default() == "net";
		tokio::spawn(async move {
			if let Err(err) = (callback)(
				fut,
				HttpUpgradeResult::Wisp {
					has_ws_protocol,
					is_wispnet,
				},
				ip_header,
			)
			.await
			{
				error!("error while serving client: {:?}", err);
			}
		});
		if let Some(protocol) = ws_protocol {
			resp.headers_mut()
				.append(SEC_WEBSOCKET_PROTOCOL, protocol.clone());
		}
	} else if CONFIG.wisp.allow_wsproxy {
		let udp = req.uri().query().unwrap_or_default() == "udp";
		tokio::spawn(async move {
			if let Err(err) = (callback)(
				fut,
				HttpUpgradeResult::WsProxy {
					path: req_path,
					udp,
				},
				ip_header,
			)
			.await
			{
				error!("error while serving client: {:?}", err);
			}
		});
	} else {
		debug!("sent non_ws_response to http client");
		return non_ws_resp();
	}

	Ok(resp)
}

pub async fn route_stats(stream: ServerStream) -> anyhow::Result<()> {
	let stream = TokioIo::new(stream);
	Builder::new()
		.serve_connection(stream, service_fn(move |_| async { send_stats().await }))
		.await?;
	Ok(())
}

pub async fn route(
	stream: ServerStream,
	stats_endpoint: Option<String>,
	callback: impl FnOnce(ServerRouteResult, Option<String>) + Clone + Send + 'static,
) -> anyhow::Result<()> {
	match CONFIG.server.transport {
		SocketTransport::WebSocket => {
			let stream = TokioIo::new(stream);

			Builder::new()
				.serve_connection(
					stream,
					service_fn(move |req| {
						let callback = callback.clone();

						ws_upgrade(
							req,
							stats_endpoint.clone(),
							|fut, res, maybe_ip| async move {
								let ws = fut.await.context("failed to await upgrade future")?;

								match res {
									HttpUpgradeResult::Wisp {
										has_ws_protocol,
										is_wispnet,
									} => {
										let ws = ws.downcast::<TokioIo<ServerStream>>().unwrap();
										let ws =
											chain(Cursor::new(ws.read_buf), ws.io.into_inner());

										let ws = tokio_websockets::ServerBuilder::new()
											.limits(Limits::default().max_payload_len(Some(
												CONFIG.server.max_message_size,
											)))
											.serve(ws);
										let transport =
											WispResult::websocket(TokioWebsocketsTransport(ws));

										let result = if is_wispnet {
											ServerRouteResult::Wispnet { stream: transport }
										} else {
											ServerRouteResult::Wisp {
												stream: transport,
												has_ws_protocol,
											}
										};

										(callback)(result, maybe_ip);
									}
									HttpUpgradeResult::WsProxy { path, udp } => {
										let ws = tokio_websockets::ServerBuilder::new()
											.limits(Limits::default().max_payload_len(Some(
												CONFIG.server.max_message_size,
											)))
											.serve(TokioIo::new(ws));
										let ws = WebSocketStreamWrapper(ws);
										(callback)(
											ServerRouteResult::WsProxy {
												stream: ws,
												path,
												udp,
											},
											maybe_ip,
										);
									}
								}

								Ok(())
							},
						)
					}),
				)
				.with_upgrades()
				.await?;
		}
		SocketTransport::LengthDelimitedLe => {
			let codec = LengthDelimitedCodec::builder()
				.little_endian()
				.max_frame_length(usize::MAX)
				.new_codec();

			let (read, write) = stream.split();
			let read = MapErr(FramedRead::new(read, codec.clone()));
			let write = MapErr(FramedWrite::new(write, codec));
			let transport = WispResult::length_delimited(LengthDelimitedTransport(read, write));

			(callback)(
				ServerRouteResult::Wisp {
					stream: transport,
					has_ws_protocol: true,
				},
				None,
			);
		}
	}
	Ok(())
}

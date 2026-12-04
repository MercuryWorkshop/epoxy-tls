//! Talking to the usage receiver over pooled keep-alive HTTP(S) connections.

use std::{sync::Arc, time::Duration};

use anyhow::{anyhow, bail, Context};
use bytes::Bytes;
use futures_util::future::BoxFuture;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
	header::{HeaderName, HeaderValue, AUTHORIZATION, CONTENT_TYPE, USER_AGENT},
	http::uri::Scheme,
	Request, StatusCode, Uri,
};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
	client::legacy::{connect::HttpConnector, Client},
	rt::{TokioExecutor, TokioTimer},
};
use log::{debug, warn};
use tokio_rustls::rustls;

use super::{
	wire::{CheckRequest, CheckResponse, PushResponse},
	Deliver, Delivery, Sealed,
};
use crate::{quota::Checker, user::UserId};

/// The largest response body read.
const MAX_BODY: usize = 1024 * 1024;

/// An http or https URL with a host.
pub fn parse_url(url: &str) -> anyhow::Result<Uri> {
	let uri: Uri = url.parse().context("not a URL")?;
	if !matches!(uri.scheme_str(), Some("http" | "https")) {
		bail!("the scheme must be http or https");
	}
	if uri.host().is_none_or(str::is_empty) {
		bail!("the URL has no host");
	}
	Ok(uri)
}

pub fn is_https(uri: &Uri) -> bool {
	uri.scheme() == Some(&Scheme::HTTPS)
}

/// The header `token` is sent in: `Authorization: Bearer <token>`, or the token as is in
/// `header`.
pub fn auth_header(
	token: Option<&str>,
	header: Option<&str>,
) -> anyhow::Result<Option<(HeaderName, HeaderValue)>> {
	let Some(token) = token else {
		return Ok(None);
	};
	let (name, value) = match header {
		Some(header) => (
			HeaderName::try_from(header).context("invalid token header")?,
			token.to_string(),
		),
		None => (AUTHORIZATION, format!("Bearer {token}")),
	};
	let mut value = HeaderValue::try_from(value).context("invalid token")?;
	value.set_sensitive(true);
	Ok(Some((name, value)))
}

pub struct Receiver {
	client: Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
	auth: Option<(HeaderName, HeaderValue)>,
}

impl Receiver {
	/// `tls` is whether any URL is https, so the system's root certificates must be found.
	pub fn new(token: Option<&str>, token_header: Option<&str>, tls: bool) -> anyhow::Result<Self> {
		let provider = Arc::new(rustls::crypto::ring::default_provider());
		let builder = match HttpsConnectorBuilder::new()
			.with_provider_and_native_roots(provider.clone())
		{
			Ok(builder) => builder,
			Err(err) if !tls => {
				debug!("no root certificates ({err}), but only http is used");
				HttpsConnectorBuilder::new().with_tls_config(
					rustls::ClientConfig::builder_with_provider(provider)
						.with_safe_default_protocol_versions()?
						.with_root_certificates(rustls::RootCertStore::empty())
						.with_no_client_auth(),
				)
			}
			Err(err) => return Err(err).context("failed to load the system's root certificates"),
		};

		let client = Client::builder(TokioExecutor::new())
			.pool_timer(TokioTimer::new())
			.pool_idle_timeout(Duration::from_secs(90))
			.pool_max_idle_per_host(32)
			.build(builder.https_or_http().enable_http1().build());

		let auth = auth_header(token, token_header)?;

		Ok(Self { client, auth })
	}

	/// POSTs a JSON body. The status is returned even when the response body then fails to
	/// arrive or is too large.
	pub async fn post_json(
		&self,
		uri: &Uri,
		body: Bytes,
		idempotency_key: Option<&str>,
	) -> anyhow::Result<(StatusCode, anyhow::Result<Bytes>)> {
		let mut req = Request::post(uri.clone())
			.header(CONTENT_TYPE, "application/json")
			.header(
				USER_AGENT,
				concat!("epoxy-server/", env!("CARGO_PKG_VERSION")),
			);
		if let Some((name, value)) = &self.auth {
			req = req.header(name, value.clone());
		}
		if let Some(key) = idempotency_key {
			req = req.header("idempotency-key", key);
		}

		let res = self.client.request(req.body(Full::new(body))?).await?;
		let status = res.status();
		let body = Limited::new(res.into_body(), MAX_BODY)
			.collect()
			.await
			.map(http_body_util::Collected::to_bytes)
			.map_err(|err| anyhow!(err));
		Ok((status, body))
	}
}

/// The push URL.
pub struct PushTarget {
	pub receiver: Arc<Receiver>,
	pub uri: Uri,
	pub timeout: Duration,
}

impl Deliver for PushTarget {
	async fn deliver(&self, batch: &Sealed) -> Delivery {
		let key = batch.id.to_string();
		let res = tokio::time::timeout(
			self.timeout,
			self.receiver
				.post_json(&self.uri, batch.body.clone(), Some(&key)),
		)
		.await;
		match res {
			Err(_) => Delivery::Retry(anyhow!("timed out after {:?}", self.timeout)),
			Ok(Err(err)) => Delivery::Retry(err),
			Ok(Ok((status, body))) => classify(status, body),
		}
	}
}

/// What a push response means for the batch; see the README.
fn classify(status: StatusCode, body: anyhow::Result<Bytes>) -> Delivery {
	if status.is_success() || status == StatusCode::CONFLICT {
		let res = match body {
			Ok(body) if body.trim_ascii().is_empty() => None,
			Ok(body) => serde_json::from_slice::<PushResponse>(&body)
				.inspect_err(|err| warn!("ignoring the usage receiver's response: {err}"))
				.ok(),
			Err(err) => {
				warn!("ignoring the usage receiver's response: {err}");
				None
			}
		};
		Delivery::Acked(res)
	} else if matches!(
		status,
		StatusCode::BAD_REQUEST | StatusCode::PAYLOAD_TOO_LARGE | StatusCode::UNPROCESSABLE_ENTITY
	) {
		Delivery::Rejected(status)
	} else {
		Delivery::Retry(anyhow!("the usage receiver answered {status}"))
	}
}

/// The check URL.
pub struct CheckTarget {
	pub receiver: Arc<Receiver>,
	pub uri: Uri,
	pub server: String,
}

impl Checker for CheckTarget {
	fn check<'a>(&'a self, user: &'a UserId) -> BoxFuture<'a, anyhow::Result<CheckResponse>> {
		Box::pin(async move {
			let body = serde_json::to_vec(&CheckRequest::new(&self.server, user))?;
			let (status, body) = self
				.receiver
				.post_json(&self.uri, body.into(), None)
				.await?;
			if !status.is_success() {
				bail!("the quota check answered {status}");
			}
			serde_json::from_slice(&body?).context("invalid quota check response")
		})
	}
}

#[cfg(test)]
mod tests {
	use std::{
		convert::Infallible,
		sync::atomic::{AtomicUsize, Ordering},
	};

	use http_body_util::Full;
	use hyper::{body::Incoming, server::conn::http1, service::service_fn, HeaderMap, Response};
	use hyper_util::rt::TokioIo;
	use tokio::{net::TcpListener, sync::mpsc};
	use uuid::Uuid;

	use super::*;

	struct Seen {
		headers: HeaderMap,
		body: Bytes,
	}

	/// A receiver on localhost that answers every request with `status` and `body` (or never,
	/// for status 0), reporting what it was sent and how many connections it accepted.
	async fn server(
		status: u16,
		reply: &'static str,
	) -> (Uri, mpsc::UnboundedReceiver<Seen>, Arc<AtomicUsize>) {
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let uri = format!("http://{}/usage", listener.local_addr().unwrap())
			.parse()
			.unwrap();
		let (tx, rx) = mpsc::unbounded_channel();
		let accepted = Arc::new(AtomicUsize::new(0));

		let counter = accepted.clone();
		tokio::spawn(async move {
			loop {
				let (stream, _) = listener.accept().await.unwrap();
				counter.fetch_add(1, Ordering::SeqCst);
				let tx = tx.clone();
				tokio::spawn(async move {
					let service = service_fn(move |req: Request<Incoming>| {
						let tx = tx.clone();
						async move {
							let (parts, body) = req.into_parts();
							let body = body.collect().await.unwrap().to_bytes();
							let _ = tx.send(Seen {
								headers: parts.headers,
								body,
							});
							if status == 0 {
								std::future::pending::<()>().await;
							}
							Ok::<_, Infallible>(
								Response::builder()
									.status(status)
									.body(Full::new(Bytes::from_static(reply.as_bytes())))
									.unwrap(),
							)
						}
					});
					let _ = http1::Builder::new()
						.serve_connection(TokioIo::new(stream), service)
						.await;
				});
			}
		});

		(uri, rx, accepted)
	}

	fn sealed() -> Sealed {
		Sealed {
			id: Uuid::new_v4(),
			seq: 0,
			body: Bytes::from_static(br#"{"version":1}"#),
			users: 0,
			totals: (0, 0),
		}
	}

	fn target(uri: Uri, token: Option<&str>) -> PushTarget {
		target_with_header(uri, token, None)
	}

	fn target_with_header(uri: Uri, token: Option<&str>, header: Option<&str>) -> PushTarget {
		PushTarget {
			receiver: Arc::new(Receiver::new(token, header, false).unwrap()),
			uri,
			timeout: Duration::from_millis(500),
		}
	}

	#[tokio::test]
	async fn push_sends_the_batch_with_its_headers() {
		let (uri, mut seen, _) = server(200, "").await;
		let batch = sealed();
		let res = target(uri, Some("secret")).deliver(&batch).await;
		assert!(matches!(res, Delivery::Acked(None)));

		let seen = seen.recv().await.unwrap();
		assert_eq!(seen.body, batch.body);
		assert_eq!(seen.headers["authorization"], "Bearer secret");
		assert_eq!(seen.headers["idempotency-key"], batch.id.to_string());
		assert_eq!(seen.headers["content-type"], "application/json");
		assert!(seen.headers["user-agent"]
			.to_str()
			.unwrap()
			.starts_with("epoxy-server/"));
	}

	#[tokio::test]
	async fn push_sends_the_token_in_a_custom_header() {
		let (uri, mut seen, _) = server(200, "").await;
		let res = target_with_header(uri, Some("secret"), Some("x-internal-auth"))
			.deliver(&sealed())
			.await;
		assert!(matches!(res, Delivery::Acked(None)));

		let seen = seen.recv().await.unwrap();
		assert_eq!(seen.headers["x-internal-auth"], "secret");
		assert!(seen.headers.get("authorization").is_none());
	}

	#[tokio::test]
	async fn push_statuses() {
		let body = r#"{"disconnect": [{"user": "user:alice"}]}"#;
		for (status, body, expected) in [
			(200, body, "acked with disconnects"),
			(409, body, "acked with disconnects"),
			(204, "", "acked"),
			(200, "not json", "acked"),
			(422, "", "rejected"),
			(400, "", "rejected"),
			(503, "", "retry"),
			(401, "", "retry"),
		] {
			let (uri, _seen, _) = server(status, body).await;
			let res = target(uri, None).deliver(&sealed()).await;
			let got = match res {
				Delivery::Acked(Some(res)) if res.disconnect.len() == 1 => "acked with disconnects",
				Delivery::Acked(None) => "acked",
				Delivery::Acked(Some(_)) => "acked with something else",
				Delivery::Rejected(_) => "rejected",
				Delivery::Retry(_) => "retry",
			};
			assert_eq!(got, expected, "{status} {body:?}");
		}
	}

	#[test]
	fn oversized_response_bodies_are_ignored() {
		assert!(matches!(
			classify(StatusCode::OK, Err(anyhow!("length limit exceeded"))),
			Delivery::Acked(None)
		));
	}

	#[tokio::test]
	async fn unanswered_pushes_time_out() {
		let (uri, _seen, _) = server(0, "").await;
		let res = target(uri, None).deliver(&sealed()).await;
		assert!(matches!(res, Delivery::Retry(_)));
	}

	#[tokio::test]
	async fn unreachable_receivers_are_retried() {
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let uri = format!("http://{}/", listener.local_addr().unwrap())
			.parse()
			.unwrap();
		drop(listener);
		let res = target(uri, None).deliver(&sealed()).await;
		assert!(matches!(res, Delivery::Retry(_)));
	}

	#[tokio::test]
	async fn checks_reuse_connections() {
		let (uri, mut seen, accepted) = server(200, r#"{"blocked": true, "reason": "over"}"#).await;
		let checker = CheckTarget {
			receiver: Arc::new(Receiver::new(None, None, false).unwrap()),
			uri,
			server: "eu-1".into(),
		};
		let user = UserId::Password("alice".into());
		for _ in 0..2 {
			let res = checker.check(&user).await.unwrap();
			assert!(res.blocked);
			assert_eq!(res.reason.as_deref(), Some("over"));
		}
		assert_eq!(accepted.load(Ordering::SeqCst), 1);

		let seen = seen.recv().await.unwrap();
		let body: serde_json::Value = serde_json::from_slice(&seen.body).unwrap();
		assert_eq!(body["user"], "user:alice");
		assert_eq!(body["server"], "eu-1");
		assert!(seen.headers.get("idempotency-key").is_none());
	}

	#[tokio::test]
	async fn failed_checks_are_errors() {
		for (status, body) in [(500, ""), (200, "nonsense")] {
			let (uri, _seen, _) = server(status, body).await;
			let checker = CheckTarget {
				receiver: Arc::new(Receiver::new(None, None, false).unwrap()),
				uri,
				server: String::new(),
			};
			assert!(checker.check(&UserId::Password("a".into())).await.is_err());
		}
	}

	#[test]
	fn urls() {
		assert!(parse_url("https://billing.internal/epoxy/usage").is_ok());
		assert!(parse_url("http://127.0.0.1:9000/usage?x=1").is_ok());
		for bad in [
			"",
			"billing.internal/usage",
			"ftp://host/",
			"/usage",
			"http://",
		] {
			assert!(parse_url(bad).is_err(), "{bad}");
		}
	}
}

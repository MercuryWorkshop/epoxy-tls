use std::{
	cell::RefCell,
	future::Future,
	pin::Pin,
	sync::Arc,
	task::{Context, Poll},
};

use bytes::Bytes;
use futures::{StreamExt, lock::Mutex};
use http::Uri;
use http_body::{Body, Frame, SizeHint};
use hyper::{Request, Response, body::Incoming, client::conn::TrySendError, rt::Executor};
#[cfg(feature = "full")]
use hyper_util::client::pool::negotiate;
#[cfg(feature = "full")]
use hyper_util::client::pool::singleton;
use hyper_util::client::pool::{cache, map};
use js_sys::Uint8Array;
use tower::{
	Service, ServiceBuilder, ServiceExt, service_fn,
	util::{MapResponseLayer, Oneshot},
};
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::spawn_local;

use crate::{
	EpoxyError,
	provider::{HttpIo, StreamProviderService},
	send_wrapper::SendWrapper,
};

mod conn;
mod h1;

#[derive(Clone)]
pub struct WasmExecutor;
impl<T: Future<Output = ()> + 'static> Executor<T> for WasmExecutor {
	fn execute(&self, fut: T) {
		spawn_local(fut);
	}
}

struct DelayedRelease<S> {
	inner: Option<S>,
}

impl<S> DelayedRelease<S> {
	fn new(inner: S) -> Self {
		Self { inner: Some(inner) }
	}
}

impl<Req, S> Service<Req> for DelayedRelease<S>
where
	S: Service<Req> + Send + 'static,
	S::Future: Send + 'static,
{
	type Response = S::Response;
	type Error = S::Error;
	type Future =
		Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send + 'static>>;

	fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		self.inner
			.as_mut()
			.expect("DelayedRelease polled after inner service was consumed")
			.poll_ready(cx)
	}

	fn call(&mut self, req: Req) -> Self::Future {
		let mut inner = self
			.inner
			.take()
			.expect("DelayedRelease called more than once");
		let fut = inner.call(req);

		Box::pin(async move {
			let result = fut.await;
			spawn_local(async move {
				let _ = ServiceExt::ready(&mut inner).await;
			});
			result
		})
	}
}

/// Clears closed connections out of a pool before asking it for one, since hyper-util's pools
/// hand them out and the request then fails.
#[derive(Clone)]
struct DropClosed<P, F> {
	pool: P,
	drop_closed: F,
}

impl<P, F: Fn(&mut P)> DropClosed<P, F> {
	fn new(pool: P, drop_closed: F) -> Self {
		Self { pool, drop_closed }
	}
}

impl<Dst, P, F> Service<Dst> for DropClosed<P, F>
where
	P: Service<Dst> + Clone,
	F: Fn(&mut P),
{
	type Response = P::Response;
	type Error = P::Error;
	type Future = Oneshot<P, Dst>;

	fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		Poll::Ready(Ok(()))
	}

	fn call(&mut self, dst: Dst) -> Self::Future {
		let mut pool = self.pool.clone();
		(self.drop_closed)(&mut pool);
		pool.oneshot(dst)
	}
}

pub enum EpoxyBody {
	Empty,
	Stream {
		current: SendWrapper<wasm_streams::readable::IntoStream<'static>>,
		tee: RefCell<web_sys::ReadableStream>,
		length: Option<u64>,
	},
}
impl EpoxyBody {
	pub fn new(stream: web_sys::ReadableStream, length: Option<u64>) -> Self {
		let (a, b) = wasm_streams::ReadableStream::from_raw(stream).tee();

		Self::Stream {
			current: SendWrapper(a.into_stream()),
			tee: RefCell::new(b.into_raw()),
			length,
		}
	}
}
impl Body for EpoxyBody {
	type Data = Bytes;
	type Error = EpoxyError;

	fn poll_frame(
		mut self: Pin<&mut Self>,
		cx: &mut Context<'_>,
	) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
		match &mut *self {
			Self::Empty => Poll::Ready(None),
			Self::Stream { current, .. } => current
				.0
				.poll_next_unpin(cx)
				.map_ok(|x| {
					let u8array = x.unchecked_into::<Uint8Array>();
					Frame::data(Bytes::from(u8array.to_vec()))
				})
				.map_err(EpoxyError::js_error),
		}
	}

	fn is_end_stream(&self) -> bool {
		matches!(self, Self::Empty)
	}

	fn size_hint(&self) -> SizeHint {
		match self {
			Self::Empty => SizeHint::with_exact(0),
			Self::Stream { length, .. } => {
				length.map(|x| SizeHint::with_exact(x)).unwrap_or_default()
			}
		}
	}
}
impl Default for EpoxyBody {
	fn default() -> Self {
		Self::Empty
	}
}
impl Clone for EpoxyBody {
	fn clone(&self) -> Self {
		match self {
			Self::Empty => Self::Empty,
			Self::Stream {
				current: _,
				tee,
				length,
			} => {
				// a stream can only be teed once, so the original goes on with one of the halves
				let (a, b) = wasm_streams::ReadableStream::from_raw(tee.borrow().clone()).tee();
				tee.replace(a.into_raw());

				Self::new(b.into_raw(), *length)
			}
		}
	}
}

pub(super) type BoxError = crate::EpoxyBoxError;

type OriginKey = (Option<http::uri::Scheme>, Option<http::uri::Authority>);

pub type HyperRequest = Request<EpoxyBody>;
pub type HyperResponse = Response<Incoming>;
type SendResult = Result<HyperResponse, TrySendError<HyperRequest>>;
pub type HyperClient =
	impl Service<HyperRequest, Response = HyperResponse, Error = EpoxyError> + Clone;

/// Whether the site said that it never handled the request: it's above the last stream of a GOAWAY,
/// or was refused. If the connection dies under a request the site took, that's an I/O error.
#[cfg(feature = "full")]
fn is_unhandled(error: &hyper::Error) -> bool {
	use std::error::Error as _;

	error
		.source()
		.and_then(|x| x.downcast_ref::<h2::Error>())
		.is_some_and(|x| {
			x.is_remote() && (x.is_go_away() || x.reason() == Some(h2::Reason::REFUSED_STREAM))
		})
}
#[cfg(not(feature = "full"))]
fn is_unhandled(_: &hyper::Error) -> bool {
	false
}

#[define_opaque(HyperClient)]
pub fn build_hyper_client(provider: StreamProviderService) -> HyperClient {
	let pools = map::Map::builder::<Uri>()
		.keys(scheme_and_auth)
		.values(move |_| build_origin_service(provider.clone()))
		.build();
	let pools = Arc::new(Mutex::new(pools));

	service_fn(move |mut req: HyperRequest| {
		let pools = pools.clone();
		async move {
			let uri = req.uri().clone();
			let pooled = {
				let mut pools = pools.lock().await;
				pools.service(&uri).clone()
			};

			// what wasn't sent, or never handled by the site, can go again, whatever its method
			let mut attempts = 0;
			loop {
				attempts += 1;
				let mut client = pooled.clone().oneshot(uri.clone()).await?;
				// an error tells the pool to drop the connection, and `call` still gives the request back
				let _ = client.ready().await;
				// hyper gives back what it didn't send, but not what the site refused
				let copy = req.clone();
				let mut error = match client.call(req).await? {
					Ok(res) => return Ok(res),
					Err(error) => error,
				};
				let again = match error.take_message() {
					None if is_unhandled(error.error()) => Some(copy),
					unsent => unsent,
				};
				match again {
					Some(again) if attempts < 3 => {
						req = again;
						// HTTP/1 sends only the path, and has cut it down to that
						*req.uri_mut() = uri.clone();
					}
					_ => return Err(error.into_error().into()),
				}
			}
		}
	})
}

type OriginServiceRet = impl Service<
		HyperRequest,
		Response = SendResult,
		Error = EpoxyError,
		Future = impl Future<Output = Result<SendResult, EpoxyError>> + Send,
	> + Send;

fn h1_pool_layer<S>(
	svc: S,
) -> impl Service<
	Uri,
	Response = impl Service<
		HyperRequest,
		Response = SendResult,
		Error = BoxError,
		Future = impl Future<Output = Result<SendResult, BoxError>> + Send,
	> + Send,
	Error = BoxError,
> + Clone
where
	S: Service<Uri, Response = HttpIo, Error = BoxError> + Clone + Send + 'static,
	S::Future: Send + 'static,
{
	ServiceBuilder::new()
		.layer(MapResponseLayer::new(|x| {
			ServiceBuilder::new()
				.layer_fn(DelayedRelease::new)
				.layer_fn(h1::SetHost::new)
				.layer_fn(h1::RequestTarget::new)
				.service(x)
		}))
		.layer_fn(|x| {
			DropClosed::new(cache::builder().executor(WasmExecutor).build::<_, Uri>(x), |pool| {
				pool.retain(|x: &mut conn::Http1Send<_>| !x.is_closed())
			})
		})
		.layer(conn::http1())
		.service(svc)
}

#[define_opaque(OriginServiceRet)]
#[cfg(feature = "full")]
fn build_origin_service(
	provider: StreamProviderService,
) -> impl Service<
	Uri,
	Response = OriginServiceRet,
	Error = EpoxyError,
	Future = impl Future<Output = Result<OriginServiceRet, EpoxyError>>,
> + Clone {
	let http1 = tower_layer::layer_fn(h1_pool_layer);
	let http2 = tower_layer::layer_fn(move |svc| {
		ServiceBuilder::new()
			.layer_fn(|x| {
				DropClosed::new(singleton::Singleton::<_, ()>::new(x), |pool| {
					pool.retain(|x: &mut conn::Http2Send<_>| !x.is_closed())
				})
			})
			.layer(conn::http2())
			.service(svc)
	});
	let pool = negotiate::builder()
		.connect(provider)
		.inspect(|conn: &HttpIo| conn.is_negotiated_h2())
		.fallback(http1)
		.upgrade(http2)
		.build::<Uri>();

	pool.map_response(|client| client.map_err(EpoxyError::from_box_error))
		.map_err(|x| EpoxyError::from_box_error(x.into()))
}

#[define_opaque(OriginServiceRet)]
#[cfg(not(feature = "full"))]
fn build_origin_service(
	provider: StreamProviderService,
) -> impl Service<
	Uri,
	Response = OriginServiceRet,
	Error = EpoxyError,
	Future = impl Future<Output = Result<OriginServiceRet, EpoxyError>>,
> + Clone {
	h1_pool_layer(provider.map_err(|x| Box::new(x) as BoxError))
		.map_response(|client| client.map_err(EpoxyError::from_box_error))
		.map_err(EpoxyError::from_box_error)
}

fn scheme_and_auth(uri: &Uri) -> OriginKey {
	(uri.scheme().cloned(), uri.authority().cloned())
}

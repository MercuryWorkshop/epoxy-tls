use std::{
	pin::Pin,
	sync::Arc,
	task::{Context, Poll},
};

use bytes::Bytes;
use futures::{
	future::{BoxFuture, Shared},
	lock::{Mutex, OwnedMutexGuard},
	FutureExt, Sink, SinkExt, Stream, StreamExt,
};
use js_sys::{Array, Function};
use wasm_bindgen::{prelude::wasm_bindgen, JsCast, JsValue};
use wasm_bindgen_futures::spawn_local;
use wisp_mux::{packet::StreamType, ClientMux, MuxOptions, WispError};

use crate::{
	client::ws_protocol,
	js_types::{JsWispV2ConnectionPrefs, WispExtensionList},
	provider::{
		service::{WasmProvider, WasmWispProvider},
		wisp::extension::{extension_to_jsval, to_wisp_v2_handshake, JsWispV2Handshake, RefScope},
	},
	send_wrapper::SendWrapper,
	EpoxyError, EpoxyJsValErrorExt,
};

use super::{
	service::{BoxProviderService, ProviderService},
	ProviderServiceReq, ProviderUnencryptedStream,
};

pub mod builtin_extension;
pub mod extension;
pub mod js_extension;

type WispProviderRead = Box<dyn Stream<Item = Result<Bytes, WispError>> + Send + Unpin>;
type WispProviderWrite = Box<dyn Sink<Bytes, Error = WispError> + Send + Unpin>;
pub struct WispProviderStream {
	pub read: WispProviderRead,
	pub write: WispProviderWrite,
}

struct WispProviderTransport(WispProviderRead, WispProviderWrite);

impl Stream for WispProviderTransport {
	type Item = Result<Bytes, WispError>;

	fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
		self.0.as_mut().poll_next_unpin(cx)
	}
}

impl Sink<Bytes> for WispProviderTransport {
	type Error = WispError;

	fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		self.1.as_mut().poll_ready_unpin(cx)
	}

	fn start_send(mut self: Pin<&mut Self>, item: Bytes) -> Result<(), Self::Error> {
		self.1.as_mut().start_send_unpin(item)
	}

	fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		self.1.as_mut().poll_flush_unpin(cx)
	}

	fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		self.1.as_mut().poll_close_unpin(cx)
	}
}

pub struct WispProviderReq {
	pub server: String,
	pub protocol: Option<String>,
}

/// A connection from its first attempt on: everyone who needs it awaits the same future.
type Connection = Shared<BoxFuture<'static, Result<Arc<Mutex<ClientMux>>, Arc<EpoxyError>>>>;

type V2Func = Box<dyn Fn() -> Result<Option<JsWispV2Handshake>, EpoxyError>>;
struct WispProviderInner {
	service: BoxProviderService<WispProviderReq, WispProviderStream, EpoxyError>,
	connection: Mutex<Option<Connection>>,

	server: String,
	v2: SendWrapper<V2Func>,
}

impl WispProviderInner {
	pub fn new(
		service: BoxProviderService<WispProviderReq, WispProviderStream, EpoxyError>,
		server: String,
		v2: Option<JsWispV2ConnectionPrefs>,
	) -> Self {
		let v2 = match v2 {
			Some(func) => {
				let func: Function = func.unchecked_into();
				Box::new(move || {
					let v2 = func.call0(&JsValue::NULL).js_error()?;

					if v2.is_null_or_undefined() {
						Ok(None)
					} else {
						Ok(Some(to_wisp_v2_handshake(v2)))
					}
				}) as V2Func
			}
			None => Box::new(|| Ok(None)) as V2Func,
		};
		Self {
			service,
			connection: Mutex::new(None),
			server,
			v2: SendWrapper(v2),
		}
	}

	pub async fn replace_mux(self: &Arc<Self>) -> Result<(), EpoxyError> {
		let connection = self.connect();
		connection.clone().await?;
		*self.connection.lock().await = Some(connection);

		Ok(())
	}

	pub async fn get_extensions(&self) -> Option<WispProtocolExtensions> {
		let connection = self.connection.lock().await.clone()?;
		let mux = connection.await.ok()?.lock_owned().await;
		(!mux.is_closed()).then(|| WispProtocolExtensions {
			mux,
			scope: RefScope::new(),
		})
	}

	fn connect(self: &Arc<Self>) -> Connection {
		let this = self.clone();
		let connection = SendWrapper(async move { this.create_mux().await.map_err(Arc::new) })
			.boxed()
			.shared();
		// as its own task, so it doesn't stand still when every waiting request is aborted
		spawn_local(connection.clone().map(drop));

		connection
	}

	/// The current connection, or a new one if it failed or was closed.
	async fn connection(self: &Arc<Self>) -> Connection {
		let mut current = self.connection.lock().await;
		if let Some(connection) = &*current {
			let usable = match connection.peek() {
				Some(Ok(mux)) => !mux.lock().await.is_closed(),
				Some(Err(_)) => false,
				None => true,
			};
			if usable {
				return connection.clone();
			}
		}

		current.insert(self.connect()).clone()
	}

	async fn create_mux(&self) -> Result<Arc<Mutex<ClientMux>>, EpoxyError> {
		let v2 = (self.v2.0)()?;
		let stream = self
			.service
			.call(WispProviderReq {
				server: self.server.clone(),
				protocol: v2.is_some().then(ws_protocol),
			})
			.await?;
		let (v2, required) = match v2 {
			Some(x) => (Some(x.handshake), x.required),
			None => (None, Vec::new()),
		};
		let transport = WispProviderTransport(stream.read, stream.write);
		let (mux, fut) = ClientMux::new(transport, v2, required, MuxOptions::client()).await?;

		spawn_local(async move {
			let _ = fut.await;
		});

		Ok(Arc::new(Mutex::new(mux)))
	}

	async fn call(
		self: &Arc<Self>,
		req: ProviderServiceReq,
	) -> Result<ProviderUnencryptedStream, EpoxyError> {
		let mux = self.connection().await.await?;
		let stream = mux
			.lock()
			.await
			.new_stream(StreamType::Tcp, req.host, req.port)
			.await?;
		let (read, write) = stream.into_async_rw().into_split();

		Ok(ProviderUnencryptedStream {
			read: Box::new(read),
			write: Box::new(write),
		})
	}
}

#[wasm_bindgen]
pub struct WispProtocolExtensions {
	mux: OwnedMutexGuard<ClientMux>,
	scope: RefScope,
}
#[wasm_bindgen]
impl WispProtocolExtensions {
	pub fn arr(&mut self) -> WispExtensionList {
		let arr = Array::new();
		for ext in self.mux.get_extensions_mut() {
			arr.push(&extension_to_jsval(ext, self.scope.token()));
		}
		arr.unchecked_into()
	}
}

#[wasm_bindgen]
#[derive(Clone)]
pub struct WispProvider(Arc<WispProviderInner>);

#[wasm_bindgen]
impl WispProvider {
	pub fn new(
		provider: WasmWispProvider,
		server: String,
		wisp_v2: Option<JsWispV2ConnectionPrefs>,
	) -> Self {
		Self(Arc::new(WispProviderInner::new(
			provider.0, server, wisp_v2,
		)))
	}

	pub fn r#box(self) -> WasmProvider {
		WasmProvider(BoxProviderService::new(self))
	}

	pub async fn replace_mux(&self) -> Result<(), EpoxyError> {
		self.0.replace_mux().await
	}

	pub async fn get_extensions(&self) -> Option<WispProtocolExtensions> {
		self.0.get_extensions().await
	}

	pub fn dup(&self) -> Self {
		self.clone()
	}
}

impl ProviderService<ProviderServiceReq> for WispProvider {
	type Response = ProviderUnencryptedStream;
	type Error = EpoxyError;
	type Future = impl Future<Output = Result<Self::Response, Self::Error>> + Send;

	fn call(&self, req: ProviderServiceReq) -> Self::Future {
		let inner = self.0.clone();
		SendWrapper(async move { inner.call(req).await })
	}
}

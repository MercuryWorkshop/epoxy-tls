use std::{
	pin::Pin,
	sync::Arc,
	task::{Context, Poll},
};

use bytes::Bytes;
use futures::{
	lock::{Mutex, OwnedMutexGuard},
	Sink, SinkExt, Stream, StreamExt,
};
use js_sys::{Array, Function};
use wasm_bindgen::{prelude::wasm_bindgen, JsCast, JsValue};
use wasm_bindgen_futures::spawn_local;
use wisp_mux::{
	packet::{CloseReason, StreamType},
	ClientMux, FlowControlBehavior, MuxOptions, WispError,
};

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

struct WispProviderLocked {
	generation: usize,
	service: BoxProviderService<WispProviderReq, WispProviderStream, EpoxyError>,
	mux: Option<ClientMux>,
}

type V2Func = Box<dyn Fn() -> Result<Option<JsWispV2Handshake>, EpoxyError>>;
struct WispProviderInner {
	locked: Arc<Mutex<WispProviderLocked>>,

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
			locked: Arc::new(Mutex::new(WispProviderLocked {
				generation: 0,
				service,
				mux: None,
			})),
			server,
			v2: SendWrapper(v2),
		}
	}

	pub async fn replace_mux(&self) -> Result<(), EpoxyError> {
		self.create_mux(&mut *self.locked.lock().await).await
	}

	pub async fn get_extensions(&self) -> Option<WispProtocolExtensions> {
		let locked = self.locked.clone().lock_owned().await;
		if locked.mux.is_some() {
			Some(WispProtocolExtensions {
				locked,
				scope: RefScope::new(),
			})
		} else {
			None
		}
	}

	async fn create_mux(&self, guard: &mut WispProviderLocked) -> Result<(), EpoxyError> {
		let v2 = (self.v2.0)()?;
		let stream = guard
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
		// A WebSocket keeps receiving, so pausing would only stop the other streams. Past 64 times the
		// server's buffer (8192 packets, about 70 to 110 MB), the unread stream is closed with an error.
		let opts = MuxOptions::client()
			.with_stream_queue_multiplier(64)
			.with_flow_enabled_behavior(FlowControlBehavior::CloseStream(
				CloseReason::ClientUnexpected,
			));
		let (mux, fut) = ClientMux::new(transport, v2, required, opts).await?;

		guard.generation = guard.generation.wrapping_add(1);
		let generation = guard.generation;
		let mux_lock = self.locked.clone();
		spawn_local(async move {
			let _ = fut.await;
			let mut locked = mux_lock.lock().await;
			if generation == locked.generation {
				locked.mux.take();
			}
		});

		guard.mux.replace(mux);

		Ok(())
	}

	async fn call(&self, req: ProviderServiceReq) -> Result<ProviderUnencryptedStream, EpoxyError> {
		let mut guard = self.locked.lock().await;
		if guard.mux.is_none() {
			self.create_mux(&mut guard).await?;
		}
		let mux = guard.mux.as_mut().unwrap();

		let stream = mux.new_stream(StreamType::Tcp, req.host, req.port).await?;
		let (read, write) = stream.into_async_rw().into_split();

		Ok(ProviderUnencryptedStream {
			read: Box::new(read),
			write: Box::new(write),
		})
	}
}

#[wasm_bindgen]
pub struct WispProtocolExtensions {
	locked: OwnedMutexGuard<WispProviderLocked>,
	scope: RefScope,
}
#[wasm_bindgen]
impl WispProtocolExtensions {
	pub fn arr(&mut self) -> WispExtensionList {
		let arr = Array::new();
		for ext in self.locked.mux.as_mut().unwrap().get_extensions_mut() {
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

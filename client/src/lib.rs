#![feature(impl_trait_in_assoc_type)]
#![feature(type_alias_impl_trait)]

use core::convert::Into;
use std::{error::Error as StdError, io};

use futures_rustls::rustls;
use wasm_bindgen::{JsCast, JsValue, prelude::wasm_bindgen};
use wisp_mux::WispError;

use crate::send_wrapper::SendWrapper;

mod client;
mod http;
mod provider;
#[cfg(feature = "full")]
mod websocket;

mod js_socket;
mod js_types;
mod log;
mod send_wrapper;
mod sink_map;

#[cfg(feature = "debug")]
#[wasm_bindgen::prelude::wasm_bindgen(start)]
fn main() {
	std::panic::set_hook(Box::new(|info| {
		console_log!("{}", info);
	}));
}

fn fmt_option(option: &Option<String>) -> &str {
	match option {
		Some(x) => x,
		None => "None",
	}
}

pub(crate) type EpoxyBoxError = Box<dyn StdError + Send + Sync + 'static>;

#[wasm_bindgen(inline_js = r#"
class EpoxyError extends Error {}
export let EpoxyError_new = (msg, cause) => new EpoxyError(msg, cause && { cause });
"#)]
extern "C" {
	fn EpoxyError_new(msg: &str, cause: &JsValue) -> JsValue;
}

#[derive(thiserror::Error, Debug)]
pub enum EpoxyError {
	#[error("Wisp: {0}")]
	Wisp(#[from] WispError),
	#[error("IO: {0}")]
	IO(#[from] std::io::Error),
	#[error("TLS: {0}")]
	Rustls(#[from] rustls::Error),
	#[error("Hyper: {0}")]
	Hyper(#[from] hyper::Error),
	#[error("HTTP: {0}")]
	Http(#[from] hyper::http::Error),
	#[error("UNKNOWN ERROR (add dedicated EpoxyError variant): {0}")]
	Unknown(#[source] EpoxyBoxError),

	#[error(transparent)]
	InvalidMethod(#[from] ::http::method::InvalidMethod),
	#[error(transparent)]
	InvalidUri(#[from] ::http::uri::InvalidUri),
	#[error(transparent)]
	InvalidHeaderName(#[from] ::http::header::InvalidHeaderName),
	#[error(transparent)]
	InvalidHeaderValue(#[from] ::http::header::InvalidHeaderValue),
	#[error("Invalid DNS name: {0}")]
	InvalidDnsName(String),
	#[error("Invalid URL scheme: \"{}\"", fmt_option(.0))]
	InvalidUrlScheme(Option<String>),

	#[error("No URL host")]
	NoUrlHost,
	#[error("No URL port")]
	NoUrlPort,

	#[error("Too many redirects")]
	TooManyRedirects,
	#[error("Redirect disallowed")]
	RedirectDisallowed,
	#[error("Aborted")]
	Aborted,

	#[error("WS: Invalid status code {0}")]
	WsStatusCode(::http::StatusCode),
	#[error("WS: Missing Upgrade: websocket")]
	WsMissingUpgrade,
	#[error("WS: Missing Connection: Upgrade")]
	WsMissingConnection,
	#[error("WS: Invalid Sec-WebSocket-Accept \"{}\"", fmt_option(.0))]
	WsAccept(Option<String>),
	#[error("WS: Unexpected Sec-WebSocket-Extensions")]
	WsUnexpectedExtensions,
	#[error("WS: Invalid protocol \"{}\"", fmt_option(.0))]
	WsProtocol(Option<String>),

	#[error("JS: invalid value: {0}")]
	InvalidJsValue(String),
	#[error("{message}")]
	JsError {
		message: String,
		cause: SendWrapper<JsValue>,
	},
}
impl EpoxyError {
	pub fn js_error(val: impl Into<JsValue>) -> Self {
		let cause = val.into();
		let message = match cause.dyn_ref::<js_sys::Error>() {
			Some(error) => error.message().into(),
			None => jsval_debug(&cause),
		};
		EpoxyError::JsError {
			message,
			cause: SendWrapper(cause),
		}
	}

	pub(crate) fn from_box_error(err: EpoxyBoxError) -> Self {
		let err = match err.downcast::<Self>() {
			Ok(err) => return *err,
			Err(err) => err,
		};

		let err = match err.downcast::<io::Error>() {
			Ok(err) => return (*err).into(),
			Err(err) => err,
		};

		let err = match err.downcast::<hyper::Error>() {
			Ok(err) => return (*err).into(),
			Err(err) => err,
		};

		let err = match err.downcast::<hyper::http::Error>() {
			Ok(err) => return (*err).into(),
			Err(err) => err,
		};

		if let Some(err) = Self::find_source::<io::Error>(&*err) {
			return io::Error::new(err.kind(), err.to_string()).into();
		}

		Self::Unknown(err)
	}

	fn find_source<'a, T>(err: &'a (dyn StdError + 'static)) -> Option<&'a T>
	where
		T: StdError + 'static,
	{
		if let Some(err) = err.downcast_ref::<T>() {
			return Some(err);
		}

		err.source().and_then(Self::find_source::<T>)
	}
}

impl From<EpoxyBoxError> for EpoxyError {
	fn from(value: EpoxyBoxError) -> Self {
		Self::from_box_error(value)
	}
}

impl From<EpoxyError> for JsValue {
	fn from(value: EpoxyError) -> Self {
		let cause = match &value {
			EpoxyError::JsError { cause, .. } => &cause.0,
			_ => &JsValue::UNDEFINED,
		};
		EpoxyError_new(&value.to_string(), cause)
	}
}

#[wasm_bindgen::prelude::wasm_bindgen(wasm_bindgen = wasm_bindgen, raw_module = "__wbindgen_placeholder__")]
extern "C" {
	fn __wbindgen_debug_string(js: &JsValue) -> String;
}

pub fn jsval_debug(val: impl Into<JsValue>) -> String {
	__wbindgen_debug_string(&val.into())
}

trait EpoxyJsValErrorExt<T> {
	fn js_invalid(self) -> Result<T, EpoxyError>;
	fn js_error(self) -> Result<T, EpoxyError>;
}
impl<T, E: Into<JsValue>> EpoxyJsValErrorExt<T> for Result<T, E> {
	fn js_error(self) -> Result<T, EpoxyError> {
		self.map_err(|x| EpoxyError::js_error(x))
	}

	fn js_invalid(self) -> Result<T, EpoxyError> {
		self.map_err(|x| EpoxyError::InvalidJsValue(jsval_debug(x)))
	}
}

trait EpoxyErrorExt<T> {
	fn invalid_dns_name(self, name: String) -> Result<T, EpoxyError>;
}
impl<T, E: std::fmt::Debug> EpoxyErrorExt<T> for Result<T, E> {
	fn invalid_dns_name(self, name: String) -> Result<T, EpoxyError> {
		self.map_err(|_| EpoxyError::InvalidDnsName(name))
	}
}

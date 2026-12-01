//! Turning a connect request into a connected upstream.

pub mod policy;

use std::fmt;

/// Why a connect request could not be served.
#[derive(Debug)]
pub enum ConnectError {
	/// Policy forbids this destination.
	Blocked,
	/// The request is malformed or for an unsupported stream type.
	Invalid,
	/// The host did not resolve to any usable address.
	Unreachable,
	/// Resolving or connecting failed.
	Failed(anyhow::Error),
}

impl fmt::Display for ConnectError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Blocked => write!(f, "destination is blocked"),
			Self::Invalid => write!(f, "invalid destination"),
			Self::Unreachable => write!(f, "destination did not resolve to any addresses"),
			Self::Failed(err) => write!(f, "failed to connect: {err:?}"),
		}
	}
}

//! What is sent to and received from the usage receiver. See the README for the endpoints.

use std::{net::IpAddr, sync::Arc};

use log::warn;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{registry::DEFAULT_KICK_REASON, user::UserId};

pub const VERSION: u32 = 1;

/// One usage push.
#[derive(Serialize)]
pub struct Batch<'a> {
	pub version: u32,
	/// Idempotency key: the receiver applies each batch once.
	#[serde(rename = "batch_id")]
	pub id: Uuid,
	pub server: &'a str,
	/// Random per process start.
	pub instance: Uuid,
	/// From 0 per instance, one more for each batch.
	pub seq: u64,
	pub period_start_ms: u64,
	pub period_end_ms: u64,
	pub users: Vec<UserUsage>,
}

/// What one user used during a batch's period.
#[derive(Serialize)]
pub struct UserUsage {
	/// The user's key, as in the stats and as the receiver names it back.
	pub user: String,
	#[serde(flatten)]
	pub id: WireUserId,
	/// Client → upstream bytes.
	pub up: u64,
	/// Upstream → client bytes.
	pub down: u64,
}

impl UserUsage {
	pub fn new(id: &UserId, (up, down): (u64, u64)) -> Self {
		Self {
			user: id.to_string(),
			id: id.into(),
			up,
			down,
		}
	}
}

/// A user id in structured form.
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum WireUserId {
	Password { name: String },
	Ip { addr: IpAddr, prefix: u8 },
	Client { id: Uuid },
}

impl From<&UserId> for WireUserId {
	fn from(id: &UserId) -> Self {
		match id {
			UserId::Password(name) => Self::Password { name: name.clone() },
			UserId::Ip { addr, prefix } => Self::Ip {
				addr: *addr,
				prefix: *prefix,
			},
			UserId::Client(id) => Self::Client { id: *id },
		}
	}
}

/// The body of a successful push response.
#[derive(Deserialize, Default)]
pub struct PushResponse {
	/// Users of the batch who are now over quota.
	#[serde(default)]
	pub disconnect: Vec<DisconnectEntry>,
}

#[derive(Deserialize)]
pub struct DisconnectEntry {
	pub user: String,
	pub reason: Option<String>,
	pub cache_secs: Option<u64>,
}

/// A user to disconnect, as the quota cache takes it.
#[derive(Debug, PartialEq, Eq)]
pub struct Disconnect {
	pub user: UserId,
	pub reason: Arc<str>,
	pub cache_secs: Option<u64>,
}

impl PushResponse {
	/// The entries whose user keys parse; the rest are logged and skipped.
	pub fn disconnects(self) -> Vec<Disconnect> {
		self.disconnect
			.into_iter()
			.filter_map(|entry| match entry.user.parse() {
				Ok(user) => Some(Disconnect {
					user,
					reason: entry
						.reason
						.as_deref()
						.unwrap_or(DEFAULT_KICK_REASON)
						.into(),
					cache_secs: entry.cache_secs,
				}),
				Err(err) => {
					warn!(
						"usage receiver asked to disconnect invalid user {:?}: {err}",
						entry.user
					);
					None
				}
			})
			.collect()
	}
}

/// Asks whether a connecting user is blocked.
#[derive(Serialize)]
pub struct CheckRequest<'a> {
	pub version: u32,
	pub server: &'a str,
	pub user: String,
	#[serde(flatten)]
	pub id: WireUserId,
}

impl<'a> CheckRequest<'a> {
	pub fn new(server: &'a str, id: &UserId) -> Self {
		Self {
			version: VERSION,
			server,
			user: id.to_string(),
			id: id.into(),
		}
	}
}

#[derive(Deserialize, Debug)]
pub struct CheckResponse {
	pub blocked: bool,
	pub reason: Option<String>,
	/// How long to reuse this answer, instead of the configured default.
	pub cache_secs: Option<u64>,
}

#[cfg(test)]
mod tests {
	use serde_json::{json, Value};

	use super::*;

	fn usage(key: &str) -> Value {
		serde_json::to_value(UserUsage::new(&key.parse().unwrap(), (1, 2))).unwrap()
	}

	#[test]
	fn user_usage_shapes() {
		assert_eq!(
			usage("user:alice"),
			json!({"user": "user:alice", "type": "password", "name": "alice", "up": 1, "down": 2})
		);
		assert_eq!(
			usage("ip:203.0.113.7"),
			json!({"user": "ip:203.0.113.7", "type": "ip", "addr": "203.0.113.7", "prefix": 32, "up": 1, "down": 2})
		);
		assert_eq!(
			usage("ip:2001:db8:1:2::/64"),
			json!({"user": "ip:2001:db8:1:2::/64", "type": "ip", "addr": "2001:db8:1:2::", "prefix": 64, "up": 1, "down": 2})
		);
		let id = Uuid::new_v4();
		assert_eq!(
			usage(&format!("client:{id}")),
			json!({"user": format!("client:{id}"), "type": "client", "id": id, "up": 1, "down": 2})
		);
	}

	#[test]
	fn check_request_shape() {
		let req = CheckRequest::new("eu-1", &"user:bob".parse().unwrap());
		assert_eq!(
			serde_json::to_value(req).unwrap(),
			json!({"version": 1, "server": "eu-1", "user": "user:bob", "type": "password", "name": "bob"})
		);
	}

	fn disconnects(body: &str) -> Vec<Disconnect> {
		serde_json::from_str::<PushResponse>(body)
			.unwrap()
			.disconnects()
	}

	#[test]
	fn push_response_parsing() {
		assert_eq!(disconnects("{}"), []);
		assert_eq!(disconnects(r#"{"disconnect": []}"#), []);
		assert_eq!(
			disconnects(
				r#"{"disconnect": [
					{"user": "user:alice", "reason": "monthly quota", "cache_secs": 300},
					{"user": "garbage"},
					{"user": "ip:2001:db8::5/64", "extra": true}
				], "unknown": 1}"#
			),
			[
				Disconnect {
					user: UserId::Password("alice".into()),
					reason: "monthly quota".into(),
					cache_secs: Some(300),
				},
				Disconnect {
					user: "ip:2001:db8::/64".parse().unwrap(),
					reason: DEFAULT_KICK_REASON.into(),
					cache_secs: None,
				},
			]
		);
	}

	#[test]
	fn check_response_parsing() {
		let res: CheckResponse = serde_json::from_str(r#"{"blocked": false}"#).unwrap();
		assert!(!res.blocked && res.reason.is_none() && res.cache_secs.is_none());

		let res: CheckResponse =
			serde_json::from_str(r#"{"blocked": true, "reason": "r", "cache_secs": 5, "x": 1}"#)
				.unwrap();
		assert!(res.blocked);
		assert_eq!(res.reason.as_deref(), Some("r"));
		assert_eq!(res.cache_secs, Some(5));
	}
}

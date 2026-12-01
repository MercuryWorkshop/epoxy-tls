//! Who a client is, for limiting and stats.

use std::{
	collections::HashMap,
	fmt,
	net::{IpAddr, Ipv6Addr},
	ops::Deref,
	sync::{Arc, LazyLock, Mutex, MutexGuard},
};

use uuid::Uuid;

use crate::{limit::Limiter, CONFIG};

/// The key clients share limits under.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum UserId {
	/// Authenticated with the password extension.
	Password(String),
	/// A non-loopback client address, IPv6 masked to `prefix` bits.
	Ip { addr: IpAddr, prefix: u8 },
	/// Nothing better is known; the client is its own user.
	Client(Uuid),
}

impl fmt::Display for UserId {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Password(user) => write!(f, "user:{user}"),
			Self::Ip {
				addr: addr @ IpAddr::V4(_),
				..
			}
			| Self::Ip { addr, prefix: 128 } => write!(f, "ip:{addr}"),
			Self::Ip { addr, prefix } => write!(f, "ip:{addr}/{prefix}"),
			Self::Client(id) => write!(f, "client:{id}"),
		}
	}
}

/// The password user if authenticated, else the client IP unless it is loopback (likely a local
/// reverse proxy without real-ip headers), else the client itself.
pub fn derive(
	password_user: Option<String>,
	ip: Option<IpAddr>,
	client: Uuid,
	v6_prefix: u8,
) -> UserId {
	if let Some(user) = password_user {
		return UserId::Password(user);
	}

	match ip.map(|x| x.to_canonical()) {
		Some(IpAddr::V4(addr)) if !addr.is_loopback() => UserId::Ip {
			addr: addr.into(),
			prefix: 32,
		},
		Some(IpAddr::V6(addr)) if !addr.is_loopback() => {
			let prefix = v6_prefix.min(128);
			let mask = u128::MAX
				.checked_shl(128 - u32::from(prefix))
				.unwrap_or(0);
			UserId::Ip {
				addr: Ipv6Addr::from_bits(addr.to_bits() & mask).into(),
				prefix,
			}
		}
		_ => UserId::Client(client),
	}
}

/// Limits shared by every stream of every client of a user.
pub struct Limits {
	/// Client → upstream.
	pub up: Option<Arc<Limiter>>,
	/// Upstream → client.
	pub down: Option<Arc<Limiter>>,
}

impl Limits {
	fn from_config() -> Self {
		let limiter = |rate: Option<u64>| rate.map(|x| Arc::new(Limiter::new(x)));
		Self {
			up: limiter(CONFIG.wisp.write_limit),
			down: limiter(CONFIG.wisp.read_limit),
		}
	}
}

pub struct UserEntry {
	pub id: UserId,
	pub limits: Limits,
}

struct Slot {
	user: Arc<UserEntry>,
	clients: usize,
}

static USERS: LazyLock<Mutex<HashMap<UserId, Slot>>> = LazyLock::new(Mutex::default);

fn users() -> MutexGuard<'static, HashMap<UserId, Slot>> {
	USERS.lock().expect("users lock was poisoned")
}

/// A client's membership in a user. The user is forgotten once its last client is gone.
pub struct UserHandle(Arc<UserEntry>);

pub fn acquire(id: UserId) -> UserHandle {
	let mut users = users();
	let slot = users.entry(id.clone()).or_insert_with(|| Slot {
		user: Arc::new(UserEntry {
			id,
			limits: Limits::from_config(),
		}),
		clients: 0,
	});
	slot.clients += 1;
	UserHandle(slot.user.clone())
}

impl Deref for UserHandle {
	type Target = UserEntry;

	fn deref(&self) -> &UserEntry {
		&self.0
	}
}

impl Drop for UserHandle {
	fn drop(&mut self) {
		let mut users = users();
		if let Some(slot) = users.get_mut(&self.0.id) {
			slot.clients -= 1;
			if slot.clients == 0 {
				users.remove(&self.0.id);
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn ip(s: &str) -> Option<IpAddr> {
		s.parse().ok()
	}

	#[test]
	fn precedence() {
		let client = Uuid::new_v4();
		assert_eq!(
			derive(Some("alice".into()), ip("1.2.3.4"), client, 64),
			UserId::Password("alice".into())
		);
		assert_eq!(
			derive(None, ip("1.2.3.4"), client, 64).to_string(),
			"ip:1.2.3.4"
		);
		assert_eq!(derive(None, None, client, 64), UserId::Client(client));
	}

	#[test]
	fn loopback_falls_back_to_client() {
		let client = Uuid::new_v4();
		for addr in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
			assert_eq!(
				derive(None, ip(addr), client, 64),
				UserId::Client(client),
				"{addr}"
			);
		}
	}

	#[test]
	fn ipv6_masking() {
		let client = Uuid::new_v4();
		let a = derive(None, ip("2001:db8:1:2::5"), client, 64);
		let b = derive(None, ip("2001:db8:1:2:ffff::6"), client, 64);
		assert_eq!(a, b);
		assert_eq!(a.to_string(), "ip:2001:db8:1:2::/64");

		assert_eq!(
			derive(None, ip("2001:db8::5"), client, 128).to_string(),
			"ip:2001:db8::5"
		);
		assert_eq!(
			derive(None, ip("2001:db8::5"), client, 0).to_string(),
			"ip:::/0"
		);
		// mapped addresses are treated as IPv4
		assert_eq!(
			derive(None, ip("::ffff:1.2.3.4"), client, 64).to_string(),
			"ip:1.2.3.4"
		);
	}

	#[test]
	fn registry_refcount() {
		let id = UserId::Client(Uuid::new_v4());
		let a = acquire(id.clone());
		let b = acquire(id.clone());
		assert!(Arc::ptr_eq(&a.0, &b.0));
		drop(a);
		assert!(users().contains_key(&id));
		drop(b);
		assert!(!users().contains_key(&id));
	}
}

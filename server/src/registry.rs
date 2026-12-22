//! Connected clients and their streams, for stats and limiting.

use std::{
	collections::HashMap,
	fmt,
	future::Future,
	net::IpAddr,
	sync::{
		atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
		Arc, LazyLock, Mutex, MutexGuard, OnceLock,
	},
	time::Instant,
};

use event_listener::Event;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use wisp_mux::packet::ConnectPacket;

use crate::{
	limit::{Dir, Lane},
	listener::PeerAddr,
	summary,
	upstream::{Upstream, UpstreamKind},
	user::{self, UserHandle, UserId},
	CONFIG,
};

/// Why a client was kicked, when no reason was given.
pub const DEFAULT_KICK_REASON: &str = "quota exceeded";

/// Why a client was kicked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kick {
	/// Its user is over quota, for this reason.
	Blocked(Arc<str>),
	/// The server is shutting down.
	Shutdown,
}

impl fmt::Display for Kick {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Blocked(reason) => f.write_str(reason),
			Self::Shutdown => f.write_str("server is shutting down"),
		}
	}
}

/// Byte counters. `up` is client → upstream, `down` is upstream → client.
#[derive(Default)]
pub struct Traffic {
	pub up: AtomicU64,
	pub down: AtomicU64,
}

impl Traffic {
	const fn new() -> Self {
		Self {
			up: AtomicU64::new(0),
			down: AtomicU64::new(0),
		}
	}

	pub fn get(&self) -> (u64, u64) {
		(self.up.load(Relaxed), self.down.load(Relaxed))
	}

	fn add(&self, (up, down): (u64, u64)) {
		self.up.fetch_add(up, Relaxed);
		self.down.fetch_add(down, Relaxed);
	}
}

pub enum ClientKind {
	Wisp,
	Wispnet,
	WsProxy { path: String, udp: bool },
}

impl fmt::Display for ClientKind {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Wisp => write!(f, "wisp"),
			Self::Wispnet => write!(f, "wispnet"),
			Self::WsProxy { path, udp: false } => write!(f, "wsproxy {path}"),
			Self::WsProxy { path, udp: true } => write!(f, "wsproxy {path} (udp)"),
		}
	}
}

pub struct ClientEntry {
	pub id: Uuid,
	pub kind: ClientKind,
	pub peer: PeerAddr,
	/// Real IP from proxy headers, else the peer IP.
	pub ip: Option<IpAddr>,
	pub since: Instant,
	user: OnceLock<UserHandle>,
	/// Streams this client opened.
	streams: Mutex<HashMap<Uuid, Arc<StreamEntry>>>,
	/// Streams other clients opened through this client's wispnet server.
	relayed: Mutex<HashMap<Uuid, Arc<StreamEntry>>>,
	/// How many streams this client has opened.
	opened: AtomicU64,
	/// Traffic of this client's finished streams.
	closed: Traffic,
	/// Cancelled to disconnect the client; its handler closes it with `kick_reason`.
	kick: CancellationToken,
	kick_reason: OnceLock<Kick>,
}

pub struct StreamEntry {
	pub requested: ConnectPacket,
	pub resolved: ConnectPacket,
	pub since: Instant,
	pub traffic: Traffic,
}

static CLIENTS: LazyLock<Mutex<HashMap<Uuid, Arc<ClientEntry>>>> = LazyLock::new(Mutex::default);
/// Set by [`shut_down`], after which clients are kicked as they register. Only touched with
/// `CLIENTS` locked, so no client registers unkicked after it is set.
static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);
/// Notified when the last connected client disconnects.
static EMPTIED: Event = Event::new();
/// Traffic of disconnected clients.
static RETIRED: Traffic = Traffic::new();
/// Clients that disconnected since the usage pusher last looked. `None` while nothing pushes
/// usage, so nothing piles up.
static DEPARTED: Mutex<Option<Vec<Departed>>> = Mutex::new(None);

/// A disconnected client's final traffic.
pub struct Departed {
	pub id: Uuid,
	pub user: Option<UserId>,
	pub traffic: (u64, u64),
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
	mutex.lock().expect("registry lock was poisoned")
}

pub fn register_client(kind: ClientKind, peer: PeerAddr, real_ip: Option<IpAddr>) -> ClientGuard {
	let ip = real_ip.or_else(|| peer.ip());
	let entry = Arc::new(ClientEntry {
		id: Uuid::new_v4(),
		kind,
		peer,
		ip,
		since: Instant::now(),
		user: OnceLock::new(),
		streams: Mutex::default(),
		relayed: Mutex::default(),
		opened: AtomicU64::new(0),
		closed: Traffic::default(),
		kick: CancellationToken::new(),
		kick_reason: OnceLock::new(),
	});
	let mut clients = lock(&CLIENTS);
	if SHUTTING_DOWN.load(Relaxed) {
		entry.kick(Kick::Shutdown);
	}
	clients.insert(entry.id, entry.clone());
	drop(clients);
	summary::count_client();
	ClientGuard(entry)
}

/// Connected clients and the traffic of disconnected ones, read together so bytes are never
/// counted in both or neither.
pub fn snapshot() -> (Vec<Arc<ClientEntry>>, (u64, u64)) {
	let clients = lock(&CLIENTS);
	(clients.values().cloned().collect(), RETIRED.get())
}

/// Starts keeping disconnected clients' final traffic for [`usage_snapshot`].
pub fn track_departures() {
	lock(&DEPARTED).get_or_insert_with(Vec::new);
}

/// Connected clients and the clients that disconnected since the last call, read together so a
/// client is in exactly one of them.
pub fn usage_snapshot() -> (Vec<Arc<ClientEntry>>, Vec<Departed>) {
	let clients = lock(&CLIENTS);
	let departed = lock(&DEPARTED)
		.as_mut()
		.map_or_else(Vec::new, std::mem::take);
	(clients.values().cloned().collect(), departed)
}

/// Kicks every connected client, and every client that connects from now on, for the server
/// shutting down. Returns how many were connected.
pub fn shut_down() -> usize {
	let clients = lock(&CLIENTS);
	SHUTTING_DOWN.store(true, Relaxed);
	for client in clients.values() {
		client.kick(Kick::Shutdown);
	}
	clients.len()
}

/// How many clients are connected.
pub fn connected() -> usize {
	lock(&CLIENTS).len()
}

/// Resolves once no client is connected.
pub async fn emptied() {
	loop {
		// listening before looking, so a disconnect in between is not missed
		let listener = EMPTIED.listen();
		if lock(&CLIENTS).is_empty() {
			return;
		}
		listener.await;
	}
}

/// Kicks every connected client of the given users. Returns how many were kicked.
pub fn kick_users(users: &HashMap<UserId, Arc<str>>) -> usize {
	if !users.keys().any(user::is_live) {
		return 0;
	}

	let clients = lock(&CLIENTS);
	let mut kicked = 0;
	for client in clients.values() {
		if let Some(reason) = client.user().and_then(|x| users.get(&x.id)) {
			client.kick(Kick::Blocked(reason.clone()));
			kicked += 1;
		}
	}
	kicked
}

impl ClientEntry {
	/// Settles which user this client belongs to. Called once identity is known (after the wisp
	/// handshake for password users).
	pub fn attach_user(&self, password_user: Option<String>) {
		let id = user::derive(
			password_user,
			self.ip,
			self.id,
			CONFIG.server.ipv6_user_prefix,
		);
		// a second attach drops the new handle, releasing it again
		let _ = self.user.set(user::acquire(id));
	}

	pub fn user(&self) -> Option<&UserHandle> {
		self.user.get()
	}

	/// Disconnects this client: its handler closes it, giving `reason` where the protocol can.
	/// The first reason given is kept.
	pub fn kick(&self, reason: Kick) {
		let _ = self.kick_reason.set(reason);
		self.kick.cancel();
	}

	pub fn is_kicked(&self) -> bool {
		self.kick.is_cancelled()
	}

	/// Resolves with the reason once the client is kicked.
	pub async fn kicked(&self) -> Kick {
		self.kick.cancelled().await;
		self.kick_reason()
	}

	pub fn kick_reason(&self) -> Kick {
		self.kick_reason
			.get()
			.cloned()
			.unwrap_or_else(|| Kick::Blocked(DEFAULT_KICK_REASON.into()))
	}

	pub fn open_stream(
		self: &Arc<Self>,
		requested: ConnectPacket,
		upstream: &Upstream,
	) -> StreamHandle {
		let id = Uuid::new_v4();
		let entry = Arc::new(StreamEntry {
			requested,
			resolved: upstream.resolved.clone(),
			since: Instant::now(),
			traffic: Traffic::default(),
		});

		lock(&self.streams).insert(id, entry.clone());
		self.opened.fetch_add(1, Relaxed);
		summary::count_stream();
		let relay = match &upstream.kind {
			UpstreamKind::Wispnet { server, .. } => {
				lock(&server.relayed).insert(id, entry.clone());
				Some(server.clone())
			}
			_ => None,
		};

		StreamHandle {
			id,
			entry,
			owner: self.clone(),
			relay,
		}
	}

	/// Bytes of this client's finished and live streams.
	pub fn traffic(&self) -> (u64, u64) {
		let streams = lock(&self.streams);
		let (mut up, mut down) = self.closed.get();
		for stream in streams.values() {
			let (u, d) = stream.traffic.get();
			up += u;
			down += d;
		}
		(up, down)
	}

	/// How many streams this client has opened, including finished ones.
	pub fn opened(&self) -> u64 {
		self.opened.load(Relaxed)
	}

	/// How many streams this client has open.
	pub fn stream_count(&self) -> usize {
		lock(&self.streams).len()
	}

	pub fn streams(&self) -> Vec<(Uuid, Arc<StreamEntry>)> {
		lock(&self.streams)
			.iter()
			.map(|(id, x)| (*id, x.clone()))
			.collect()
	}

	pub fn relayed(&self) -> Vec<(Uuid, Arc<StreamEntry>)> {
		lock(&self.relayed)
			.iter()
			.map(|(id, x)| (*id, x.clone()))
			.collect()
	}
}

/// Keeps a client registered while held.
pub struct ClientGuard(Arc<ClientEntry>);

impl ClientGuard {
	pub fn entry(&self) -> &Arc<ClientEntry> {
		&self.0
	}
}

impl Drop for ClientGuard {
	fn drop(&mut self) {
		let mut clients = lock(&CLIENTS);
		clients.remove(&self.0.id);
		let traffic = self.0.traffic();
		RETIRED.add(traffic);
		if let Some(departed) = lock(&DEPARTED).as_mut() {
			departed.push(Departed {
				id: self.0.id,
				user: self.0.user().map(|x| x.id.clone()),
				traffic,
			});
		}
		let empty = clients.is_empty();
		drop(clients);
		if empty {
			EMPTIED.notify(usize::MAX);
		}
	}
}

/// Keeps a stream registered while held.
pub struct StreamHandle {
	id: Uuid,
	entry: Arc<StreamEntry>,
	owner: Arc<ClientEntry>,
	relay: Option<Arc<ClientEntry>>,
}

impl StreamHandle {
	pub fn id(&self) -> Uuid {
		self.id
	}

	/// Counters and limits for each direction, limited by the opening client's user.
	pub fn lanes(&self) -> (Lane, Lane) {
		let limits = self.owner.user().map(|x| &x.limits);
		(
			Lane::new(
				self.entry.clone(),
				Dir::Up,
				limits.and_then(|x| x.up.clone()),
			),
			Lane::new(
				self.entry.clone(),
				Dir::Down,
				limits.and_then(|x| x.down.clone()),
			),
		)
	}

	/// The client that opened the stream.
	pub fn owner(&self) -> &ClientEntry {
		&self.owner
	}

	pub fn entry(&self) -> &Arc<StreamEntry> {
		&self.entry
	}

	/// Resolves with the reason once the opening client is kicked.
	pub fn kicked(&self) -> impl Future<Output = Kick> + Send + '_ {
		self.owner.kicked()
	}
}

impl Drop for StreamHandle {
	fn drop(&mut self) {
		{
			let mut streams = lock(&self.owner.streams);
			streams.remove(&self.id);
			self.owner.closed.add(self.entry.traffic.get());
		}
		if let Some(relay) = &self.relay {
			lock(&relay.relayed).remove(&self.id);
		}
	}
}

#[cfg(test)]
pub mod tests {
	use std::{net::SocketAddr, time::Duration};

	use super::*;

	/// A registered loopback wisp client of password user `user`.
	pub fn client(user: &str) -> ClientGuard {
		let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
		let guard = register_client(ClientKind::Wisp, PeerAddr::Tcp(addr), None);
		guard.entry().attach_user(Some(user.to_string()));
		guard
	}

	/// A user name no other test uses, since the registry is shared.
	pub fn unique_user() -> String {
		format!("test-{}", Uuid::new_v4())
	}

	#[tokio::test]
	async fn kick_keeps_the_first_reason() {
		let guard = client(&unique_user());
		let client = guard.entry();
		assert!(!client.is_kicked());
		assert_eq!(
			client.kick_reason(),
			Kick::Blocked(DEFAULT_KICK_REASON.into())
		);

		client.kick(Kick::Blocked("first".into()));
		client.kick(Kick::Shutdown);
		assert!(client.is_kicked());
		let reason = tokio::time::timeout(Duration::from_secs(1), client.kicked())
			.await
			.unwrap();
		assert_eq!(reason, Kick::Blocked("first".into()));
	}

	#[test]
	fn kick_users_only_kicks_listed_users() {
		let (alice, bob) = (unique_user(), unique_user());
		let a1 = client(&alice);
		let a2 = client(&alice);
		let b = client(&bob);

		let users = HashMap::from([(UserId::Password(alice), Arc::<str>::from("over"))]);
		assert_eq!(kick_users(&users), 2);
		assert!(a1.entry().is_kicked() && a2.entry().is_kicked());
		assert_eq!(a1.entry().kick_reason(), Kick::Blocked("over".into()));
		assert!(!b.entry().is_kicked());

		let nobody = HashMap::from([(UserId::Password(unique_user()), Arc::<str>::from("x"))]);
		assert_eq!(kick_users(&nobody), 0);
	}

	#[test]
	fn departures_are_reported_once() {
		track_departures();
		let user = unique_user();
		let guard = client(&user);
		let id = guard.entry().id;

		let (live, departed) = usage_snapshot();
		assert!(live.iter().any(|x| x.id == id));
		assert!(!departed.iter().any(|x| x.id == id));
		drop(live);

		drop(guard);
		let (live, departed) = usage_snapshot();
		assert!(!live.iter().any(|x| x.id == id));
		let mine: Vec<_> = departed.iter().filter(|x| x.id == id).collect();
		assert_eq!(mine.len(), 1);
		assert_eq!(mine[0].user, Some(UserId::Password(user)));
		assert_eq!(mine[0].traffic, (0, 0));

		let (_, departed) = usage_snapshot();
		assert!(!departed.iter().any(|x| x.id == id));
	}
}

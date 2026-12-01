//! Connected clients and their streams, for stats and limiting.

use std::{
	collections::HashMap,
	fmt,
	net::IpAddr,
	sync::{
		atomic::{AtomicU64, Ordering::Relaxed},
		Arc, LazyLock, Mutex, MutexGuard, OnceLock,
	},
	time::Instant,
};

use uuid::Uuid;
use wisp_mux::packet::ConnectPacket;

use crate::{
	limit::{Dir, Lane},
	listener::PeerAddr,
	upstream::{Upstream, UpstreamKind},
	user::{self, UserHandle},
	CONFIG,
};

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
	/// Traffic of this client's finished streams.
	closed: Traffic,
}

pub struct StreamEntry {
	pub requested: ConnectPacket,
	pub resolved: ConnectPacket,
	pub since: Instant,
	pub traffic: Traffic,
}

static CLIENTS: LazyLock<Mutex<HashMap<Uuid, Arc<ClientEntry>>>> = LazyLock::new(Mutex::default);
/// Traffic of disconnected clients.
static RETIRED: Traffic = Traffic::new();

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
		closed: Traffic::default(),
	});
	lock(&CLIENTS).insert(entry.id, entry.clone());
	ClientGuard(entry)
}

/// Connected clients and the traffic of disconnected ones, read together so bytes are never
/// counted in both or neither.
pub fn snapshot() -> (Vec<Arc<ClientEntry>>, (u64, u64)) {
	let clients = lock(&CLIENTS);
	(clients.values().cloned().collect(), RETIRED.get())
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
		RETIRED.add(self.0.traffic());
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

	pub fn entry(&self) -> &Arc<StreamEntry> {
		&self.entry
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

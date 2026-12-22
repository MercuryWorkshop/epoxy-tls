use std::collections::{BTreeMap, HashMap};

use serde::Serialize;
use wisp_mux::packet::{ConnectPacket, StreamType};

use crate::{
	probe,
	registry::{self, ClientEntry, StreamEntry},
	CONFIG, STOP_ACCEPTING,
};

pub fn format_stream_type(stream_type: StreamType) -> &'static str {
	match stream_type {
		StreamType::Tcp => "tcp",
		StreamType::Udp => "udp",
		#[cfg(feature = "twisp")]
		StreamType::Other(crate::handle::wisp::twisp::STREAM_TYPE) => "twisp",
		StreamType::Other(_) => "unknown",
	}
}

pub fn format_packet(packet: &ConnectPacket) -> String {
	format!("{}:{}", packet.host, packet.port)
}

#[derive(Serialize)]
struct MemoryStats {
	active: usize,
	allocated: usize,
	mapped: usize,
	metadata: usize,
	resident: usize,
	retained: usize,
}

#[derive(Serialize, Default)]
struct TrafficStats {
	up: u64,
	down: u64,
}

impl From<(u64, u64)> for TrafficStats {
	fn from((up, down): (u64, u64)) -> Self {
		Self { up, down }
	}
}

#[derive(Serialize)]
struct StreamStats {
	#[serde(rename = "type")]
	stream_type: &'static str,
	requested: String,
	resolved: String,
	age_secs: u64,
	#[serde(flatten)]
	traffic: TrafficStats,
}

impl From<&StreamEntry> for StreamStats {
	fn from(stream: &StreamEntry) -> Self {
		Self {
			stream_type: format_stream_type(stream.requested.stream_type),
			requested: format_packet(&stream.requested),
			resolved: format_packet(&stream.resolved),
			age_secs: stream.since.elapsed().as_secs(),
			traffic: stream.traffic.get().into(),
		}
	}
}

#[derive(Serialize)]
struct ClientStats {
	kind: String,
	addr: String,
	ip: Option<String>,
	user: Option<String>,
	age_secs: u64,
	/// Disconnected for being over quota, and closing.
	kicked: bool,
	#[serde(flatten)]
	traffic: TrafficStats,
	streams: HashMap<String, StreamStats>,
	relayed: HashMap<String, StreamStats>,
}

impl From<&ClientEntry> for ClientStats {
	fn from(client: &ClientEntry) -> Self {
		let streams = |list: Vec<(uuid::Uuid, std::sync::Arc<StreamEntry>)>| {
			list.into_iter()
				.map(|(id, stream)| (id.to_string(), StreamStats::from(&*stream)))
				.collect()
		};
		Self {
			kind: client.kind.to_string(),
			addr: client.peer.to_string(),
			ip: client.ip.map(|x| x.to_string()),
			user: client.user().map(|x| x.id.to_string()),
			age_secs: client.since.elapsed().as_secs(),
			kicked: client.is_kicked(),
			traffic: client.traffic().into(),
			streams: streams(client.streams()),
			relayed: streams(client.relayed()),
		}
	}
}

#[derive(Serialize, Default)]
struct UserStats {
	clients: Vec<String>,
	#[serde(flatten)]
	traffic: TrafficStats,
}

#[derive(Serialize)]
struct DetailedServerStats {
	config: String,
	users: BTreeMap<String, UserStats>,
	clients: HashMap<String, ClientStats>,
}

#[derive(Serialize)]
struct StatusStats {
	/// Whether SIGUSR2 was received: the server has stopped accepting connections, and exits
	/// once its clients have closed or `graceful_shutdown_timeout` has passed.
	shutting_down: bool,
	/// `None` unless `server.health_probe` is set.
	probe: Option<probe::ProbeStats>,
}

#[derive(Serialize)]
struct ServerStats {
	status: StatusStats,
	/// All traffic since startup.
	totals: TrafficStats,
	memory: MemoryStats,
	detailed: Option<DetailedServerStats>,
}

/// The stats as JSON, over several lines if `pretty`.
pub fn generate_stats(pretty: bool) -> anyhow::Result<String> {
	use tikv_jemalloc_ctl::stats::{active, allocated, mapped, metadata, resident, retained};
	tikv_jemalloc_ctl::epoch::advance()?;

	let memory = MemoryStats {
		active: active::read()?,
		allocated: allocated::read()?,
		mapped: mapped::read()?,
		metadata: metadata::read()?,
		resident: resident::read()?,
		retained: retained::read()?,
	};

	let (entries, retired) = registry::snapshot();

	let mut totals = TrafficStats::from(retired);

	let detailed = CONFIG
		.server
		.stats_endpoint_detailed
		.then(|| {
			let mut users: BTreeMap<String, UserStats> = BTreeMap::new();
			let mut clients = HashMap::with_capacity(entries.len());
			for entry in &entries {
				let stats = ClientStats::from(&**entry);

				totals.up += stats.traffic.up;
				totals.down += stats.traffic.down;
				if let Some(user) = &stats.user {
					let user = users.entry(user.clone()).or_default();
					user.clients.push(entry.id.to_string());
					user.traffic.up += stats.traffic.up;
					user.traffic.down += stats.traffic.down;
				}

				clients.insert(entry.id.to_string(), stats);
			}

			anyhow::Ok(DetailedServerStats {
				config: CONFIG.ser()?,
				users,
				clients,
			})
		})
		.transpose()?;

	let stats = ServerStats {
		status: StatusStats {
			shutting_down: STOP_ACCEPTING.is_cancelled(),
			probe: probe::stats(),
		},
		totals,
		memory,
		detailed,
	};

	Ok(if pretty {
		serde_json::to_string_pretty(&stats)?
	} else {
		serde_json::to_string(&stats)?
	})
}

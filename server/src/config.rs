use std::{
	collections::HashMap,
	net::{IpAddr, SocketAddr, ToSocketAddrs},
	ops::RangeInclusive,
	path::PathBuf,
	sync::{Arc, LazyLock},
	time::Duration,
};

use anyhow::{bail, ensure, Context};
use cfg_if::cfg_if;
use clap::{Parser, ValueEnum};
use log::{warn, LevelFilter};
use regex::RegexSet;
use serde::{de::Error as _, Deserialize, Deserializer, Serialize, Serializer};
use wisp_mux::{
	extensions::{
		cert::{CertAuthProtocolExtension, CertAuthProtocolExtensionBuilder},
		motd::MotdProtocolExtensionBuilder,
		password::{PasswordProtocolExtension, PasswordProtocolExtensionBuilder},
		udp::UdpProtocolExtensionBuilder,
		AnyProtocolExtensionBuilder,
	},
	timer::TokioTimer,
	MuxOptions, WispV2Handshake,
};

use crate::{handle::wisp::utils::get_certificates_from_paths, CLI, CONFIG, RESOLVER};

pub const VERSION_STRING: &str = concat!(
	"git ",
	env!("VERGEN_GIT_SHA"),
	", dirty ",
	env!("VERGEN_GIT_DIRTY"),
	", compiled with rustc ",
	env!("VERGEN_RUSTC_SEMVER"),
	" on ",
	env!("VERGEN_RUSTC_HOST_TRIPLE")
);

#[derive(Serialize, Deserialize, Default, Debug, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum SocketType {
	/// TCP socket listener.
	#[default]
	Tcp,
	/// TCP socket listener with TLS.
	TlsTcp,
	/// Unix socket listener.
	Unix,
	/// Unix socket listener with TLS.
	TlsUnix,
	/// File "socket" "listener".
	/// "Accepts" a "connection" immediately.
	File,
}

#[derive(Serialize, Deserialize, Default, Debug)]
#[serde(rename_all = "lowercase")]
pub enum SocketTransport {
	/// WebSocket transport.
	#[default]
	WebSocket,
	/// Little-endian u32 length-delimited codec. See
	/// [tokio-util](https://docs.rs/tokio-util/latest/tokio_util/codec/length_delimited/index.html)
	/// for more information.
	LengthDelimitedLe,
}

#[derive(Serialize, Deserialize, Default, Debug)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeFlavor {
	/// Single-threaded tokio runtime.
	SingleThread,
	/// Multi-threaded tokio runtime.
	#[default]
	MultiThread,
	/// Alternate multi-threaded tokio runtime.
	#[cfg(tokio_unstable)]
	MultiThreadAlt,
	/// Thread-per-core tokio runtimes.
	ThreadPerCore,
}

impl RuntimeFlavor {
	pub fn is_thread_per_core(&self) -> bool {
		match self {
			Self::ThreadPerCore => true,
			_ => false,
		}
	}
}

pub type BindAddr = (SocketType, String);

#[derive(Serialize, Deserialize, Debug)]
#[serde(untagged)]
pub enum StatsEndpoint {
	/// Stats on the same listener as the Wisp server.
	SameServer(String),
	/// Stats on this address and socket type.
	SeparateServer(BindAddr),
}

/// The header the proxy in front of the server puts the client address in.
#[derive(Serialize, Deserialize, Default, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RealIpHeader {
	/// `X-Forwarded-For`, taking the entry `real_ip_trusted_hops` from the right. Entries a
	/// client sends itself end up further left, so this holds whatever the client sends.
	#[default]
	XForwardedFor,
	/// `X-Real-IP`, as a whole. Only safe if the proxy always sets it, replacing any the client
	/// sent: otherwise the client picks the address it is limited and counted under.
	XRealIp,
}

/// What to do with a new connection when the quota check fails.
#[derive(Serialize, Deserialize, Default, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CheckErrorPolicy {
	/// Let the client in.
	#[default]
	Allow,
	/// Turn the client away.
	Deny,
}

/// Pushing per-user usage to an outside service, which can have users over their quota
/// disconnected. See the README for the endpoints it has to implement.
#[derive(Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StatsPushConfig {
	/// URL usage batches are sent to (http or https).
	pub url: String,
	/// URL each new connection's user is checked against before it may proceed (http or https).
	/// Unset to only disconnect users named in push responses.
	pub check_url: Option<String>,
	/// Seconds between pushes.
	pub interval: u64,
	/// Seconds before a push is given up on; it is sent again at the next interval.
	pub timeout: u64,
	/// Seconds before a quota check is given up on, which `on_check_error` then decides.
	/// Connecting clients wait for it when their user has no cached answer.
	pub check_timeout: u64,
	/// What to do with a connection whose quota check failed.
	pub on_check_error: CheckErrorPolicy,
	/// Seconds a user is let in without asking again after a check says it is not blocked.
	pub allowed_cache: u64,
	/// Seconds a user is turned away without asking again after a check or a push response
	/// says it is blocked.
	pub blocked_cache: u64,
	/// Seconds to spend pushing the last batch on SIGTERM, SIGINT or SIGUSR2.
	pub shutdown_timeout: u64,
	/// Name of this server in pushes and checks, to tell several apart.
	pub server_name: String,
	/// Sent as `Authorization: Bearer <token>` to both URLs, or as is in `token_header`. Never
	/// serialized, so it stays out of the stats output.
	#[serde(skip_serializing)]
	pub token: Option<String>,
	/// Header to send `token` in, as is, instead of `Authorization: Bearer`.
	pub token_header: Option<String>,
}

/// Checking the path streams take out of the server by fetching a URL through it every so
/// often. The result is in the stats' `status.probe`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HealthProbeConfig {
	/// URL to `GET` (http or https). It is resolved like stream destinations (with `dns_servers`
	/// and `resolve_ipv6`) and fetched over `socks5_server` if that is set, but the stream
	/// destination rules (hosts, ports, address ranges) do not apply to it. Any `2xx` or `3xx`
	/// answer is a success.
	pub url: String,
	/// Seconds between probes. The first is sent at startup.
	pub interval: u64,
	/// Seconds before a probe is given up on, counting every step from resolving the host to
	/// the answer's status line.
	pub timeout: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
	/// Address and socket type to listen on.
	pub bind: BindAddr,
	/// Transport to listen on.
	pub transport: SocketTransport,
	/// Whether or not to resolve and connect to IPV6 upstream addresses.
	pub resolve_ipv6: bool,
	/// Whether or not to enable TCP nodelay on client TCP streams.
	pub tcp_nodelay: bool,
	/// Whether or not to set "raw mode" for the file.
	pub file_raw_mode: bool,
	/// Keypair (public, private) in PEM format for TLS.
	pub tls_keypair: Option<[PathBuf; 2]>,

	/// Where to listen for stats requests over HTTP.
	pub stats_endpoint: Option<StatsEndpoint>,
	/// Whether to include config, users, and clients info in the endpoint.
	pub stats_endpoint_detailed: bool,
	/// Where to push per-user usage, and check users' quotas.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub stats_push: Option<StatsPushConfig>,
	/// URL to fetch through the forwarding path every so often, to show its health in the stats.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub health_probe: Option<HealthProbeConfig>,

	/// Whether to take the client address from `real_ip_header`, set by a proxy in front of the
	/// server. Clients are limited and counted by this address.
	pub use_real_ip_headers: bool,
	/// Which header to take the client address from. The other one is ignored.
	pub real_ip_header: RealIpHeader,
	/// Number of trusted proxies that append to X-Forwarded-For between the client and this
	/// server, not counting the one that connects to us. The client address is taken this many
	/// entries from the right (0 = the last entry). Unused with `x-real-ip`.
	pub real_ip_trusted_hops: usize,
	/// IPv6 clients are grouped into one user (for limits and stats) per prefix of this many
	/// bits, since a single client usually controls a whole /64. At most 128.
	pub ipv6_user_prefix: u8,
	/// String sent to a request that is not a websocket upgrade request.
	pub non_ws_response: String,

	/// Max WebSocket message size that can be recieved.
	pub max_message_size: usize,
	/// Seconds between WebSocket pings sent to wisp clients, which keep proxies in front of the
	/// server (and clients) from closing connections that have gone idle. Unset to send none.
	pub websocket_keepalive: Option<u64>,
	/// Seconds to wait on SIGUSR2 for disconnected clients to finish closing before the last
	/// usage push and exit.
	pub graceful_shutdown_timeout: u64,

	/// Server log level. See the README for what is logged at each, and for the log of every
	/// stream.
	pub log_level: LevelFilter,
	/// Runtime type.
	pub runtime: RuntimeFlavor,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProtocolExtension {
	/// Wisp version 2 UDP protocol extension.
	Udp,
	/// Wisp version 2 MOTD protocol extension.
	Motd,
	/// Unofficial Wispnet-like protocol extension.
	Wispnet,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProtocolExtensionAuth {
	/// Wisp version 2 password authentication protocol extension.
	Password,
	/// Wisp version 2 certificate authentication protocol extension.
	Certificate,
}

/// Accepts integers, and floats as older configs wrote them (`inf` meaning no limit).
#[doc(hidden)]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn de_limit<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u64>, D::Error> {
	#[derive(Deserialize)]
	#[serde(untagged)]
	enum Limit {
		Int(u64),
		Float(f64),
	}

	Ok(match Option::<Limit>::deserialize(deserializer)? {
		Some(Limit::Int(0)) => return Err(D::Error::custom("limit must be positive")),
		Some(Limit::Int(x)) => Some(x),
		Some(Limit::Float(x)) if x.is_infinite() && x > 0.0 => None,
		Some(Limit::Float(x)) if x >= 1.0 => Some(x.round() as u64),
		Some(Limit::Float(_)) => return Err(D::Error::custom("limit must be positive")),
		None => None,
	})
}

/// The users without their passwords, since the config is shown in the stats and logs.
#[doc(hidden)]
fn ser_users<S: Serializer>(
	users: &HashMap<String, String>,
	serializer: S,
) -> Result<S::Ok, S::Error> {
	serializer.collect_map(users.keys().map(|user| (user, "<redacted>")))
}

#[doc(hidden)]
fn default_motd() -> String {
	format!("epoxy_server ({VERSION_STRING})")
}

#[doc(hidden)]
fn is_default_motd(str: &String) -> bool {
	*str == default_motd()
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WispConfig {
	/// Allow legacy wsproxy connections.
	pub allow_wsproxy: bool,
	/// Buffer size advertised to the client.
	pub buffer_size: u32,
	/// Prefix of Wisp server. Do NOT add a trailing slash here.
	pub prefix: String,

	/// Whether or not to use Wisp version 2.
	pub wisp_v2: bool,
	/// Wisp version 2 extensions advertised.
	pub extensions: Vec<ProtocolExtension>,
	/// Wisp version 2 authentication extension advertised.
	pub auth_extension: Option<ProtocolExtensionAuth>,

	/// Handshake timeout length in seconds
	pub handshake_timeout: Option<u64>,

	/// Download limit (upstream → client) in bytes/second, shared by all wisp and wsproxy
	/// streams of a user. Users are password-extension users, else client IPs, else single
	/// clients. Unset for no limit.
	#[serde(deserialize_with = "de_limit", skip_serializing_if = "Option::is_none")]
	pub read_limit: Option<u64>,
	/// Upload limit (client → upstream) in bytes/second, shared like `read_limit`.
	#[serde(deserialize_with = "de_limit", skip_serializing_if = "Option::is_none")]
	pub write_limit: Option<u64>,

	#[serde(
		skip_serializing_if = "HashMap::is_empty",
		serialize_with = "ser_users"
	)]
	/// Wisp version 2 password authentication extension username/passwords. The passwords are
	/// left out of the stats.
	pub password_extension_users: HashMap<String, String>,
	pub password_extension_required: bool,
	#[serde(skip_serializing_if = "Vec::is_empty")]
	/// Wisp version 2 certificate authentication extension public ed25519 pem keys.
	pub certificate_extension_keys: Vec<PathBuf>,
	pub certificate_extension_required: bool,

	#[serde(skip_serializing_if = "is_default_motd")]
	/// Wisp version 2 MOTD extension message.
	pub motd_extension: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StreamConfig {
	/// Whether or not to enable TCP nodelay.
	pub tcp_nodelay: bool,
	/// Size of the largest read from a TCP upstream, which is also the most data sent to the
	/// client in one packet. Reads start small and grow to this on streams that keep them full.
	pub buffer_size: usize,
	/// Whether or not to close a TCP upstream with a reset when the client closes its stream. A
	/// socket that is closed normally from this end holds its local port for a minute more
	/// (`TIME_WAIT`), which makes new connections slow or impossible when streams to one
	/// destination are opened and closed quickly; a reset lets go of the port at once. The
	/// upstream is sent the end of the stream first and the reset after it, and only once it
	/// has acknowledged everything the client sent (otherwise the close is a normal one), so no
	/// data is lost on the way. An upstream that goes on to write to the stream gets an error,
	/// and systems other than Linux may report the reset instead of the end of the stream.
	/// Linux only.
	pub reset_on_close: bool,

	/// Whether or not to allow Wisp clients to create UDP streams.
	pub allow_udp: bool,
	/// Whether or not to enable nonstandard legacy wsproxy UDP streams.
	pub allow_wsproxy_udp: bool,
	/// Whether or not to allow `TWisp` streams.
	#[cfg(feature = "twisp")]
	pub allow_twisp: bool,

	/// DNS servers to resolve with. Will default to system configuration.
	pub dns_servers: Vec<IpAddr>,
	/// Socks5 server to use as a proxy for streams. Currently requires a server with authentication
	/// disabled. Epoxy still does its own DNS resolution too.
	pub socks5_server: Option<String>,

	/// Whether or not to allow connections to IP addresses.
	pub allow_direct_ip: bool,
	/// Whether or not to allow connections to loopback IP addresses.
	pub allow_loopback: bool,
	/// Whether or not to allow connections to multicast IP addresses.
	pub allow_multicast: bool,

	/// Whether or not to allow connections to globally-routable IP addresses.
	pub allow_global: bool,
	/// Whether or not to allow connections to non-globally-routable IP addresses.
	pub allow_non_global: bool,

	/// Regex whitelist of hosts for TCP connections.
	pub allow_tcp_hosts: Vec<String>,
	/// Regex blacklist of hosts for TCP connections.
	pub block_tcp_hosts: Vec<String>,

	/// Regex whitelist of hosts for UDP connections.
	pub allow_udp_hosts: Vec<String>,
	/// Regex blacklist of hosts for UDP connections.
	pub block_udp_hosts: Vec<String>,

	/// Regex whitelist of hosts.
	pub allow_hosts: Vec<String>,
	/// Regex blacklist of hosts.
	pub block_hosts: Vec<String>,

	/// Range whitelist of ports. Format is `[lower_bound, upper_bound]`.
	pub allow_ports: Vec<Vec<u16>>,
	/// Range blacklist of ports. Format is `[lower_bound, upper_bound]`.
	pub block_ports: Vec<Vec<u16>>,
}

#[derive(Debug, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
	/// Server-specific config.
	pub server: ServerConfig,
	/// Wisp-specific configuration.
	pub wisp: WispConfig,
	/// Individual stream-specific configuration.
	pub stream: StreamConfig,
}

#[doc(hidden)]
#[derive(Debug)]
struct ConfigCache {
	pub blocked_ports: Vec<RangeInclusive<u16>>,
	pub allowed_ports: Vec<RangeInclusive<u16>>,

	pub allowed_hosts: RegexSet,
	pub blocked_hosts: RegexSet,

	pub allowed_tcp_hosts: RegexSet,
	pub blocked_tcp_hosts: RegexSet,

	pub allowed_udp_hosts: RegexSet,
	pub blocked_udp_hosts: RegexSet,

	pub socks5_server: Option<SocketAddr>,
}

#[doc(hidden)]
static CONFIG_CACHE: LazyLock<ConfigCache> = LazyLock::new(|| ConfigCache {
	allowed_ports: CONFIG
		.stream
		.allow_ports
		.iter()
		.map(|x| x[0]..=x[1])
		.collect(),
	blocked_ports: CONFIG
		.stream
		.block_ports
		.iter()
		.map(|x| x[0]..=x[1])
		.collect(),

	allowed_hosts: RegexSet::new(&CONFIG.stream.allow_hosts).unwrap(),
	blocked_hosts: RegexSet::new(&CONFIG.stream.block_hosts).unwrap(),

	allowed_tcp_hosts: RegexSet::new(&CONFIG.stream.allow_tcp_hosts).unwrap(),
	blocked_tcp_hosts: RegexSet::new(&CONFIG.stream.block_tcp_hosts).unwrap(),

	allowed_udp_hosts: RegexSet::new(&CONFIG.stream.allow_udp_hosts).unwrap(),
	blocked_udp_hosts: RegexSet::new(&CONFIG.stream.block_udp_hosts).unwrap(),

	socks5_server: CONFIG.stream.socks5_server.as_ref().map(|x| {
		x.to_socket_addrs()
			.expect("failed to resolve socks5 server")
			.next()
			.expect("failed to resolve socks5 server")
	}),
});

#[doc(hidden)]
pub async fn validate_config_cache() -> anyhow::Result<()> {
	// constructs regexes
	let _ = CONFIG_CACHE.allowed_ports;
	// validates wisp config
	CONFIG.wisp.to_opts().await.context("invalid wisp config")?;
	CONFIG.wisp.warn_missing_auth();
	ensure!(
		CONFIG.server.ipv6_user_prefix <= 128,
		"server.ipv6_user_prefix must be at most 128"
	);
	ensure!(
		CONFIG.server.websocket_keepalive != Some(0),
		"server.websocket_keepalive must be positive"
	);
	if let Some(push) = &CONFIG.server.stats_push {
		push.validate()?;
	}
	if let Some(probe) = &CONFIG.server.health_probe {
		probe.validate()?;
	}
	// constructs resolver
	RESOLVER.clear_cache();
	Ok(())
}

impl StatsEndpoint {
	pub fn get_endpoint(&self) -> Option<String> {
		match self {
			Self::SameServer(x) => Some(x.clone()),
			Self::SeparateServer(_) => None,
		}
	}

	pub fn get_bindaddr(&self) -> Option<BindAddr> {
		match self {
			Self::SameServer(_) => None,
			Self::SeparateServer(x) => Some(x.clone()),
		}
	}
}

impl Default for StatsPushConfig {
	fn default() -> Self {
		Self {
			url: String::new(),
			check_url: None,
			interval: 60,
			timeout: 10,
			check_timeout: 2,
			on_check_error: CheckErrorPolicy::default(),
			allowed_cache: 60,
			blocked_cache: 60,
			shutdown_timeout: 5,
			server_name: String::new(),
			token: None,
			token_header: None,
		}
	}
}

impl StatsPushConfig {
	#[doc(hidden)]
	pub fn validate(&self) -> anyhow::Result<()> {
		crate::push::parse_url(&self.url).context("invalid server.stats_push.url")?;
		if let Some(url) = &self.check_url {
			crate::push::parse_url(url).context("invalid server.stats_push.check_url")?;
		}
		for (name, value) in [
			("interval", self.interval),
			("timeout", self.timeout),
			("check_timeout", self.check_timeout),
		] {
			if value == 0 {
				bail!("server.stats_push.{name} must be positive");
			}
		}
		if self.token_header.is_some() && self.token.is_none() {
			bail!("server.stats_push.token_header is set without a token");
		}
		crate::push::auth_header(self.token.as_deref(), self.token_header.as_deref())
			.context("invalid server.stats_push.token or token_header")?;
		if self.timeout >= self.interval {
			warn!("server.stats_push.timeout is not shorter than its interval; slow pushes will delay the next ones");
		}
		Ok(())
	}
}

impl Default for HealthProbeConfig {
	fn default() -> Self {
		Self {
			url: String::new(),
			interval: 60,
			timeout: 10,
		}
	}
}

impl HealthProbeConfig {
	#[doc(hidden)]
	pub fn validate(&self) -> anyhow::Result<()> {
		crate::push::parse_url(&self.url).context("invalid server.health_probe.url")?;
		for (name, value) in [("interval", self.interval), ("timeout", self.timeout)] {
			if value == 0 {
				bail!("server.health_probe.{name} must be positive");
			}
		}
		if self.timeout >= self.interval {
			warn!("server.health_probe.timeout is not shorter than its interval; slow probes will delay the next ones");
		}
		Ok(())
	}
}

impl Default for ServerConfig {
	fn default() -> Self {
		Self {
			bind: (SocketType::default(), "127.0.0.1:4000".to_string()),
			transport: SocketTransport::default(),
			resolve_ipv6: false,
			tcp_nodelay: true,
			file_raw_mode: false,
			tls_keypair: None,

			stats_endpoint: None,
			stats_endpoint_detailed: false,
			stats_push: None,
			health_probe: None,

			use_real_ip_headers: false,
			real_ip_header: RealIpHeader::default(),
			real_ip_trusted_hops: 0,
			ipv6_user_prefix: 64,
			non_ws_response: ":3".to_string(),

			max_message_size: 64 * 1024,
			websocket_keepalive: None,
			graceful_shutdown_timeout: 10,

			log_level: LevelFilter::Info,
			runtime: RuntimeFlavor::default(),
		}
	}
}

impl Default for WispConfig {
	fn default() -> Self {
		Self {
			buffer_size: 128,
			allow_wsproxy: true,
			prefix: String::new(),

			handshake_timeout: None,

			read_limit: None,
			write_limit: None,

			wisp_v2: true,
			extensions: vec![ProtocolExtension::Udp, ProtocolExtension::Motd],
			auth_extension: None,

			password_extension_users: HashMap::new(),
			password_extension_required: true,
			certificate_extension_keys: Vec::new(),
			certificate_extension_required: true,

			motd_extension: default_motd(),
		}
	}
}

impl WispConfig {
	#[doc(hidden)]
	pub fn has_wispnet(&self) -> bool {
		self.extensions.contains(&ProtocolExtension::Wispnet)
	}

	#[doc(hidden)]
	/// Apply the configured buffer size and handshake timeout to `base`.
	pub fn mux_options(&self, base: MuxOptions) -> MuxOptions {
		let opts = base.with_buffer_size(self.buffer_size);
		if let Some(timeout) = self.handshake_timeout {
			opts.with_timer(Arc::new(TokioTimer))
				.with_handshake_timeout(Duration::from_secs(timeout))
		} else {
			opts
		}
	}

	/// Warns about credentials that are configured, but that clients can do without.
	#[doc(hidden)]
	fn warn_missing_auth(&self) {
		for warning in self.missing_auth() {
			warn!("{warning}");
		}
	}

	#[doc(hidden)]
	fn missing_auth(&self) -> Vec<&'static str> {
		let auth = self.auth_extension.as_ref().filter(|_| self.wisp_v2);
		let mut warnings = Vec::new();

		if !self.password_extension_users.is_empty()
			&& auth != Some(&ProtocolExtensionAuth::Password)
		{
			warnings.push("wisp.password_extension_users is set, but passwords are not checked: that takes wisp.wisp_v2 and wisp.auth_extension = \"password\"");
		}
		if !self.certificate_extension_keys.is_empty()
			&& auth != Some(&ProtocolExtensionAuth::Certificate)
		{
			warnings.push("wisp.certificate_extension_keys is set, but certificates are not checked: that takes wisp.wisp_v2 and wisp.auth_extension = \"certificate\"");
		}

		let required = match auth {
			Some(ProtocolExtensionAuth::Password) => self.password_extension_required,
			Some(ProtocolExtensionAuth::Certificate) => self.certificate_extension_required,
			None => false,
		};
		if required && self.allow_wsproxy {
			warnings.push("wisp clients have to authenticate, but wsproxy clients can not and are let in anyway; unset wisp.allow_wsproxy to turn them away");
		}
		warnings
	}

	pub async fn to_opts(&self) -> anyhow::Result<(Option<WispV2Handshake>, Vec<u8>)> {
		if self.wisp_v2 {
			let mut extensions: Vec<AnyProtocolExtensionBuilder> = Vec::new();
			let mut required_extensions: Vec<u8> = Vec::new();

			if self.extensions.contains(&ProtocolExtension::Udp) {
				extensions.push(AnyProtocolExtensionBuilder::new(
					UdpProtocolExtensionBuilder,
				));
			}

			if self.extensions.contains(&ProtocolExtension::Motd) {
				extensions.push(AnyProtocolExtensionBuilder::new(
					MotdProtocolExtensionBuilder::Server(self.motd_extension.clone()),
				));
			}

			match self.auth_extension {
				Some(ProtocolExtensionAuth::Password) => {
					extensions.push(AnyProtocolExtensionBuilder::new(
						PasswordProtocolExtensionBuilder::new_server(
							self.password_extension_users.clone(),
							self.password_extension_required,
						),
					));
					if self.password_extension_required {
						required_extensions.push(PasswordProtocolExtension::ID);
					}
				}
				Some(ProtocolExtensionAuth::Certificate) => {
					extensions.push(AnyProtocolExtensionBuilder::new(
						CertAuthProtocolExtensionBuilder::new_server(
							get_certificates_from_paths(self.certificate_extension_keys.clone())
								.await?,
							self.certificate_extension_required,
						),
					));
					if self.certificate_extension_required {
						required_extensions.push(CertAuthProtocolExtension::ID);
					}
				}
				None => {}
			}

			Ok((Some(WispV2Handshake::new(extensions)), required_extensions))
		} else {
			if self.certificate_extension_required || self.password_extension_required {
				bail!("certificate/password extension cannot be required without wisp v2");
			}

			Ok((None, vec![]))
		}
	}
}

impl Default for StreamConfig {
	fn default() -> Self {
		Self {
			tcp_nodelay: true,
			buffer_size: 64 * 1024,
			reset_on_close: false,

			allow_udp: true,
			allow_wsproxy_udp: false,
			#[cfg(feature = "twisp")]
			allow_twisp: false,

			dns_servers: Vec::new(),
			socks5_server: None,

			allow_direct_ip: true,
			allow_loopback: true,
			allow_multicast: true,

			allow_global: true,
			allow_non_global: true,

			allow_tcp_hosts: Vec::new(),
			block_tcp_hosts: Vec::new(),

			allow_udp_hosts: Vec::new(),
			block_udp_hosts: Vec::new(),

			allow_hosts: Vec::new(),
			block_hosts: Vec::new(),

			allow_ports: Vec::new(),
			block_ports: Vec::new(),
		}
	}
}

impl StreamConfig {
	#[doc(hidden)]
	pub fn socks5_server(&self) -> Option<SocketAddr> {
		CONFIG_CACHE.socks5_server
	}

	#[doc(hidden)]
	pub fn allowed_ports(&self) -> &'static [RangeInclusive<u16>] {
		&CONFIG_CACHE.allowed_ports
	}

	#[doc(hidden)]
	pub fn blocked_ports(&self) -> &'static [RangeInclusive<u16>] {
		&CONFIG_CACHE.blocked_ports
	}

	#[doc(hidden)]
	pub fn allowed_hosts(&self) -> &RegexSet {
		&CONFIG_CACHE.allowed_hosts
	}

	#[doc(hidden)]
	pub fn blocked_hosts(&self) -> &RegexSet {
		&CONFIG_CACHE.blocked_hosts
	}

	#[doc(hidden)]
	pub fn allowed_tcp_hosts(&self) -> &RegexSet {
		&CONFIG_CACHE.allowed_tcp_hosts
	}

	#[doc(hidden)]
	pub fn blocked_tcp_hosts(&self) -> &RegexSet {
		&CONFIG_CACHE.blocked_tcp_hosts
	}

	#[doc(hidden)]
	pub fn allowed_udp_hosts(&self) -> &RegexSet {
		&CONFIG_CACHE.allowed_udp_hosts
	}

	#[doc(hidden)]
	pub fn blocked_udp_hosts(&self) -> &RegexSet {
		&CONFIG_CACHE.blocked_udp_hosts
	}
}

impl Config {
	#[doc(hidden)]
	pub fn ser(&self) -> anyhow::Result<String> {
		Ok(match CLI.format {
			ConfigFormat::Json => serde_json::to_string_pretty(self)?,
			#[cfg(feature = "toml")]
			ConfigFormat::Toml => toml::to_string_pretty(self)?,
			#[cfg(feature = "yaml")]
			ConfigFormat::Yaml => serde_yaml::to_string(self)?,
		})
	}

	#[doc(hidden)]
	pub fn de(string: &str) -> anyhow::Result<Self> {
		Ok(match CLI.format {
			ConfigFormat::Json => serde_json::from_str(string)?,
			#[cfg(feature = "toml")]
			ConfigFormat::Toml => toml::from_str(string)?,
			#[cfg(feature = "yaml")]
			ConfigFormat::Yaml => serde_yaml::from_str(string)?,
		})
	}
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, ValueEnum)]
#[doc(hidden)]
pub enum ConfigFormat {
	Json,
	#[cfg(feature = "toml")]
	Toml,
	#[cfg(feature = "yaml")]
	Yaml,
}

impl Default for ConfigFormat {
	fn default() -> Self {
		cfg_if! {
			if #[cfg(feature = "toml")] {
				Self::Toml
			} else if #[cfg(feature = "yaml")] {
				Self::Yaml
			} else {
				Self::Json
			}
		}
	}
}

/// Performant server implementation of the Wisp protocol in Rust, made for epoxy.
#[doc(hidden)]
#[derive(Parser, Debug)]
#[command(version = VERSION_STRING)]
pub struct Cli {
	/// Config file to use.
	pub config: Option<PathBuf>,

	/// Config file format to use.
	#[arg(short, long, value_enum, default_value_t = ConfigFormat::default())]
	pub format: ConfigFormat,

	/// Show default config and exit.
	#[arg(long)]
	pub default_config: bool,
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn stats_push_round_trips_without_its_token() {
		let config = Config::de(
			r#"
[server]
bind = ["tcp", "0.0.0.0:4000"]
stats_endpoint = "/stats"

[server.stats_push]
url = "https://billing.internal/epoxy/usage"
check_url = "https://billing.internal/epoxy/check"
token = "secret"
token_header = "x-internal-auth"
interval = 30
on_check_error = "deny"
"#,
		)
		.unwrap();

		let push = config.server.stats_push.as_ref().unwrap();
		assert_eq!(push.interval, 30);
		assert_eq!(push.timeout, 10);
		assert_eq!(push.on_check_error, CheckErrorPolicy::Deny);
		assert_eq!(push.token.as_deref(), Some("secret"));
		assert_eq!(push.token_header.as_deref(), Some("x-internal-auth"));
		push.validate().unwrap();

		let ser = config.ser().unwrap();
		assert!(ser.contains("billing.internal/epoxy/check"), "{ser}");
		assert!(!ser.contains("secret"), "{ser}");
		assert!(ser.contains("x-internal-auth"), "{ser}");
		let again = Config::de(&ser).unwrap();
		assert_eq!(again.server.stats_push.unwrap().interval, 30);
	}

	#[test]
	fn stats_push_validation() {
		let push = |url: &str, interval| StatsPushConfig {
			url: url.into(),
			interval,
			..StatsPushConfig::default()
		};
		assert!(push("http://127.0.0.1:9000/usage", 60).validate().is_ok());
		assert!(push("", 60).validate().is_err());
		assert!(push("ftp://host/", 60).validate().is_err());
		assert!(push("http://host/", 0).validate().is_err());
		assert!(StatsPushConfig {
			check_url: Some("nope".into()),
			..push("http://host/", 60)
		}
		.validate()
		.is_err());

		let with_header = |token: Option<&str>, header: &str| StatsPushConfig {
			token: token.map(Into::into),
			token_header: Some(header.into()),
			..push("http://host/", 60)
		};
		assert!(with_header(Some("secret"), "x-internal-auth")
			.validate()
			.is_ok());
		assert!(with_header(None, "x-internal-auth").validate().is_err());
		assert!(with_header(Some("secret"), "not a header")
			.validate()
			.is_err());
	}

	#[test]
	fn health_probe_parses_and_validates() {
		let config = Config::de(
			r#"
[server.health_probe]
url = "https://www.example.com/generate_204"
interval = 30
"#,
		)
		.unwrap();
		let probe = config.server.health_probe.as_ref().unwrap();
		assert_eq!(probe.interval, 30);
		assert_eq!(probe.timeout, 10);
		probe.validate().unwrap();

		let probe = |url: &str, interval, timeout| HealthProbeConfig {
			url: url.into(),
			interval,
			timeout,
		};
		assert!(probe("http://127.0.0.1:8080/", 60, 10).validate().is_ok());
		assert!(probe("", 60, 10).validate().is_err());
		assert!(probe("ftp://host/", 60, 10).validate().is_err());
		assert!(probe("http://host/", 0, 10).validate().is_err());
		assert!(probe("http://host/", 60, 0).validate().is_err());

		assert!(!Config::default().ser().unwrap().contains("health_probe"));
	}

	#[test]
	fn passwords_are_not_serialized() {
		let mut config = Config::default();
		config
			.wisp
			.password_extension_users
			.insert("alice".into(), "hunter2".into());
		let ser = config.ser().unwrap();
		assert!(ser.contains("alice"), "{ser}");
		assert!(!ser.contains("hunter2"), "{ser}");
	}

	#[test]
	fn missing_auth_is_noticed() {
		let users = || HashMap::from([("alice".to_string(), "hunter2".to_string())]);
		let count = |config: WispConfig| config.missing_auth().len();

		// the defaults ask for no credentials, and have none
		assert_eq!(count(WispConfig::default()), 0);
		// users, but nothing that checks them
		assert_eq!(
			count(WispConfig {
				password_extension_users: users(),
				..WispConfig::default()
			}),
			1
		);
		// checked, but not for wsproxy
		let password = |allow_wsproxy| WispConfig {
			password_extension_users: users(),
			auth_extension: Some(ProtocolExtensionAuth::Password),
			allow_wsproxy,
			..WispConfig::default()
		};
		assert_eq!(count(password(true)), 1);
		assert_eq!(count(password(false)), 0);
		// optional passwords leave everyone in by choice
		assert_eq!(
			count(WispConfig {
				password_extension_required: false,
				..password(true)
			}),
			0
		);
	}
}

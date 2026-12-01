//! Which destinations clients may connect to.

use std::{net::IpAddr, str::FromStr};

use regex::RegexSet;
use wisp_mux::packet::{ConnectPacket, StreamType};

use super::ConnectError;
use crate::{config::StreamConfig, CONFIG};

fn match_addr(host: &str, allowed: &RegexSet, blocked: &RegexSet) -> bool {
	blocked.is_match(host) && !allowed.is_match(host)
}

/// Checks the stream type, port, and host of a connect request against the config. Does not
/// look at resolved addresses; see [`pick_addr`].
pub fn packet_allowed(packet: &ConnectPacket) -> Result<(), ConnectError> {
	let cfg = &CONFIG.stream;

	let (allowed, blocked) = match packet.stream_type {
		StreamType::Tcp => (cfg.allowed_tcp_hosts(), cfg.blocked_tcp_hosts()),
		StreamType::Udp if cfg.allow_udp => (cfg.allowed_udp_hosts(), cfg.blocked_udp_hosts()),
		StreamType::Udp => return Err(ConnectError::Blocked),
		#[cfg(feature = "twisp")]
		StreamType::Other(crate::handle::wisp::twisp::STREAM_TYPE)
			if cfg.allow_twisp && CONFIG.wisp.wisp_v2 =>
		{
			return Ok(());
		}
		StreamType::Other(_) => return Err(ConnectError::Invalid),
	};

	if cfg.blocked_ports().iter().any(|x| x.contains(&packet.port))
		&& !cfg.allowed_ports().iter().any(|x| x.contains(&packet.port))
	{
		return Err(ConnectError::Blocked);
	}

	if !cfg.allow_direct_ip && IpAddr::from_str(&packet.host).is_ok() {
		return Err(ConnectError::Blocked);
	}

	if match_addr(&packet.host, allowed, blocked) {
		return Err(ConnectError::Blocked);
	}

	// stream type whitelists override the general blacklist
	if match_addr(&packet.host, cfg.allowed_hosts(), cfg.blocked_hosts())
		&& !allowed.is_match(&packet.host)
	{
		return Err(ConnectError::Blocked);
	}

	Ok(())
}

/// Whether a (literal or resolved) address may be connected to.
pub fn ip_allowed(addr: IpAddr, cfg: &StreamConfig) -> bool {
	let addr = addr.to_canonical();

	if addr.is_loopback() && !cfg.allow_loopback {
		return false;
	}
	if addr.is_multicast() && !cfg.allow_multicast {
		return false;
	}
	if addr.is_global() {
		cfg.allow_global
	} else {
		cfg.allow_non_global
	}
}

/// Picks the first usable address. Returns `Blocked` if there were candidates but policy rejected
/// all of them, and `Unreachable` if there were none.
pub fn pick_addr(
	addrs: impl IntoIterator<Item = IpAddr>,
	cfg: &StreamConfig,
	resolve_ipv6: bool,
) -> Result<IpAddr, ConnectError> {
	let mut any = false;
	for addr in addrs {
		let addr = addr.to_canonical();
		if addr.is_ipv6() && !resolve_ipv6 {
			continue;
		}
		any = true;
		if ip_allowed(addr, cfg) {
			return Ok(addr);
		}
	}
	Err(if any {
		ConnectError::Blocked
	} else {
		ConnectError::Unreachable
	})
}

#[cfg(test)]
mod tests {
	use super::*;

	fn ip(s: &str) -> IpAddr {
		s.parse().unwrap()
	}

	#[test]
	fn non_global_blocks_private_link_local_unique_local() {
		let cfg = StreamConfig {
			allow_non_global: false,
			..Default::default()
		};
		for addr in [
			"10.0.0.1",
			"192.168.1.1",
			"fe80::1",
			"fc00::1",
			"100.64.0.1",
		] {
			assert!(!ip_allowed(ip(addr), &cfg), "{addr} should be blocked");
		}
		for addr in ["1.1.1.1", "2606:4700::1111"] {
			assert!(ip_allowed(ip(addr), &cfg), "{addr} should be allowed");
		}
	}

	#[test]
	fn loopback_includes_ipv4_mapped() {
		let cfg = StreamConfig {
			allow_loopback: false,
			..Default::default()
		};
		for addr in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
			assert!(!ip_allowed(ip(addr), &cfg), "{addr} should be blocked");
		}
	}

	#[test]
	fn pick_addr_skips_blocked() {
		let cfg = StreamConfig {
			allow_non_global: false,
			..Default::default()
		};
		assert!(matches!(
			pick_addr([ip("10.0.0.1"), ip("1.1.1.1")], &cfg, true),
			Ok(x) if x == ip("1.1.1.1")
		));
		assert!(matches!(
			pick_addr([ip("10.0.0.1")], &cfg, true),
			Err(ConnectError::Blocked)
		));
		assert!(matches!(
			pick_addr([], &cfg, true),
			Err(ConnectError::Unreachable)
		));
	}

	#[test]
	fn pick_addr_ipv6_filter() {
		let cfg = StreamConfig::default();
		assert!(matches!(
			pick_addr([ip("2606:4700::1111")], &cfg, false),
			Err(ConnectError::Unreachable)
		));
		// mapped addresses are canonicalized to v4 first
		assert!(matches!(
			pick_addr([ip("::ffff:1.1.1.1")], &cfg, false),
			Ok(x) if x == ip("1.1.1.1")
		));
	}
}

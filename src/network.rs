use std::{fs, net::IpAddr, path::Path, time::Instant};

use nix::{ifaddrs::getifaddrs, net::if_::InterfaceFlags};
use nodeye_agent::protocol::{HostAddress, InterfaceMetrics, NetworkMetrics};

pub(crate) fn read_addresses(proc: &Path) -> Vec<HostAddress> {
    let Ok(interfaces) = getifaddrs() else {
        return Vec::new();
    };
    let routes = fs::read_to_string(proc.join("net/route")).ok();
    let default_interface = routes.as_deref().and_then(default_ipv4_interface);
    let mut addresses = Vec::new();
    for interface in interfaces {
        if !interface.flags.contains(InterfaceFlags::IFF_UP)
            || interface.flags.contains(InterfaceFlags::IFF_LOOPBACK)
        {
            continue;
        }
        let Some(address) = interface.address else {
            continue;
        };
        let ip = address
            .as_sockaddr_in()
            .map(|addr| IpAddr::V4(addr.ip()))
            .or_else(|| address.as_sockaddr_in6().map(|addr| IpAddr::V6(addr.ip())));
        if let Some(ip) = ip
            && !ip.is_unspecified()
            && !ip.is_loopback()
            && !ip.is_multicast()
            && !matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local())
        {
            addresses.push((interface.interface_name, ip));
        }
    }
    addresses.sort_unstable_by(|(left_name, left_ip), (right_name, right_ip)| {
        let rank = |name: &str, ip: &IpAddr| (Some(name) != default_interface, ip.is_ipv6());
        rank(left_name, left_ip)
            .cmp(&rank(right_name, right_ip))
            .then_with(|| left_name.cmp(right_name))
            .then_with(|| left_ip.cmp(right_ip))
    });
    addresses.dedup();
    addresses
        .into_iter()
        .take(32)
        .map(|(interface, ip)| HostAddress {
            interface,
            address: ip.to_string(),
        })
        .collect()
}

fn default_ipv4_interface(routes: &str) -> Option<&str> {
    routes
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            let name = fields.next()?;
            if fields.next()? != "00000000" {
                return None;
            }
            let flags = u16::from_str_radix(fields.nth(1)?, 16).ok()?;
            let metric = fields.nth(2)?.parse::<u32>().ok()?;
            (flags & 1 != 0 && fields.next()? == "00000000").then_some((name, metric))
        })
        .min_by_key(|(_, metric)| *metric)
        .map(|(name, _)| name)
}

pub(crate) struct NetworkSample {
    observed_at: Instant,
    interfaces: Vec<InterfaceMetrics>,
}

impl NetworkSample {
    pub fn new(observed_at: Instant, mut interfaces: Vec<InterfaceMetrics>) -> Self {
        interfaces.sort_unstable_by(|left, right| left.name.cmp(&right.name));
        Self {
            observed_at,
            interfaces,
        }
    }

    pub fn metrics(&self, previous: Option<&Self>) -> NetworkMetrics {
        let mut interfaces = self.interfaces.clone();
        if let Some(previous) = previous {
            let seconds = self
                .observed_at
                .duration_since(previous.observed_at)
                .as_secs_f64();
            if seconds > 0.0 {
                for interface in &mut interfaces {
                    if let Ok(index) = previous
                        .interfaces
                        .binary_search_by(|old| old.name.cmp(&interface.name))
                    {
                        let old = &previous.interfaces[index];
                        interface.receive_bytes_per_second = interface
                            .received_bytes
                            .checked_sub(old.received_bytes)
                            .map(|delta| delta as f64 / seconds);
                        interface.transmit_bytes_per_second = interface
                            .transmitted_bytes
                            .checked_sub(old.transmitted_bytes)
                            .map(|delta| delta as f64 / seconds);
                    }
                }
            }
        }
        NetworkMetrics { interfaces }
    }
}

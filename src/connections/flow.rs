use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
};

#[derive(Clone, Copy, Debug)]
pub(super) struct Tuple {
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

#[derive(Debug)]
pub(super) struct Flow {
    pub socket: Option<Box<super::sockets::Socket>>,
    pub kernel_id: u32,
    pub zone: u16,
    pub original: Tuple,
    pub reply: Tuple,
    pub tcp: Option<u8>,
    pub seen_reply: bool,
    pub assured: bool,
    pub destroy: bool,
    pub timeout: Option<u32>,
}

#[derive(Default)]
pub(super) struct Interfaces {
    pub local: HashSet<IpAddr>,
    pub broadcasts: HashSet<IpAddr>,
    pub bridges: Vec<(IpAddr, IpAddr)>,
}

impl Interfaces {
    pub fn add_address(
        &mut self,
        address: IpAddr,
        netmask: Option<IpAddr>,
        broadcast: Option<IpAddr>,
    ) {
        self.local.insert(address);
        // /31 links and /32 host routes have no directed broadcast. Some
        // interface records also report the interface's own address here.
        if let (IpAddr::V4(address), Some(IpAddr::V4(broadcast))) = (address, broadcast)
            && address != broadcast
            && !matches!(netmask, Some(IpAddr::V4(mask)) if u32::from(mask).count_zeros() < 2)
        {
            self.broadcasts.insert(IpAddr::V4(broadcast));
        }
    }

    fn internal(&self, ip: IpAddr) -> bool {
        self.bridges
            .iter()
            .any(|&(address, mask)| match (ip, address, mask) {
                (IpAddr::V4(a), IpAddr::V4(b), IpAddr::V4(mask)) => a & mask == b & mask,
                (IpAddr::V6(a), IpAddr::V6(b), IpAddr::V6(mask)) => a & mask == b & mask,
                _ => false,
            })
    }

    pub fn direction(&self, flow: &Flow) -> Option<&'static str> {
        let src = flow.original.source.ip();
        let dst = flow.original.destination.ip();
        let target = flow.reply.source.ip();
        let sender = flow.reply.destination.ip();
        // getifaddrs can report a local /32 IPv4 address as its broadcast
        // address. Keep that local unicast eligible for monitoring.
        for ip in [src, dst, target, sender] {
            if ip.is_loopback()
                || ip.is_multicast()
                || ip.is_unspecified()
                || matches!(ip, IpAddr::V4(a) if a.is_broadcast())
                || (self.broadcasts.contains(&ip) && !self.local.contains(&ip))
            {
                return None;
            }
        }
        // Use the pre-DNAT destination for published ports and the post-SNAT
        // source for egress. Never infer direction from port ranges.
        if (!self.local.contains(&src)
            && !self.local.contains(&target)
            && self.internal(src)
            && self.internal(target))
            || (self.local.contains(&src) && self.local.contains(&dst))
        {
            return None;
        }
        if self.local.contains(&dst) || self.local.contains(&target) {
            Some("inbound")
        } else if self.local.contains(&src) || self.local.contains(&sender) {
            Some("outbound")
        } else {
            None
        }
    }
}

impl Flow {
    // For translated connections the NAT mapping already identifies the
    // service or egress endpoint, even without a docker-proxy listener.
    pub fn translated(&self) -> bool {
        self.original.source != self.reply.destination
            || self.original.destination != self.reply.source
    }

    pub fn key(&self) -> String {
        format!(
            "{}/{}/{}/{}/{}",
            self.zone,
            self.kernel_id,
            self.protocol(),
            self.original.source,
            self.original.destination
        )
    }

    pub fn protocol(&self) -> &'static str {
        if self.tcp.is_some() { "TCP" } else { "UDP" }
    }

    pub fn kernel_state(&self) -> &'static str {
        match self.tcp {
            None if self.assured => "ASSURED",
            None if self.seen_reply => "SEEN_REPLY",
            None => "UNREPLIED",
            Some(0) => "NONE",
            Some(1) => "SYN_SENT",
            Some(2) => "SYN_RECV",
            Some(3) => "ESTABLISHED",
            Some(4) => "FIN_WAIT",
            Some(5) => "CLOSE_WAIT",
            Some(6) => "LAST_ACK",
            Some(7) => "TIME_WAIT",
            Some(8) => "CLOSE",
            Some(9) => "SYN_SENT2",
            _ => "UNKNOWN",
        }
    }

    pub fn classify(&self, previous: Option<&str>, expired: bool) -> (&'static str, &'static str) {
        let Some(state) = self.tcp else {
            return if self.seen_reply || self.assured || previous == Some("replied") {
                ("replied", "Reply observed")
            } else {
                ("unreplied", "No reply observed")
            };
        };
        // IPS_SEEN_REPLY alone includes resets and SYN-ACKs. Only report a
        // refused handshake if we actually observed the attempt before CLOSE.
        let established = self.assured || matches!(state, 3..=7) || previous == Some("established");
        if established {
            return if self.destroy || matches!(state, 4..=8) {
                ("closed", "Established then closed")
            } else {
                ("established", "Handshake completed")
            };
        }
        if state == 8 {
            // A reset in response to the first SYN can destroy the entry
            // before the kernel sets IPS_SEEN_REPLY.
            return if previous == Some("pending") && (self.seen_reply || self.destroy) {
                ("failed", "Handshake reset")
            } else {
                ("closed", "Inconclusive")
            };
        }
        if self.destroy {
            if expired && matches!(state, 1 | 2 | 9) {
                return ("timed_out", "Handshake timed out");
            }
            return ("closed", "Inconclusive");
        }
        ("pending", "Awaiting handshake")
    }
}

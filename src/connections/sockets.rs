//! Cross-check direct TCP connections first observed after the handshake.
//! Read in the blocking netlink worker, in the same network namespace.
use super::flow::Flow;
use std::{
    collections::{HashMap, HashSet},
    io::{self, BufRead},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::RangeInclusive,
};

#[derive(Debug)]
pub(super) struct Socket {
    pub key: String,
    pub direction: Option<&'static str>,
}

#[derive(Default)]
pub(super) struct Sockets {
    listeners: HashSet<SocketAddr>,
    established: HashMap<(SocketAddr, SocketAddr), u64>,
    ephemeral: Option<RangeInclusive<u16>>,
}

// procfs prints addresses as native-endian 32-bit words, including IPv6.
fn endpoint(field: &str) -> Option<SocketAddr> {
    let (address, port) = field.split_once(':')?;
    let word = |s| u32::from_str_radix(s, 16).ok().map(u32::to_ne_bytes);
    let ip = match address.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(address)?)),
        32 if address.is_ascii() => {
            let mut bytes = [0; 16];
            for (i, chunk) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                chunk.copy_from_slice(&word(&address[i * 8..i * 8 + 8])?);
            }
            IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical()
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, u16::from_str_radix(port, 16).ok()?))
}

impl Sockets {
    #[cfg(target_os = "linux")]
    pub fn read() -> io::Result<Self> {
        use std::{
            fs::{self, File},
            io::BufReader,
        };
        let mut sockets = Self::default();
        for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
            let file = match File::open(path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound && path.ends_with('6') => continue,
                result => result?,
            };
            sockets.parse(BufReader::new(file))?;
        }
        sockets.ephemeral = fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
            .ok()
            .and_then(|range| {
                let mut bounds = range.split_whitespace();
                Some(bounds.next()?.parse().ok()?..=bounds.next()?.parse().ok()?)
            });
        Ok(sockets)
    }

    fn parse(&mut self, input: impl BufRead) -> io::Result<()> {
        for line in input.lines().skip(1) {
            let line = line?;
            let mut fields = line.split_whitespace().skip(1);
            let (Some(local), Some(remote), Some(state)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            match state {
                "0A" => {
                    self.listeners
                        .insert(endpoint(local).ok_or(io::ErrorKind::InvalidData)?);
                }
                "01" => {
                    if let (Some(local), Some(remote), Some(inode)) = (
                        endpoint(local),
                        endpoint(remote),
                        fields
                            .nth(5)
                            .and_then(|v| v.parse::<u64>().ok())
                            .filter(|&v| v != 0),
                    ) {
                        self.established.insert((local, remote), inode);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub fn lookup(&self, flow: &Flow, orientation: &str) -> Option<Box<Socket>> {
        let endpoints = if orientation == "inbound" {
            flow.reply
        } else {
            flow.original
        };
        let (local, remote) = (endpoints.source, endpoints.destination);
        let inode = self.established.get(&(local, remote))?;
        let listener = self.listeners.contains(&local)
            || self
                .listeners
                .contains(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), local.port()))
            || (local.is_ipv4()
                && self
                    .listeners
                    .contains(&SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), local.port())));
        // A missing listener alone cannot prove an active open. Require an
        // exact live socket and a local-only ephemeral port for that inference.
        let direction =
            if listener {
                Some("inbound")
            } else if self.ephemeral.as_ref().is_some_and(|range| {
                range.contains(&local.port()) && !range.contains(&remote.port())
            }) {
                Some("outbound")
            } else {
                None
            };
        Some(Box::new(Socket {
            key: format!("{}/{inode}/{local}/{remote}", flow.zone),
            direction,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connections::flow::Tuple;

    fn direct() -> Flow {
        let original = Tuple {
            source: "198.51.100.5:443".parse().unwrap(),
            destination: "192.0.2.10:60174".parse().unwrap(),
        };
        Flow {
            socket: None,
            kernel_id: 1,
            zone: 0,
            original,
            reply: Tuple {
                source: original.destination,
                destination: original.source,
            },
            tcp: Some(3),
            seen_reply: true,
            assured: true,
            destroy: false,
            timeout: Some(300),
        }
    }

    #[test]
    fn matches_exact_socket_and_checks_listeners_and_configured_ports() {
        let mut sockets = Sockets::default();
        let mut f = direct();
        assert!(!f.translated());
        assert!(sockets.lookup(&f, "inbound").is_none());
        let local = u32::from_ne_bytes([192, 0, 2, 10]);
        let remote = u32::from_ne_bytes([198, 51, 100, 5]);
        let row = format!("header\n0: {local:08X}:EB0E {remote:08X}:01BB 01 0:0 0:0 0 1000 0 77");
        sockets.parse(row.as_bytes()).unwrap();
        let socket = sockets.lookup(&f, "inbound").unwrap();
        assert_eq!(socket.direction, None);
        assert!(socket.key.starts_with("0/77/"));
        sockets.ephemeral = Some(32768..=60999);
        assert_eq!(
            sockets.lookup(&f, "inbound").unwrap().direction,
            Some("outbound")
        );
        sockets
            .listeners
            .insert("192.0.2.11:60174".parse().unwrap());
        assert_eq!(
            sockets.lookup(&f, "inbound").unwrap().direction,
            Some("outbound")
        );
        sockets
            .parse(&b"header\n1: 00000000:EB0E 00000000:0000 0A"[..])
            .unwrap();
        assert_eq!(
            sockets.lookup(&f, "inbound").unwrap().direction,
            Some("inbound")
        );
        f.reply.destination.set_port(444);
        assert!(f.translated());
        assert!(sockets.lookup(&f, "inbound").is_none());
        let last = u32::from_ne_bytes([0, 0, 0, 1]);
        assert_eq!(
            endpoint(&format!("000000000000000000000000{last:08X}:01BB")),
            Some("[::1]:443".parse().unwrap())
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_snapshot_sees_both_ends_of_a_live_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(local).unwrap();
        let (_accepted, remote) = listener.accept().unwrap();
        let mut f = direct();
        f.reply = Tuple {
            source: local,
            destination: remote,
        };
        f.original = Tuple {
            source: remote,
            destination: local,
        };
        let snapshot = Sockets::read().unwrap();
        assert_eq!(
            snapshot.lookup(&f, "inbound").unwrap().direction,
            Some("inbound")
        );
        assert!(snapshot.lookup(&f, "outbound").is_some());
        drop(client);
    }
}

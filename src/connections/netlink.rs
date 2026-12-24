//! Read-only nfnetlink listener. The same socket receives the dump and
//! multicasts so there is no blind interval between snapshot and subscription.
use super::flow::{Flow, Interfaces, Tuple};
use super::history::Event;
use super::sockets::Sockets;
use nix::{
    ifaddrs::getifaddrs,
    libc,
    sys::socket::{self, NetlinkAddr, SockaddrStorage},
};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::AsRawFd,
    time::{Duration, Instant},
};
use tokio::sync::mpsc;

const CT_NEW: u16 = (libc::NFNL_SUBSYS_CTNETLINK as u16) << 8;
const CT_GET: u16 = CT_NEW | 1;
const CT_DELETE: u16 = CT_NEW | 2;

fn ip(address: SockaddrStorage) -> Option<IpAddr> {
    address
        .as_sockaddr_in()
        .map(|a| IpAddr::V4(a.ip()))
        .or_else(|| address.as_sockaddr_in6().map(|a| IpAddr::V6(a.ip())))
}

fn interfaces() -> io::Result<Interfaces> {
    let mut result = Interfaces::default();
    for item in getifaddrs()? {
        let Some(address) = item.address.and_then(ip) else {
            continue;
        };
        let netmask = item.netmask.and_then(ip);
        result.add_address(address, netmask, item.broadcast.and_then(ip));
        if ["docker", "br-", "cni", "podman"]
            .iter()
            .any(|p| item.interface_name.starts_with(p))
            && let Some(mask) = netmask
            && !mask.is_unspecified()
            && !matches!(address, IpAddr::V6(a) if a.is_unicast_link_local())
        {
            result.bridges.push((address, mask));
        }
    }
    Ok(result)
}

// nlattr headers are native endian, while tuple fields are network endian.
// Mask NLA_F_NESTED and NLA_F_NET_BYTEORDER and skip unknown attributes.
fn attr(mut data: &[u8], wanted: u16) -> Option<&[u8]> {
    while data.len() >= 4 {
        let len = usize::from(u16::from_ne_bytes([data[0], data[1]]));
        let kind = u16::from_ne_bytes([data[2], data[3]]) & 0x3fff;
        if kind == wanted {
            return data.get(4..len);
        }
        if len < 4 {
            return None;
        }
        data = data.get(len.next_multiple_of(4)..)?;
    }
    None
}

fn be32(data: &[u8], kind: u16) -> Option<u32> {
    Some(u32::from_be_bytes(attr(data, kind)?.try_into().ok()?))
}

fn tuple(data: &[u8]) -> Option<(Tuple, u8)> {
    let ips = attr(data, 1)?;
    let proto = attr(data, 2)?;
    let endpoint = |index| {
        let address = if let Some(bytes) = attr(ips, index) {
            IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?))
        } else {
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(attr(ips, index + 2)?).ok()?,
            ))
        };
        let port = u16::from_be_bytes(attr(proto, index + 1)?.try_into().ok()?);
        Some(SocketAddr::new(address, port))
    };
    Some((
        Tuple {
            source: endpoint(1)?,
            destination: endpoint(2)?,
        },
        *attr(proto, 1)?.first()?,
    ))
}

fn decode(attrs: &[u8], destroy: bool) -> Option<Flow> {
    let orig = attr(attrs, 1)?;
    let response = attr(attrs, 2)?;
    let (original, proto) = tuple(orig)?;
    let (reply, _) = tuple(response)?;
    let flags = be32(attrs, 3)?;
    let tcp = match proto {
        6 => Some(*attr(attr(attr(attrs, 4)?, 1)?, 1)?.first()?),
        17 => None,
        _ => return None,
    };
    let zone = attr(attrs, 18)
        .or_else(|| attr(orig, 3))
        .or_else(|| attr(response, 3));
    Some(Flow {
        socket: None,
        kernel_id: be32(attrs, 12)?,
        zone: zone
            .and_then(|v| v.try_into().ok())
            .map(u16::from_be_bytes)
            .unwrap_or(0),
        original,
        reply,
        tcp,
        destroy,
        seen_reply: flags & (1 << 1) != 0,
        assured: flags & (1 << 2) != 0,
        timeout: be32(attrs, 7),
    })
}

fn send_dump(fd: &std::os::fd::OwnedFd, seq: u32) -> io::Result<()> {
    let mut msg = [0u8; 20]; // nlmsghdr + nfgenmsg, AF_UNSPEC for both families
    msg[..4].copy_from_slice(&20u32.to_ne_bytes());
    msg[4..6].copy_from_slice(&CT_GET.to_ne_bytes());
    msg[6..8].copy_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
    msg[8..12].copy_from_slice(&seq.to_ne_bytes());
    socket::sendto(
        fd.as_raw_fd(),
        &msg,
        &NetlinkAddr::new(0, 0),
        socket::MsgFlags::empty(),
    )?;
    Ok(())
}

fn emit(tx: &mpsc::Sender<Event>, event: Event) -> io::Result<()> {
    tx.blocking_send(event)
        .map_err(|_| io::ErrorKind::BrokenPipe.into())
}

pub(super) fn listen(tx: &mpsc::Sender<Event>) -> io::Result<()> {
    let socket = socket::socket(
        socket::AddressFamily::Netlink,
        socket::SockType::Raw,
        socket::SockFlag::SOCK_CLOEXEC,
        socket::SockProtocol::NetlinkNetFilter,
    )?;
    let _ = socket::setsockopt(&socket, socket::sockopt::RcvBuf, &4_194_304);
    // NFNLGRP_CONNTRACK_NEW, UPDATE and DESTROY.
    socket::bind(socket.as_raw_fd(), &NetlinkAddr::new(0, 0b111))?;
    // Wake an idle receiver for cancellation and periodic reconciliation.
    socket::setsockopt(
        &socket,
        socket::sockopt::ReceiveTimeout,
        &nix::sys::time::TimeVal::new(1, 0),
    )?;
    let fd = socket;
    let mut interfaces_now = Interfaces::default();
    let mut sockets = None;
    let mut refreshed = Instant::now();
    let mut seq = 0u32;
    let mut dumping = false;
    let mut deadline = Instant::now();
    let mut buf = vec![0; 65536];
    while !tx.is_closed() {
        if sockets.is_some() && !dumping && refreshed.elapsed() >= Duration::from_secs(2) {
            sockets = None;
        }
        if Instant::now() >= deadline {
            if dumping {
                return Err(io::ErrorKind::TimedOut.into());
            }
            interfaces_now = interfaces()?;
            sockets = Sockets::read().ok();
            refreshed = Instant::now();
            seq = seq.wrapping_add(1);
            emit(tx, Event::Begin)?;
            send_dump(&fd, seq)?;
            dumping = true;
            deadline = Instant::now() + Duration::from_secs(60);
        }
        let (size, sender) = match socket::recvfrom::<NetlinkAddr>(fd.as_raw_fd(), &mut buf) {
            Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => continue,
            result => result?,
        };
        if sender.is_none_or(|s| s.pid() != 0) {
            continue;
        }
        if size == buf.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut data = &buf[..size];
        while data.len() >= 16 {
            let len = u32::from_ne_bytes(data[..4].try_into().unwrap()) as usize;
            let kind = u16::from_ne_bytes([data[4], data[5]]);
            let flags = u16::from_ne_bytes([data[6], data[7]]);
            let id = u32::from_ne_bytes(data[8..12].try_into().unwrap());
            let msg = data.get(16..len).ok_or(io::ErrorKind::InvalidData)?;
            if flags & libc::NLM_F_DUMP_INTR as u16 != 0 || kind == libc::NLMSG_OVERRUN as u16 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if matches!(i32::from(kind), libc::NLMSG_ERROR | libc::NLMSG_DONE) {
                if let Some(code) = msg.first_chunk::<4>() {
                    let error = i32::from_ne_bytes(*code);
                    if error < 0 {
                        return Err(io::Error::from_raw_os_error(-error));
                    }
                }
                if dumping && id == seq && kind == libc::NLMSG_DONE as u16 {
                    emit(tx, Event::End(chrono::Utc::now().timestamp_micros()))?;
                    dumping = false;
                    deadline = Instant::now() + Duration::from_secs(300);
                }
            } else if matches!(kind, CT_NEW | CT_DELETE)
                && let Some(mut flow) = msg.get(4..).and_then(|a| decode(a, kind == CT_DELETE))
                && let Some(direction) = interfaces_now.direction(&flow)
            {
                if flow.tcp == Some(3) && !flow.destroy && !flow.translated() {
                    // A NEW event already in ESTABLISHED can be a loose pickup.
                    // Bound procfs scans even during a burst of new entries.
                    let pickup = flags & libc::NLM_F_CREATE as u16 != 0;
                    if pickup && refreshed.elapsed() >= Duration::from_secs(2) {
                        sockets = Sockets::read().ok();
                        refreshed = Instant::now();
                    }
                    if let Some(sockets) = &sockets {
                        flow.socket = sockets.lookup(&flow, direction);
                    }
                }
                emit(
                    tx,
                    Event::Observed(flow, direction, chrono::Utc::now().timestamp_micros()),
                )?;
            }
            data = data.get(len.next_multiple_of(4)..).unwrap_or_default();
        }
    }
    Ok(())
}

use std::{net::IpAddr, process::Stdio};

use hickory_resolver::{
    TokioResolver,
    config::{NameServerConfig, ResolverConfig},
    net::runtime::TokioRuntimeProvider,
    proto::rr::RecordType,
};
use tokio::net::{UdpSocket, lookup_host};
use url::Url;
use uuid::Uuid;

use super::{CheckResult, command};
use crate::uptime_settings::Settings;

pub fn address(url: &Url, default_port: u16) -> Result<(&str, u16), &'static str> {
    let host = url
        .host_str()
        .ok_or("Missing target hostname")?
        .trim_matches(['[', ']']);
    Ok((host, url.port().unwrap_or(default_port)))
}

pub async fn ping(target: &str) -> CheckResult {
    let result = command("ping")
        .args(["-n", "-c", "1", target])
        .stdout(Stdio::null())
        .status()
        .await
        .map_err(|_| "Ping is unavailable on this agent")?;
    if !result.success() {
        return Err("No ICMP echo reply");
    }
    Ok("ICMP echo reply received".into())
}

pub async fn dns(target: &str, settings: &Settings) -> CheckResult {
    let record: RecordType = settings
        .dns_record
        .parse()
        .map_err(|_| "Invalid DNS record type")?;
    let resolver = if settings.dns_resolver.is_empty() {
        TokioResolver::builder_tokio().map_err(|_| "DNS resolver unavailable")?
    } else {
        let address = settings
            .dns_resolver
            .parse::<std::net::SocketAddr>()
            .or_else(|_| {
                settings
                    .dns_resolver
                    .parse::<IpAddr>()
                    .map(|ip| (ip, 53).into())
            })
            .map_err(|_| "Invalid DNS resolver address")?;
        let mut server = NameServerConfig::udp_and_tcp(address.ip());
        for connection in &mut server.connections {
            connection.port = address.port();
        }
        TokioResolver::builder_with_config(
            ResolverConfig::from_name_servers(vec![server]),
            TokioRuntimeProvider::default(),
        )
    }
    .build()
    .map_err(|_| "DNS resolver unavailable")?;
    let result = if record == RecordType::PTR
        && let Ok(ip) = target.parse::<IpAddr>()
    {
        resolver.reverse_lookup(ip).await
    } else {
        resolver.lookup(target, record).await
    }
    .map_err(|_| "DNS lookup failed")?;
    let answers = result.answers();
    let count = answers.len();
    if count == 0 {
        return Err("DNS response has no matching records");
    }
    if !settings.expected.is_empty()
        && !answers
            .iter()
            .any(|answer| answer.data.to_string().trim_matches('"') == settings.expected)
    {
        return Err("Expected DNS record not found");
    }
    Ok(format!("{count} DNS record(s) received"))
}

pub async fn websocket(url: &Url) -> CheckResult {
    let (mut socket, _) = tokio_tungstenite::connect_async(url.as_str())
        .await
        .map_err(|_| "WebSocket upgrade failed")?;
    let _ = socket.close(None).await;
    Ok("WebSocket upgrade accepted".into())
}

pub async fn udp(url: &Url, port: u16) -> Result<UdpSocket, &'static str> {
    let endpoint = lookup_host(address(url, port)?)
        .await
        .map_err(|_| "DNS lookup failed")?
        .next()
        .ok_or("DNS returned no addresses")?;
    let bind = if endpoint.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind)
        .await
        .map_err(|_| "UDP socket unavailable")?;
    socket
        .connect(endpoint)
        .await
        .map_err(|_| "UDP connection failed")?;
    Ok(socket)
}

pub async fn ntp(url: &Url) -> CheckResult {
    let socket = udp(url, 123).await?;
    let mut query = [0; 48];
    query[0] = 0x23;
    query[40..].copy_from_slice(&Uuid::new_v4().as_bytes()[..8]);
    socket
        .send(&query)
        .await
        .map_err(|_| "NTP request failed")?;
    let mut reply = [0; 512];
    let count = socket
        .recv(&mut reply)
        .await
        .map_err(|_| "NTP response failed")?;
    if count < 48
        || reply[0] & 7 != 4
        || reply[0] >> 6 == 3
        || !(1..=15).contains(&reply[1])
        || reply[24..32] != query[40..]
    {
        return Err("Invalid or unsynchronized NTP response");
    }
    Ok("NTP server synchronized".into())
}

pub async fn steam(url: &Url) -> CheckResult {
    let socket = udp(url, 27015).await?;
    let mut query = b"\xff\xff\xff\xffTSource Engine Query\0".to_vec();
    socket
        .send(&query)
        .await
        .map_err(|_| "Steam query failed")?;
    let mut reply = [0; 4096];
    let mut count = socket
        .recv(&mut reply)
        .await
        .map_err(|_| "Steam response failed")?;
    if count == 9 && &reply[..5] == b"\xff\xff\xff\xffA" {
        query.extend_from_slice(&reply[5..9]);
        socket
            .send(&query)
            .await
            .map_err(|_| "Steam challenge failed")?;
        count = socket
            .recv(&mut reply)
            .await
            .map_err(|_| "Steam response failed")?;
    }
    if count < 6 || reply[..4] != [255; 4] || !matches!(reply[4], b'I' | b'm') {
        return Err("Invalid Steam server response");
    }
    Ok("Steam server responded".into())
}

pub async fn sip(url: &Url) -> CheckResult {
    let socket = udp(url, 5060).await?;
    let local = socket
        .local_addr()
        .map_err(|_| "Local SIP address unavailable")?;
    let remote = socket.peer_addr().map_err(|_| "SIP target unavailable")?;
    let transaction = Uuid::new_v4().simple().to_string();
    let request = format!(
        "OPTIONS sip:{remote} SIP/2.0\r\nVia: SIP/2.0/UDP {local};branch=z9hG4bK{transaction};rport\r\n         Max-Forwards: 70\r\nTo: <sip:{remote}>\r\nFrom: <sip:nodeye@{local}>;tag={transaction}\r\n         Call-ID: {transaction}\r\nCSeq: 1 OPTIONS\r\nContact: <sip:nodeye@{local}>\r\nContent-Length: 0\r\n\r\n"
    );
    socket
        .send(request.as_bytes())
        .await
        .map_err(|_| "SIP OPTIONS request failed")?;
    let mut reply = [0; 4096];
    loop {
        let count = socket
            .recv(&mut reply)
            .await
            .map_err(|_| "SIP response failed")?;
        let message = String::from_utf8_lossy(&reply[..count]);
        let status = message
            .split_ascii_whitespace()
            .nth(1)
            .and_then(|value| value.parse::<u16>().ok());
        if message.starts_with("SIP/2.0 ")
            && message.lines().any(|line| {
                line.split_once(':').is_some_and(|(header, value)| {
                    (header.eq_ignore_ascii_case("call-id") || header.eq_ignore_ascii_case("i"))
                        && value.trim() == transaction
                })
            })
            && let Some(status @ 200..=699) = status
        {
            return Ok(format!("SIP OPTIONS received {status}"));
        }
    }
}

pub async fn game(url: &Url, settings: &Settings) -> CheckResult {
    use std::time::Duration;

    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let game = gamedig::GAMES
        .get(settings.game.as_str())
        .ok_or("Unknown GameDig game ID")?;
    let target = lookup_host(address(url, game.default_port)?)
        .await
        .map_err(|_| "Game server DNS lookup failed")?
        .next()
        .ok_or("DNS returned no game server addresses")?;
    let duration = Some(Duration::from_secs(u64::from(settings.timeout.min(5))));
    let timeout = gamedig::TimeoutSettings::new(duration, duration, duration, 0)
        .map_err(|_| "Invalid GameDig timeout")?;
    let slot = SLOTS
        .acquire()
        .await
        .map_err(|_| "GameDig worker unavailable")?;
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        gamedig::query_with_timeout(game, &target.ip(), Some(target.port()), Some(timeout))
            .map(|_| ())
            .map_err(|_| "Game server query failed")
    })
    .await
    .map_err(|_| "GameDig worker failed")??;
    Ok("Game server responded".into())
}

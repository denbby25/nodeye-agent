use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use snmp2::{
    AsyncSession, Oid, Value,
    v3::{Auth, AuthProtocol, Cipher, Security},
};
use url::Url;
use uuid::Uuid;

use super::{
    CheckResult,
    network::{address, udp},
};
use crate::uptime_settings::Settings;

pub async fn snmp(url: &Url, settings: &Settings) -> CheckResult {
    let destination = address(url, 161)?;
    let request_id = i32::from_be_bytes(
        Uuid::new_v4().as_bytes()[..4]
            .try_into()
            .expect("four bytes"),
    ) & i32::MAX;
    let community = settings.secret.as_bytes();
    let mut client = match settings.snmp_version.as_str() {
        "1" => AsyncSession::new_v1(destination, community, request_id).await,
        "3" => AsyncSession::new_v3(destination, request_id, snmp_security(settings)).await,
        _ => AsyncSession::new_v2c(destination, community, request_id).await,
    }
    .map_err(|_| "SNMP connection failed")?;
    if settings.snmp_version == "3" {
        client
            .init()
            .await
            .map_err(|_| "SNMPv3 authentication or discovery failed")?;
    }
    let oid: Oid<'_> = settings
        .oid
        .trim_start_matches('.')
        .parse()
        .map_err(|_| "Invalid SNMP OID")?;
    let mut reply = client.get(&oid).await.map_err(|_| "SNMP GET failed")?;
    if reply.error_status != 0 {
        return Err("SNMP agent returned an error");
    }
    let (_, value) = reply
        .varbinds
        .next()
        .ok_or("SNMP agent returned no value")?;
    if matches!(
        value,
        Value::EndOfMibView | Value::NoSuchObject | Value::NoSuchInstance
    ) {
        return Err("SNMP OID was not found");
    }
    if !settings.expected.is_empty() {
        let actual = match value {
            Value::OctetString(bytes) => String::from_utf8_lossy(bytes).into_owned(),
            Value::Boolean(value) => value.to_string(),
            Value::Integer(value) => value.to_string(),
            Value::Counter32(value) | Value::Unsigned32(value) | Value::Timeticks(value) => {
                value.to_string()
            }
            Value::Counter64(value) => value.to_string(),
            Value::IpAddress(value) => std::net::Ipv4Addr::from(value).to_string(),
            Value::ObjectIdentifier(value) => value.to_string(),
            _ => return Err("SNMP value cannot be compared as text"),
        };
        if actual != settings.expected {
            return Err("SNMP value did not match");
        }
    }
    Ok("SNMP value received".into())
}

fn snmp_security(settings: &Settings) -> Security {
    let protocol = match settings.snmp_auth.as_str() {
        "md5" => AuthProtocol::Md5,
        "sha224" => AuthProtocol::Sha224,
        "sha256" => AuthProtocol::Sha256,
        "sha384" => AuthProtocol::Sha384,
        "sha512" => AuthProtocol::Sha512,
        _ => AuthProtocol::Sha1,
    };
    let auth = match (settings.snmp_auth.as_str(), settings.snmp_privacy.as_str()) {
        ("none", _) => Auth::NoAuthNoPriv,
        (_, "none") => Auth::AuthNoPriv,
        (_, privacy) => Auth::AuthPriv {
            cipher: if privacy == "des" {
                Cipher::Des
            } else {
                Cipher::Aes128
            },
            privacy_password: settings.privacy_password.as_bytes().to_vec(),
        },
    };
    Security::new(settings.username.as_bytes(), settings.password.as_bytes())
        .with_auth_protocol(protocol)
        .with_auth(auth)
}

pub async fn radius(url: &Url, settings: &Settings) -> CheckResult {
    let socket = udp(url, 1812).await?;
    let nonce = Uuid::new_v4();
    let secret = settings.secret.as_bytes();
    let mut request = vec![1, nonce.as_bytes()[0], 0, 0];
    request.extend_from_slice(nonce.as_bytes());
    radius_attribute(&mut request, 1, settings.username.as_bytes());
    let mut password = settings.password.as_bytes().to_vec();
    password.resize(password.len().next_multiple_of(16), 0);
    let mut previous = *nonce.as_bytes();
    for block in password.as_chunks_mut::<16>().0 {
        let mut hash = Md5::new();
        hash.update(secret);
        hash.update(previous);
        for (value, mask) in block.iter_mut().zip(hash.finalize()) {
            *value ^= mask;
        }
        previous.copy_from_slice(block);
    }
    radius_attribute(&mut request, 2, &password);

    let auth = request.len() + 2;
    radius_attribute(&mut request, 80, &[0; 16]);
    let length = (request.len() as u16).to_be_bytes();
    request[2..4].copy_from_slice(&length);
    let mut signature = Hmac::<Md5>::new_from_slice(secret).expect("HMAC supports any key length");
    signature.update(&request);
    request[auth..auth + 16].copy_from_slice(&signature.finalize().into_bytes());

    socket
        .send(&request)
        .await
        .map_err(|_| "RADIUS request failed")?;
    let mut reply = [0; 4096];
    let count = socket
        .recv(&mut reply)
        .await
        .map_err(|_| "RADIUS response failed")?;
    let length = u16::from_be_bytes([reply[2], reply[3]]) as usize;
    if length < 20 || length > count || reply[1] != request[1] {
        return Err("Invalid RADIUS response");
    }
    let mut hash = Md5::new();
    hash.update(&reply[..4]);
    hash.update(nonce.as_bytes());
    hash.update(&reply[20..length]);
    hash.update(secret);
    if hash.finalize().as_slice() != &reply[4..20] {
        return Err("RADIUS response authentication failed");
    }
    match reply[0] {
        2 => Ok("RADIUS Access-Accept received".into()),
        3 => Err("RADIUS credentials were rejected"),
        _ => Err("RADIUS returned an unexpected response"),
    }
}

fn radius_attribute(packet: &mut Vec<u8>, id: u8, value: &[u8]) {
    packet.extend_from_slice(&[id, (value.len() + 2) as u8]);
    packet.extend_from_slice(value);
}

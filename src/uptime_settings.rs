use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use url::Url;

pub const MAX_MONITORS: usize = 128;
pub const MAX_SETTINGS_BYTES: usize = 2_800;
pub const MAX_TARGET_BYTES: usize = 768;

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    #[default]
    Http,
    Keyword,
    JsonQuery,
    Tcp,
    Ping,
    Dns,
    Docker,
    Websocket,
    Steam,
    Ntp,
    Smtp,
    Redis,
    Mqtt,
    Postgres,
    Mysql,
    Mongodb,
    Sqlserver,
    Snmp,
    Radius,
    Sip,
    Sftp,
    Kafka,
    SystemService,
    Pm2,
    Tailscale,
    #[serde(rename = "gamedig")]
    GameDig,
    GrpcKeyword,
    Oracle,
    Browser,
    Group,
    Rabbitmq,
    Push,
    Manual,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub kind: Kind,
    pub timeout: u32,
    pub retries: u32,
    pub retry_interval: u32,
    pub upside_down: bool,
    pub method: String,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub statuses: String,
    pub redirects: u32,
    pub ignore_tls: bool,
    pub certificate_alert_days: u32,
    pub keyword: String,
    pub invert_keyword: bool,
    pub json_path: String,
    pub json_operator: String,
    pub expected: String,
    pub dns_record: String,
    pub dns_resolver: String,
    pub query: String,
    pub topic: String,
    pub manual_up: bool,
    pub username: String,
    pub password: String,
    pub secret: String,
    pub oid: String,
    pub snmp_version: String,
    pub snmp_auth: String,
    pub snmp_privacy: String,
    pub privacy_password: String,
    pub partition: i32,
    pub game: String,
    pub grpc_method: String,
    pub members: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            kind: Kind::Http,
            timeout: 5,
            retries: 2,
            retry_interval: 10,
            upside_down: false,
            method: "GET".into(),
            headers: BTreeMap::new(),
            body: String::new(),
            statuses: "200-299".into(),
            redirects: 0,
            ignore_tls: false,
            certificate_alert_days: 0,
            keyword: String::new(),
            invert_keyword: false,
            json_path: "$".into(),
            json_operator: "eq".into(),
            expected: String::new(),
            dns_record: "A".into(),
            dns_resolver: String::new(),
            query: String::new(),
            topic: String::new(),
            manual_up: true,
            username: String::new(),
            password: String::new(),
            secret: String::new(),
            oid: "1.3.6.1.2.1.1.3.0".into(),
            snmp_version: "2c".into(),
            snmp_auth: "sha1".into(),
            snmp_privacy: "none".into(),
            privacy_password: String::new(),
            partition: 0,
            game: String::new(),
            grpc_method: String::new(),
            members: Vec::new(),
        }
    }
}

impl Settings {
    pub fn validate(&self, target: &str) -> Result<(), &'static str> {
        if target.len() > MAX_TARGET_BYTES
            || !(1..=60).contains(&self.timeout)
            || self.retries > 10
            || !(1..=3600).contains(&self.retry_interval)
            || self.redirects > 10
            || self.certificate_alert_days > 365
        {
            return Err("Check the target, timeout, retries, and redirect limits.");
        }
        if matches!(
            self.kind,
            Kind::Http | Kind::Keyword | Kind::JsonQuery | Kind::Rabbitmq | Kind::Browser
        ) && (!matches!(
            self.method.as_str(),
            "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
        ) || self
            .statuses
            .split(',')
            .any(|value| status_range(value).is_none())
            || self.headers.iter().any(|(key, value)| {
                key.is_empty()
                    || !key.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
                    })
                    || value
                        .bytes()
                        .any(|byte| byte < 32 && byte != b'\t' || byte == 127)
            }))
        {
            return Err("Check the HTTP method, headers, and accepted status codes.");
        }
        match self.kind {
            Kind::Keyword if self.keyword.is_empty() => return Err("Enter a keyword."),
            Kind::JsonQuery
                if !self.json_path.starts_with('$')
                    || !matches!(
                        self.json_operator.as_str(),
                        "eq" | "ne" | "contains" | "exists" | "gt" | "ge" | "lt" | "le"
                    ) =>
            {
                return Err(
                    "Enter a JSONPath expression beginning with $ and choose a comparison.",
                );
            }
            Kind::Dns
                if !matches!(
                    self.dns_record.as_str(),
                    "A" | "AAAA"
                        | "CAA"
                        | "CNAME"
                        | "MX"
                        | "NS"
                        | "PTR"
                        | "SOA"
                        | "SRV"
                        | "TXT"
                        | "HTTPS"
                        | "SVCB"
                ) =>
            {
                return Err("Choose a DNS record type.");
            }
            Kind::Mqtt if self.topic.is_empty() => return Err("Enter an MQTT topic."),
            Kind::GameDig if self.game.is_empty() => return Err("Enter a GameDig game ID."),
            Kind::Group
                if self.members.is_empty()
                    || self.members.len() > 48
                    || self
                        .members
                        .iter()
                        .any(|id| uuid::Uuid::parse_str(id).is_err()) =>
            {
                return Err("Choose between 1 and 48 monitors for this group.");
            }
            Kind::GrpcKeyword if self.keyword.is_empty() || !grpc_method(&self.grpc_method) => {
                return Err("Enter a gRPC service/method and keyword.");
            }
            Kind::Kafka if self.topic.is_empty() || self.partition < 0 => {
                return Err("Enter a Kafka topic and partition.");
            }
            Kind::Radius
                if self.username.is_empty()
                    || self.username.len() > 253
                    || self.password.is_empty()
                    || self.password.len() > 128
                    || self.secret.is_empty() =>
            {
                return Err("Enter the RADIUS username, password, and shared secret.");
            }
            Kind::Snmp if !valid_snmp(self) => return Err("Check the SNMP OID and credentials."),
            _ => {}
        }
        let valid = match self.kind {
            Kind::Http | Kind::Keyword | Kind::JsonQuery | Kind::Rabbitmq | Kind::Browser => {
                endpoint(target, &["http", "https"], false)
            }
            Kind::Websocket => endpoint(target, &["ws", "wss"], false),
            Kind::Tcp => endpoint(target, &["tcp"], true),
            Kind::Steam => endpoint(target, &["steam"], true),
            Kind::Ntp => endpoint(target, &["ntp"], true),
            Kind::Smtp => endpoint(target, &["smtp", "smtps", "smtp+starttls"], true),
            Kind::Redis => endpoint(target, &["redis", "rediss"], false),
            Kind::Mqtt => endpoint(target, &["mqtt", "mqtts"], true),
            Kind::Postgres => endpoint(target, &["postgres", "postgresql"], false),
            Kind::Mysql => endpoint(target, &["mysql", "mariadb"], false),
            Kind::Mongodb => endpoint(target, &["mongodb", "mongodb+srv"], false),
            Kind::Sqlserver => endpoint(target, &["mssql"], false),
            Kind::Oracle => endpoint(target, &["oracle"], false),
            Kind::Snmp => endpoint(target, &["snmp"], true),
            Kind::Radius => endpoint(target, &["radius"], true),
            Kind::Sip => endpoint(target, &["sip"], true),
            Kind::Kafka => endpoint(target, &["kafka"], true),
            Kind::GameDig => endpoint(target, &["gamedig"], true),
            Kind::GrpcKeyword => endpoint(target, &["grpc", "grpcs"], true),
            Kind::Sftp => {
                endpoint(target, &["sftp"], true)
                    && Url::parse(target).is_ok_and(|url| {
                        hostname(url.host_str().unwrap_or_default().trim_matches(['[', ']']))
                            && !url.username().is_empty()
                            && url
                                .username()
                                .bytes()
                                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
                            && url.password().is_none()
                    })
            }
            Kind::Ping | Kind::Dns | Kind::Tailscale | Kind::Pm2 => hostname(target),
            Kind::SystemService => {
                !target.starts_with('-')
                    && !target.is_empty()
                    && target.len() <= 255
                    && target
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_.@-".contains(&byte))
            }
            Kind::Docker => {
                target.len() <= 255
                    && target
                        .as_bytes()
                        .first()
                        .is_some_and(u8::is_ascii_alphanumeric)
                    && target
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
            }
            Kind::Push => target.len() == 64 && target.bytes().all(|byte| byte.is_ascii_hexdigit()),
            Kind::Manual | Kind::Group => target.is_empty(),
        };
        valid
            .then_some(())
            .ok_or("Enter a valid target for this monitor type.")
    }
}

fn valid_snmp(settings: &Settings) -> bool {
    let oid = settings.oid.trim_start_matches('.');
    let format = oid.split('.').all(|segment| segment.parse::<u32>().is_ok()) && oid.contains('.');
    format
        && match settings.snmp_version.as_str() {
            "1" | "2c" => !settings.secret.is_empty(),
            "3" => {
                !settings.username.is_empty()
                    && match settings.snmp_auth.as_str() {
                        "none" => settings.snmp_privacy == "none",
                        "md5" | "sha1" | "sha224" | "sha256" | "sha384" | "sha512" => {
                            settings.password.len() >= 8
                                && match settings.snmp_privacy.as_str() {
                                    "none" => true,
                                    "des" | "aes128" => settings.privacy_password.len() >= 8,
                                    _ => false,
                                }
                        }
                        _ => false,
                    }
            }
            _ => false,
        }
}

fn grpc_method(value: &str) -> bool {
    value.split_once('/').is_some_and(|(service, method)| {
        !service.is_empty()
            && !method.is_empty()
            && service
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._".contains(&byte))
            && method
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}

fn hostname(target: &str) -> bool {
    target.parse::<std::net::IpAddr>().is_ok()
        || target == "."
        || !target.is_empty()
            && target.len() <= 254
            && !target.starts_with('-')
            && target
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte))
}

fn endpoint(target: &str, schemes: &[&str], port_required: bool) -> bool {
    Url::parse(target).is_ok_and(|url| {
        schemes.contains(&url.scheme())
            && url.host().is_some()
            && url.fragment().is_none()
            && url.port() != Some(0)
            && (!port_required || url.port().is_some())
    })
}

pub fn status_range(value: &str) -> Option<std::ops::RangeInclusive<u16>> {
    let value = value.trim();
    let (start, end) = value.split_once('-').unwrap_or((value, value));
    let start: u16 = start.trim().parse().ok()?;
    let end: u16 = end.trim().parse().ok()?;
    (start >= 100 && end <= 599 && start <= end).then_some(start..=end)
}

pub fn valid_push_url(target: &str) -> bool {
    target.len() <= MAX_TARGET_BYTES
        && Url::parse(target).is_ok_and(|url| {
            matches!(url.scheme(), "http" | "https")
                && url.host().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && url.path() == "/"
        })
}

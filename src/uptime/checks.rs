mod authentication;
mod browser;
mod local;
mod network;
mod services;

use std::{collections::HashMap, process::Stdio, sync::Mutex, time::Duration};

use bollard::Docker;
use reqwest::{Client, Response, redirect::Policy};
use serde_json::Value;
use serde_json_path::JsonPath;
use tokio::{
    net::TcpStream,
    process::Command,
    time::{Instant, timeout},
};
use url::Url;

use crate::uptime_settings::{Kind, Settings, status_range};

pub struct Outcome {
    pub latency_ms: Option<u32>,
    pub message: String,
    pub certificate_days: Option<u32>,
    pub pending: bool,
}

impl Outcome {
    pub fn passive(up: bool, success: &'static str, failure: &'static str) -> Self {
        Self {
            latency_ms: up.then_some(0),
            message: if up { success } else { failure }.into(),
            certificate_days: None,
            pending: false,
        }
    }

    pub fn invert(&mut self) {
        if !self.pending {
            self.latency_ms = self.latency_ms.is_none().then_some(0);
        }
    }
}

fn command(program: &str) -> Command {
    let mut command = Command::new(program);
    // Monitor tools need the operator's PATH and tool settings, but never the enrollment key.
    command
        .env_remove("NODEYE_AGENT_SERVER_KEY")
        .env_remove("NODEYE_AGENT_SERVER_KEY_FILE")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    command
}

type CheckResult = Result<String, &'static str>;

#[derive(Default)]
struct Diagnostics {
    certificate_days: Option<u32>,
    pending: bool,
}

pub struct Clients {
    docker: Option<Docker>,
    http: Mutex<HashMap<(bool, u32), Client>>,
}

impl Clients {
    pub fn new(docker: Option<Docker>) -> Self {
        Self {
            docker,
            http: Mutex::default(),
        }
    }

    pub async fn run(&self, target: &str, settings: &Settings) -> Outcome {
        let start = Instant::now();
        let mut diagnostics = Diagnostics::default();
        let result = timeout(
            Duration::from_secs(settings.timeout.into()),
            self.check(target, settings, &mut diagnostics),
        )
        .await
        .unwrap_or(Err("Check timed out"));
        Outcome {
            latency_ms: result
                .is_ok()
                .then(|| start.elapsed().as_millis().min(60_000) as u32),
            message: result.unwrap_or_else(str::to_owned),
            certificate_days: diagnostics.certificate_days,
            pending: diagnostics.pending,
        }
    }

    async fn check(
        &self,
        target: &str,
        settings: &Settings,
        diagnostics: &mut Diagnostics,
    ) -> CheckResult {
        match settings.kind {
            Kind::Http | Kind::Keyword | Kind::JsonQuery | Kind::Rabbitmq => {
                self.http(target, settings, &mut diagnostics.certificate_days)
                    .await
            }
            Kind::Docker => self.docker(target, &mut diagnostics.pending).await,
            Kind::Browser => browser::check(target, &settings.statuses).await,
            Kind::Ping => network::ping(target).await,
            Kind::Dns => network::dns(target, settings).await,
            Kind::SystemService | Kind::Tailscale | Kind::Pm2 => {
                local::inspect(settings.kind, target).await
            }
            Kind::Manual => {
                if settings.manual_up {
                    Ok("Marked up".into())
                } else {
                    Err("Marked down")
                }
            }
            Kind::Push => Err("Awaiting a push"),
            kind => {
                let url = Url::parse(target).map_err(|_| "Invalid target")?;
                match kind {
                    Kind::Tcp => {
                        TcpStream::connect(network::address(&url, 0)?)
                            .await
                            .map_err(|_| "Connection failed")?;
                        Ok("TCP connection established".into())
                    }
                    Kind::Websocket => network::websocket(&url).await,
                    Kind::Ntp => network::ntp(&url).await,
                    Kind::Steam => network::steam(&url).await,
                    Kind::GameDig => network::game(&url, settings).await,
                    Kind::GrpcKeyword => local::grpc(&url, settings).await,
                    Kind::Sip => network::sip(&url).await,
                    Kind::Snmp => authentication::snmp(&url, settings).await,
                    Kind::Radius => authentication::radius(&url, settings).await,
                    Kind::Sftp => local::sftp(&url).await,
                    Kind::Kafka => services::kafka(&url, settings).await,
                    Kind::Mongodb => services::mongodb(&url).await,
                    Kind::Sqlserver => services::sqlserver(&url).await,
                    Kind::Oracle => local::oracle(&url).await,
                    Kind::Smtp => services::smtp(&url).await,
                    Kind::Redis => services::redis(&url).await,
                    Kind::Mqtt => services::mqtt(&url, settings).await,
                    Kind::Postgres | Kind::Mysql => services::database(url, settings).await,
                    _ => Err("Invalid monitor type"),
                }
            }
        }
    }

    async fn docker(&self, target: &str, pending: &mut bool) -> CheckResult {
        let docker = self.docker.as_ref().ok_or("Docker is unavailable")?;
        let container =
            docker
                .inspect_container(target, None)
                .await
                .map_err(|error| match error {
                    bollard::errors::Error::DockerResponseServerError {
                        status_code: 404, ..
                    } => "Container not found",
                    _ => "Docker inspection failed",
                })?;
        let state = container.state.ok_or("Container state unavailable")?;
        if state.restarting == Some(true) {
            *pending = true;
            return Err("Container is restarting");
        }
        if state.running != Some(true) || state.paused == Some(true) {
            return Err("Container is not running");
        }
        match state
            .health
            .and_then(|health| health.status)
            .as_ref()
            .map(ToString::to_string)
            .as_deref()
        {
            Some("unhealthy") => Err("Container is unhealthy"),
            Some("starting") => {
                *pending = true;
                Err("Container health check is starting")
            }
            _ => Ok("Container is running".into()),
        }
    }

    fn http_client(&self, settings: &Settings) -> Result<Client, &'static str> {
        let mut clients = self.http.lock().expect("uptime HTTP clients");
        let key = (settings.ignore_tls, settings.redirects);
        if let Some(client) = clients.get(&key) {
            return Ok(client.clone());
        }
        let max = settings.redirects as usize;
        let client = Client::builder()
            .no_proxy()
            .tls_info(true)
            .danger_accept_invalid_certs(settings.ignore_tls)
            .redirect(Policy::custom(move |attempt| {
                if attempt.previous().len() > max
                    || attempt
                        .previous()
                        .first()
                        .is_some_and(|origin| origin.origin() != attempt.url().origin())
                {
                    return attempt.stop();
                }
                attempt.follow()
            }))
            .build()
            .map_err(|_| "HTTP client unavailable")?;
        clients.insert(key, client.clone());
        Ok(client)
    }

    async fn http(
        &self,
        target: &str,
        settings: &Settings,
        certificate: &mut Option<u32>,
    ) -> CheckResult {
        let mut url = Url::parse(target).map_err(|_| "Invalid HTTP URL")?;
        if settings.kind == Kind::Rabbitmq && url.path() == "/" {
            url.set_path("/api/health/checks/ready-to-serve-clients");
        }
        let username = percent_decode(url.username());
        let password = url.password().map(percent_decode);
        url.set_username("").map_err(|_| "Invalid HTTP URL")?;
        url.set_password(None).map_err(|_| "Invalid HTTP URL")?;
        let method = settings.method.parse().map_err(|_| "Invalid HTTP method")?;
        let mut request = self.http_client(settings)?.request(method, url);
        if !username.is_empty() {
            request = request.basic_auth(username, password);
        }
        for (name, value) in &settings.headers {
            request = request.header(name, value);
        }
        if !settings.body.is_empty() {
            request = request.body(settings.body.clone());
        }
        let response = request.send().await.map_err(|_| "HTTP request failed")?;
        *certificate = certificate_days(&response);
        let status = response.status().as_u16();
        if !settings
            .statuses
            .split(',')
            .filter_map(status_range)
            .any(|range| range.contains(&status))
        {
            return Err(http_error(status));
        }
        match settings.kind {
            Kind::Keyword => {
                let body = response_body(response).await?;
                if String::from_utf8_lossy(&body).contains(&settings.keyword)
                    == settings.invert_keyword
                {
                    return Err(if settings.invert_keyword {
                        "Unexpected keyword found"
                    } else {
                        "Keyword not found"
                    });
                }
            }
            Kind::JsonQuery => {
                let body = response_body(response).await?;
                let value: Value =
                    serde_json::from_slice(&body).map_err(|_| "Response is not valid JSON")?;
                if !json_matches(&value, settings)? {
                    return Err("JSON query did not match");
                }
            }
            _ => {}
        }
        Ok(format!("HTTP {status}"))
    }
}

fn http_error(status: u16) -> &'static str {
    match status {
        301 | 302 | 303 | 307 | 308 => "HTTP redirect was not accepted",
        401 => "HTTP 401 Unauthorized",
        403 => "HTTP 403 Forbidden",
        404 => "HTTP 404 Not Found",
        429 => "HTTP 429 Too Many Requests",
        500 => "HTTP 500 Internal Server Error",
        502 => "HTTP 502 Bad Gateway",
        503 => "HTTP 503 Service Unavailable",
        504 => "HTTP 504 Gateway Timeout",
        _ => "Unexpected HTTP status",
    }
}

fn certificate_days(response: &Response) -> Option<u32> {
    let leaf = response
        .extensions()
        .get::<reqwest::tls::TlsInfo>()?
        .peer_certificate()?;
    let (_, cert) = x509_parser::parse_x509_certificate(leaf).ok()?;
    let seconds = cert.validity().not_after.timestamp() - chrono::Utc::now().timestamp();
    u32::try_from(seconds.max(0) / 86_400).ok()
}

async fn response_body(mut response: Response) -> Result<Vec<u8>, &'static str> {
    const LIMIT: usize = 1024 * 1024;
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "Response body could not be read")?
    {
        if body.len() + chunk.len() > LIMIT {
            return Err("Response body exceeds 1 MiB");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn json_matches(value: &Value, settings: &Settings) -> Result<bool, &'static str> {
    let path = JsonPath::parse(&settings.json_path).map_err(|_| "Invalid JSONPath expression")?;
    let expected = serde_json::from_str(&settings.expected)
        .unwrap_or_else(|_| Value::String(settings.expected.clone()));
    Ok(path
        .query(value)
        .all()
        .iter()
        .any(|item| match settings.json_operator.as_str() {
            "exists" => true,
            "eq" => **item == expected,
            "ne" => **item != expected,
            "contains" => match item {
                Value::String(text) => expected.as_str().is_some_and(|part| text.contains(part)),
                Value::Array(values) => values.contains(&expected),
                _ => false,
            },
            other => {
                item.as_f64()
                    .zip(expected.as_f64())
                    .is_some_and(|(left, right)| match other {
                        "gt" => left > right,
                        "ge" => left >= right,
                        "lt" => left < right,
                        "le" => left <= right,
                        _ => false,
                    })
            }
        }))
}

fn percent_decode(value: &str) -> String {
    percent_encoding::percent_decode_str(value)
        .decode_utf8_lossy()
        .into_owned()
}

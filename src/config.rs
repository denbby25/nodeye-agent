use std::{env, fs, io, path::PathBuf, str::FromStr, time::Duration};

use serde::Deserialize;
use tonic::{
    metadata::{Ascii, MetadataValue},
    transport::{Certificate, ClientTlsConfig, Endpoint},
};
use url::Url;

const DEFAULT_SERVER_URL: &str = "https://api.nodeye.app";

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Config {
    server_url: String,
    server_key: String,
    allow_insecure_server: bool,
    server_ca_file: Option<PathBuf>,
    // Older agent configurations can still contain these obsolete settings.
    #[serde(rename = "addr")]
    _legacy_addr: Option<serde::de::IgnoredAny>,
    #[serde(rename = "port")]
    _legacy_port: Option<serde::de::IgnoredAny>,
    #[serde(rename = "container_controls")]
    _legacy_container_controls: Option<serde::de::IgnoredAny>,
    pub docker_socket: PathBuf,
    pub host_proc: PathBuf,
    pub host_sys: PathBuf,
    pub monitor_host_network: bool,
    pub host_root: Option<PathBuf>,
    pub storage_paths: Option<Vec<PathBuf>>,
    pub database_path: PathBuf,
    pub retention_days: u32,
    pub event_retention_days: u32,
    pub docker_concurrency: usize,
    pub poll_timeout_ms: u64,
    pub uptime_push_bind: Option<std::net::SocketAddr>,
    pub uptime_push_url: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server_url: DEFAULT_SERVER_URL.into(),
            server_key: String::new(),
            allow_insecure_server: true,
            server_ca_file: None,
            _legacy_addr: None,
            _legacy_port: None,
            _legacy_container_controls: None,
            docker_socket: "/var/run/docker.sock".into(),
            host_proc: "/proc".into(),
            host_sys: "/sys".into(),
            monitor_host_network: true,
            host_root: None,
            storage_paths: None,
            database_path: "nodeye-agent.sqlite3".into(),
            retention_days: 30,
            event_retention_days: 30,
            docker_concurrency: 16,
            poll_timeout_ms: 850,
            uptime_push_bind: None,
            uptime_push_url: None,
        }
    }
}

impl Config {
    pub fn load() -> Result<Self, Box<dyn std::error::Error>> {
        let config_file = env_value("NODEYE_AGENT_CONFIG")?;
        let path = config_file.as_deref().unwrap_or("agent.toml");
        let mut config: Self = match fs::read_to_string(path) {
            Ok(content) => toml::from_str(&content).map_err(|error| {
                // A TOML parse diagnostic can contain the original credential.
                let location = error
                    .span()
                    .map(|span| format!(" near byte {}", span.start));
                format!(
                    "could not parse {path}{}",
                    location.as_deref().unwrap_or_default()
                )
            })?,
            Err(error) if error.kind() == io::ErrorKind::NotFound && config_file.is_none() => {
                Self::default()
            }
            Err(error) => return Err(format!("could not read {path}: {error}").into()),
        };

        apply_env("NODEYE_AGENT_SERVER_URL", &mut config.server_url)?;
        let key = env_value("NODEYE_AGENT_SERVER_KEY")?;
        let key_file = env_value("NODEYE_AGENT_SERVER_KEY_FILE")?;
        match (key, key_file) {
            (Some(_), Some(_)) => {
                return Err(
                    "set only one of NODEYE_AGENT_SERVER_KEY and NODEYE_AGENT_SERVER_KEY_FILE"
                        .into(),
                );
            }
            (Some(value), None) => config.server_key = value,
            (None, Some(path)) => config.server_key = read_server_key(path.as_ref())?,
            (None, None) => {}
        }
        apply_env(
            "NODEYE_AGENT_ALLOW_INSECURE_SERVER",
            &mut config.allow_insecure_server,
        )?;
        if let Some(path) = env_value("NODEYE_AGENT_SERVER_CA_FILE")? {
            config.server_ca_file = Some(path.into());
        }
        apply_env("NODEYE_AGENT_DOCKER_SOCKET", &mut config.docker_socket)?;
        apply_env("NODEYE_AGENT_HOST_PROC", &mut config.host_proc)?;
        apply_env("NODEYE_AGENT_HOST_SYS", &mut config.host_sys)?;
        apply_env(
            "NODEYE_AGENT_MONITOR_HOST_NETWORK",
            &mut config.monitor_host_network,
        )?;
        if let Some(root) = env_value("NODEYE_AGENT_HOST_ROOT")? {
            config.host_root = Some(root.into());
        }
        if let Some(paths) = env_value("NODEYE_AGENT_STORAGE_PATHS")? {
            config.storage_paths = Some(
                paths
                    .split(',')
                    .map(str::trim)
                    .filter(|path| !path.is_empty())
                    .map(PathBuf::from)
                    .collect(),
            );
        }
        apply_env("NODEYE_AGENT_DATABASE_PATH", &mut config.database_path)?;
        apply_env(
            "NODEYE_AGENT_EVENT_RETENTION_DAYS",
            &mut config.event_retention_days,
        )?;
        apply_env("NODEYE_AGENT_RETENTION_DAYS", &mut config.retention_days)?;
        apply_env(
            "NODEYE_AGENT_DOCKER_CONCURRENCY",
            &mut config.docker_concurrency,
        )?;
        apply_env("NODEYE_AGENT_POLL_TIMEOUT_MS", &mut config.poll_timeout_ms)?;
        if let Some(bind) = env_value("NODEYE_AGENT_UPTIME_PUSH_BIND")? {
            config.uptime_push_bind = Some(bind.parse()?);
        }
        if let Some(url) = env_value("NODEYE_AGENT_UPTIME_PUSH_URL")? {
            config.uptime_push_url = Some(url);
        }
        if config.uptime_push_url.as_deref().is_some_and(|url| {
            config.uptime_push_bind.is_none() || !crate::uptime_settings::valid_push_url(url)
        }) {
            return Err("uptime_push_url requires a listener and an HTTP(S) origin".into());
        }

        if config.event_retention_days == 0 {
            return Err("event_retention_days must be greater than zero".into());
        }
        if config.retention_days == 0 || config.docker_concurrency == 0 {
            return Err("retention_days and docker_concurrency must be greater than zero".into());
        }
        if !(1..1_000).contains(&config.poll_timeout_ms) {
            return Err("poll_timeout_ms must be between 1 and 999".into());
        }
        if config
            .host_root
            .as_ref()
            .is_some_and(|path| !path.is_absolute())
        {
            return Err("host_root must be an absolute path".into());
        }
        if config.database_path.as_os_str().is_empty()
            || config.docker_socket.as_os_str().is_empty()
        {
            return Err("database_path and docker_socket must be nonempty".into());
        }
        config.server_authorization()?;
        Ok(config)
    }

    pub fn server_authorization(&self) -> Result<MetadataValue<Ascii>, &'static str> {
        if self.server_key.is_empty() {
            return Err("server_key is required (TOML or NODEYE_AGENT_SERVER_KEY)");
        }
        if !self.server_key.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err("server_key must contain only visible ASCII characters without whitespace");
        }

        let mut authorization: MetadataValue<Ascii> = format!("Bearer {}", self.server_key)
            .parse()
            .map_err(|_| "server_key is invalid for gRPC authentication")?;
        authorization.set_sensitive(true);
        Ok(authorization)
    }

    pub fn enrollment_id(&self) -> Result<String, &'static str> {
        let (id, _secret) = self
            .server_key
            .split_once('.')
            .filter(|(_, secret)| !secret.is_empty())
            .ok_or("invalid enrollment token")?;
        uuid::Uuid::parse_str(id)
            .map(|id| id.to_string())
            .map_err(|_| "invalid enrollment token")
    }

    pub fn server_endpoint(&self) -> Result<Endpoint, Box<dyn std::error::Error>> {
        let url = Url::parse(&self.server_url).map_err(|error| format!("server_url: {error}"))?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(
                "server_url must be an HTTP or HTTPS origin (scheme, host, and optional port)"
                    .into(),
            );
        }

        let use_tls = url.scheme() == "https";
        let endpoint = Endpoint::from_shared(url.to_string())?
            .connect_timeout(Duration::from_secs(5))
            .http2_keep_alive_interval(Duration::from_secs(20))
            .keep_alive_timeout(Duration::from_secs(5))
            .keep_alive_while_idle(true);
        if use_tls {
            let mut tls = ClientTlsConfig::new().with_webpki_roots();
            if let Some(path) = &self.server_ca_file {
                tls = tls.ca_certificate(Certificate::from_pem(fs::read(path)?));
            }
            return Ok(endpoint.tls_config(tls)?);
        }
        if self.server_key.matches('.').count() == 3
            && !matches!(url.host(), Some(url::Host::Domain("localhost")))
            && !url.host_str().is_some_and(|host| {
                host.trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
            })
        {
            return Err(
                "Cloud agent credentials require HTTPS outside loopback development".into(),
            );
        }
        if !self.allow_insecure_server {
            return Err("HTTP gRPC is disabled. Use HTTPS or enable allow_insecure_server.".into());
        }
        Ok(endpoint)
    }

    pub fn secure_registry_connection(&self) -> bool {
        Url::parse(&self.server_url).is_ok_and(|url| {
            url.scheme() == "https"
                || (url.scheme() == "http"
                    && url.host_str().is_some_and(|host| {
                        host == "localhost"
                            || host
                                .trim_matches(['[', ']'])
                                .parse::<std::net::IpAddr>()
                                .is_ok_and(|ip| ip.is_loopback())
                    }))
        })
    }

    pub fn poll_timeout(&self) -> Duration {
        Duration::from_millis(self.poll_timeout_ms)
    }
}

/// Secret mounts commonly end with one line ending. Leave other whitespace for validation.
fn read_server_key(path: &std::path::Path) -> io::Result<String> {
    let mut key = fs::read_to_string(path).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("could not read NODEYE_AGENT_SERVER_KEY_FILE: {err}"),
        )
    })?;
    if key.ends_with('\n') {
        key.pop();
        if key.ends_with('\r') {
            key.pop();
        }
    }
    Ok(key)
}

fn env_value(name: &str) -> Result<Option<String>, String> {
    match env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(format!("{name} must be valid UTF-8")),
    }
}

fn override_env<T: FromStr>(name: &str) -> Result<Option<T>, String>
where
    T::Err: std::fmt::Display,
{
    env_value(name)?
        .map(|value| {
            value
                .parse::<T>()
                .map_err(|error| format!("{name}: {error}"))
        })
        .transpose()
}

fn apply_env<T: FromStr>(name: &str, field: &mut T) -> Result<(), String>
where
    T::Err: std::fmt::Display,
{
    if let Some(value) = override_env(name)? {
        *field = value;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Config;

    #[test]
    fn mounted_key_accepts_a_line_ending_and_rejects_extra_lines() {
        let file = tempfile::NamedTempFile::new().unwrap();
        for ending in ["", "\n", "\r\n", "\n\n", "\nextra"] {
            std::fs::write(
                file.path(),
                format!("{}.example{ending}", uuid::Uuid::nil()),
            )
            .unwrap();
            let config = Config {
                server_key: super::read_server_key(file.path()).unwrap(),
                ..Config::default()
            };
            assert_eq!(
                config.server_authorization().is_ok(),
                matches!(ending, "" | "\n" | "\r\n")
            );
        }
        let config = Config {
            server_key: format!("{}.", uuid::Uuid::nil()),
            ..Config::default()
        };
        assert!(config.enrollment_id().is_err());
    }

    #[test]
    fn defaults_to_the_cloud_https_endpoint() {
        let endpoint = Config::default().server_endpoint().unwrap();
        assert_eq!(endpoint.uri(), "https://api.nodeye.app/");
    }

    #[test]
    fn cloud_credentials_require_tls_outside_loopback() {
        let mut config = Config {
            server_url: "http://10.5.0.123:9000".into(),
            server_key: "agent.secret.workspace.signature".into(),
            ..Config::default()
        };
        assert!(config.server_endpoint().is_err());
        config.server_url = "http://127.0.0.1:9000".into();
        assert!(config.server_endpoint().is_ok());
    }

    #[test]
    fn accepts_a_self_hosted_http_server_by_default() {
        for url in ["http://127.0.0.1:4100", "http://10.5.0.123:9000"] {
            let config: Config = toml::from_str(&format!("server_url = \"{url}\"")).unwrap();
            assert_eq!(
                config.server_endpoint().unwrap().uri().to_string(),
                format!("{url}/")
            );
        }
    }

    #[test]
    fn can_require_https_in_agent_configuration() {
        let mut config: Config =
            toml::from_str("server_url = \"http://127.0.0.1:4100\"\nallow_insecure_server = false")
                .unwrap();
        assert!(config.server_endpoint().is_err());
        config.server_url = "https://nodeye.example.net".into();
        assert!(config.server_endpoint().is_ok());
    }

    #[test]
    fn accepts_legacy_container_controls_configuration() {
        let config: Config = toml::from_str("container_controls = false").unwrap();
        assert_eq!(config.docker_socket.to_str(), Some("/var/run/docker.sock"));
    }

    #[test]
    fn accepts_legacy_listener_configuration() {
        let config: Config = toml::from_str("addr = \"0.0.0.0:4101\"\nport = 4101").unwrap();
        assert_eq!(config.docker_socket.to_str(), Some("/var/run/docker.sock"));
    }

    #[test]
    fn rejects_invalid_and_non_origin_server_urls() {
        for server_url in [
            "",
            "10.5.0.123:9000",
            "ftp://10.5.0.123",
            "https://example.com:99999",
            "https://user:password@example.com",
            "https://example.com/grpc",
            "https://example.com/?region=1",
            "https://example.com/#grpc",
        ] {
            let config = Config {
                server_url: server_url.into(),
                ..Config::default()
            };
            assert!(config.server_endpoint().is_err(), "{server_url}");
        }
    }

    #[test]
    fn requires_a_server_key_and_marks_bearer_metadata_sensitive() {
        assert!(Config::default().server_authorization().is_err());

        let config: Config = toml::from_str(r#"server_key = "local-test-key""#).unwrap();
        let authorization = config.server_authorization().unwrap();
        assert_eq!(authorization, "Bearer local-test-key");
        assert!(authorization.is_sensitive());

        let invalid: Config = toml::from_str(r#"server_key = "invalid key""#).unwrap();
        assert!(invalid.server_authorization().is_err());
    }
}

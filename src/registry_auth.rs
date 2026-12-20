use std::{collections::HashMap, env, path::PathBuf, process::Stdio, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD};
use bollard::auth::DockerCredentials;
use serde::Deserialize;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
    time,
};

const HUB: &str = "https://index.docker.io/v1/";
const CONFIG_ERROR: &str =
    "Docker registry credentials could not be read. Check the agent's Docker config.";

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct DockerConfig {
    auths: HashMap<String, DockerCredentials>,
    cred_helpers: HashMap<String, String>,
    creds_store: String,
}

pub(crate) async fn resolve(
    reference: &str,
    supplied: Option<&nodeye_agent::protocol::RegistryCredential>,
) -> Result<Option<DockerCredentials>, &'static str> {
    let Some(supplied) = supplied else {
        return credentials(reference).await;
    };
    if nodeye_monitoring::registry_credentials::reference_registry(reference).as_deref()
        != Some(supplied.registry.as_str())
    {
        return Err(
            "The configured image registry changed. Refresh Docker inventory and try again.",
        );
    }
    Ok(Some(DockerCredentials {
        username: Some(supplied.username.clone()),
        password: Some(supplied.password.clone()),
        serveraddress: Some(if supplied.registry == "docker.io" {
            HUB.into()
        } else {
            supplied.registry.clone()
        }),
        ..Default::default()
    }))
}

pub(crate) async fn credentials(
    reference: &str,
) -> Result<Option<DockerCredentials>, &'static str> {
    let Some(directory) = env::var_os("DOCKER_CONFIG")
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".docker")))
    else {
        return Ok(None);
    };
    let content = match tokio::fs::read(directory.join("config.json")).await {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(CONFIG_ERROR),
    };
    let config: DockerConfig = serde_json::from_slice(&content).map_err(|_| CONFIG_ERROR)?;
    config.resolve(reference).await
}

pub(crate) fn split_registry(reference: &str) -> (&str, &str) {
    match reference.split_once('/') {
        Some(("index.docker.io", path)) => ("docker.io", path),
        Some((host, path))
            if host.contains(['.', ':'])
                || host.eq_ignore_ascii_case("localhost")
                || host.bytes().any(|byte| byte.is_ascii_uppercase()) =>
        {
            (host, path)
        }
        _ => ("docker.io", reference),
    }
}

fn registry_host(address: &str) -> &str {
    let address = address
        .strip_prefix("https://")
        .or_else(|| address.strip_prefix("http://"))
        .unwrap_or(address);
    let host = address.split('/').next().unwrap_or_default();
    if ["docker.io", "index.docker.io", "registry-1.docker.io"]
        .iter()
        .any(|alias| host.eq_ignore_ascii_case(alias))
    {
        "docker.io"
    } else {
        host
    }
}

fn matched<'a, T>(entries: &'a HashMap<String, T>, host: &str) -> Option<(&'a str, &'a T)> {
    let key = if host == "docker.io" { HUB } else { host };
    entries
        .get_key_value(key)
        .or_else(|| {
            entries
                .iter()
                .filter(|(key, _)| registry_host(key).eq_ignore_ascii_case(host))
                .min_by_key(|(key, _)| *key)
        })
        .map(|(key, value)| (key.as_str(), value))
}

impl DockerConfig {
    async fn resolve(&self, reference: &str) -> Result<Option<DockerCredentials>, &'static str> {
        let host = registry_host(split_registry(reference).0);
        let stored = matched(&self.auths, host);
        let specific = matched(&self.cred_helpers, host);
        let helper = specific.map_or(self.creds_store.as_str(), |(_, helper)| helper);
        if !helper.is_empty() {
            let key = specific.map_or(if host == "docker.io" { HUB } else { host }, |(key, _)| key);
            match helper_credentials(helper, key, host).await {
                Ok(Some(credentials)) => return Ok(Some(credentials)),
                Ok(None) => {}
                Err(error) if specific.is_some() || stored.is_some() => return Err(error),
                Err(_) => {}
            }
        }
        match stored {
            Some((_, auth)) => inline_credentials(auth.clone(), host),
            None => Ok(None),
        }
    }
}

fn inline_credentials(
    mut auth: DockerCredentials,
    host: &str,
) -> Result<Option<DockerCredentials>, &'static str> {
    if let Some(encoded) = auth.auth.take().filter(|auth| !auth.is_empty()) {
        let decoded = STANDARD.decode(encoded).map_err(|_| CONFIG_ERROR)?;
        let decoded = String::from_utf8(decoded).map_err(|_| CONFIG_ERROR)?;
        let (username, password) = decoded.split_once(':').ok_or(CONFIG_ERROR)?;
        auth.username = Some(username.into());
        auth.password = Some(password.into());
    }
    if auth.username.as_ref().is_none_or(String::is_empty)
        && auth.identitytoken.as_ref().is_none_or(String::is_empty)
        && auth.registrytoken.as_ref().is_none_or(String::is_empty)
    {
        return Ok(None);
    }
    auth.serveraddress = Some(host.into());
    Ok(Some(auth))
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct HelperCredentials {
    username: String,
    secret: String,
}

async fn helper_credentials(
    helper: &str,
    key: &str,
    host: &str,
) -> Result<Option<DockerCredentials>, &'static str> {
    if !helper
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(CONFIG_ERROR);
    }
    time::timeout(Duration::from_secs(5), async {
        let mut child = Command::new(format!("docker-credential-{helper}"))
            .arg("get")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| CONFIG_ERROR)?;
        let mut input = child.stdin.take().ok_or(CONFIG_ERROR)?;
        input
            .write_all(key.as_bytes())
            .await
            .map_err(|_| CONFIG_ERROR)?;
        drop(input);
        const MAX_RESPONSE: u64 = 1024 * 1024;
        let mut output = Vec::new();
        child
            .stdout
            .take()
            .ok_or(CONFIG_ERROR)?
            .take(MAX_RESPONSE + 1)
            .read_to_end(&mut output)
            .await
            .map_err(|_| CONFIG_ERROR)?;
        if output.len() as u64 > MAX_RESPONSE {
            return Err(CONFIG_ERROR);
        }
        if !child.wait().await.map_err(|_| CONFIG_ERROR)?.success() {
            if output.starts_with(b"credentials not found in native keychain") {
                return Ok(None);
            }
            return Err(CONFIG_ERROR);
        }
        let result: HelperCredentials =
            serde_json::from_slice(&output).map_err(|_| CONFIG_ERROR)?;
        let mut auth = DockerCredentials {
            serveraddress: Some(host.into()),
            ..Default::default()
        };
        if result.username == "<token>" {
            auth.identitytoken = Some(result.secret);
        } else {
            auth.username = Some(result.username);
            auth.password = Some(result.secret);
        }
        Ok(Some(auth))
    })
    .await
    .map_err(|_| CONFIG_ERROR)?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn supplied_credentials_never_cross_registry_boundaries() {
        let supplied = nodeye_agent::protocol::RegistryCredential {
            registry: "registry.example:5000".into(),
            username: "user".into(),
            password: "private-token".into(),
        };
        let auth = resolve("registry.example:5000/team/image:latest", Some(&supplied))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(auth.password.as_deref(), Some("private-token"));
        assert!(
            resolve("registry.example/team/image:latest", Some(&supplied))
                .await
                .is_err()
        );
        assert!(
            resolve("other.example:5000/team/image:latest", Some(&supplied))
                .await
                .is_err()
        );
        assert!(resolve("user/image", Some(&supplied)).await.is_err());
    }

    #[tokio::test]
    async fn selects_credentials_only_for_the_matching_registry() {
        let config: DockerConfig = serde_json::from_value(serde_json::json!({
            "auths": {
                (HUB): {"auth": STANDARD.encode("hub-user:hub-token")},
                "https://registry.example:5000": {"auth": STANDARD.encode("user:token:with-colons")},
                "registry.example": {"identitytoken": "other-token"}
            }
        })).unwrap();
        let hub = config
            .resolve("namespace/image:latest")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hub.username.as_deref(), Some("hub-user"));
        let private = config
            .resolve("registry.example:5000/team/image:latest")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(private.password.as_deref(), Some("token:with-colons"));
        assert_eq!(
            private.serveraddress.as_deref(),
            Some("registry.example:5000")
        );
        let token = config
            .resolve("registry.example/team/image:latest")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(token.identitytoken.as_deref(), Some("other-token"));
        assert!(
            config
                .resolve("Registry/image:latest")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            config
                .resolve("unrelated.example/team/image")
                .await
                .unwrap()
                .is_none()
        );
    }
}

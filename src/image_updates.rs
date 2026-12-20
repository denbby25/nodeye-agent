use bollard::{Docker, errors::Error, models::ImageInspect};

pub struct ImageCheck {
    pub reference: String,
    pub current: Option<String>,
    pub registry: String,
    pub matches: bool,
}

pub async fn check(
    client: &Docker,
    id: &str,
    supplied: Option<&nodeye_agent::protocol::RegistryCredential>,
) -> Result<Option<ImageCheck>, Error> {
    let container = client.inspect_container(id, None).await?;
    if container.id.as_deref() != Some(id) {
        return Ok(None);
    }
    let (Some(reference), Some(image_id)) = (
        container.config.and_then(|config| config.image),
        container.image,
    ) else {
        return Ok(None);
    };
    if reference.len() > 512 || reference.starts_with("sha256:") || reference.contains('@') {
        return Ok(None);
    }
    let Some(repository) = repository(&reference) else {
        return Ok(None);
    };
    let image = client.inspect_image(&image_id).await?;
    let repository = canonical_repository(repository);
    let mut digests = registry_digests(&image, &repository);
    let current = digests.next();
    if current.is_none() {
        // A pull can move the tag and its repository digest away from a
        // still-running container's image. Require a different tagged image
        // with a digest from the configured registry before checking for an update.
        let tagged = match client.inspect_image(&reference).await {
            Ok(tagged) => tagged,
            Err(Error::DockerResponseServerError {
                status_code: 404, ..
            }) => return Ok(None),
            Err(error) => return Err(error),
        };
        if tagged.id.as_deref().is_none_or(|id| id == image_id)
            || registry_digests(&tagged, &repository).next().is_none()
        {
            return Ok(None);
        }
    }
    let credentials = crate::registry_auth::resolve(&reference, supplied)
        .await
        .map_err(|message| Error::DockerResponseServerError {
            status_code: 401,
            message: message.into(),
        })?;
    let remote = client
        .inspect_registry_image(&reference, credentials)
        .await?;
    let digest = remote.descriptor.digest.unwrap_or_default();
    if !valid_digest(&digest) {
        return Ok(None);
    }
    if !remote.platforms.is_empty()
        && !remote.platforms.iter().any(|platform| {
            platform.os == image.os
                && platform.architecture == image.architecture
                && image.variant.as_ref().is_none_or(|variant| {
                    platform
                        .variant
                        .as_ref()
                        .is_none_or(|remote| remote == variant)
                })
        })
    {
        return Ok(None);
    }
    let matches = current == Some(digest.as_str()) || digests.any(|known| known == digest);
    Ok(Some(ImageCheck {
        reference,
        current: if matches {
            Some(digest.clone())
        } else {
            current.map(str::to_owned)
        },
        registry: digest,
        matches,
    }))
}

fn registry_digests<'a>(
    image: &'a ImageInspect,
    repository: &'a str,
) -> impl Iterator<Item = &'a str> {
    image.repo_digests.iter().flatten().filter_map(move |item| {
        let (name, digest) = item.split_once('@')?;
        (canonical_repository(name) == repository && valid_digest(digest)).then_some(digest)
    })
}

fn repository(reference: &str) -> Option<&str> {
    let part = reference.rsplit('/').next()?;
    let tag = part
        .find(':')
        .map(|index| reference.len() - part.len() + index);
    let name = tag.map_or(reference, |index| &reference[..index]);
    (!name.is_empty()).then_some(name)
}

pub(crate) fn canonical_tag(reference: &str) -> Option<String> {
    if reference.starts_with("sha256:") || reference.starts_with('<') {
        return None;
    }
    let (name, digest) = reference.split_once('@').unwrap_or((reference, ""));
    let repo = repository(name)?;
    let tag = name[repo.len()..]
        .strip_prefix(':')
        .or_else(|| digest.is_empty().then_some("latest"))?;
    Some(format!("{}:{tag}", canonical_repository(repo)))
}

fn canonical_repository(name: &str) -> String {
    let (registry, path) = crate::registry_auth::split_registry(name);
    if registry == "docker.io" && !path.contains('/') {
        format!("{registry}/library/{path}")
    } else {
        format!("{registry}/{path}")
    }
}

fn valid_digest(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .is_some_and(|hash| hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reports_updates_after_a_pull_moves_the_repository_digest() {
        use axum::{
            Json, Router,
            http::{HeaderMap, Uri},
        };
        use base64::{Engine, engine::general_purpose::STANDARD};
        use serde_json::json;

        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("docker.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let reference = "registry.example/app:latest";
        let old = format!("sha256:{}", "a".repeat(64));
        let latest = format!("sha256:{}", "b".repeat(64));
        let digest = format!("sha256:{}", "c".repeat(64));
        let router = Router::new().fallback({
            let digest = digest.clone();
            let old = old.clone();
            move |uri: Uri, headers: HeaderMap| {
                let digest = digest.clone();
                let old = old.clone();
                let latest = latest.clone();
                async move {
                    let path = uri.path();
                    Json(if path.contains("/containers/") {
                        json!({"Id":"test-container","Image":old,"Config":{"Image":reference}})
                    } else if path.contains("/distribution/") {
                        let auth = headers.get("x-registry-auth").unwrap().to_str().unwrap();
                        let auth: serde_json::Value = serde_json::from_slice(&STANDARD.decode(auth).unwrap()).unwrap();
                        assert_eq!(auth["username"], "robot");
                        assert_eq!(auth["password"], "private-token");
                        json!({"Descriptor":{"digest":digest},"Platforms":[]})
                    } else if path.contains(&"a".repeat(64)) {
                        json!({"Id":old,"Os":"linux","Architecture":"arm64","RepoDigests":[]})
                    } else {
                        json!({"Id":latest,"RepoDigests":[format!("registry.example/app@{digest}")]})
                    })
                }
            }
        });
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let docker =
            Docker::connect_with_socket(socket.to_str().unwrap(), 5, bollard::API_DEFAULT_VERSION)
                .unwrap();
        let credential = nodeye_agent::protocol::RegistryCredential {
            registry: "registry.example".into(),
            username: "robot".into(),
            password: "private-token".into(),
        };
        let result = check(&docker, "test-container", Some(&credential))
            .await
            .unwrap()
            .unwrap();
        assert!(!result.matches);
        assert_eq!(result.current, None);
        assert_eq!(result.registry, digest);
        server.abort();
    }

    #[test]
    fn repository_keeps_registry_ports_and_normalizes_docker_hub() {
        assert_eq!(
            repository("localhost:5000/base:edge"),
            Some("localhost:5000/base")
        );
        assert_eq!(canonical_repository("redis"), "docker.io/library/redis");
        assert_eq!(
            canonical_repository("index.docker.io/redis"),
            canonical_repository("docker.io/library/redis")
        );
    }
}

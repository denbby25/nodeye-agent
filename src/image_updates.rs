use bollard::{Docker, errors::Error};

pub struct ImageCheck {
    pub reference: String,
    pub current: String,
    pub registry: String,
    pub matches: bool,
}

pub async fn check(client: &Docker, id: &str) -> Result<Option<ImageCheck>, Error> {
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
    let mut digests = image.repo_digests.into_iter().flatten().filter_map(|item| {
        let (name, digest) = item.split_once('@')?;
        (canonical_repository(name) == canonical_repository(repository) && valid_digest(digest))
            .then(|| digest.to_owned())
    });
    // Locally built or retagged images may have no comparable digest for this repository.
    let Some(current) = digests.next() else {
        return Ok(None);
    };
    let remote = client.inspect_registry_image(&reference, None).await?;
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
    let matches = current == digest || digests.any(|known| known == digest);
    Ok(Some(ImageCheck {
        reference,
        current: if matches { digest.clone() } else { current },
        registry: digest,
        matches,
    }))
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
    let (registry, path) = match name.split_once('/') {
        Some(("index.docker.io", path)) => ("docker.io", path),
        Some((registry, path)) if registry.contains(['.', ':']) || registry == "localhost" => {
            (registry, path)
        }
        _ => ("docker.io", name),
    };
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

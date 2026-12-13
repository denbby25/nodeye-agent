use std::{collections::HashMap, path::Path, sync::OnceLock};

use bollard::models::ContainerInspectResponse;
use nodeye_monitoring::docker::{exact_docker_id, is_agent_image};

pub(crate) const AGENT_BINARY: &str = "/usr/local/bin/nodeye-agent";
const AGENT_LABEL: &str = "io.nodeye.agent";
pub(crate) const WORKER_LABEL: &str = "io.nodeye.recreate-worker";

pub(crate) fn own_id() -> Option<&'static str> {
    static ID: OnceLock<Option<String>> = OnceLock::new();
    ID.get_or_init(|| {
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").ok();
        mountinfo
            .as_deref()
            .and_then(mount_container_id)
            .map(str::to_owned)
    })
    .as_deref()
}

fn mount_container_id(mountinfo: &str) -> Option<&str> {
    // Docker mounts these files from a directory named after the full ID, even
    // with a custom hostname, host networking, or a private cgroup namespace.
    mountinfo.lines().find_map(|line| {
        let mut fields = line.split_whitespace().skip(3);
        let root = Path::new(fields.next()?);
        let mount = fields.next()?;
        if !matches!(mount, "/etc/hostname" | "/etc/hosts" | "/etc/resolv.conf")
            || root.file_name()? != Path::new(mount).file_name()?
        {
            return None;
        }
        let directory = root.parent()?;
        let id = directory.file_name()?.to_str()?;
        (directory.parent()?.file_name()? == "containers" && exact_docker_id(id)).then_some(id)
    })
}

pub(crate) fn is_worker(labels: Option<&HashMap<String, String>>) -> bool {
    labels.is_some_and(|labels| {
        labels
            .get(WORKER_LABEL)
            .is_some_and(|value| value == "true")
    })
}

pub(crate) fn is_agent(
    id: Option<&str>,
    image: Option<&str>,
    labels: Option<&HashMap<String, String>>,
) -> bool {
    own_id().is_some_and(|own| id == Some(own))
        || image.is_some_and(is_agent_image)
        || labels.is_some_and(|labels| labels.get(AGENT_LABEL).is_some_and(|value| value == "true"))
}

pub(crate) fn inspected_agent(container: &ContainerInspectResponse) -> bool {
    let config = container.config.as_ref();
    is_agent(
        container.id.as_deref(),
        config.and_then(|value| value.image.as_deref()),
        config.and_then(|value| value.labels.as_ref()),
    ) || container.path.as_deref() == Some(AGENT_BINARY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_full_docker_id_from_mount_without_a_hostname_match() {
        let id = "a".repeat(64);
        let mountinfo = format!(
            "140 96 8:1 /docker/containers/{id}/hostname /etc/hostname rw - ext4 /dev/sda1 rw"
        );
        assert_eq!(mount_container_id(&mountinfo), Some(id.as_str()));
        assert_eq!(
            mount_container_id("140 96 8:1 /hostname /etc/hostname rw - ext4 /dev/sda1 rw"),
            None
        );
    }
}

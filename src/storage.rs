use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};

use nodeye_agent::protocol::FilesystemMetrics;

mod scan;
pub(crate) mod schedule;

const MAX_FILESYSTEMS: usize = 32;

pub(crate) fn read_filesystems(
    host_root: Option<&Path>,
    paths: Option<&[PathBuf]>,
) -> Vec<FilesystemMetrics> {
    mounts_with_paths(host_root, paths)
        .into_iter()
        .map(|(_, disk)| disk)
        .collect()
}

fn mounts_with_paths(
    host_root: Option<&Path>,
    paths: Option<&[PathBuf]>,
) -> Vec<(PathBuf, FilesystemMetrics)> {
    if let Some(paths) = paths {
        return paths
            .iter()
            .filter_map(|path| read_disk(path, path).map(|(_, disk)| (path.clone(), disk)))
            .collect();
    }

    let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let mounts: Vec<_> = mountinfo.lines().filter_map(parse_mount).collect();
    let mounted = |path: &Path| mounts.iter().any(|mount| mount.path == path);
    let legacy_root = Path::new("/host/root");
    let root = match host_root {
        None => Path::new("/"),
        Some(root) if mounted(root) => root,
        // Existing Docker installs mounted the host at /host/root.
        Some(root) if root == Path::new("/host") && mounted(legacy_root) => legacy_root,
        Some(_) => return Vec::new(),
    };

    // A VM-backed Docker host shares the real host filesystem. Report that disk
    // instead of the VM's virtual disks and the container's own storage.
    let host_disks: Vec<_> = mounts
        .iter()
        .filter(|mount| mount.is_host_share())
        .filter_map(|mount| {
            let relative = mount.path.strip_prefix(root).ok()?;
            if relative.as_os_str().is_empty() {
                return None;
            }
            read_disk(&mount.path, &Path::new("/").join(relative))
                .map(|(id, disk)| (id, (mount.path.clone(), disk)))
        })
        .collect();
    if !host_disks.is_empty() {
        let mut filesystems = Vec::new();
        let mut filesystem_ids = HashSet::new();
        for (id, disk) in host_disks {
            if filesystems.len() == MAX_FILESYSTEMS {
                break;
            }
            if filesystem_ids.insert(id) {
                filesystems.push(disk);
            }
        }
        filesystems.sort_unstable_by(|left, right| left.1.path.cmp(&right.1.path));
        return filesystems;
    }

    let mut filesystems = Vec::new();
    let mut filesystem_ids = HashSet::new();
    if let Some((id, disk)) = read_disk(root, Path::new("/")) {
        filesystem_ids.insert(id);
        filesystems.push((root.to_owned(), disk));
    }
    let mut devices = HashSet::new();
    for mount in mounts {
        if filesystems.len() == MAX_FILESYSTEMS {
            break;
        }
        let Ok(relative) = mount.path.strip_prefix(root) else {
            continue;
        };
        if relative.as_os_str().is_empty()
            || !mount.is_local_disk()
            || !devices.insert(mount.device)
        {
            continue;
        }
        if let Some((id, disk)) = read_disk(&mount.path, &Path::new("/").join(relative))
            && filesystem_ids.insert(id)
        {
            filesystems.push((mount.path, disk));
        }
    }
    filesystems.sort_unstable_by(|left, right| left.1.path.cmp(&right.1.path));
    filesystems
}

struct Mount<'a> {
    device: &'a str,
    path: PathBuf,
    filesystem: &'a str,
    source: &'a str,
}

impl Mount<'_> {
    fn is_local_disk(&self) -> bool {
        (self.source.starts_with("/dev/")
            && !matches!(self.filesystem, "iso9660" | "squashfs" | "erofs"))
            || self.filesystem == "zfs"
    }

    fn is_host_share(&self) -> bool {
        self.filesystem == "virtiofs"
    }
}

fn parse_mount(line: &str) -> Option<Mount<'_>> {
    let (fields, filesystem) = line.split_once(" - ")?;
    let mut fields = fields.split_ascii_whitespace().skip(2);
    let device = fields.next()?;
    let path = fields
        .nth(1)?
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\");
    let mut filesystem = filesystem.split_ascii_whitespace();
    Some(Mount {
        device,
        path: path.into(),
        filesystem: filesystem.next()?,
        source: filesystem.next()?,
    })
}

pub(crate) fn root_disk_counters(
    proc: &Path,
    host_root: Option<&Path>,
) -> Option<(String, u64, u64)> {
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").ok()?;
    let root = host_root.unwrap_or_else(|| Path::new("/"));
    let device = mountinfo
        .lines()
        .filter_map(parse_mount)
        .find(|mount| {
            mount.is_local_disk()
                && (mount.path == root
                    || root == Path::new("/host") && mount.path == Path::new("/host/root"))
        })?
        .device;
    let (major, minor) = device.split_once(':')?;
    let stats = fs::read_to_string(proc.join("diskstats")).ok()?;
    stats.lines().find_map(|line| {
        let mut fields = line.split_ascii_whitespace();
        if fields.next()? != major || fields.next()? != minor {
            return None;
        }
        let read = fields.nth(3)?.parse::<u64>().ok()?.checked_mul(512)?;
        let written = fields.nth(3)?.parse::<u64>().ok()?.checked_mul(512)?;
        Some((device.to_owned(), read, written))
    })
}

fn read_disk(path: &Path, label: &Path) -> Option<(u64, FilesystemMetrics)> {
    let stats = rustix::fs::statvfs(path).ok()?;
    let block_size = stats.f_frsize;
    let capacity_bytes = stats.f_blocks.checked_mul(block_size)?;
    if capacity_bytes == 0 {
        return None;
    }
    Some((
        stats.f_fsid,
        FilesystemMetrics {
            path: label.to_string_lossy().into_owned(),
            capacity_bytes,
            scan_revision: 0,
            failed_scan_revision: 0,
            used_bytes: stats
                .f_blocks
                .checked_sub(stats.f_bfree)?
                .checked_mul(block_size)?,
            available_bytes: stats.f_bavail.checked_mul(block_size)?,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::{parse_mount, read_filesystems};
    use std::path::Path;

    #[test]
    fn decodes_disk_mounts_and_excludes_pseudo_filesystems() {
        let disk =
            parse_mount(r"57 52 8:1 / /host/mnt/Media\040Disk ro shared:1 - ext4 /dev/sda1 rw")
                .unwrap();
        assert_eq!(disk.path, Path::new("/host/mnt/Media Disk"));
        assert!(disk.is_local_disk());
        let proc = parse_mount("63 52 0:13 / /host/proc ro - proc proc rw").unwrap();
        assert!(!proc.is_local_disk());
        let iso =
            parse_mount("64 52 253:32 / /host/mnt/lima-cidata ro - iso9660 /dev/vdc ro").unwrap();
        assert!(!iso.is_local_disk());
        let host = parse_mount("65 52 0:37 / /host/Users/test ro - virtiofs lima-abc rw").unwrap();
        assert!(host.is_host_share());
    }

    #[test]
    fn a_missing_host_mount_does_not_report_container_storage() {
        assert!(read_filesystems(Some(Path::new("/not-a-host-bind")), None).is_empty());
        assert!(read_filesystems(None, Some(&[])).is_empty());
    }
}

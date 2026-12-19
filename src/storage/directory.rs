use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashSet},
    os::{fd::OwnedFd, unix::ffi::OsStrExt},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use nodeye_agent::protocol::{
    ReadStorageDirectory, StorageCursor, StorageEntry, StoragePage, StorageReadError,
};
use nodeye_monitoring::activity::{STORAGE_READ_SECONDS, valid_storage_request};
use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, fstat, open, openat, statat};
use tokio::sync::{Semaphore, oneshot};
use uuid::Uuid;

use super::{mounts_with_paths, parse_mount};
use crate::config::Config;

const OPEN_DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

pub(crate) struct DirectoryReader {
    root: Option<PathBuf>,
    paths: Option<Vec<PathBuf>>,
    worker: Arc<Semaphore>,
}

impl DirectoryReader {
    pub(crate) fn new(config: &Config) -> Self {
        Self {
            root: config.host_root.clone(),
            paths: config.storage_paths.clone(),
            worker: Arc::new(Semaphore::new(1)),
        }
    }

    pub(crate) async fn read(&self, id: &str, request: ReadStorageDirectory) -> StoragePage {
        use StorageReadError::*;
        if Uuid::parse_str(id).is_err() || !valid_storage_request(&request) {
            return failed(DirectoryUnavailable);
        }
        let Ok(permit) = self.worker.clone().try_acquire_owned() else {
            return failed(Busy);
        };
        let root = self.root.clone();
        let paths = self.paths.clone();
        let (send, receive) = oneshot::channel();
        tokio::task::spawn_blocking(move || {
            let deadline = Instant::now() + Duration::from_secs(STORAGE_READ_SECONDS);
            let page = mounts_with_paths(root.as_deref(), paths.as_deref())
                .into_iter()
                .find(|(_, disk)| disk.path == request.mount)
                .ok_or(DirectoryUnavailable)
                .and_then(|(path, _)| {
                    // Include bind mounts, which can share the parent's device number.
                    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo");
                    #[cfg(target_os = "linux")]
                    let mountinfo = mountinfo.map_err(|_| ReadFailed)?;
                    #[cfg(not(target_os = "linux"))]
                    let mountinfo = mountinfo.unwrap_or_default();
                    let nested = mountinfo
                        .lines()
                        .filter_map(parse_mount)
                        .map(|mount| mount.path)
                        .filter(|mount| mount != &path && mount.starts_with(&path))
                        .collect();
                    read_page(path, &request, nested, || {
                        send.is_closed() || Instant::now() >= deadline
                    })
                });
            drop(permit);
            let _ = send.send(page.unwrap_or_else(failed));
        });
        receive.await.unwrap_or_else(|_| failed(ReadFailed))
    }
}

fn failed(error: StorageReadError) -> StoragePage {
    StoragePage {
        error: error.into(),
        ..Default::default()
    }
}

// The maximum heap holds the worst remaining candidate at its head. A cursor
// bounds the heap to one page even when browsing far down a large directory.
#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct RankedEntry {
    bytes: Reverse<u64>,
    name: String,
    directory: bool,
}

fn read_page(
    mut path: PathBuf,
    request: &ReadStorageDirectory,
    nested: HashSet<PathBuf>,
    stopped: impl Fn() -> bool,
) -> Result<StoragePage, StorageReadError> {
    use StorageReadError::*;
    let mut fd = open(&path, OPEN_DIR, Mode::empty()).map_err(open_error)?;
    let device = fstat(&fd).map_err(|_| ReadFailed)?.st_dev;
    for component in request.directory.split('/').filter(|part| !part.is_empty()) {
        if stopped() {
            return Err(TimedOut);
        }
        path.push(component);
        if nested.contains(&path) {
            return Err(DirectoryUnavailable);
        }
        fd = open_child(&fd, component).map_err(open_error)?;
        if fstat(&fd).map_err(|_| ReadFailed)?.st_dev != device {
            return Err(DirectoryUnavailable);
        }
    }

    let limit = request.limit as usize;
    let capacity = limit + 1;
    let mut rows = BinaryHeap::<RankedEntry>::with_capacity(capacity);
    let mut partial = false;
    for result in Dir::read_from(&fd).map_err(|_| ReadFailed)? {
        if stopped() {
            return Err(TimedOut);
        }
        let entry = result.map_err(|_| ReadFailed)?;
        let raw = entry.file_name();
        if matches!(raw.to_bytes(), b"." | b"..") {
            continue;
        }
        path.push(std::ffi::OsStr::from_bytes(raw.to_bytes()));
        let mount = nested.contains(&path);
        path.pop();
        if mount {
            continue;
        }
        let Ok(stat) = statat(&fd, raw, AtFlags::SYMLINK_NOFOLLOW) else {
            partial = true;
            continue;
        };
        if stat.st_dev != device {
            continue;
        }
        let directory = match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => true,
            FileType::RegularFile => false,
            _ => continue,
        };
        let Ok(name) = raw.to_str() else {
            partial = true;
            continue;
        };
        // Directory metadata describes the directory entry itself. Its
        // descendants are read only when a request opens that directory.
        let bytes = u64::try_from(stat.st_blocks)
            .unwrap_or_default()
            .saturating_mul(512);
        let rank = (Reverse(bytes), name);
        if request
            .after
            .as_ref()
            .is_some_and(|after| rank <= (Reverse(after.bytes), after.name.as_str()))
        {
            continue;
        }
        if rows.len() == capacity {
            if rows
                .peek()
                .is_some_and(|entry| rank >= (entry.bytes, entry.name.as_str()))
            {
                continue;
            }
            rows.pop();
        }
        rows.push(RankedEntry {
            bytes: Reverse(bytes),
            name: name.to_owned(),
            directory,
        });
    }
    if stopped() {
        return Err(TimedOut);
    }
    let mut rows = rows.into_sorted_vec();
    let next = if rows.len() > limit {
        rows.pop();
        rows.last().map(|entry| StorageCursor {
            bytes: entry.bytes.0,
            name: entry.name.clone(),
        })
    } else {
        None
    };
    Ok(StoragePage {
        next,
        partial,
        rows: rows
            .into_iter()
            .map(|entry| StorageEntry {
                name: entry.name,
                bytes: entry.bytes.0,
                directory: entry.directory,
            })
            .collect(),
        ..Default::default()
    })
}

fn open_error(error: rustix::io::Errno) -> StorageReadError {
    use rustix::io::Errno;
    match error {
        Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::XDEV => {
            StorageReadError::DirectoryUnavailable
        }
        _ => StorageReadError::ReadFailed,
    }
}

fn open_child(fd: &OwnedFd, name: impl rustix::path::Arg + Copy) -> rustix::io::Result<OwnedFd> {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{ResolveFlags, openat2};
        match openat2(
            fd,
            name,
            OPEN_DIR,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS,
        ) {
            // Older kernels still have the no-follow, device and mountinfo checks.
            Err(rustix::io::Errno::NOSYS) => {}
            result => return result,
        }
    }
    openat(fd, name, OPEN_DIR, Mode::empty())
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        os::unix::fs::{MetadataExt, symlink},
    };

    use super::*;

    #[tokio::test]
    async fn returns_live_pages_ranked_by_allocated_size() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let child = root.join("backups");
        fs::create_dir(&child).unwrap();
        fs::write(child.join("archive"), vec![7; 256 * 1024]).unwrap();
        fs::write(root.join("big"), [1; 64 * 1024]).unwrap();
        fs::write(root.join("b"), [1; 4096]).unwrap();
        fs::write(root.join("a"), [1; 4096]).unwrap();
        fs::File::create(root.join("sparse"))
            .unwrap()
            .set_len(4 * 1024 * 1024)
            .unwrap();
        symlink(&child, root.join("alias")).unwrap();

        let mut config = Config::default();
        config.storage_paths = Some(vec![root.to_owned()]);
        let reader = DirectoryReader::new(&config);
        let id = Uuid::new_v4().to_string();
        let mut request = ReadStorageDirectory {
            mount: root.to_str().unwrap().into(),
            limit: 2,
            ..Default::default()
        };
        let first = reader.read(&id, request.clone()).await;
        let names = |page: &StoragePage| {
            page.rows
                .iter()
                .map(|entry| entry.name.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&first), ["big", "a"]);
        assert_eq!(first.rows[1].bytes, 4096);
        assert!(!first.partial);
        request.after = first.next;
        let second = reader.read(&id, request.clone()).await;
        assert_eq!(second.rows.len(), 2);
        assert!(names(&second).contains(&"b".to_owned()));
        request.after = second.next;
        let third = reader.read(&id, request.clone()).await;
        assert!(third.next.is_none());
        let remaining = [second.rows, third.rows].concat();
        let folder = remaining
            .iter()
            .find(|entry| entry.name == "backups")
            .unwrap();
        assert!(folder.directory);
        assert_eq!(folder.bytes, fs::metadata(&child).unwrap().blocks() * 512);
        assert!(
            remaining
                .iter()
                .any(|entry| entry.name == "sparse" && entry.bytes == 0)
        );

        fs::remove_file(child.join("archive")).unwrap();
        fs::write(child.join("latest"), [1; 8192]).unwrap();
        request.after = None;
        request.directory = "backups".into();
        assert_eq!(names(&reader.read(&id, request.clone()).await), ["latest"]);
        for directory in ["alias", "../backups", "/backups"] {
            request.directory = directory.into();
            assert_eq!(
                reader.read(&id, request.clone()).await.error(),
                StorageReadError::DirectoryUnavailable,
            );
        }
        request.directory.clear();
        request.mount = child.to_str().unwrap().into();
        assert_eq!(
            reader.read(&id, request).await.error(),
            StorageReadError::DirectoryUnavailable
        );
    }

    #[test]
    fn skips_nested_mounts_and_returns_an_error_when_the_read_is_stopped() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_owned();
        let nested = root.join("mounted");
        fs::create_dir(&nested).unwrap();
        fs::write(nested.join("other-disk"), [1; 4096]).unwrap();
        let request = ReadStorageDirectory {
            limit: 20,
            ..Default::default()
        };

        let page = read_page(root.clone(), &request, HashSet::from([nested]), || false).unwrap();
        assert!(page.rows.is_empty());
        assert_eq!(
            read_page(root, &request, HashSet::new(), || true).unwrap_err(),
            StorageReadError::TimedOut,
        );
    }
}

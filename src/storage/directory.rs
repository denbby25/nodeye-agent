use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashSet},
    ffi::{CStr, CString, OsStr},
    os::{
        fd::{AsFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use nodeye_agent::protocol::{
    ReadStorageDirectory, StorageCursor, StorageEntry, StoragePage, StorageReadError,
};
use nodeye_monitoring::activity::{STORAGE_READ_SECONDS, valid_storage_request};
use rustix::{
    fs::{AtFlags, Dev, Dir, DirEntry, FileType, Mode, OFlags, Stat, fstat, open, openat, statat},
    io::{self, Errno},
};
use tokio::sync::{Semaphore, mpsc, oneshot};
use uuid::Uuid;

use super::{mounts_with_paths, parse_mount};
use crate::config::Config;

const OPEN_DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const MAX_STORAGE_WORKERS: usize = 4;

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
            let page = mount_path(root.as_deref(), paths.as_deref(), &request.mount).and_then(
                |(path, nested)| {
                    read_page(path, &request, nested, || {
                        send.is_closed() || Instant::now() >= deadline
                    })
                },
            );
            drop(permit);
            let _ = send.send(page.unwrap_or_else(failed));
        });
        receive.await.unwrap_or_else(|_| failed(ReadFailed))
    }

    pub(crate) async fn stream(
        &self,
        id: &str,
        request: ReadStorageDirectory,
        sender: mpsc::Sender<StoragePage>,
    ) {
        if Uuid::parse_str(id).is_err() || !valid_storage_request(&request) {
            let _ = sender
                .send(StoragePage {
                    done: true,
                    ..failed(StorageReadError::DirectoryUnavailable)
                })
                .await;
            return;
        }
        let Ok(permit) = self.worker.clone().acquire_owned().await else {
            return;
        };
        let root = self.root.clone();
        let paths = self.paths.clone();
        tokio::task::spawn_blocking(move || {
            let result = mount_path(root.as_deref(), paths.as_deref(), &request.mount)
                .and_then(|(path, nested)| stream_directory(path, &request, nested, &sender));
            if let Err(error) = result {
                let _ = sender.blocking_send(StoragePage {
                    done: true,
                    ..failed(error)
                });
            }
            drop(permit);
        })
        .await
        .ok();
    }
}

fn mount_path(
    root: Option<&std::path::Path>,
    paths: Option<&[PathBuf]>,
    mount: &str,
) -> Result<(PathBuf, HashSet<PathBuf>), StorageReadError> {
    let (path, _) = mounts_with_paths(root, paths)
        .into_iter()
        .find(|(_, disk)| disk.path == mount)
        .ok_or(StorageReadError::DirectoryUnavailable)?;
    // Include bind mounts, which can share the parent's device number.
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo");
    #[cfg(target_os = "linux")]
    let mountinfo = mountinfo.map_err(|_| StorageReadError::ReadFailed)?;
    #[cfg(not(target_os = "linux"))]
    let mountinfo = mountinfo.unwrap_or_default();
    let nested = mountinfo
        .lines()
        .filter_map(parse_mount)
        .map(|mount| mount.path)
        .filter(|mount| mount != &path && mount.starts_with(&path))
        .collect();
    Ok((path, nested))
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

struct DirectoryWalk<'a, F> {
    device: Dev,
    nested: &'a HashSet<PathBuf>,
    stopped: F,
    partial: bool,
}

impl<F: Fn() -> bool> DirectoryWalk<'_, F> {
    fn next_entry(
        &mut self,
        directory: &mut Dir,
        path: &mut PathBuf,
    ) -> Result<Option<(DirEntry, Stat)>, StorageReadError> {
        loop {
            if (self.stopped)() {
                return Err(StorageReadError::TimedOut);
            }
            let Some(entry) = directory.next() else {
                return Ok(None);
            };
            let entry = entry.map_err(|_| StorageReadError::ReadFailed)?;
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            if !self.nested.is_empty() {
                path.push(OsStr::from_bytes(name.to_bytes()));
                let mount = self.nested.contains(path);
                path.pop();
                if mount {
                    continue;
                }
            }
            let fd = directory.fd().map_err(|_| StorageReadError::ReadFailed)?;
            let Ok(stat) = statat(fd, name, AtFlags::SYMLINK_NOFOLLOW) else {
                self.partial = true;
                continue;
            };
            if stat.st_dev == self.device {
                return Ok(Some((entry, stat)));
            }
        }
    }

    fn entry_bytes(
        &mut self,
        parent: impl AsFd,
        path: &mut PathBuf,
        name: &CStr,
        stat: &Stat,
        hard_links: &mut HashSet<u64>,
    ) -> Result<u64, StorageReadError> {
        let mut total = allocated_bytes(stat);
        let Ok(directory) = open_measured_dir(parent, name, stat) else {
            self.partial = true;
            return Ok(total);
        };

        // An iterative depth-first walk has no application-imposed depth limit
        // and retains just the open ancestors of the current directory.
        path.push(OsStr::from_bytes(name.to_bytes()));
        let mut directories = vec![directory];
        while let Some(directory) = directories.last_mut() {
            match self.next_entry(directory, path) {
                Ok(Some((child, metadata))) => {
                    let bytes = allocated_bytes(&metadata);
                    if FileType::from_raw_mode(metadata.st_mode) == FileType::Directory {
                        total = total.saturating_add(bytes);
                        let name = child.file_name();
                        match directory
                            .fd()
                            .and_then(|fd| open_measured_dir(fd, name, &metadata))
                        {
                            Ok(opened) => {
                                path.push(OsStr::from_bytes(name.to_bytes()));
                                directories.push(opened);
                            }
                            Err(_) => self.partial = true,
                        }
                    } else if metadata.st_nlink <= 1
                        || bytes == 0
                        || hard_links.insert(metadata.st_ino)
                    {
                        total = total.saturating_add(bytes);
                    }
                }
                Ok(None) => {
                    directories.pop();
                    path.pop();
                }
                Err(StorageReadError::ReadFailed) => {
                    self.partial = true;
                    directories.pop();
                    path.pop();
                }
                Err(error) => return Err(error),
            }
        }
        Ok(total)
    }
}

fn allocated_bytes(stat: &Stat) -> u64 {
    u64::try_from(stat.st_blocks)
        .unwrap_or_default()
        .saturating_mul(512)
}

fn open_measured_dir(parent: impl AsFd, name: &CStr, stat: &Stat) -> io::Result<Dir> {
    let fd = open_child(parent, name)?;
    // The entry may have been renamed or replaced since statat.
    let opened = fstat(&fd)?;
    if opened.st_dev != stat.st_dev || opened.st_ino != stat.st_ino {
        return Err(Errno::STALE);
    }
    Dir::new(fd)
}

fn open_directory(
    path: &mut PathBuf,
    request: &ReadStorageDirectory,
    nested: &HashSet<PathBuf>,
    stopped: impl Fn() -> bool,
) -> Result<(OwnedFd, Dev), StorageReadError> {
    use StorageReadError::*;
    let mut fd = open(&*path, OPEN_DIR, Mode::empty()).map_err(open_error)?;
    let device = fstat(&fd).map_err(|_| ReadFailed)?.st_dev;
    for component in request.directory.split('/').filter(|part| !part.is_empty()) {
        if stopped() {
            return Err(TimedOut);
        }
        path.push(component);
        if nested.contains(path) {
            return Err(DirectoryUnavailable);
        }
        fd = open_child(&fd, component).map_err(open_error)?;
        if fstat(&fd).map_err(|_| ReadFailed)?.st_dev != device {
            return Err(DirectoryUnavailable);
        }
    }

    Ok((fd, device))
}

fn stream_directory(
    mut path: PathBuf,
    request: &ReadStorageDirectory,
    nested: HashSet<PathBuf>,
    sender: &mpsc::Sender<StoragePage>,
) -> Result<(), StorageReadError> {
    use StorageReadError::*;
    let stopped = || sender.is_closed();
    let (fd, device) = open_directory(&mut path, request, &nested, stopped)?;
    let mut directory = Dir::new(fd).map_err(|_| ReadFailed)?;
    let mut walk = DirectoryWalk {
        device,
        nested: &nested,
        stopped,
        partial: false,
    };
    let mut folders = Vec::new();
    let mut rows = Vec::with_capacity(request.limit as usize);
    let send = |page| sender.blocking_send(page).map_err(|_| TimedOut);
    while let Some((entry, stat)) = walk.next_entry(&mut directory, &mut path)? {
        let is_folder = match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => true,
            FileType::RegularFile => false,
            _ => continue,
        };
        let Ok(name) = entry.file_name().to_str() else {
            walk.partial = true;
            continue;
        };
        if is_folder {
            folders.push(name.to_owned());
        }
        rows.push(StorageEntry {
            name: name.to_owned(),
            bytes: allocated_bytes(&stat),
            directory: is_folder,
        });
        if rows.len() == request.limit as usize {
            send(StoragePage {
                rows: std::mem::take(&mut rows),
                listing: true,
                partial: walk.partial,
                ..Default::default()
            })?;
        }
    }
    // Finish the listing before walking any descendants.
    if !rows.is_empty() {
        send(StoragePage {
            rows,
            listing: true,
            partial: walk.partial,
            ..Default::default()
        })?;
    }
    let workers = thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1)
        .min(MAX_STORAGE_WORKERS)
        .min(folders.len());
    let folders = Mutex::new(folders.into_iter());
    let partial = AtomicBool::new(walk.partial);
    let parent = directory.fd().map_err(|_| ReadFailed)?;
    // Each worker walks one sibling at a time, sharing only the pending names
    // and the result channel. Nested-directory and hard-link state stays local.
    let measure = || -> Result<(), StorageReadError> {
        let mut path = path.clone();
        let mut walk = DirectoryWalk {
            device,
            nested: &nested,
            stopped,
            partial: false,
        };
        loop {
            if stopped() {
                return Err(TimedOut);
            }
            let name = folders.lock().map_err(|_| ReadFailed)?.next();
            let Some(name) = name else {
                return Ok(());
            };
            let child = CString::new(name.as_str()).map_err(|_| ReadFailed)?;
            let bytes = match statat(parent, child.as_c_str(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat)
                    if stat.st_dev == device
                        && FileType::from_raw_mode(stat.st_mode) == FileType::Directory =>
                {
                    walk.entry_bytes(parent, &mut path, &child, &stat, &mut HashSet::new())?
                }
                _ => {
                    walk.partial = true;
                    0
                }
            };
            partial.fetch_or(walk.partial, Ordering::Relaxed);
            send(StoragePage {
                rows: vec![StorageEntry {
                    name,
                    bytes,
                    directory: true,
                }],
                partial: partial.load(Ordering::Relaxed),
                ..Default::default()
            })?;
        }
    };
    thread::scope(|scope| {
        let mut threads = Vec::new();
        for _ in 1..workers {
            // The existing blocking worker still runs if fewer threads can be started.
            match thread::Builder::new().spawn_scoped(scope, measure) {
                Ok(worker) => threads.push(worker),
                Err(_) => break,
            }
        }
        let mut result = measure();
        for worker in threads {
            result = result.and(worker.join().unwrap_or(Err(ReadFailed)));
        }
        result
    })?;
    send(StoragePage {
        done: true,
        partial: partial.load(Ordering::Relaxed),
        ..Default::default()
    })
}

fn read_page(
    mut path: PathBuf,
    request: &ReadStorageDirectory,
    nested: HashSet<PathBuf>,
    stopped: impl Fn() -> bool,
) -> Result<StoragePage, StorageReadError> {
    use StorageReadError::*;
    let (fd, device) = open_directory(&mut path, request, &nested, &stopped)?;

    let limit = request.limit as usize;
    let capacity = limit + 1;
    let mut rows = BinaryHeap::<RankedEntry>::with_capacity(capacity);
    let mut directory_stream = Dir::new(fd).map_err(|_| ReadFailed)?;
    let mut walk = DirectoryWalk {
        device,
        nested: &nested,
        stopped,
        partial: false,
    };
    while let Some((entry, stat)) = walk.next_entry(&mut directory_stream, &mut path)? {
        let directory = match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => true,
            FileType::RegularFile => false,
            _ => continue,
        };
        let Ok(name) = entry.file_name().to_str() else {
            walk.partial = true;
            continue;
        };
        let bytes = if directory {
            // Count links within this folder independently of its siblings.
            walk.entry_bytes(
                directory_stream.fd().map_err(|_| ReadFailed)?,
                &mut path,
                entry.file_name(),
                &stat,
                &mut HashSet::new(),
            )?
        } else {
            allocated_bytes(&stat)
        };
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
        partial: walk.partial,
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
    match error {
        Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::XDEV => {
            StorageReadError::DirectoryUnavailable
        }
        _ => StorageReadError::ReadFailed,
    }
}

fn open_child(fd: impl AsFd, name: impl rustix::path::Arg + Copy) -> io::Result<OwnedFd> {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{ResolveFlags, openat2};
        match openat2(
            &fd,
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
        let deep = child.join("deep");
        fs::create_dir_all(&deep).unwrap();
        let archive = deep.join("archive");
        fs::write(&archive, vec![7; 256 * 1024]).unwrap();
        let archive_link = child.join("archive-link");
        fs::hard_link(&archive, &archive_link).unwrap();
        fs::write(root.join("big"), [1; 64 * 1024]).unwrap();
        fs::write(root.join("b"), [1; 4096]).unwrap();
        fs::write(root.join("a"), [1; 4096]).unwrap();
        fs::File::create(root.join("sparse"))
            .unwrap()
            .set_len(4 * 1024 * 1024)
            .unwrap();
        symlink(&child, root.join("alias")).unwrap();
        let link = child.join("other");
        symlink(root.join("big"), &link).unwrap();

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
        assert_eq!(names(&first), ["backups", "big"]);
        let folder = &first.rows[0];
        assert!(folder.directory);
        let blocks = fs::metadata(&child).unwrap().blocks()
            + fs::metadata(&deep).unwrap().blocks()
            + fs::metadata(&archive).unwrap().blocks()
            + fs::symlink_metadata(&link).unwrap().blocks();
        assert_eq!(folder.bytes, blocks * 512);
        assert!(!first.partial);
        request.after = first.next;
        let second = reader.read(&id, request.clone()).await;
        assert_eq!(names(&second), ["a", "b"]);
        request.after = second.next;
        let third = reader.read(&id, request.clone()).await;
        assert_eq!(names(&third), ["sparse"]);
        assert_eq!(third.rows[0].bytes, 0);
        assert!(third.next.is_none());

        fs::remove_file(archive_link).unwrap();
        fs::remove_file(archive).unwrap();
        fs::remove_dir(deep).unwrap();
        let latest = child.join("latest");
        fs::write(&latest, [1; 8192]).unwrap();
        request.after = None;
        let refreshed = reader.read(&id, request.clone()).await;
        assert_eq!(names(&refreshed), ["big", "backups"]);
        let blocks = fs::metadata(&child).unwrap().blocks()
            + fs::metadata(&latest).unwrap().blocks()
            + fs::symlink_metadata(&link).unwrap().blocks();
        assert_eq!(refreshed.rows[1].bytes, blocks * 512);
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

    #[tokio::test]
    async fn streams_every_entry_before_sizes_and_stops_when_cancelled() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let mut config = Config::default();
        config.storage_paths = Some(vec![root.to_owned()]);
        let reader = DirectoryReader::new(&config);
        for index in 0..105 {
            let folder = root.join(format!("folder-{index}"));
            fs::create_dir(&folder).unwrap();
            fs::write(folder.join("small"), [1; 32]).unwrap();
        }
        // Count a shared inode independently in each sibling, but only once
        // when it has multiple names inside the same sibling.
        fs::remove_file(root.join("folder-1/small")).unwrap();
        fs::hard_link(root.join("folder-0/small"), root.join("folder-1/small")).unwrap();
        fs::hard_link(root.join("folder-0/small"), root.join("folder-0/duplicate")).unwrap();
        fs::File::create(root.join("empty")).unwrap();
        let request = ReadStorageDirectory {
            mount: root.to_str().unwrap().into(),
            limit: 100,
            progressive: true,
            ..Default::default()
        };
        let id = Uuid::new_v4().to_string();
        let (sender, mut receiver) = mpsc::channel(2);
        let scan = reader.stream(&id, request.clone(), sender);
        let collect = async {
            let mut listed = HashSet::new();
            let mut measured = HashSet::new();
            while let Some(page) = receiver.recv().await {
                assert_eq!(page.error(), StorageReadError::Unspecified);
                if page.listing {
                    assert!(measured.is_empty());
                    for row in page.rows {
                        if !row.directory {
                            assert_eq!(row.name, "empty");
                            assert_eq!(row.bytes, 0);
                        }
                        assert!(listed.insert(row.name));
                    }
                } else {
                    assert_eq!(listed.len(), 106);
                    for row in page.rows {
                        let folder = root.join(&row.name);
                        let expected = (fs::metadata(&folder).unwrap().blocks()
                            + fs::metadata(folder.join("small")).unwrap().blocks())
                            * 512;
                        assert_eq!(row.bytes, expected);
                        assert!(row.directory);
                        assert!(measured.insert(row.name));
                    }
                }
                if page.done {
                    assert_eq!(measured.len(), 105);
                    assert!(!page.partial);
                    return;
                }
            }
            panic!("stream closed before completion");
        };
        tokio::join!(scan, collect);

        // Dropping the consumer stops the blocking filesystem walk and releases its permit.
        let (sender, mut receiver) = mpsc::channel(1);
        let scan = reader.stream(&id, request, sender);
        let cancel = async {
            assert!(receiver.recv().await.unwrap().listing);
            drop(receiver);
        };
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(scan, cancel);
        })
        .await
        .unwrap();
        assert_eq!(reader.worker.available_permits(), 1);
    }

    #[test]
    fn skips_nested_mounts_and_returns_an_error_when_the_read_is_stopped() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_owned();
        let child = root.join("backups");
        let nested = child.join("mounted");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("other-disk"), [1; 16 * 1024]).unwrap();
        let visible = child.join("visible");
        fs::write(&visible, [1; 4096]).unwrap();
        let request = ReadStorageDirectory {
            limit: 20,
            ..Default::default()
        };

        let page = read_page(root.clone(), &request, HashSet::from([nested]), || false).unwrap();
        assert_eq!(page.rows.len(), 1);
        assert_eq!(page.rows[0].name, "backups");
        let blocks =
            fs::metadata(child).unwrap().blocks() + fs::metadata(visible).unwrap().blocks();
        assert_eq!(page.rows[0].bytes, blocks * 512);
        assert!(!page.partial);
        assert_eq!(
            read_page(root, &request, HashSet::new(), || true).unwrap_err(),
            StorageReadError::TimedOut,
        );
    }
}

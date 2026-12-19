//! Build bounded listings off the sampling runtime. Only a completed walk
//! advances the revision seen by readers and by the live telemetry feed.
use crate::repository::{Repository, storage::LARGEST};
use nodeye_agent::protocol::{StorageEntry, StorageScan};
use nodeye_monitoring::activity::{STORAGE_LIMIT, STORAGE_MIN_BYTES};
use prost::Message;
use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, fstat, open, openat, statat};
use std::{
    collections::HashSet,
    io,
    os::fd::OwnedFd,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tokio::{sync::mpsc, task};

type Listing = (String, Vec<u8>);
const WALK_TIMEOUT: Duration = Duration::from_secs(3600);
const OPEN_DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

pub(super) async fn scan(
    repository: &Repository,
    root: PathBuf,
    mount: &str,
    revision: i64,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    repository.prune_scans(mount).await?;
    let (sender, mut listings) = mpsc::channel(32);
    let worker = task::spawn_blocking(move || Walker::run(&root, sender));
    let mut batch = Vec::with_capacity(32);
    while let Some(listing) = listings.recv().await {
        batch.push(listing);
        if batch.len() == 32 {
            repository.stage_listings(mount, revision, &batch).await?;
            batch.clear();
        }
    }
    worker.await??;
    if !batch.is_empty() {
        repository.stage_listings(mount, revision, &batch).await?;
    }
    repository.publish_scan(mount, revision).await?;
    Ok(())
}

struct Walker {
    nested: HashSet<PathBuf>,
    linked: HashSet<u64>,
    largest: Vec<StorageEntry>,
    sender: mpsc::Sender<Listing>,
    deadline: Instant,
}

impl Walker {
    fn run(root: &Path, sender: mpsc::Sender<Listing>) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        let mounts = std::fs::read_to_string("/proc/self/mountinfo")?;
        #[cfg(not(target_os = "linux"))]
        let mounts = String::new();
        let nested = mounts
            .lines()
            .filter_map(super::parse_mount)
            .filter_map(|mount| mount.path.strip_prefix(root).ok().map(Path::to_owned))
            .collect();
        let fd = open(root, OPEN_DIR, Mode::empty())?;
        let mut walker = Self {
            nested,
            linked: HashSet::new(),
            largest: Vec::new(),
            sender,
            deadline: Instant::now() + WALK_TIMEOUT,
        };
        let (bytes, partial) = walker.visit(fd, "", 0)?;
        let rows = std::mem::take(&mut walker.largest);
        walker.save(LARGEST, bytes, partial, rows)
    }

    fn save(
        &self,
        path: &str,
        bytes: u64,
        partial: bool,
        rows: Vec<StorageEntry>,
    ) -> io::Result<()> {
        let listing = StorageScan {
            bytes,
            partial,
            rows,
            ..Default::default()
        };
        self.sender
            .blocking_send((path.to_owned(), listing.encode_to_vec()))
            .map_err(|_| io::ErrorKind::Interrupted.into())
    }

    fn visit(&mut self, fd: OwnedFd, path: &str, depth: usize) -> io::Result<(u64, bool)> {
        let device = fstat(&fd)?.st_dev;
        let mut rows = Vec::new();
        let mut total = 0u64;
        let mut partial = false;
        for entry in Dir::read_from(&fd)? {
            if self.sender.is_closed() || Instant::now() >= self.deadline {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let entry = entry?;
            let raw = entry.file_name();
            let Ok(name) = raw.to_str() else {
                partial = true;
                continue;
            };
            if matches!(name, "." | "..") {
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
            let mut bytes = u64::try_from(stat.st_size).unwrap_or_default();
            if !directory {
                if stat.st_nlink > 1 {
                    // Bound inode tracking even on heavily hard-linked trees.
                    if self.linked.len() >= 250_000 {
                        partial = true;
                    } else if !self.linked.insert(stat.st_ino) {
                        continue;
                    }
                }
                if bytes < STORAGE_MIN_BYTES {
                    total = total.saturating_add(bytes);
                    continue;
                }
            }
            let child = if path.is_empty() {
                name.to_owned()
            } else {
                format!("{path}/{name}")
            };
            if self.nested.contains(Path::new(&child)) {
                continue;
            }
            if child.len() > 4096 || depth >= 128 {
                partial = true;
                continue;
            }
            if directory {
                let Ok(child_fd) = openat(&fd, raw, OPEN_DIR, Mode::empty()) else {
                    partial = true;
                    continue;
                };
                if fstat(&child_fd)?.st_dev != device {
                    continue;
                }
                match self.visit(child_fd, &child, depth + 1) {
                    Ok((size, incomplete)) => {
                        bytes = size;
                        partial |= incomplete;
                    }
                    Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                        partial = true;
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            } else {
                retain_largest(
                    &mut self.largest,
                    StorageEntry {
                        name: child,
                        bytes,
                        directory,
                    },
                );
            }
            total = total.saturating_add(bytes);
            if bytes >= STORAGE_MIN_BYTES {
                retain_largest(
                    &mut rows,
                    StorageEntry {
                        name: name.to_owned(),
                        bytes,
                        directory,
                    },
                );
            }
        }
        if path.is_empty() || total >= STORAGE_MIN_BYTES {
            self.save(path, total, partial, rows)?;
        }
        Ok((total, partial))
    }
}

fn retain_largest(rows: &mut Vec<StorageEntry>, entry: StorageEntry) {
    let index = rows.partition_point(|row| {
        row.bytes > entry.bytes || row.bytes == entry.bytes && row.name < entry.name
    });
    if index < STORAGE_LIMIT {
        if rows.len() == STORAGE_LIMIT {
            rows.pop();
        }
        rows.insert(index, entry);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodeye_agent::protocol::{
        ActivityHistory, ReadActivityHistory, ReadStorageScan, activity_history::Result as Reply,
        read_activity_history::Query,
    };
    use std::fs;
    use uuid::Uuid;

    async fn page(repository: &Repository, query: ReadStorageScan) -> StorageScan {
        let ActivityHistory {
            result: Some(Reply::StorageScan(scan)),
            ..
        } = repository
            .read_activity(ReadActivityHistory {
                request_id: Uuid::new_v4().to_string(),
                query: Some(Query::StorageScan(query)),
            })
            .await
        else {
            panic!("missing storage reply")
        };
        scan
    }

    // Exercise the same WebSocket query and gateway used by both consoles.
    async fn check_gateway(repository: &Repository) {
        use nodeye_agent::protocol::{AgentHello, Capability, server_frame::Payload};
        use nodeye_monitoring::{activity, commands::Command, gateway::Gateway};
        let agent = Uuid::new_v4();
        let gateway = Gateway::default();
        let (commands, mut received) = mpsc::channel(1);
        let (cancel, _cancelled) = tokio::sync::watch::channel(false);
        gateway
            .register(
                agent,
                &AgentHello {
                    capabilities: vec![
                        Capability::ActivityHistory.into(),
                        Capability::StorageScan.into(),
                    ],
                    ..Default::default()
                },
                commands,
                cancel,
                Default::default(),
            )
            .unwrap();
        let Command::ActivityHistory { agent, query } = serde_json::from_value(serde_json::json!({
            "op":"activity_history","agent":agent,
            "query":{"kind":"storage_scan","mount":"/mnt","largest":true}
        }))
        .unwrap() else {
            panic!("expected storage activity")
        };
        let peer = async {
            let frame = received.recv().await.unwrap().unwrap();
            let Some(Payload::ReadActivityHistory(request)) = frame.payload else {
                panic!("expected history")
            };
            gateway.finish_activity(agent, repository.read_activity(request).await);
        };
        let (response, ()) = tokio::join!(activity::read(&gateway, agent, query), peer);
        let response = response.unwrap();
        assert_eq!(response["rows"].as_array().unwrap().len(), 20);
        assert_eq!(response["rows"][0]["name"], "a/deep/big");
        assert_eq!(response["revision"], 1);
    }

    #[tokio::test]
    async fn snapshots_are_atomic_paginated_and_rank_files_across_directories()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("mount");
        fs::create_dir_all(root.join("a/deep"))?;
        fs::create_dir_all(root.join("small"))?;
        fs::File::create(root.join("small/ignore"))?.set_len(STORAGE_MIN_BYTES - 1)?;
        fs::File::create(root.join("a/deep/big"))?.set_len(10 * STORAGE_MIN_BYTES)?;
        std::os::unix::fs::symlink(&root, root.join("cycle"))?;
        for n in 0..105 {
            fs::File::create(root.join(format!("item{n}")))?.set_len(STORAGE_MIN_BYTES + n)?;
        }
        let db = temp.path().join("scan.db");
        let repository = Repository::open(&db, 1).await?;
        let mut query = ReadStorageScan {
            mount: "/mnt".into(),
            limit: 20,
            ..Default::default()
        };
        assert_eq!(page(&repository, query.clone()).await.revision, 0);
        scan(&repository, root.clone(), "/mnt", 1).await.unwrap();
        let first = page(&repository, query.clone()).await;
        check_gateway(&repository).await;
        assert_eq!((first.total, first.rows.len()), (100, 20));
        assert_eq!(first.rows[0].name, "a");
        assert!(first.rows[0].directory);
        assert_eq!(first.rows[1].name, "item104");
        assert_eq!(first.bytes, 116 * STORAGE_MIN_BYTES + 5459);
        query.limit = 3;
        query.offset = 20;
        let second = page(&repository, query.clone()).await;
        assert_eq!(second.rows.len(), 3);
        assert_eq!(second.rows[0].name, "item85");
        assert_eq!(second.breakdown, first.breakdown);
        query.offset = 0;
        query.directory = "a".into();
        assert_eq!(page(&repository, query.clone()).await.rows[0].name, "deep");
        query.directory.clear();
        query.largest = true;
        let files = page(&repository, query.clone()).await;
        assert_eq!(files.rows[0].name, "a/deep/big");
        assert_eq!(files.total, 100);
        assert!(
            scan(&repository, root.join("missing"), "/mnt", 2)
                .await
                .is_err()
        );
        assert_eq!(page(&repository, query.clone()).await, files);
        fs::remove_dir_all(root.join("a"))?;
        scan(&repository, root, "/mnt", 3).await.unwrap();
        repository.prune_scans("/mnt").await?;
        let reopened = Repository::open(&db, 1).await?;
        query.largest = false;
        query.directory = "a".into();
        let missing = page(&reopened, query).await;
        assert_eq!(missing.revision, 3);
        assert!(missing.missing);
        Ok(())
    }
}

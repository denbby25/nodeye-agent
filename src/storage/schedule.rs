//! Use existing host samples to trigger scans. Only the single background
//! worker can start walks, and the session only supplies a known mount label.
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use nodeye_agent::protocol::FilesystemMetrics;
use tokio::{
    sync::Notify,
    task::{self, JoinHandle},
};

use crate::{
    config::Config,
    repository::{Repository, now_millis},
};

const FALLBACK: Duration = Duration::from_secs(15 * 60);
const DEBOUNCE: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(crate) struct Schedule {
    mounts: Mutex<HashMap<String, Mount>>,
    wake: Notify,
}

#[derive(Default)]
struct Mount {
    published: i64,
    failed: i64,
    // Reserved from acceptance through publication, including time queued.
    requested: Option<i64>,
    last_finished: Option<Instant>,
    change_at: Option<Instant>,
    baseline: Option<u64>,
    used: u64,
}

impl Mount {
    fn sample(&mut self, disk: &mut FilesystemMetrics, now: Instant) {
        self.used = disk.used_bytes;
        // Accumulate smaller changes and ignore incidental writes during the
        // quiet period. Use the same decimal units as the storage view.
        let threshold = (disk.capacity_bytes / 100).clamp(1_000_000, 100_000_000);
        let baseline = self.baseline.get_or_insert(self.used);
        if baseline.abs_diff(self.used) >= threshold {
            self.change_at = Some(now);
            *baseline = self.used;
        }
        disk.scan_revision = if self.failed > 0 && self.published == 0 {
            -1
        } else {
            self.published
        };
        disk.failed_scan_revision = self.failed;
    }

    fn due(&self, now: Instant) -> bool {
        self.requested.is_some()
            || self
                .last_finished
                .is_none_or(|time| now.duration_since(time) >= FALLBACK)
            || self
                .change_at
                .is_some_and(|time| now.duration_since(time) >= DEBOUNCE)
    }

    fn reserve(&mut self) -> i64 {
        *self
            .requested
            .get_or_insert_with(|| now_millis().max(self.published.max(self.failed) + 1))
    }

    fn begin(&mut self) -> i64 {
        // Changes observed during a long walk can schedule a follow-up.
        self.baseline = Some(self.used);
        self.change_at = None;
        self.reserve()
    }

    fn finish(&mut self, revision: i64, success: bool, now: Instant) {
        if self.requested != Some(revision) {
            return;
        }
        self.requested = None;
        self.last_finished = Some(now);
        if success {
            self.published = revision;
            self.failed = 0;
        } else {
            self.failed = revision;
        }
    }
}

impl Schedule {
    pub(crate) fn observe(&self, disks: &mut [FilesystemMetrics]) {
        let now = Instant::now();
        let mut mounts = self.mounts.lock().expect("storage schedule");
        mounts.retain(|label, _| disks.iter().any(|disk| disk.path == *label));
        for disk in disks {
            let state = mounts.entry(disk.path.clone()).or_default();
            state.sample(disk, now);
            if state.due(now) {
                self.wake.notify_one();
            }
        }
    }

    pub(crate) fn request(&self, label: &str) -> Option<i64> {
        let mut mounts = self.mounts.lock().expect("storage schedule");
        let state = mounts.get_mut(label)?;
        state.baseline?;
        let revision = state.reserve();
        self.wake.notify_one();
        Some(revision)
    }

    fn next(&self) -> Option<(String, i64)> {
        let now = Instant::now();
        let mut mounts = self.mounts.lock().expect("storage schedule");
        let (label, state) = mounts
            .iter_mut()
            .filter(|(_, state)| state.baseline.is_some() && state.due(now))
            .min_by_key(|(_, state)| (state.requested.is_none(), state.last_finished))?;
        Some((label.clone(), state.begin()))
    }

    pub(crate) async fn start(
        self: &Arc<Self>,
        config: &Config,
        repository: Repository,
    ) -> JoinHandle<()> {
        match repository.scan_revisions().await {
            Ok(saved) => {
                let mut mounts = self.mounts.lock().expect("storage schedule");
                for (label, revision) in saved {
                    mounts.entry(label).or_default().published = revision;
                }
            }
            Err(error) => log::warn!("Could not restore storage revisions: {error}"),
        }
        let schedule = self.clone();
        let root = config.host_root.clone();
        let paths = config.storage_paths.clone();
        tokio::spawn(async move {
            loop {
                schedule.wake.notified().await;
                while let Some((label, revision)) = schedule.next() {
                    let paths = paths.clone();
                    let root = root.clone();
                    let key = label.clone();
                    let path = task::spawn_blocking(move || {
                        super::mounts_with_paths(root.as_deref(), paths.as_deref())
                            .into_iter()
                            .find(|(_, disk)| disk.path == key)
                    })
                    .await;
                    let success = if let Ok(Some((path, _))) = path {
                        match super::scan::scan(&repository, path, &label, revision).await {
                            Ok(()) => {
                                log::debug!("Published storage scan {revision}");
                                true
                            }
                            Err(error) => {
                                log::warn!("Storage scan failed: {error}");
                                false
                            }
                        }
                    } else {
                        log::warn!("Storage mount unavailable for scan {revision}");
                        false
                    };
                    if let Some(state) = schedule
                        .mounts
                        .lock()
                        .expect("storage schedule")
                        .get_mut(&label)
                    {
                        state.finish(revision, success, Instant::now());
                    }
                    if let Err(error) = repository.prune_scans(&label).await {
                        log::warn!("Could not remove old storage listings: {error}");
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn disk(label: &str) -> FilesystemMetrics {
        FilesystemMetrics {
            path: label.into(),
            capacity_bytes: 100_000_000_000,
            used_bytes: 20_000_000_000,
            ..Default::default()
        }
    }

    #[test]
    fn significant_changes_accumulate_and_debounce_in_both_directions() {
        let mut mount = Mount::default();
        let mut disk = disk("/");
        let now = Instant::now();
        let at = |s| now + Duration::from_secs(s);
        mount.sample(&mut disk, now);
        let revision = mount.begin();
        mount.finish(revision, true, now);
        disk.used_bytes -= 60_000_000;
        mount.sample(&mut disk, at(1));
        assert!(!mount.due(at(31)));
        disk.used_bytes -= 40_000_000;
        mount.sample(&mut disk, at(32));
        assert!(!mount.due(at(61)));
        disk.used_bytes += 200_000_000;
        mount.sample(&mut disk, at(61));
        disk.used_bytes += 4_096;
        mount.sample(&mut disk, at(75));
        assert!(!mount.due(at(90)));
        assert!(mount.due(at(91)));
        let next = mount.begin();
        mount.finish(next, false, at(92));
        mount.sample(&mut disk, at(93));
        assert_eq!(disk.scan_revision, revision);
        assert_eq!(disk.failed_scan_revision, next);
        assert!(!mount.due(at(991)));
        assert!(mount.due(at(992)));
    }

    #[test]
    fn manual_requests_only_target_reported_mounts_and_coalesce() {
        let schedule = Schedule::default();
        let mut disks = [disk("/"), disk("/data")];
        schedule.observe(&mut disks);
        assert!(schedule.request("/data/unreported").is_none());
        let revision = schedule.request("/data").unwrap();
        assert_eq!(schedule.request("/data"), Some(revision));
        assert_eq!(schedule.next(), Some(("/data".into(), revision)));
        assert_eq!(schedule.request("/data"), Some(revision));
        schedule
            .mounts
            .lock()
            .unwrap()
            .get_mut("/data")
            .unwrap()
            .finish(revision, true, Instant::now());
        schedule.observe(&mut disks);
        assert_eq!(disks[1].scan_revision, revision);
        assert_eq!(schedule.next().unwrap().0, "/");
        schedule.observe(&mut disks[..1]);
        assert_eq!(schedule.request("/data"), None);
    }

    #[tokio::test]
    async fn refresh_after_deletion_publishes_new_listing() -> Result<(), Box<dyn std::error::Error>>
    {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("mount");
        fs::create_dir(&path)?;
        let file = path.join("backup");
        fs::File::create(&file)?.set_len(2_000_000)?;
        let mut config = Config::default();
        config.storage_paths = Some(vec![path.clone()]);
        let label = path.to_str().unwrap();
        let repository = Repository::open(&temp.path().join("test.sqlite"), 1).await?;
        let schedule = Arc::new(Schedule::default());
        let task = schedule.start(&config, repository.clone()).await;
        let read = async |target| {
            let mut disks = [disk(label)];
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    schedule.observe(&mut disks);
                    if disks[0].scan_revision >= target {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            let result = repository
                .read_activity(nodeye_agent::protocol::ReadActivityHistory {
                    request_id: uuid::Uuid::new_v4().to_string(),
                    query: Some(
                        nodeye_agent::protocol::read_activity_history::Query::StorageScan(
                            nodeye_agent::protocol::ReadStorageScan {
                                mount: label.into(),
                                limit: 20,
                                ..Default::default()
                            },
                        ),
                    ),
                })
                .await;
            let Some(nodeye_agent::protocol::activity_history::Result::StorageScan(scan)) =
                result.result
            else {
                panic!("missing listing")
            };
            assert_eq!(scan.revision, disks[0].scan_revision);
            scan
        };
        let first = read(1).await;
        assert_eq!(first.total, 1);
        fs::remove_file(file)?;
        let target = schedule.request(label).unwrap();
        assert!(target > first.revision);
        assert_eq!(read(target).await.total, 0);
        task.abort();
        Ok(())
    }
}

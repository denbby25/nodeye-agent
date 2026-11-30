use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use nodeye_agent::protocol::{
    DiskRates, HostMetrics, InterfaceMetrics, LoadAverages, MemoryMetrics,
};
use tokio::task::{self, JoinHandle};

use crate::{
    config::Config,
    network::{NetworkSample, read_addresses},
    storage::{read_filesystems, root_disk_counters},
};

#[derive(Default)]
struct Counters {
    cpu: Option<(u64, u64)>,
    network: Option<NetworkSample>,
    root_disk: Option<((String, u64, u64), Instant)>,
}

pub(crate) struct HostSampler {
    proc: PathBuf,
    sys: PathBuf,
    monitor_host_network: bool,
    host_root: Option<PathBuf>,
    storage_paths: Option<Vec<PathBuf>>,
    previous: Counters,
    pending: Option<JoinHandle<(HostMetrics, Counters)>>,
}

impl HostSampler {
    pub fn new(config: &Config) -> Self {
        Self {
            proc: config.host_proc.clone(),
            sys: config.host_sys.clone(),
            monitor_host_network: config.monitor_host_network,
            host_root: config.host_root.clone(),
            storage_paths: config.storage_paths.clone(),
            previous: Counters::default(),
            pending: None,
        }
    }

    pub async fn poll(&mut self, deadline: tokio::time::Instant) -> Option<HostMetrics> {
        if self.pending.as_ref().is_some_and(JoinHandle::is_finished) {
            // Discard a result that completed after the previous poll's deadline.
            self.pending = None;
        }
        let handle = self.pending.get_or_insert_with(|| {
            let proc = self.proc.clone();
            let sys = self.sys.clone();
            let monitor_network = self.monitor_host_network;
            let host_root = self.host_root.clone();
            let storage_paths = self.storage_paths.clone();
            task::spawn_blocking(move || {
                let cpu = read_cpu(&proc);
                let (memory, swap) = read_memory(&proc);
                let network = monitor_network.then(|| read_network(&proc, &sys)).flatten();
                let addresses = read_addresses(&proc);
                let root_disk = root_disk_counters(&proc, host_root.as_deref())
                    .map(|counters| (counters, Instant::now()));
                let metrics = HostMetrics {
                    memory,
                    swap,
                    uptime_seconds: read_uptime(&proc).map(|uptime| uptime.as_secs()),
                    load: read_load(&proc),
                    addresses,
                    filesystems: read_filesystems(host_root.as_deref(), storage_paths.as_deref()),
                    ..HostMetrics::default()
                };
                (
                    metrics,
                    Counters {
                        cpu,
                        network,
                        root_disk,
                    },
                )
            })
        });

        let result = tokio::time::timeout_at(deadline, handle).await.ok()?;
        self.pending = None;
        let (mut metrics, mut counters) = result.ok()?;
        metrics.cpu_percent = counters.cpu.zip(self.previous.cpu).and_then(
            |((total, idle), (previous_total, previous_idle))| {
                let total = total.checked_sub(previous_total)?;
                let idle = idle.checked_sub(previous_idle)?;
                (total > 0 && total >= idle).then(|| 100.0 * (total - idle) as f64 / total as f64)
            },
        );
        metrics.network = counters
            .network
            .as_mut()
            .map(|network| network.metrics(self.previous.network.as_ref()));
        metrics.root_disk = counters
            .root_disk
            .as_ref()
            .zip(self.previous.root_disk.as_ref())
            .and_then(
                |(((device, read, write), time), ((previous, old_read, old_write), old_time))| {
                    let seconds = time.checked_duration_since(*old_time)?.as_secs_f64();
                    if device != previous || seconds == 0.0 {
                        return None;
                    }
                    Some(DiskRates {
                        read_bytes_per_second: read.checked_sub(*old_read)? as f64 / seconds,
                        write_bytes_per_second: write.checked_sub(*old_write)? as f64 / seconds,
                    })
                },
            );
        self.previous = counters;
        Some(metrics)
    }
}

pub(crate) fn read_cpu(proc: &Path) -> Option<(u64, u64)> {
    let content = fs::read_to_string(proc.join("stat")).ok()?;
    let counters = content
        .lines()
        .next()?
        .strip_prefix("cpu ")?
        .split_whitespace()
        .take(8) // guest and guest_nice are already included in user and nice.
        .map(str::parse::<u64>)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let idle = *counters.get(3)? + counters.get(4).copied().unwrap_or_default();
    Some((counters.iter().sum(), idle))
}

fn read_memory(proc: &Path) -> (Option<MemoryMetrics>, Option<MemoryMetrics>) {
    let Ok(content) = fs::read_to_string(proc.join("meminfo")) else {
        return (None, None);
    };
    let mut total = None;
    let mut available = None;
    let mut swap_total = None;
    let mut swap_available = None;
    for line in content.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let metric = match key {
            "MemTotal" => &mut total,
            "MemAvailable" => &mut available,
            "SwapTotal" => &mut swap_total,
            "SwapFree" => &mut swap_available,
            _ => continue,
        };
        *metric = value
            .split_whitespace()
            .next()
            .and_then(|value| value.parse::<u64>().ok())
            .and_then(|kib| kib.checked_mul(1024));
    }
    (
        memory_usage(total.filter(|total| *total > 0), available),
        memory_usage(swap_total, swap_available),
    )
}

fn memory_usage(total: Option<u64>, available: Option<u64>) -> Option<MemoryMetrics> {
    let capacity_bytes = total?;
    Some(MemoryMetrics {
        capacity_bytes,
        used_bytes: capacity_bytes.checked_sub(available?)?,
    })
}

pub(crate) fn read_uptime(proc: &Path) -> Option<Duration> {
    let content = fs::read_to_string(proc.join("uptime")).ok()?;
    let seconds = content.split_whitespace().next()?.parse().ok()?;
    Duration::try_from_secs_f64(seconds).ok()
}

fn read_load(proc: &Path) -> Option<LoadAverages> {
    let content = fs::read_to_string(proc.join("loadavg")).ok()?;
    let mut fields = content.split_whitespace();
    let mut next = || {
        fields
            .next()?
            .parse::<f64>()
            .ok()
            .filter(|load| load.is_finite() && *load >= 0.0)
    };
    Some(LoadAverages {
        one_minute: next()?,
        five_minutes: next()?,
        fifteen_minutes: next()?,
    })
}

fn read_network(proc: &Path, sys: &Path) -> Option<NetworkSample> {
    let content = fs::read_to_string(proc.join("net/dev")).ok()?;
    let interfaces = content
        .lines()
        .skip(2)
        .filter_map(|line| {
            let (name, data) = line.rsplit_once(':')?;
            let name = name.trim();
            let mut columns = data.split_whitespace();
            let received_bytes = columns.next()?.parse().ok()?;
            let transmitted_bytes = columns.nth(7)?.parse().ok()?;
            let mut link_bits_per_second = None;
            // A loopback interface has counters but no physical link speed.
            if name != "lo" {
                link_bits_per_second =
                    fs::read_to_string(sys.join("class/net").join(name).join("speed"))
                        .ok()
                        .and_then(|value| value.trim().parse::<u64>().ok())
                        .filter(|speed| *speed > 0)
                        .and_then(|speed| speed.checked_mul(1_000_000));
            }
            Some(InterfaceMetrics {
                name: name.into(),
                received_bytes,
                transmitted_bytes,
                link_bits_per_second,
                ..InterfaceMetrics::default()
            })
        })
        .collect();
    Some(NetworkSample::new(Instant::now(), interfaces))
}

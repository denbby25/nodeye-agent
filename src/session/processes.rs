use std::{
    cmp::Ordering,
    collections::HashMap,
    fs,
    io::{self, Read},
    num::NonZeroU64,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use nodeye_agent::protocol::{
    HostProcess, HostProcessPage, ProcessChartRankings, ProcessSort, ReadHostProcesses,
};
use nodeye_monitoring::docker::MAX_PROCESS_SEARCH_BYTES;
use tokio::{
    sync::{Mutex, watch},
    task, time,
};

use crate::repository::{
    PROCESS_SAMPLE_INTERVAL_MILLIS, ProcessReading, ProcessUsage, Repository, now_millis,
};

const PAGE_SIZE: usize = 10;
const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
const MIN_SAMPLE_INTERVAL: Duration = Duration::from_millis(750);
const MAX_BASELINE_AGE: Duration = Duration::from_secs(3);
const MAX_COMMAND_BYTES: usize = 2048;

#[derive(Clone)]
pub(super) struct Processes {
    proc: PathBuf,
    cached: Arc<Mutex<Option<Arc<Snapshot>>>>,
}

struct Snapshot {
    sampled: Instant,
    cpu: Vec<ProcessSample>,
    memory: Vec<usize>,
    names: Vec<usize>,
    baseline: Arc<Baseline>,
}

struct ProcessSample {
    row: HostProcess,
    started: u64,
}

struct ProcessStat {
    name: String,
    ticks: u64,
    started: u64,
}

impl Processes {
    pub(super) fn new(proc: &Path) -> Self {
        Self {
            proc: proc.to_path_buf(),
            cached: Arc::default(),
        }
    }

    pub(super) async fn read(&self, request: ReadHostProcesses) -> HostProcessPage {
        let mut response = HostProcessPage {
            request_id: request.request_id,
            failed: true,
            ..HostProcessPage::default()
        };
        let Ok(sort @ (ProcessSort::Cpu | ProcessSort::Memory | ProcessSort::Name)) =
            ProcessSort::try_from(request.sort)
        else {
            return response;
        };
        if request.page == 0 || request.search.len() > MAX_PROCESS_SEARCH_BYTES {
            return response;
        }
        let mut cache = self.cached.lock().await;
        let interval = if request.refresh {
            MIN_SAMPLE_INTERVAL
        } else {
            SAMPLE_INTERVAL
        };
        if cache
            .as_ref()
            .is_none_or(|snapshot| snapshot.sampled.elapsed() >= interval)
        {
            let first = match cache.as_ref() {
                Some(snapshot) if snapshot.sampled.elapsed() < MAX_BASELINE_AGE => {
                    Arc::clone(&snapshot.baseline)
                }
                _ => {
                    let proc = self.proc.clone();
                    let Ok(Ok(first)) = task::spawn_blocking(move || baseline(&proc)).await else {
                        return response;
                    };
                    tokio::time::sleep(SAMPLE_INTERVAL).await;
                    Arc::new(first)
                }
            };
            let proc = self.proc.clone();
            let Ok(Ok(snapshot)) = task::spawn_blocking(move || sample(&proc, &first, true)).await
            else {
                return response;
            };
            *cache = Some(Arc::new(snapshot));
        }
        if let Some(snapshot) = cache.clone() {
            drop(cache);
            let proc = self.proc.clone();
            let Ok((page, page_count, processes)) = task::spawn_blocking(move || {
                let search = request.search.trim().to_lowercase();
                let (page, page_count, rows) = snapshot.page(sort, request.page, &proc, &search);
                let timing = crate::host::read_uptime(&proc)
                    .zip(NonZeroU64::new(rustix::param::clock_ticks_per_second()));
                let processes = rows
                    .into_iter()
                    .map(|process| {
                        let mut row = process.row.clone();
                        let path = proc.join(process.row.pid.to_string());
                        row.command_line = command_line(&path, process.started);
                        row.uptime_seconds = timing.and_then(|(uptime, ticks_per_second)| {
                            process_uptime(uptime, process.started, ticks_per_second)
                        });
                        row
                    })
                    .collect();
                (page, page_count, processes)
            })
            .await
            else {
                return response;
            };
            response.page = page;
            response.page_count = page_count;
            response.processes = processes;
            response.failed = false;
        }
        response
    }
}

impl Snapshot {
    fn page(
        &self,
        sort: ProcessSort,
        requested: u32,
        proc: &Path,
        search: &str,
    ) -> (u32, u32, Vec<&ProcessSample>) {
        let order = match sort {
            ProcessSort::Memory => Some(&self.memory),
            ProcessSort::Name => Some(&self.names),
            _ => None,
        };
        let rows =
            (0..self.cpu.len()).map(|index| &self.cpu[order.map_or(index, |order| order[index])]);
        if search.is_empty() {
            return process_page(rows, self.cpu.len(), requested);
        }
        let matches: Vec<_> = rows.filter(|row| row.matches(proc, search)).collect();
        let total = matches.len();
        process_page(matches.into_iter(), total, requested)
    }
}

fn process_page<T>(
    rows: impl Iterator<Item = T>,
    total: usize,
    requested: u32,
) -> (u32, u32, Vec<T>) {
    let page_count = total.div_ceil(PAGE_SIZE);
    let page = (requested as usize).min(page_count.max(1));
    let rows = rows.skip((page - 1) * PAGE_SIZE).take(PAGE_SIZE);
    (page as u32, page_count as u32, rows.collect())
}

impl ProcessSample {
    fn matches(&self, proc: &Path, search: &str) -> bool {
        let pid = self.row.pid.to_string();
        self.row.name.to_lowercase().contains(search)
            || pid.contains(search)
            || command_line(&proc.join(pid), self.started)
                .is_some_and(|command| command.to_lowercase().contains(search))
    }
}

#[derive(Default)]
struct Baseline {
    total_ticks: Option<u64>,
    processes: HashMap<u32, (u64, u64)>,
}

fn baseline(proc: &Path) -> io::Result<Baseline> {
    let total_ticks = crate::host::read_cpu(proc).map(|(total, _)| total);
    let processes = process_dirs(proc)?
        .filter_map(|(pid, path)| {
            let stat = read_process_stat(&path)?;
            Some((pid, (stat.started, stat.ticks)))
        })
        .collect();
    Ok(Baseline {
        total_ticks,
        processes,
    })
}

fn sample(proc: &Path, first: &Baseline, sort_for_display: bool) -> io::Result<Snapshot> {
    let current_ticks = crate::host::read_cpu(proc).map(|(total, _)| total);
    let total_ticks = current_ticks
        .zip(first.total_ticks)
        .and_then(|(total, previous)| total.checked_sub(previous))
        .filter(|&total| total > 0);
    let mut processes = HashMap::new();
    let mut cpu: Vec<_> = process_dirs(proc)?
        .filter_map(|(pid, path)| {
            let stat = read_process_stat(&path)?;
            let cpu_percent = first
                .processes
                .get(&pid)
                .filter(|&&(started, _)| started == stat.started)
                .and_then(|&(_, ticks)| stat.ticks.checked_sub(ticks))
                .zip(total_ticks)
                .map(|(ticks, total)| (100.0 * ticks as f64 / total as f64).min(100.0));
            processes.insert(pid, (stat.started, stat.ticks));
            Some(ProcessSample {
                started: stat.started,
                row: HostProcess {
                    pid,
                    name: stat.name,
                    cpu_percent,
                    memory_bytes: resident_bytes(&path),
                    command_line: None,
                    uptime_seconds: None,
                },
            })
        })
        .collect();
    let mut memory = Vec::new();
    if sort_for_display {
        cpu.sort_unstable_by(|a, b| {
            b.row
                .cpu_percent
                .partial_cmp(&a.row.cpu_percent)
                .unwrap_or(Ordering::Equal)
                .then(a.row.pid.cmp(&b.row.pid))
        });
        memory.extend(0..cpu.len());
        memory.sort_unstable_by(|&a, &b| {
            cpu[b]
                .row
                .memory_bytes
                .cmp(&cpu[a].row.memory_bytes)
                .then(cpu[a].row.pid.cmp(&cpu[b].row.pid))
        });
    }
    Ok(Snapshot {
        sampled: Instant::now(),
        names: if sort_for_display {
            name_order(&cpu)
        } else {
            Vec::new()
        },
        cpu,
        memory,
        baseline: Arc::new(Baseline {
            total_ticks: current_ticks,
            processes,
        }),
    })
}

pub(crate) async fn record_process_usage(
    proc: PathBuf,
    root: Option<PathBuf>,
    network: bool,
    agent_boot: String,
    repository: Repository,
    rankings: watch::Sender<Option<(i64, ProcessChartRankings)>>,
) {
    let boot = tokio::fs::read_to_string(proc.join("sys/kernel/random/boot_id"))
        .await
        .ok()
        .and_then(|value| uuid::Uuid::parse_str(value.trim()).ok())
        .map_or(agent_boot, |value| value.to_string());
    let mut traces = super::process_io::Traces::start(proc.clone(), root, network).await;
    let mut ticks = time::interval(Duration::from_millis(PROCESS_SAMPLE_INTERVAL_MILLIS as u64));
    ticks.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    let mut previous: Option<Arc<Baseline>> = None;
    let mut failed = false;
    loop {
        ticks.tick().await;
        let proc = proc.clone();
        let result = task::spawn_blocking(move || {
            let first = previous.unwrap_or_default();
            let snapshot = sample(&proc, &first, false)?;
            Ok::<_, io::Error>((now_millis(), snapshot.usage(), snapshot.baseline))
        })
        .await;
        let error = match result {
            Ok(Ok((observed_at, mut usage, baseline))) => {
                traces.append(&mut usage, &baseline.processes, observed_at);
                previous = Some(baseline);
                let result = repository
                    .store_process_usage(&boot, observed_at, &usage)
                    .await;
                if result.is_ok() {
                    rankings.send_replace(Some((observed_at, usage.chart_rankings(observed_at))));
                }
                result.err().map(|error| error.to_string())
            }
            Ok(Err(error)) => {
                previous = None;
                Some(error.to_string())
            }
            Err(error) => {
                previous = None;
                Some(error.to_string())
            }
        };
        if !failed && let Some(error) = &error {
            log::warn!("Could not record host process samples: {error}");
        }
        failed = error.is_some();
    }
}

impl Snapshot {
    fn usage(&self) -> ProcessUsage {
        let mut usage = ProcessUsage {
            rows: Vec::with_capacity(self.cpu.len()),
            ..ProcessUsage::default()
        };
        for sample in &self.cpu {
            if let Some(value) = sample.row.cpu_percent {
                usage.cpu_available = true;
                if value > 0.0 {
                    usage.rows.push(sample.reading(ProcessSort::Cpu, value));
                }
            }
            if let Some(value) = sample.row.memory_bytes {
                usage.memory_available = true;
                if value > 0 {
                    usage
                        .rows
                        .push(sample.reading(ProcessSort::Memory, value as f64));
                }
            }
        }
        usage
    }
}

impl ProcessSample {
    fn reading(&self, metric: ProcessSort, value: f64) -> ProcessReading {
        ProcessReading {
            metric,
            value,
            started: self.started,
            pid: self.row.pid,
            name: self.row.name.clone(),
        }
    }
}

fn name_order(rows: &[ProcessSample]) -> Vec<usize> {
    let mut indices: Vec<_> = (0..rows.len()).collect();
    indices.sort_by_cached_key(|&index| {
        let row = &rows[index].row;
        (row.name.to_lowercase(), row.pid)
    });
    indices
}

fn process_dirs(proc: &Path) -> io::Result<impl Iterator<Item = (u32, PathBuf)>> {
    Ok(fs::read_dir(proc)?.filter_map(|entry| {
        let entry = entry.ok()?;
        let pid = entry.file_name().to_str()?.parse().ok()?;
        Some((pid, entry.path()))
    }))
}

fn read_process_stat(path: &Path) -> Option<ProcessStat> {
    let bytes = fs::read(path.join("stat")).ok()?;
    parse_process_stat(&String::from_utf8_lossy(&bytes))
}

fn parse_process_stat(stat: &str) -> Option<ProcessStat> {
    // The command name can contain spaces and closing parentheses.
    let (_, fields) = stat.split_once('(')?;
    let (name, fields) = fields.rsplit_once(')')?;
    let mut fields = fields.split_whitespace();
    let user: u64 = fields.nth(11)?.parse().ok()?;
    let system: u64 = fields.next()?.parse().ok()?;
    let started = fields.nth(6)?.parse().ok()?;
    Some(ProcessStat {
        name: name
            .chars()
            .take(128)
            .map(|character| {
                if character.is_control() {
                    ' '
                } else {
                    character
                }
            })
            .collect(),
        ticks: user.checked_add(system)?,
        started,
    })
}

fn process_uptime(uptime: Duration, started: u64, ticks_per_second: NonZeroU64) -> Option<u64> {
    const NANOS_PER_SECOND: u128 = Duration::from_secs(1).as_nanos();
    let start_nanos = u128::from(started) * NANOS_PER_SECOND / u128::from(ticks_per_second.get());
    let elapsed = uptime.as_nanos().checked_sub(start_nanos)?;
    u64::try_from(elapsed / NANOS_PER_SECOND).ok()
}

fn command_line(path: &Path, started: u64) -> Option<String> {
    let mut raw = Vec::new();
    fs::File::open(path.join("cmdline"))
        .ok()?
        .take((MAX_COMMAND_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .ok()?;
    // The original process can exit while its row is cached.
    if raw.is_empty() || read_process_stat(path)?.started != started {
        return None;
    }
    let truncated = raw.len() > MAX_COMMAND_BYTES;
    raw.truncate(MAX_COMMAND_BYTES);
    Some(format_command(&raw, truncated))
}

fn format_command(raw: &[u8], truncated: bool) -> String {
    let raw = raw.strip_suffix(&[0]).unwrap_or(raw);
    let mut command: String = String::from_utf8_lossy(raw)
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    if truncated {
        command.push('…');
    }
    command
}

fn resident_bytes(path: &Path) -> Option<u64> {
    let bytes = fs::read(path.join("status")).ok()?;
    String::from_utf8_lossy(&bytes)
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))?
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?
        .checked_mul(1024)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_samples_include_processes_below_the_instantaneous_top_ten() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let proc = directory.path();
        fs::write(proc.join("stat"), "cpu  2000 0 0 5000\n")?;
        let mut previous = Baseline {
            total_ticks: Some(6000),
            ..Baseline::default()
        };
        for pid in 1..=12 {
            let path = proc.join(pid.to_string());
            fs::create_dir(&path)?;
            fs::write(
                path.join("stat"),
                format!("{pid} (worker) R 1 2 3 4 5 6 7 8 9 10 {pid} 0 14 15 16 17 18 19 201 0"),
            )?;
            fs::write(path.join("status"), format!("VmRSS:\t{pid} kB\n"))?;
            previous.processes.insert(pid, (201, 0));
        }

        let usage = sample(proc, &previous, false)?.usage();
        assert!(usage.cpu_available);
        assert!(usage.memory_available);
        assert_eq!(usage.rows.len(), 24);
        assert!(
            usage
                .rows
                .iter()
                .any(|row| row.pid == 1 && row.metric == ProcessSort::Cpu && row.value == 0.1)
        );
        assert!(
            usage.rows.iter().any(|row| row.pid == 1
                && row.metric == ProcessSort::Memory
                && row.value == 1024.0)
        );
        Ok(())
    }

    #[test]
    fn process_stat_handles_delimiters_in_the_command_name() {
        let stat = parse_process_stat(
            "123 (worker (pool) 1) R 1 2 3 4 5 6 7 8 9 10 570 43 14 15 16 17 18 19 201 0",
        )
        .unwrap();
        assert_eq!(stat.name, "worker (pool) 1");
        assert_eq!(stat.ticks, 613);
        assert_eq!(stat.started, 201);
    }

    #[test]
    fn process_uptime_counts_whole_seconds_using_the_host_clock_ticks() {
        let uptime = Duration::from_millis(20_500);
        let ticks_per_second = NonZeroU64::new(100).unwrap();
        assert_eq!(process_uptime(uptime, 1_050, ticks_per_second), Some(10));
        assert_eq!(process_uptime(uptime, 1_051, ticks_per_second), Some(9));
        assert_eq!(process_uptime(uptime, 2_050, ticks_per_second), Some(0));
        assert_eq!(process_uptime(uptime, 2_051, ticks_per_second), None);
    }

    #[test]
    fn command_display_separates_arguments_and_marks_truncated_input() {
        assert_eq!(
            format_command(b"/usr/bin/worker\0--flag\0value\0", false),
            "/usr/bin/worker --flag value"
        );
        assert_eq!(
            format_command(b"worker\0line\nbreak", true),
            "worker line break…"
        );
    }

    #[test]
    fn name_order_ignores_case_and_breaks_ties_by_pid() {
        let rows: Vec<_> = [(5, "zsh"), (7, "Agent"), (2, "agent"), (4, "Bash")]
            .into_iter()
            .map(|(pid, name)| ProcessSample {
                row: HostProcess {
                    pid,
                    name: name.into(),
                    ..HostProcess::default()
                },
                started: 0,
            })
            .collect();
        assert_eq!(name_order(&rows), [2, 1, 3, 0]);
    }

    #[test]
    fn process_pages_follow_the_selected_order_and_clamp_to_the_last_page() {
        let snapshot = Snapshot {
            sampled: Instant::now(),
            cpu: (1..=12)
                .map(|pid| ProcessSample {
                    row: HostProcess {
                        pid,
                        ..HostProcess::default()
                    },
                    started: 0,
                })
                .collect(),
            memory: (0..12).rev().collect(),
            names: (0..12).collect(),
            baseline: Arc::new(Baseline {
                total_ticks: None,
                processes: HashMap::new(),
            }),
        };
        let (page, count, rows) = snapshot.page(ProcessSort::Cpu, 99, Path::new(""), "");
        assert_eq!((page, count), (2, 2));
        assert_eq!(
            rows.iter()
                .map(|process| process.row.pid)
                .collect::<Vec<_>>(),
            [11, 12]
        );
        let (_, _, rows) = snapshot.page(ProcessSort::Memory, 1, Path::new(""), "");
        assert_eq!(rows.len(), 10);
        assert_eq!(rows[0].row.pid, 12);
    }

    #[test]
    fn process_search_filters_commands_before_pagination() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let proc = directory.path();
        for pid in 1..=12 {
            let path = proc.join(pid.to_string());
            fs::create_dir(&path)?;
            fs::write(
                path.join("stat"),
                format!("{pid} (worker) R 1 2 3 4 5 6 7 8 9 10 0 0 14 15 16 17 18 19 201 0"),
            )?;
            let memory = if pid < 11 { 100 + pid } else { pid };
            fs::write(path.join("status"), format!("VmRSS:\t{memory} kB\n"))?;
            if pid >= 11 {
                fs::write(path.join("cmdline"), b"worker\0--Queue=Reports\0")?;
            }
        }

        let snapshot = sample(proc, &Baseline::default(), true)?;
        let (page, count, rows) = snapshot.page(ProcessSort::Memory, 1, proc, "queue=reports");
        assert_eq!((page, count), (1, 1));
        assert_eq!(
            rows.iter().map(|row| row.row.pid).collect::<Vec<_>>(),
            [12, 11]
        );
        let (page, count, rows) = snapshot.page(ProcessSort::Cpu, 1, proc, "absent");
        assert_eq!((page, count), (1, 0));
        assert!(rows.is_empty());
        Ok(())
    }
}

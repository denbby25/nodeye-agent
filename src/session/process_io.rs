//! Optional Linux process attribution. The host charts continue to use diskstats
//! and interface counters. Trace only byte counts, never paths or packet data.
use std::{
    collections::HashMap,
    io,
    path::PathBuf,
    process::Stdio,
    time::{Duration, Instant},
};

use nodeye_agent::protocol::ProcessSort;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
    sync::watch,
    task::JoinSet,
    time::timeout,
};

use crate::repository::{ProcessReading, ProcessUsage};

// At submit_bio the partition has not yet been remapped to its parent disk.
// The low byte of bi_opf is the operation (read = 0, write = 1).
const DISK: &str = r#"
kfunc:submit_bio {
    $bio = args.bio;
    $op = $bio->bi_opf & 255;
    if ($bio->bi_bdev->bd_dev == $1 && $op <= 1) {
        $bytes = $bio->bi_iter.bi_size;
        RECORD
    }
}"#;

// Count completed TCP/UDP payload bytes. An IPv6 UDP socket can delegate
// to IPv4, so count the outermost call once.
const NETWORK: &str = r#"
kprobe:udpv6_sendmsg,kprobe:udpv6_recvmsg { @v6[tid] = 1; }
kretprobe:udpv6_sendmsg,kretprobe:udpv6_recvmsg { delete(@v6[tid]); }
"#;

const RECORD: &str = r#"
    if (@odd) {
        @a[$op,pid,comm] = sum($bytes);
    } else {
        @b[$op,pid,comm] = sum($bytes);
    }
"#;

// print and clear run asynchronously. Switch maps before handing one off.
const INTERVAL: &str = r#"
interval:s:1 {
    if (@odd) {
        @odd = 0; print(@a); clear(@a);
    } else {
        @odd = 1; print(@b); clear(@b);
    }
    printf("done\n");
}"#;

fn script(disk: bool) -> String {
    let mut source = if disk {
        DISK.to_owned()
    } else {
        NETWORK.to_owned()
    };
    if !disk {
        for (op, call) in ["recvmsg", "sendmsg"].iter().enumerate() {
            source.push_str(&format!(
                r#"
kretprobe:tcp_{call},kretprobe:udp_{call} /!@v6[tid] && (int32)retval > 0/ {{
    $op = {op}; $bytes = (int32)retval; RECORD
}}
kretprobe:udpv6_{call} /(int32)retval > 0/ {{
    $op = {op}; $bytes = (int32)retval; RECORD
}}"#
            ));
        }
    }
    source.replace("RECORD", RECORD) + INTERVAL
}

fn device_id(device: &str) -> Option<u32> {
    let (major, minor) = device.split_once(':')?;
    let major = major.parse::<u32>().ok()?;
    let minor = minor.parse::<u32>().ok()?;
    (major < 4096 && minor < 1 << 20).then_some(major << 20 | minor)
}

#[derive(Default)]
struct Interval {
    // Aggregate threads with different names under the same process.
    rows: HashMap<(u32, bool), (String, u64)>,
}

impl Interval {
    fn parse(&mut self, line: &str) -> io::Result<bool> {
        let message: serde_json::Value = serde_json::from_str(line)?;
        let data = &message["data"];
        if message["type"] == "printf" {
            return Ok(data == "done\n");
        }
        for map in ["@a", "@b"] {
            if let Some(values) = data[map].as_object() {
                for (key, bytes) in values {
                    let mut parts = key.splitn(3, ',');
                    let Some(op @ ("0" | "1")) = parts.next() else {
                        continue;
                    };
                    let Some(pid) = parts.next().and_then(|s| s.trim().parse::<u32>().ok()) else {
                        continue;
                    };
                    let Some(bytes) = bytes.as_u64().filter(|v| *v > 0 && pid > 0) else {
                        continue;
                    };
                    let row = self.rows.entry((pid, op == "1")).or_insert_with(|| {
                        let name = parts
                            .next()
                            .unwrap_or_default()
                            .trim()
                            .chars()
                            .filter(|c| !c.is_control())
                            .take(128)
                            .collect();
                        (name, 0)
                    });
                    row.1 = row.1.saturating_add(bytes);
                }
            }
        }
        Ok(false)
    }
}

type Sample = Option<(Instant, Interval)>;

async fn trace(device: Option<u32>, sender: watch::Sender<Sample>) -> io::Result<()> {
    let mut command = Command::new("/usr/bin/bpftrace");
    command.args([
        "-q",
        "-B",
        "line",
        "-f",
        "json",
        "-e",
        &script(device.is_some()),
    ]);
    if let Some(device) = device {
        command.arg(device.to_string());
    }
    let mut child = command
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut lines = BufReader::new(child.stdout.take().expect("piped stdout")).lines();
    let mut interval = Interval::default();
    loop {
        let Some(line) = timeout(Duration::from_secs(15), lines.next_line()).await?? else {
            return Err(io::Error::other(child.wait().await?.to_string()));
        };
        if !line.is_empty() && interval.parse(&line)? {
            sender.send_replace(Some((Instant::now(), std::mem::take(&mut interval))));
        }
    }
}

#[derive(Default)]
pub(super) struct Traces {
    workers: JoinSet<()>,
    channels: Vec<(bool, watch::Receiver<Sample>)>,
}

impl Traces {
    pub(super) async fn start(proc: PathBuf, root: Option<PathBuf>, network: bool) -> Self {
        let mut traces = Self::default();
        if !cfg!(target_os = "linux")
            || !tokio::fs::try_exists("/usr/bin/bpftrace")
                .await
                .unwrap_or(false)
        {
            return traces;
        }
        if network {
            traces.add(None);
        }
        if let Ok(Some(device)) = tokio::task::spawn_blocking(move || {
            let (root, _, _) = crate::storage::root_disk_counters(&proc, root.as_deref())?;
            device_id(&root)
        })
        .await
        {
            traces.add(Some(device));
        }
        traces
    }

    fn add(&mut self, device: Option<u32>) {
        let (sender, receiver) = watch::channel(None);
        let disk = device.is_some();
        self.channels.push((disk, receiver));
        self.workers.spawn(async move {
            if let Err(error) = trace(device, sender).await {
                let resource = if disk { "disk" } else { "network" };
                log::debug!("Process {resource} tracing unavailable: {error}");
            }
        });
    }

    pub(super) fn append(
        &mut self,
        usage: &mut ProcessUsage,
        processes: &HashMap<u32, (u64, u64)>,
        observed: i64,
    ) {
        for (disk, receiver) in &mut self.channels {
            if !receiver.has_changed().unwrap_or(false) {
                continue;
            }
            let sample = receiver.borrow_and_update();
            let Some((time, interval)) = &*sample else {
                continue;
            };
            if time.elapsed() > Duration::from_secs(2) {
                continue;
            }
            if *disk {
                usage.disk_available = true;
            } else {
                usage.network_available = true;
            }
            for (&(pid, second), (name, bytes)) in &interval.rows {
                let metric = match (*disk, second) {
                    (true, false) => ProcessSort::DiskRead,
                    (true, true) => ProcessSort::DiskWrite,
                    (false, false) => ProcessSort::Receive,
                    (false, true) => ProcessSort::Transmit,
                };
                usage.rows.push(ProcessReading {
                    metric,
                    pid,
                    name: name.clone(),
                    value: *bytes as f64,
                    // Keep a short-lived process that exited between snapshots
                    // isolated from a later process reusing its PID.
                    started: processes.get(&pid).map_or(observed as u64, |p| p.0),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_root_partition_and_keeps_directions_separate() -> io::Result<()> {
        assert_eq!(device_id("253:1"), Some(265289729));
        assert_eq!(device_id("8:1048576"), None);
        let mut interval = Interval::default();
        assert!(!interval.parse(r#"{"type":"map","data":{"@a":{"0,42,db":4096,"0,42,db worker":2048,"1,42,db":512,"1,51,short":128}}}"#)?);
        assert!(interval.parse(r#"{"type":"printf","data":"done\n"}"#)?);
        let (sender, receiver) = watch::channel(None);
        let mut traces = Traces::default();
        traces.channels.push((true, receiver));
        sender.send_replace(Some((Instant::now(), interval)));
        let mut usage = ProcessUsage::default();
        traces.append(&mut usage, &HashMap::from([(42, (123, 0))]), 5000);
        assert!(
            usage
                .rows
                .iter()
                .any(|row| row.started == 123 && row.value == 6144.0)
        );
        let live = usage.chart_rankings(5000);
        assert_eq!(live.disk_read.unwrap().rows[0].peak, Some(6144.0));
        assert_eq!(live.disk_write.unwrap().rows[0].peak, Some(512.0));
        assert!(live.receive.is_none());
        let mut missing = ProcessUsage::default();
        traces.append(&mut missing, &HashMap::new(), 6000);
        assert!(!missing.disk_available);
        assert!(missing.rows.is_empty());
        Ok(())
    }
}

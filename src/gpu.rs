#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod apple;
#[cfg(target_os = "linux")]
mod i915;
#[cfg(target_os = "linux")]
mod nvidia;

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use nodeye_agent::protocol::{GpuMetric, GpuMetrics, MemoryMetrics};
use tokio::{
    task::JoinHandle,
    time::{Instant, timeout_at},
};

const MAX_GPUS: usize = 16;
const GPU_GRACE: Duration = Duration::from_secs(15);

pub(crate) struct GpuSampler {
    collector: Arc<Mutex<Collector>>,
    pending: Option<JoinHandle<Vec<GpuMetrics>>>,
    devices: BTreeMap<String, KnownGpu>,
}

struct KnownGpu {
    name: String,
    supported: Vec<i32>,
    last_read: Instant,
}

impl GpuSampler {
    pub(crate) fn new(sys: PathBuf) -> Self {
        Self {
            collector: Arc::new(Mutex::new(Collector {
                sys,
                energy: BTreeMap::new(),
                #[cfg(target_os = "linux")]
                i915: i915::Collector::default(),
                #[cfg(target_os = "linux")]
                nvidia: nvidia::Collector::default(),
            })),
            pending: None,
            devices: BTreeMap::new(),
        }
    }

    pub(crate) async fn poll(&mut self, deadline: Instant) -> Vec<GpuMetrics> {
        // Keep at most one hardware read in flight, even if a driver blocks.
        if let Some(pending) = &self.pending
            && !pending.is_finished()
        {
            return reconcile(&mut self.devices, Vec::new(), Instant::now());
        }
        let collector = Arc::clone(&self.collector);
        let mut pending = tokio::task::spawn_blocking(move || {
            collector.lock().map(|mut c| c.read()).unwrap_or_default()
        });
        self.pending = None;
        let readings = match timeout_at(deadline, &mut pending).await {
            Ok(result) => result.unwrap_or_default(),
            Err(_) => {
                self.pending = Some(pending);
                Vec::new()
            }
        };
        reconcile(&mut self.devices, readings, Instant::now())
    }
}

fn reconcile(
    devices: &mut BTreeMap<String, KnownGpu>,
    readings: Vec<GpuMetrics>,
    now: Instant,
) -> Vec<GpuMetrics> {
    devices.retain(|_, known| now.duration_since(known.last_read) < GPU_GRACE);
    let mut live = BTreeMap::new();
    for reading in readings {
        if let Some(known) = devices.get_mut(&reading.id) {
            known.last_read = now;
        }
        let metrics = [
            (
                GpuMetric::Utilization,
                reading.utilization_percent.is_some(),
            ),
            (GpuMetric::Memory, reading.memory.is_some()),
            (
                GpuMetric::Temperature,
                reading.temperature_celsius.is_some(),
            ),
            (GpuMetric::Power, reading.power_watts.is_some()),
        ];
        let supported: Vec<_> = metrics
            .into_iter()
            .filter_map(|(kind, present)| present.then_some(kind as i32))
            .collect();
        if supported.is_empty() || (devices.len() == MAX_GPUS && !devices.contains_key(&reading.id))
        {
            continue;
        }
        let known = devices
            .entry(reading.id.clone())
            .or_insert_with(|| KnownGpu {
                name: reading.name.clone(),
                supported: Vec::new(),
                last_read: now,
            });
        known.last_read = now;
        for metric in supported {
            if !known.supported.contains(&metric) {
                known.supported.push(metric);
            }
        }
        live.insert(reading.id.clone(), reading);
    }
    devices
        .iter()
        .map(|(id, known)| {
            let mut reading = live.remove(id).unwrap_or_else(|| GpuMetrics {
                id: id.clone(),
                name: known.name.clone(),
                ..GpuMetrics::default()
            });
            reading.supported.clone_from(&known.supported);
            reading
        })
        .collect()
}

struct Collector {
    sys: PathBuf,
    energy: BTreeMap<String, (Instant, u64)>,
    #[cfg(target_os = "linux")]
    i915: i915::Collector,
    #[cfg(target_os = "linux")]
    nvidia: nvidia::Collector,
}

impl Collector {
    fn read(&mut self) -> Vec<GpuMetrics> {
        let mut previous_energy = std::mem::take(&mut self.energy);
        let mut readings = Vec::new();
        #[cfg(target_os = "linux")]
        self.i915.prune();
        if let Ok(sys) = self.sys.canonicalize() {
            for card in entries(&sys.join("class/drm")) {
                if !is_card(&card) {
                    continue;
                }
                let Ok(device) = card.join("device").canonicalize() else {
                    continue;
                };
                if !device.starts_with(sys.join("devices")) {
                    continue;
                }
                if let Some(reading) = self.read_drm(&device, &mut previous_energy) {
                    readings.push(reading);
                }
                if readings.len() == MAX_GPUS {
                    break;
                }
            }
        }
        #[cfg(target_os = "linux")]
        readings.extend(self.nvidia.read(&self.sys));
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        readings.extend(apple::read());
        readings
    }

    fn read_drm(
        &mut self,
        device: &Path,
        previous_energy: &mut BTreeMap<String, (Instant, u64)>,
    ) -> Option<GpuMetrics> {
        let vendor = read_text(&device.join("vendor"))?;
        let vendor_name = match vendor.as_str() {
            "0x1002" => "AMD",
            "0x8086" => "Intel",
            _ => return None,
        };
        let slot = device.file_name()?.to_str()?;
        let id = format!("pci:{slot}");
        let name = read_text(&device.join("product_name"))
            .unwrap_or_else(|| format!("{vendor_name} GPU ({slot})"));
        let capacity_bytes = read_number::<u64>(&device.join("mem_info_vram_total"));
        let memory = read_number::<u64>(&device.join("mem_info_vram_used"))
            .zip(capacity_bytes)
            .filter(|(used, total)| *total > 0 && used <= total)
            .map(|(used_bytes, capacity_bytes)| MemoryMetrics {
                used_bytes,
                capacity_bytes,
            });
        let utilization_percent =
            read_number(&device.join("gpu_busy_percent")).filter(|v| (0.0..=100.0).contains(v));
        #[cfg(target_os = "linux")]
        let utilization_percent = utilization_percent.or_else(|| {
            if vendor == "0x8086" {
                self.i915.utilization(&self.sys, device, slot)
            } else {
                None
            }
        });
        let hwmon_root = device.join("hwmon");
        let hwmon = entries(&hwmon_root).find(|entry| {
            matches!(
                read_text(&entry.join("name")).as_deref(),
                Some("amdgpu" | "i915" | "xe")
            )
        });
        let temperature_celsius = hwmon
            .as_ref()
            .and_then(|hwmon| read_number::<i64>(&hwmon.join("temp1_input")))
            .map(|v| v as f64 / 1_000.0);
        let power_watts = hwmon.as_ref().and_then(|hwmon| {
            read_number::<u64>(&hwmon.join("power1_average"))
                .or_else(|| read_number(&hwmon.join("power1_input")))
                .map(|v| v as f64 / 1_000_000.0)
                .or_else(|| {
                    let energy = read_number::<u64>(&hwmon.join("energy1_input"))?;
                    let now = Instant::now();
                    self.energy.insert(id.clone(), (now, energy));
                    let (before, old_energy) = previous_energy.remove(&id)?;
                    let elapsed = now.duration_since(before).as_secs_f64();
                    let delta = energy.checked_sub(old_energy)?;
                    (elapsed > 0.0).then(|| delta as f64 / elapsed / 1_000_000.0)
                })
        });
        Some(GpuMetrics {
            id,
            name,
            utilization_percent,
            memory,
            temperature_celsius,
            power_watts,
            ..GpuMetrics::default()
        })
    }
}

fn is_card(path: &Path) -> bool {
    let Some(number) = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("card"))
    else {
        return false;
    };
    !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
}

fn entries(path: &Path) -> impl Iterator<Item = PathBuf> {
    fs::read_dir(path)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
}

fn read_number<T: std::str::FromStr>(path: &Path) -> Option<T> {
    read_text(path)?.parse().ok()
}

fn read_text(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let text = text.trim();
    (!text.is_empty() && text.len() <= 192).then(|| text.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_native_amdgpu_metrics_from_mounted_sysfs() -> std::io::Result<()> {
        let temp = tempfile::tempdir()?;
        let sys = temp.path();
        let device = sys.join("devices/pci0000:00/0000:00:02.0");
        let hwmon = device.join("hwmon/hwmon0");
        let card = sys.join("class/drm/card0");
        fs::create_dir_all(&card)?;
        fs::create_dir_all(&hwmon)?;
        std::os::unix::fs::symlink(&device, card.join("device"))?;
        fs::write(device.join("vendor"), "0x1002\n")?;
        fs::write(device.join("gpu_busy_percent"), "0\n")?;
        fs::write(device.join("mem_info_vram_total"), "1024\n")?;
        fs::write(device.join("mem_info_vram_used"), "256\n")?;
        fs::write(hwmon.join("name"), "amdgpu\n")?;
        fs::write(hwmon.join("temp1_input"), "57500\n")?;
        fs::write(hwmon.join("power1_average"), "12750000\n")?;

        let sampler = GpuSampler::new(sys.to_path_buf());
        let gpu = sampler
            .collector
            .lock()
            .unwrap()
            .read()
            .into_iter()
            .find(|gpu| gpu.id == "pci:0000:00:02.0")
            .unwrap();
        assert_eq!(gpu.utilization_percent, Some(0.0));
        assert_eq!(gpu.temperature_celsius, Some(57.5));
        assert_eq!(gpu.memory.unwrap().used_bytes, 256);
        assert_eq!(gpu.power_watts, Some(12.75));
        Ok(())
    }

    #[test]
    fn only_confirmed_gpus_survive_a_short_read_gap() {
        let mut devices = BTreeMap::new();
        let start = Instant::now();
        let mut reading = GpuMetrics {
            id: "gpu".into(),
            name: "GPU".into(),
            ..Default::default()
        };
        assert!(reconcile(&mut devices, vec![reading.clone()], start).is_empty());
        reading.utilization_percent = Some(0.0);
        let ready = reconcile(&mut devices, vec![reading], start);
        assert_eq!(ready[0].utilization_percent, Some(0.0));
        let gap = reconcile(&mut devices, vec![], start + Duration::from_secs(1));
        assert_eq!(gap[0].utilization_percent, None);
        assert_eq!(gap[0].supported, [GpuMetric::Utilization as i32]);
        assert!(reconcile(&mut devices, vec![], start + GPU_GRACE).is_empty());
    }
}

use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use perf_event::{Builder, CountAndTime, Counter, ReadFormat, events::Raw};

use super::{entries, read_number, read_text};

const MAX_ENGINES: usize = 32;
const RETRY_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(super) struct Collector {
    devices: BTreeMap<PathBuf, Device>,
}

enum Device {
    Active(Vec<Engine>),
    RetryAt(Instant),
}

impl Collector {
    pub(super) fn prune(&mut self) {
        self.devices.retain(|device, _| device.is_dir());
    }

    pub(super) fn utilization(&mut self, sys: &Path, device: &Path, slot: &str) -> Option<f64> {
        if device.join("driver").read_link().ok()?.file_name()? != "i915" {
            return None;
        }

        let now = Instant::now();
        let state = self
            .devices
            .entry(device.to_owned())
            .or_insert(Device::RetryAt(now));
        if let Device::RetryAt(retry) = state {
            if now < *retry {
                return None;
            }
            *retry = now + RETRY_INTERVAL;
            let pmu = pmu_path(sys, slot)?;
            match open_engines(&pmu) {
                Ok(engines) => *state = Device::Active(engines),
                Err(error) => {
                    log::debug!("Cannot open i915 GPU counters for {slot}: {error}");
                    return None;
                }
            }
        }

        let Device::Active(engines) = state else {
            return None;
        };
        let mut busiest: Option<f64> = None;
        engines.retain_mut(|engine| {
            let Ok(current) = engine.counter.read_count_and_time() else {
                return false;
            };
            if let Some(previous) = engine.previous.replace(current)
                && let Some(percent) = busy_percent(&previous, &current)
            {
                // Engines can run concurrently. Summing would count overlapping work twice.
                busiest = Some(busiest.map_or(percent, |value| value.max(percent)));
            }
            true
        });
        if engines.is_empty() {
            *state = Device::RetryAt(now + RETRY_INTERVAL);
        }
        busiest
    }
}

fn pmu_path(sys: &Path, slot: &str) -> Option<PathBuf> {
    let root = sys.join("bus/event_source/devices").canonicalize().ok()?;
    let discrete = root.join(format!("i915_{}", slot.replace(':', "_")));
    if discrete.is_dir() {
        return Some(discrete);
    }

    // The unqualified i915 PMU belongs to the integrated GPU at PCI 00:02.0.
    let integrated = root.join("i915");
    (slot.ends_with(":00:02.0") && integrated.is_dir()).then_some(integrated)
}

struct Engine {
    counter: Counter,
    previous: Option<CountAndTime>,
}

fn open_engines(pmu: &Path) -> io::Result<Vec<Engine>> {
    let pmu_type = read_number(&pmu.join("type"))
        .ok_or_else(|| io::Error::other("missing or invalid i915 PMU type"))?;
    let cpu = read_text(&pmu.join("cpumask"))
        .and_then(|mask| mask.split([',', '-']).next()?.parse().ok())
        .unwrap_or(0);
    let mut engines = Vec::new();
    let mut last_error = None;
    let events = pmu.join("events");
    let busy_events = entries(&events)
        .filter(|event| {
            event
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with("-busy"))
        })
        .take(MAX_ENGINES);
    for path in busy_events {
        let Some(config) = read_text(&path).as_deref().and_then(engine_config) else {
            continue;
        };
        let mut builder = Builder::new(Raw::new(config));
        builder.attrs_mut().type_ = pmu_type;
        match builder
            .any_pid()
            .one_cpu(cpu)
            .include_kernel()
            .include_hv()
            .read_format(ReadFormat::TOTAL_TIME_ENABLED | ReadFormat::TOTAL_TIME_RUNNING)
            .enabled(true)
            .build()
        {
            Ok(counter) => engines.push(Engine {
                counter,
                previous: None,
            }),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return Err(error),
            Err(error) => last_error = Some(error),
        }
    }
    if engines.is_empty() {
        return Err(last_error.unwrap_or_else(|| io::Error::other("no i915 engine busy counters")));
    }
    Ok(engines)
}

fn engine_config(text: &str) -> Option<u64> {
    // i915 publishes the entire perf_event_attr.config value in each event file.
    u64::from_str_radix(text.strip_prefix("config=0x")?, 16).ok()
}

fn busy_percent(previous: &CountAndTime, current: &CountAndTime) -> Option<f64> {
    let busy_nanos = current.count.checked_sub(previous.count)?;
    let running_nanos = current.time_running.checked_sub(previous.time_running)?;
    (running_nanos > 0).then(|| (100.0 * busy_nanos as f64 / running_nanos as f64).min(100.0))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn matches_integrated_and_discrete_pmus_to_their_own_pci_devices() -> io::Result<()> {
        let sys = tempfile::tempdir()?;
        let root = sys.path().join("bus/event_source/devices");
        let integrated = root.join("i915");
        let discrete = root.join("i915_0000_03_00.0");
        fs::create_dir_all(&integrated)?;
        fs::create_dir_all(&discrete)?;
        assert_eq!(pmu_path(sys.path(), "0000:00:02.0"), Some(integrated));
        assert_eq!(pmu_path(sys.path(), "0000:03:00.0"), Some(discrete));
        assert_eq!(pmu_path(sys.path(), "0000:04:00.0"), None);
        Ok(())
    }

    #[test]
    fn reads_the_raw_busy_event_config_exported_by_i915() {
        assert_eq!(engine_config("config=0x0"), Some(0));
        assert_eq!(engine_config("config=0x2000"), Some(0x2000));
        assert_eq!(engine_config("config=0xinvalid"), None);
    }

    #[test]
    fn uses_running_time_and_handles_idle_and_counter_resets() {
        let reading = |count, time_running| CountAndTime {
            count,
            time_enabled: 2 * time_running,
            time_running,
        };
        let previous = reading(50, 100);
        assert_eq!(busy_percent(&previous, &reading(75, 200)), Some(25.0));
        assert_eq!(busy_percent(&previous, &reading(50, 200)), Some(0.0));
        assert_eq!(busy_percent(&previous, &reading(170, 200)), Some(100.0));
        assert_eq!(busy_percent(&previous, &reading(75, 100)), None);
        assert_eq!(busy_percent(&previous, &reading(0, 200)), None);
        assert_eq!(busy_percent(&previous, &reading(75, 50)), None);
    }
}

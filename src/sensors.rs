use std::{
    collections::{BTreeSet, HashSet},
    fs,
    path::{Path, PathBuf},
};

use nodeye_agent::protocol::TemperatureSensor;
use tokio::{
    task::{self, JoinHandle},
    time::{Instant, timeout_at},
};

const MAX_SENSORS: usize = 128;

pub(crate) struct TemperatureSampler {
    sys: PathBuf,
    pending: Option<JoinHandle<Vec<TemperatureSensor>>>,
}

impl TemperatureSampler {
    pub(crate) fn new(sys: PathBuf) -> Self {
        Self { sys, pending: None }
    }

    pub(crate) async fn poll(&mut self, deadline: Instant) -> Vec<TemperatureSensor> {
        if self.pending.as_ref().is_some_and(JoinHandle::is_finished) {
            self.pending = None;
        }
        // A blocked hardware driver must not stop host sampling or spawn a new read every tick.
        let pending = self.pending.get_or_insert_with(|| {
            let sys = self.sys.clone();
            task::spawn_blocking(move || temperatures(&sys))
        });
        match timeout_at(deadline, pending).await {
            Ok(result) => {
                self.pending = None;
                result.unwrap_or_default()
            }
            Err(_) => Vec::new(),
        }
    }
}

fn temperatures(sys: &Path) -> Vec<TemperatureSensor> {
    let Ok(sys) = sys.canonicalize() else {
        return Vec::new();
    };
    let mut sensors = Vec::new();
    let mut thermal_devices = HashSet::new();
    for chip in entries(&sys.join("class/hwmon")) {
        if sensors.len() == MAX_SENSORS {
            break;
        }
        let Some(path) = chip
            .canonicalize()
            .ok()
            .filter(|path| path.starts_with(&sys))
        else {
            continue;
        };
        let Some(chip_name) = label(&path.join("name")) else {
            continue;
        };
        let device = path
            .parent()
            .and_then(|parent| {
                if parent.ends_with("hwmon") {
                    parent.parent()
                } else {
                    Some(parent)
                }
            })
            .filter(|parent| parent.starts_with(sys.join("devices")))
            .unwrap_or(&path);
        let device_id = device.strip_prefix(&sys).unwrap_or(device).display();
        let source = device
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| *name != chip_name && !name.starts_with("hwmon"))
            .map_or(chip_name.clone(), |name| format!("{chip_name} ({name})"));
        let before = sensors.len();
        for input in entries(&path) {
            if sensors.len() == MAX_SENSORS {
                break;
            }
            let Some(channel) = input
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_suffix("_input"))
                .filter(|name| {
                    name.strip_prefix("temp").is_some_and(|number| {
                        !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
                    })
                })
            else {
                continue;
            };
            if let Some(celsius) = celsius(&input) {
                let channel_label = label(&path.join(format!("{channel}_label")));
                sensors.push(TemperatureSensor {
                    id: format!("{device_id}/{chip_name}/{channel}"),
                    name: format!("{source} · {}", channel_label.as_deref().unwrap_or(channel)),
                    celsius,
                });
            }
        }
        if sensors.len() > before {
            thermal_devices.insert(device.to_path_buf());
        }
    }

    for zone in entries(&sys.join("class/thermal")) {
        if sensors.len() == MAX_SENSORS {
            break;
        }
        let Some(zone_id) = zone.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if !zone_id.starts_with("thermal_zone") {
            continue;
        }
        let Ok(path) = zone.canonicalize() else {
            continue;
        };
        if !path.starts_with(&sys) || thermal_devices.contains(&path) {
            continue;
        }
        if let (Some(name), Some(celsius)) =
            (label(&path.join("type")), celsius(&path.join("temp")))
        {
            sensors.push(TemperatureSensor {
                id: format!("thermal/{zone_id}"),
                name: format!("{name} · {zone_id}"),
                celsius,
            });
        }
    }
    sensors
}

fn entries(path: &Path) -> BTreeSet<PathBuf> {
    fs::read_dir(path)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect()
}

fn label(path: &Path) -> Option<String> {
    let content = fs::read_to_string(path).ok()?;
    let text = content.trim();
    (!text.is_empty() && text.len() <= 60).then(|| text.to_owned())
}

fn celsius(path: &Path) -> Option<f64> {
    let value = fs::read_to_string(path).ok()?.trim().parse::<i32>().ok()?;
    (value >= -273_150).then(|| f64::from(value) / 1_000.0)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn reads_mounted_sysfs_links_and_skips_unreadable_and_duplicate_channels() {
        let fixture = tempfile::tempdir().unwrap();
        let sys = fixture.path();
        let zone = "devices/virtual/thermal/thermal_zone0";
        let chip = format!("{zone}/hwmon1");
        let gpu_zone = "devices/virtual/thermal/thermal_zone1";
        for path in ["class/hwmon", "class/thermal", &chip, gpu_zone] {
            fs::create_dir_all(sys.join(path)).unwrap();
        }
        for (path, value) in [
            (format!("{chip}/name"), "acpitz\n"),
            (format!("{chip}/temp1_input"), "42000\n"),
            (format!("{chip}/temp1_label"), "Board\n"),
            (format!("{chip}/temp2_input"), "unavailable\n"),
            (format!("{zone}/type"), "acpitz\n"),
            (format!("{zone}/temp"), "42000\n"),
            (format!("{gpu_zone}/type"), "gpu\n"),
            (format!("{gpu_zone}/temp"), "-2500\n"),
        ] {
            fs::write(sys.join(path), value).unwrap();
        }
        symlink(format!("../../{chip}"), sys.join("class/hwmon/hwmon1")).unwrap();
        for (id, device) in [(0, zone), (1, gpu_zone)] {
            symlink(
                format!("../../{device}"),
                sys.join(format!("class/thermal/thermal_zone{id}")),
            )
            .unwrap();
        }

        let readings = temperatures(sys);
        assert_eq!(readings.len(), 2);
        assert_eq!(readings[0].name, "acpitz (thermal_zone0) · Board");
        assert_eq!(readings[0].celsius, 42.0);
        assert_eq!(readings[1].celsius, -2.5);
    }
}

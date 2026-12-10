use std::{collections::BTreeMap, fs, path::Path, sync::OnceLock};

use nodeye_agent::protocol::{GpuMetrics, MemoryMetrics};
use nvml_wrapper::{Nvml, enum_wrappers::device::TemperatureSensor};

use super::MAX_GPUS;

#[derive(Default)]
pub(super) struct Collector {
    library: OnceLock<Option<Nvml>>,
    identities: BTreeMap<u32, Identity>,
}

struct Identity {
    bus_id: String,
    id: String,
    name: String,
}

impl Identity {
    fn sample(&self) -> GpuMetrics {
        GpuMetrics {
            id: self.id.clone(),
            name: self.name.clone(),
            ..GpuMetrics::default()
        }
    }
}

impl Collector {
    pub(super) fn read(&mut self, sys: &Path) -> Vec<GpuMetrics> {
        let Some(library) = self.library.get_or_init(|| Nvml::init().ok()) else {
            return Vec::new();
        };
        let Ok(count) = library.device_count() else {
            return Vec::new();
        };
        self.identities.retain(|index, _| *index < count);
        (0..count.min(MAX_GPUS as u32))
            .filter_map(|index| {
                // Test runtime power before querying a previously discovered GPU.
                if let Some(identity) = self.identities.get(&index)
                    && suspended(sys, &identity.bus_id)
                {
                    return Some(identity.sample());
                }
                let device = library.device_by_index(index).ok()?;
                let identity = Identity {
                    bus_id: device.pci_info().map(|pci| pci.bus_id).unwrap_or_default(),
                    id: device.uuid().ok()?,
                    name: device.name().unwrap_or_else(|_| "NVIDIA GPU".to_owned()),
                };
                let sleeping = suspended(sys, &identity.bus_id);
                let mut sample = identity.sample();
                self.identities.insert(index, identity);
                if sleeping {
                    return Some(sample);
                }
                sample.utilization_percent = device
                    .utilization_rates()
                    .ok()
                    .filter(|rate| rate.gpu <= 100)
                    .map(|rate| f64::from(rate.gpu));
                sample.memory = device
                    .memory_info()
                    .ok()
                    .filter(|value| value.total > 0 && value.used <= value.total)
                    .map(|value| MemoryMetrics {
                        used_bytes: value.used,
                        capacity_bytes: value.total,
                    });
                sample.temperature_celsius = device
                    .temperature(TemperatureSensor::Gpu)
                    .ok()
                    .map(f64::from);
                sample.power_watts = device.power_usage().ok().map(|mw| f64::from(mw) / 1_000.0);
                Some(sample)
            })
            .collect()
    }
}

fn suspended(sys: &Path, bus_id: &str) -> bool {
    let Some((domain, bus)) = bus_id.split_once(':') else {
        return false;
    };
    let Ok(domain) = u16::from_str_radix(domain, 16) else {
        return false;
    };
    let pci_path = sys
        .join("bus/pci/devices")
        .join(format!("{domain:04x}:{}", bus.to_ascii_lowercase()));
    fs::read_to_string(pci_path.join("power/runtime_status"))
        .is_ok_and(|status| status.trim() == "suspended")
}

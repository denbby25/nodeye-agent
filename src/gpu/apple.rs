use std::process::Command;

use nodeye_agent::protocol::GpuMetrics;
use plist::Value;

pub(super) fn read() -> Option<GpuMetrics> {
    let output = Command::new("/usr/sbin/ioreg")
        .args(["-a", "-r", "-d", "1", "-c", "IOAccelerator"])
        .output()
        .ok()?;
    output.status.success().then_some(())?;
    parse(&output.stdout)
}

fn parse(xml: &[u8]) -> Option<GpuMetrics> {
    let registry = Value::from_reader_xml(xml).ok()?;
    registry.as_array()?.iter().find_map(|entry| {
        let entry = entry.as_dictionary()?;
        let model = entry.get("model").and_then(Value::as_string);
        let class = entry.get("IOObjectClass").and_then(Value::as_string);
        let apple_model = model.filter(|model| model.starts_with("Apple M"));
        if apple_model.is_none() && !class.is_some_and(|class| class.starts_with("AGXAccelerator"))
        {
            return None;
        }
        let stats = entry.get("PerformanceStatistics")?.as_dictionary()?;
        let percent = |key| {
            let value = stats.get(key)?;
            value
                .as_real()
                .or_else(|| value.as_unsigned_integer().map(|value| value as f64))
                .filter(|value| (0.0..=100.0).contains(value))
        };
        let utilization_percent = percent("Device Utilization %").or_else(|| {
            percent("Renderer Utilization %")
                .into_iter()
                .chain(percent("Tiler Utilization %"))
                .max_by(f64::total_cmp)
        })?;
        Some(GpuMetrics {
            id: "apple:integrated".into(),
            name: format!("{} GPU", apple_model.unwrap_or("Apple Silicon")),
            utilization_percent: Some(utilization_percent),
            ..GpuMetrics::default()
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_apple_gpu_utilization_and_ignores_unrelated_accelerators() {
        let xml = br#"<plist version="1.0"><array>
            <dict><key>model</key><string>Other GPU</string>
              <key>PerformanceStatistics</key><dict>
                <key>Device Utilization %</key><integer>99</integer>
              </dict>
            </dict>
            <dict><key>model</key><string>Apple M2</string>
              <key>PerformanceStatistics</key><dict>
                <key>Device Utilization %</key><integer>0</integer>
                <key>Renderer Utilization %</key><integer>25</integer>
              </dict>
            </dict>
          </array></plist>"#;
        let gpu = parse(xml).unwrap();
        assert_eq!(gpu.id, "apple:integrated");
        assert_eq!(gpu.name, "Apple M2 GPU");
        assert_eq!(gpu.utilization_percent, Some(0.0));
        assert!(gpu.memory.is_none());
    }
}

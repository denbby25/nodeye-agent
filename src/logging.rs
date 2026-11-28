use std::{env, io::Write, sync::OnceLock};

use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use log::{Level, LevelFilter, Log, Metadata, Record};
use tokio::sync::watch;

struct Logger(watch::Receiver<Tz>);

impl Log for Logger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= log::max_level()
            && metadata.target().split("::").next() == Some(env!("CARGO_CRATE_NAME"))
    }

    fn log(&self, record: &Record<'_>) {
        if self.enabled(record.metadata()) {
            let zone = *self.0.borrow();
            let module = record
                .module_path()
                .unwrap_or(record.target())
                .rsplit("::")
                .next()
                .unwrap_or("main");
            let line = format_line(Utc::now(), zone, record.level(), module, *record.args());
            let _ = writeln!(std::io::stderr().lock(), "{line}");
        }
    }

    fn flush(&self) {}
}

pub fn init(zone: Tz) -> watch::Sender<Tz> {
    static LOGGER: OnceLock<Logger> = OnceLock::new();
    let (zone, receiver) = watch::channel(zone);
    let level = env::var("NODEYE_LOG_LEVEL").ok();
    let filter = level.as_deref().map(str::parse::<LevelFilter>).transpose();
    log::set_logger(LOGGER.get_or_init(|| Logger(receiver))).expect("initialize Nodeye logger");
    log::set_max_level(
        filter
            .as_ref()
            .ok()
            .copied()
            .flatten()
            .unwrap_or(LevelFilter::Info),
    );
    if filter.is_err() {
        log::warn!("Invalid NODEYE_LOG_LEVEL; using INFO");
    }
    zone
}

pub fn format_line(
    now: DateTime<Utc>,
    zone: Tz,
    level: Level,
    module: &str,
    message: std::fmt::Arguments<'_>,
) -> String {
    let timestamp = now.with_timezone(&zone).format("%Y-%m-%d %H:%M:%S");
    let message = message.to_string().replace(['\r', '\n', '\u{1b}'], " ");
    format!("{timestamp} {level} [{module}] {message}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_single_line_in_the_configured_zone_with_daylight_saving() {
        let now = "2025-07-01T01:02:03Z".parse().unwrap();
        let line = format_line(
            now,
            Tz::America__New_York,
            Level::Warn,
            "session",
            format_args!("Connection lost\nWill retry"),
        );
        assert_eq!(
            line,
            "2025-06-30 21:02:03 WARN [session] Connection lost Will retry"
        );
    }
}

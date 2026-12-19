use std::{fmt, process::Stdio, time::Duration};

use log::Level;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
    time::{Instant, timeout, timeout_at},
};
use uuid::Uuid;

const MAX_REPORT_OUTPUT: u64 = 32 * 1024 * 1024;
const MAX_LOG_LINE: usize = 4096;

#[derive(Clone, Copy)]
pub(super) struct Trace<'a> {
    pub request: Option<Uuid>,
    pub phase: &'a str,
}

impl fmt::Display for Trace<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.request {
            Some(request) => write!(out, "Trivy scan {request} ({})", self.phase),
            None => write!(out, "Trivy ({})", self.phase),
        }
    }
}

/// Route subprocess diagnostics through the agent logger as they arrive. Only
/// the JSON report is captured for parsing.
pub(super) async fn execute(
    command: &mut Command,
    trace: Trace<'_>,
    deadline: Instant,
    capture_report: bool,
) -> Result<Vec<u8>, &'static str> {
    let start = Instant::now();
    if deadline <= start {
        log::warn!("{trace}: scan deadline reached before starting subprocess");
        return Err("Scan time limit reached. Scan again to retry.");
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| {
            log::warn!(
                "{trace}: could not start subprocess: {} (OS error {:?})",
                error.kind(),
                error.raw_os_error()
            );
            "Could not start Trivy."
        })?;
    log::info!("{trace}: started subprocess (pid {:?})", child.id());
    let stdout = child.stdout.take().expect("Trivy stdout is piped");
    let stderr = child.stderr.take().expect("Trivy stderr is piped");

    let outcome = timeout_at(deadline, async {
        tokio::try_join!(
            read_stdout(stdout, trace, capture_report),
            forward_logs(stderr, trace, "stderr"),
            async { child.wait().await.map_err(|_| "Could not wait for Trivy.") }
        )
    })
    .await;

    match outcome {
        Ok(Ok((bytes, (), status))) if status.success() => {
            log::info!(
                "{trace}: completed in {:.1}s",
                start.elapsed().as_secs_f64()
            );
            Ok(bytes)
        }
        Ok(Ok((_, (), status))) => {
            log::warn!(
                "{trace}: subprocess exited with {status} after {:.1}s",
                start.elapsed().as_secs_f64()
            );
            Err("Trivy could not scan this target.")
        }
        result => {
            let reason = match result {
                Ok(Err(reason)) => reason,
                Err(_) => "Trivy timed out.",
                Ok(Ok(_)) => unreachable!("the process result is handled above"),
            };
            log::warn!(
                "{trace}: {reason} after {:.1}s; stopping subprocess",
                start.elapsed().as_secs_f64()
            );
            let _ = timeout(Duration::from_secs(2), child.kill()).await;
            Err(reason)
        }
    }
}

async fn read_stdout(
    stdout: impl AsyncRead + Unpin,
    trace: Trace<'_>,
    capture_report: bool,
) -> Result<Vec<u8>, &'static str> {
    if !capture_report {
        forward_logs(stdout, trace, "stdout").await?;
        return Ok(Vec::new());
    }
    let mut bytes = Vec::new();
    stdout
        .take(MAX_REPORT_OUTPUT + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| "Could not read the Trivy report.")?;
    if bytes.len() as u64 > MAX_REPORT_OUTPUT {
        return Err("Trivy report exceeded the supported size.");
    }
    Ok(bytes)
}

async fn forward_logs(
    mut stream: impl AsyncRead + Unpin,
    trace: Trace<'_>,
    channel: &'static str,
) -> Result<(), &'static str> {
    // Bound a single diagnostic line even if a subprocess emits no newlines.
    let mut buffer = [0; MAX_LOG_LINE];
    let mut line = Vec::with_capacity(MAX_LOG_LINE);
    let mut truncated = false;
    loop {
        let count = stream
            .read(&mut buffer)
            .await
            .map_err(|_| "Could not read Trivy diagnostics.")?;
        if count == 0 {
            break;
        }
        for &byte in &buffer[..count] {
            match byte {
                b'\n' | b'\r' => {
                    emit_line(&line, truncated, trace, channel);
                    line.clear();
                    truncated = false;
                }
                _ if line.len() < MAX_LOG_LINE => line.push(byte),
                _ => truncated = true,
            }
        }
    }
    emit_line(&line, truncated, trace, channel);
    Ok(())
}

fn emit_line(bytes: &[u8], truncated: bool, trace: Trace<'_>, channel: &str) {
    if bytes.is_empty() {
        return;
    }
    let line = String::from_utf8_lossy(bytes);
    let (level, message) = diagnostic(&line);
    if !message.is_empty() {
        let suffix = if truncated { " [truncated]" } else { "" };
        log::log!(level, "{trace} [{channel}] {message}{suffix}");
    }
}

fn diagnostic(line: &str) -> (Level, String) {
    // Trivy's console format uses timestamp, level and message separated by tabs.
    // Keep the agent's timestamp and configured time zone.
    let mut fields = line.splitn(3, '\t');
    let _ = fields.next();
    let (level, message) = match (fields.next(), fields.next()) {
        (Some("TRACE"), Some(message)) => (Level::Trace, message),
        (Some("DEBUG"), Some(message)) => (Level::Debug, message),
        (Some("INFO"), Some(message)) => (Level::Info, message),
        (Some("WARN" | "WARNING"), Some(message)) => (Level::Warn, message),
        (Some("ERROR" | "FATAL" | "PANIC"), Some(message)) => (Level::Error, message),
        _ => (Level::Info, line),
    };
    (level, redact(message))
}

pub(super) fn redact(message: &str) -> String {
    // A registry or database error may contain a signed URL or an auth header.
    // Preserve the diagnostic and safe URL origin without logging credentials.
    let lower = message.to_ascii_lowercase();
    if [
        "authorization:",
        "authorization=",
        "bearer ",
        "password=",
        "password:",
        "\"password\":",
        "token=",
        "token:",
        "\"token\":",
        "secret=",
        "secret:",
        "\"secret\":",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
    {
        return "[credential-bearing Trivy diagnostic omitted]".into();
    }
    message
        .split_whitespace()
        .map(|word| {
            let Some(scheme) = word.find("://") else {
                return word.to_owned();
            };
            let start = word[..scheme]
                .rfind(|character: char| !character.is_ascii_alphanumeric())
                .map_or(0, |index| index + 1);
            url::Url::parse(word[start..].trim_end_matches(['"', '\'', ')', ']', ',', ';']))
                .ok()
                .filter(|url| matches!(url.scheme(), "http" | "https") && url.host().is_some())
                .map_or_else(
                    || "[URL omitted]".to_owned(),
                    |url| url.origin().ascii_serialization(),
                )
        })
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|character| !character.is_control())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct CapturedLogs(Mutex<Vec<String>>);

    impl log::Log for CapturedLogs {
        fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
            metadata.target().ends_with("::vulnerabilities::trivy")
        }

        fn log(&self, record: &log::Record<'_>) {
            if self.enabled(record.metadata()) {
                self.0.lock().unwrap().push(record.args().to_string());
            }
        }

        fn flush(&self) {}
    }

    static LOGS: CapturedLogs = CapturedLogs(Mutex::new(Vec::new()));

    #[test]
    fn preserves_trivy_levels_and_redacts_signed_url_credentials() {
        let (level, message) = diagnostic(
            "2026-12-19T15:04:02Z\tWARN\t[vulndb] failed at https://user:password@registry.example.com/db?sig=private",
        );
        assert_eq!(level, Level::Warn);
        assert_eq!(message, "[vulndb] failed at https://registry.example.com");
        assert_eq!(
            diagnostic("Version: 0.77.0"),
            (Level::Info, "Version: 0.77.0".into())
        );
        assert_eq!(
            diagnostic("2026-12-19T15:04:02Z\tFATAL\tAuthorization: Bearer private"),
            (
                Level::Error,
                "[credential-bearing Trivy diagnostic omitted]".into()
            )
        );
    }

    #[tokio::test]
    async fn captures_report_stdout_while_draining_diagnostics_and_detects_failed_commands() {
        log::set_logger(&LOGS).unwrap();
        log::set_max_level(log::LevelFilter::Info);
        let trace = Trace {
            request: Some(Uuid::new_v4()),
            phase: "fixture",
        };
        // Use a normal subprocess so this validates both pipe readers and exit status.
        let mut command = Command::new("sh");
        command.args([
            "-c",
            "printf '%s' '{\"Results\": []}'; printf 'diagnostic\\n' >&2",
        ]);
        let report = execute(
            &mut command,
            trace,
            Instant::now() + Duration::from_secs(5),
            true,
        )
        .await
        .unwrap();
        assert_eq!(report, br#"{"Results": []}"#);
        command = Command::new("sh");
        command.args([
            "-c",
            "printf 'database log\\n'; printf 'failure\\n' >&2; exit 2",
        ]);
        let result = execute(
            &mut command,
            trace,
            Instant::now() + Duration::from_secs(5),
            false,
        )
        .await;
        assert_eq!(result, Err("Trivy could not scan this target."));
        let entries = LOGS.0.lock().unwrap();
        let prefix = trace.to_string();
        for message in [
            "[stderr] diagnostic",
            "[stdout] database log",
            "[stderr] failure",
            "subprocess exited",
        ] {
            assert!(
                entries
                    .iter()
                    .any(|entry| entry.contains(&prefix) && entry.contains(message)),
                "missing log {message}"
            );
        }
        assert!(!entries.iter().any(|entry| entry.contains(r#""Results""#)));
    }
}

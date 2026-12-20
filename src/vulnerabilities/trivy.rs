use std::{fmt, process::Stdio, time::Duration};

use log::Level;
use serde::de::DeserializeOwned;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::{ChildStdout, Command},
    time::{Instant, timeout, timeout_at},
};
use uuid::Uuid;

pub(super) const MAX_REPORT_OUTPUT: u64 = 32 * 1024 * 1024;
pub(super) const REPORT_TOO_LARGE: &str = "Trivy report exceeded the supported size.";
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

pub(super) struct CommandOutput<T> {
    pub(super) value: T,
    pub(super) undetected_os: bool,
}

/// Drain diagnostics concurrently while the caller reads the command's output.
pub(super) async fn execute<'a, T>(
    command: &mut Command,
    trace: Trace<'a>,
    deadline: Instant,
    read: impl AsyncFnOnce(ChildStdout, Trace<'a>) -> Result<T, &'static str>,
) -> Result<CommandOutput<T>, &'static str> {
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
        tokio::try_join!(read(stdout, trace), forward_logs(stderr, trace), async {
            child.wait().await.map_err(|_| "Could not wait for Trivy.")
        })
    })
    .await;

    match outcome {
        Ok(Ok((value, undetected_os, status))) if status.success() => {
            log::info!(
                "{trace}: completed in {:.1}s",
                start.elapsed().as_secs_f64()
            );
            Ok(CommandOutput {
                value,
                undetected_os,
            })
        }
        Ok(Ok((_, _, status))) => {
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

pub(super) async fn log_stdout(stdout: ChildStdout, trace: Trace<'_>) -> Result<(), &'static str> {
    forward_logs(stdout, trace).await.map(|_| ())
}

pub(super) async fn read_json<T: DeserializeOwned + Send + 'static>(
    stdout: ChildStdout,
    trace: Trace<'_>,
) -> Result<T, &'static str> {
    let mut bytes = Vec::new();
    stdout
        .take(MAX_REPORT_OUTPUT + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| "Could not read the Trivy report.")?;
    if bytes.len() as u64 > MAX_REPORT_OUTPUT {
        return Err(REPORT_TOO_LARGE);
    }
    tokio::task::spawn_blocking(move || serde_json::from_slice(&bytes))
        .await
        .map_err(|_| {
            log::warn!("{trace}: failed to join report parsing task");
            "Could not read the Trivy report."
        })?
        .map_err(|error| invalid_report(trace, error))
}

pub(super) fn invalid_report(trace: Trace<'_>, error: serde_json::Error) -> &'static str {
    log::warn!(
        "{trace}: invalid JSON report at line {}, column {} ({:?} error)",
        error.line(),
        error.column(),
        error.classify(),
    );
    "Trivy returned an invalid report."
}

async fn forward_logs(
    mut stream: impl AsyncRead + Unpin,
    trace: Trace<'_>,
) -> Result<bool, &'static str> {
    // Bound a single diagnostic line even if a subprocess emits no newlines.
    let mut buffer = [0; MAX_LOG_LINE];
    let mut line = Vec::with_capacity(MAX_LOG_LINE);
    let mut truncated = false;
    let mut undetected_os = false;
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
                    undetected_os |= emit_line(&line, truncated, trace);
                    line.clear();
                    truncated = false;
                }
                _ if line.len() < MAX_LOG_LINE => line.push(byte),
                _ => truncated = true,
            }
        }
    }
    undetected_os |= emit_line(&line, truncated, trace);
    Ok(undetected_os)
}

fn emit_line(bytes: &[u8], truncated: bool, trace: Trace<'_>) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let line = String::from_utf8_lossy(bytes);
    let (level, message) = diagnostic(&line);
    if !message.is_empty() {
        let suffix = if truncated { " [truncated]" } else { "" };
        log::log!(level, "{trace}: {message}{suffix}");
    }
    !truncated
        && level == Level::Info
        && message.strip_prefix("Detected OS ").is_some_and(|fields| {
            fields
                .split_whitespace()
                .any(|field| field == "family=\"none\"")
        })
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
            "printf '%s' '{\"Results\": []}'; printf 'diagnostic\\n2026-12-19T15:04:02Z\\tINFO\\tDetected OS family=\"debian\" version=\"12\"\\n' >&2",
        ]);
        let report = execute(
            &mut command,
            trace,
            Instant::now() + Duration::from_secs(5),
            read_json::<serde_json::Value>,
        )
        .await
        .unwrap();
        assert_eq!(report.value, serde_json::json!({"Results": []}));
        assert!(!report.undetected_os);
        command = Command::new("sh");
        command.args([
            "-c",
            "printf '%s' '{\"Results\": []}'; printf '2026-12-19T15:04:02Z\\tINFO\\tDetected OS family=\"none\" version=\"\"\\n' >&2",
        ]);
        let report = execute(
            &mut command,
            trace,
            Instant::now() + Duration::from_secs(5),
            read_json::<serde_json::Value>,
        )
        .await
        .unwrap();
        assert!(report.undetected_os);
        command = Command::new("sh");
        command.args([
            "-c",
            "printf '[vulndb] database log\\n'; printf 'failure\\n' >&2; exit 2",
        ]);
        let result = execute(
            &mut command,
            trace,
            Instant::now() + Duration::from_secs(5),
            log_stdout,
        )
        .await;
        assert!(matches!(result, Err("Trivy could not scan this target.")));
        let entries = LOGS.0.lock().unwrap();
        for message in ["diagnostic", "[vulndb] database log", "failure"] {
            assert!(
                entries.contains(&format!("{trace}: {message}")),
                "missing log {message}"
            );
        }
        assert!(entries.iter().any(|entry| {
            entry.starts_with(&format!("{trace}: subprocess exited with exit status: 2"))
        }));
        assert!(!entries.iter().any(|entry| entry.contains(r#""Results""#)));
    }
}

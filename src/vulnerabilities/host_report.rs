use std::collections::HashMap;

use nodeye_monitoring::vulnerabilities::Target;
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};

use super::{
    TrivyFinding, clean, is_reportable_finding, sort_targets, to_finding,
    trivy::{MAX_REPORT_OUTPUT, REPORT_TOO_LARGE, Trace, invalid_report},
};

pub(super) const TEMPLATE: &str = include_str!("host_report.tpl");
const MAX_RECORD_BYTES: u64 = 64 * 1024;

#[derive(Deserialize)]
pub(super) struct Record {
    pub ecosystem: String,
    pub finding: TrivyFinding,
}

pub(super) async fn next_record(
    stdout: &mut (impl tokio::io::AsyncBufRead + Unpin),
    line: &mut Vec<u8>,
    limit: u64,
    trace: Trace<'_>,
) -> Result<Option<(Record, u64)>, &'static str> {
    line.clear();
    let limit = limit.min(MAX_RECORD_BYTES);
    let count = stdout
        .take(limit + 1)
        .read_until(b'\n', line)
        .await
        .map_err(|_| "Could not read the Trivy report.")? as u64;
    if count == 0 {
        return Ok(None);
    }
    if count > limit {
        return Err(REPORT_TOO_LARGE);
    }
    let record = serde_json::from_slice(line).map_err(|error| invalid_report(trace, error))?;
    Ok(Some((record, count)))
}

/// Read vulnerability finding records Trivy writes one line at a time.
pub(super) async fn read(
    stdout: impl AsyncRead + Unpin,
    trace: Trace<'_>,
) -> Result<Vec<Target>, &'static str> {
    let mut stdout = BufReader::new(stdout);
    let mut targets = HashMap::new();
    let mut line = Vec::new();
    let mut remaining = MAX_REPORT_OUTPUT;
    while let Some((record, count)) = next_record(&mut stdout, &mut line, remaining, trace).await? {
        remaining -= count;
        let finding = to_finding(record.finding);
        if is_reportable_finding(&finding) {
            package(
                &mut targets,
                &record.ecosystem,
                &finding.package,
                &finding.installed,
            )
            .findings
            .push(finding);
        }
        tokio::task::consume_budget().await;
    }

    let mut targets: Vec<_> = targets.into_values().collect();
    for target in &mut targets {
        target.findings.sort_unstable();
        target.findings.dedup();
    }
    sort_targets(&mut targets);
    Ok(targets)
}

fn package<'a>(
    targets: &'a mut HashMap<String, Target>,
    ecosystem: &str,
    name: &str,
    version: &str,
) -> &'a mut Target {
    let name = clean(name);
    let key = format!("{}:{name}", clean(ecosystem));
    targets.entry(key.clone()).or_insert_with(|| Target {
        key,
        name,
        version: clean(version),
        container: None,
        error: None,
        findings: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRACE: Trace<'_> = Trace {
        request: None,
        phase: "host fixture",
    };

    #[tokio::test]
    async fn host_report_keeps_high_and_critical_packages_and_merges_repeated_findings() {
        let output = br#"{"ecosystem":"alpine","finding":{"VulnerabilityID":"CVE-fixture","PkgName":"affected","InstalledVersion":"1","Severity":"CRITICAL","Title":"Example vulnerability"}}
{"ecosystem":"alpine","finding":{"VulnerabilityID":"CVE-fixture","PkgName":"affected","InstalledVersion":"1","Severity":"CRITICAL","Title":"Example vulnerability"}}
{"ecosystem":"alpine","finding":{"VulnerabilityID":"CVE-other","PkgName":"high-only","InstalledVersion":"4","Severity":"HIGH"}}
{"ecosystem":"alpine","finding":{"VulnerabilityID":"CVE-medium","PkgName":"medium-only","InstalledVersion":"4","Severity":"MEDIUM"}}
"#;
        let targets = read(output.as_slice(), TRACE).await.unwrap();
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].key, "alpine:affected");
        assert_eq!(targets[0].findings.len(), 1);
        assert_eq!(
            targets[0].findings[0].title.as_deref(),
            Some("Example vulnerability")
        );
        assert_eq!(targets[1].key, "alpine:high-only");
        assert_eq!(targets[1].findings[0].title, None);
        assert_eq!(
            targets[1].findings[0].severity,
            nodeye_monitoring::vulnerabilities::Severity::High
        );
    }

    #[tokio::test]
    async fn rejects_a_single_oversized_record() {
        let output = vec![b'x'; MAX_RECORD_BYTES as usize + 1];
        assert_eq!(
            read(output.as_slice(), TRACE).await.err(),
            Some(REPORT_TOO_LARGE)
        );
    }
}

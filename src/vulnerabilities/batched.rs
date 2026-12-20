use std::{collections::HashSet, ffi::OsString, io::SeekFrom, time::Duration};

use nodeye_monitoring::vulnerabilities::{
    BatchFinding, BatchTarget, CHUNK_BYTES, ReportBatch, ReportSource, ReportStatus,
};
use serde::Serialize;
use tokio::{
    fs::File,
    io::{AsyncSeekExt, BufReader},
    process::ChildStdout,
    sync::mpsc,
};

use super::{
    AgentFrame, Payload, Phase, SCAN_TIMEOUT, Scanner, TRANSPORT_RESERVE, Trace, Uuid,
    VulnerabilityChunk, clean, host_report, is_reportable_finding, scan_flags, send_progress,
    timeout, to_finding, valid_image,
};

const BATCH_ROWS: usize = 256;
const JAVA_ERROR: &str = "Trivy could not refresh its Java database.";

#[derive(Debug)]
enum StreamError {
    Trivy(&'static str),
    Delivery,
}

struct Writer<'a> {
    request: Uuid,
    sender: &'a mpsc::Sender<AgentFrame>,
    targets: BatchBuffer,
    findings: BatchBuffer,
}

struct BatchBuffer {
    prefix: &'static [u8],
    bytes: Vec<u8>,
    rows: usize,
}

impl BatchBuffer {
    fn new(prefix: &'static [u8]) -> Self {
        Self {
            prefix,
            bytes: prefix.to_vec(),
            rows: 0,
        }
    }

    fn push(&mut self, row: impl Serialize) -> Result<Option<Vec<u8>>, StreamError> {
        let encoded = serde_json::to_vec(&row).map_err(|_| StreamError::Delivery)?;
        if self.prefix.len() + encoded.len() + 2 > CHUNK_BYTES {
            return Err(StreamError::Delivery);
        }
        // Allow for a comma between rows and the two closing JSON delimiters.
        let flushed =
            if self.rows == BATCH_ROWS || self.bytes.len() + encoded.len() + 3 > CHUNK_BYTES {
                self.flush()
            } else {
                None
            };
        if self.rows > 0 {
            self.bytes.push(b',');
        }
        self.bytes.extend(encoded);
        self.rows += 1;
        Ok(flushed)
    }

    fn flush(&mut self) -> Option<Vec<u8>> {
        if self.rows == 0 {
            return None;
        }
        self.rows = 0;
        self.bytes.extend(b"]}");
        Some(std::mem::replace(&mut self.bytes, self.prefix.to_vec()))
    }
}

impl Writer<'_> {
    async fn send(&self, data: Vec<u8>, done: bool) -> Result<(), StreamError> {
        let frame = AgentFrame {
            payload: Some(Payload::VulnerabilityChunk(VulnerabilityChunk {
                request_id: self.request.to_string(),
                data,
                done,
                batched_report: true,
                progress: None,
            })),
        };
        timeout(Duration::from_secs(10), self.sender.send(frame))
            .await
            .map_err(|_| StreamError::Delivery)?
            .map_err(|_| StreamError::Delivery)
    }

    async fn target(&mut self, target: BatchTarget) -> Result<(), StreamError> {
        if let Some(batch) = self.targets.push(target)? {
            self.send(batch, false).await?;
        }
        Ok(())
    }

    async fn finding(&mut self, finding: BatchFinding) -> Result<(), StreamError> {
        if let Some(batch) = self.findings.push(finding)? {
            self.send(batch, false).await?;
        }
        Ok(())
    }

    async fn finish(mut self, status: ReportStatus) -> Result<(), StreamError> {
        if let Some(batch) = self.targets.flush() {
            self.send(batch, false).await?;
        }
        if let Some(batch) = self.findings.flush() {
            self.send(batch, false).await?;
        }
        let data = serde_json::to_vec(&ReportBatch::Complete(status))
            .map_err(|_| StreamError::Delivery)?;
        self.send(data, true).await
    }
}

impl Scanner {
    pub(super) async fn send_batches(
        &self,
        request: Uuid,
        sender: &mpsc::Sender<AgentFrame>,
        container: &str,
    ) {
        let writer = Writer {
            request,
            sender,
            targets: BatchBuffer::new(br#"{"kind":"targets","data":["#),
            findings: BatchBuffer::new(br#"{"kind":"findings","data":["#),
        };
        match self.stream_report(writer, container).await {
            Ok(()) => log::info!("Trivy scan {request}: report batches queued for delivery"),
            Err(_) => log::warn!("Trivy scan {request}: could not finish sending report batches"),
        }
    }

    async fn stream_report(
        &self,
        mut writer: Writer<'_>,
        container: &str,
    ) -> Result<(), StreamError> {
        let request = writer.request;
        let sender = writer.sender;
        let deadline = tokio::time::Instant::now() + SCAN_TIMEOUT - TRANSPORT_RESERVE;
        send_progress(sender, request, Phase::Databases, 0, 0);
        let mut last_check = self.last_db_check.lock().await;
        *last_check = Some(tokio::time::Instant::now());
        let (vulnerability, java) = self.refresh_databases(Some(request), deadline).await;
        if !vulnerability || (!container.is_empty() && !java) {
            return writer
                .finish(ReportStatus {
                    error: Some(if vulnerability {
                        JAVA_ERROR.into()
                    } else {
                        "Trivy could not refresh its vulnerability database.".into()
                    }),
                    ..ReportStatus::default()
                })
                .await;
        }

        let host_error = if container.is_empty() {
            send_progress(sender, request, Phase::HostPackages, 0, 0);
            let host_args = self.host_args().await;
            match self
                .stream_trivy(&mut writer, "host package scan", deadline, host_args, None)
                .await
            {
                Ok(()) => None,
                Err(StreamError::Trivy(error)) => Some(error.to_owned()),
                Err(StreamError::Delivery) => return Err(StreamError::Delivery),
            }
        } else {
            None
        };
        send_progress(sender, request, Phase::DockerImages, 0, 0);
        let docker_error = match self.docker_images(request).await {
            Ok(mut images) => {
                if !container.is_empty() {
                    images.retain(|_, targets| {
                        targets
                            .iter()
                            .any(|target| target.container.as_deref() == Some(container))
                    });
                    if images.is_empty() {
                        return writer
                            .finish(ReportStatus {
                                error: Some(
                                    "The replacement container is no longer available.".into(),
                                ),
                                ..ReportStatus::default()
                            })
                            .await;
                    }
                }
                let count = u32::try_from(images.len()).unwrap_or(u32::MAX);
                for (index, (image, containers)) in images.into_iter().enumerate() {
                    let current = u32::try_from(index + 1).unwrap_or(u32::MAX);
                    send_progress(sender, request, Phase::DockerImages, current, count);
                    let error = match self.stream_image(&mut writer, deadline, &image).await {
                        Ok(()) => None,
                        Err(StreamError::Trivy(error)) => Some(error),
                        Err(StreamError::Delivery) => return Err(StreamError::Delivery),
                    };
                    for container in containers {
                        writer
                            .target(BatchTarget {
                                source: ReportSource::Docker,
                                group_key: clean(&image),
                                key: clean(&container.key),
                                name: clean(&container.name),
                                version: container.version,
                                container: container.container.map(|id| clean(&id)),
                                error: error.map(str::to_owned),
                            })
                            .await?;
                    }
                }
                None
            }
            Err(error) => Some(error.to_owned()),
        };
        send_progress(sender, request, Phase::Report, 0, 0);
        writer
            .finish(ReportStatus {
                error: None,
                docker_error: docker_error.or_else(|| (!java).then(|| JAVA_ERROR.into())),
                host_error,
            })
            .await
    }

    async fn stream_image(
        &self,
        writer: &mut Writer<'_>,
        deadline: tokio::time::Instant,
        image: &str,
    ) -> Result<(), StreamError> {
        if !valid_image(image) {
            return Err(StreamError::Trivy(
                "Docker did not supply a valid local image ID.",
            ));
        }
        let mut args: Vec<OsString> = [
            "image",
            "--image-src",
            "docker",
            "--pkg-types",
            "os,library",
            "--format",
            "template",
            "--template",
            host_report::TEMPLATE,
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        args.extend(scan_flags());
        args.push(image.into());
        self.stream_trivy(
            writer,
            &format!("Docker image {image}"),
            deadline,
            args,
            Some(image),
        )
        .await
    }

    async fn stream_trivy(
        &self,
        writer: &mut Writer<'_>,
        phase: &str,
        deadline: tokio::time::Instant,
        args: Vec<OsString>,
        image: Option<&str>,
    ) -> Result<(), StreamError> {
        // Only read a successful subprocess's output into the report. The scratch file
        // releases its disk space on completion or cancellation.
        let mut output = if image.is_none() {
            self.run_host(writer.request, deadline, args, spool_output)
                .await
        } else {
            self.run(
                Some(writer.request),
                phase,
                deadline,
                args.iter().map(OsString::as_os_str),
                spool_output,
            )
            .await
            .map(|output| output.value)
        }
        .map_err(StreamError::Trivy)?;
        let trace = Trace {
            request: Some(writer.request),
            phase,
        };
        let mut output = BufReader::new(&mut output);
        let mut line = Vec::new();
        let mut reported_packages = HashSet::new();
        while let Some((record, _)) =
            host_report::next_record(&mut output, &mut line, u64::MAX, trace)
                .await
                .map_err(|error| {
                    log::warn!("{trace}: {error}");
                    StreamError::Trivy("Could not read a record in the Trivy report.")
                })?
        {
            let finding = to_finding(record.finding);
            if !is_reportable_finding(&finding) {
                continue;
            }
            let (source, group_key) = if let Some(image) = image {
                (ReportSource::Docker, image.to_owned())
            } else {
                let target = host_target(
                    &record.ecosystem,
                    &finding.package,
                    finding.installed.clone(),
                );
                let group_key = target.group_key.clone();
                if reported_packages.insert(group_key.clone()) {
                    writer.target(target).await?;
                }
                (ReportSource::Host, group_key)
            };
            writer
                .finding(BatchFinding {
                    source,
                    group_key,
                    finding,
                })
                .await?;
        }
        Ok(())
    }
}

async fn spool_output(mut stdout: ChildStdout, _: Trace<'_>) -> Result<File, &'static str> {
    let file = tokio::task::spawn_blocking(tempfile::tempfile)
        .await
        .map_err(|_| "Could not create Trivy temporary storage.")?
        .map_err(|_| "Could not create Trivy temporary storage.")?;
    let mut file = File::from_std(file);
    tokio::io::copy(&mut stdout, &mut file)
        .await
        .map_err(|_| "Could not save Trivy output.")?;
    file.seek(SeekFrom::Start(0))
        .await
        .map_err(|_| "Could not read the Trivy report.")?;
    Ok(file)
}

fn host_target(ecosystem: &str, name: &str, version: String) -> BatchTarget {
    let key = format!("{}:{name}", clean(ecosystem));
    BatchTarget {
        source: ReportSource::Host,
        group_key: key.clone(),
        key,
        name: name.to_owned(),
        version,
        container: None,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodeye_monitoring::vulnerabilities::{Finding, Severity};

    #[test]
    fn batches_respect_frame_size_and_keep_all_findings() {
        let mut buffer = BatchBuffer::new(br#"{"kind":"findings","data":["#);
        let mut batches = Vec::new();
        let large_field = "🗂".repeat(240);
        for index in 0..350 {
            let batch = buffer
                .push(BatchFinding {
                    source: ReportSource::Docker,
                    group_key: "image".into(),
                    finding: Finding {
                        id: format!("CVE-{index}"),
                        severity: Severity::High,
                        package: large_field.clone(),
                        installed: large_field.clone(),
                        fixed: large_field.clone(),
                        title: Some(large_field.clone()),
                    },
                })
                .unwrap();
            batches.extend(batch);
        }
        batches.extend(buffer.flush());
        assert!(batches.len() > 2);
        let mut indexes = Vec::new();
        for batch in batches {
            assert!(batch.len() <= CHUNK_BYTES);
            let ReportBatch::Findings(findings) = serde_json::from_slice(&batch).unwrap() else {
                panic!("expected a findings batch");
            };
            indexes.extend(findings.into_iter().map(|row| row.finding.id));
        }
        assert_eq!(
            indexes,
            (0..350)
                .map(|index| format!("CVE-{index}"))
                .collect::<Vec<_>>()
        );
    }
}

use std::{collections::HashSet, ffi::OsString, io::SeekFrom, time::Duration};

use nodeye_monitoring::vulnerabilities::{
    BatchFinding, BatchTarget, CHUNK_BYTES, ReportBatch, ReportSource, ReportStatus, Target,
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
    Report(&'static str),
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

    async fn docker_target(
        &mut self,
        target: Target,
        group_key: &str,
        error: Option<&str>,
    ) -> Result<(), StreamError> {
        self.target(BatchTarget {
            source: ReportSource::Docker,
            group_key: clean(group_key),
            key: clean(&target.key),
            name: clean(&target.name),
            version: target.version,
            container: target.container.map(|id| clean(&id)),
            error: error.map(str::to_owned),
        })
        .await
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
                Err(StreamError::Trivy(error) | StreamError::Report(error)) => {
                    Some(error.to_owned())
                }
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
                        Err(StreamError::Trivy(error)) => {
                            log::warn!(
                                "Trivy scan {request}: image {}: {error}; scanning container filesystems",
                                clean(&image)
                            );
                            for target in containers {
                                // A replacement scan must deliver a single group to the server.
                                if container.is_empty()
                                    || target.container.as_deref() == Some(container)
                                {
                                    self.stream_container(&mut writer, deadline, target).await?;
                                }
                            }
                            continue;
                        }
                        Err(StreamError::Report(error)) => Some(error),
                        Err(StreamError::Delivery) => return Err(StreamError::Delivery),
                    };
                    for container in containers {
                        writer.docker_target(container, &image, error).await?;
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
        let output = if image.is_none() {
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
        stream_output(writer, phase, output, image).await
    }

    async fn stream_container(
        &self,
        writer: &mut Writer<'_>,
        deadline: tokio::time::Instant,
        container: Target,
    ) -> Result<(), StreamError> {
        let id = container.container.as_deref().unwrap_or_default();
        // Two containers using the same image can have different writable layers.
        let group_key = format!("container:{id}");
        let phase = format!("Docker container filesystem {id}");
        let error = match self
            .run_container(
                writer.request,
                deadline,
                id,
                &["--format", "template", "--template", host_report::TEMPLATE],
                spool_output,
            )
            .await
        {
            Ok(output) => match stream_output(writer, &phase, output, Some(&group_key)).await {
                Ok(()) => None,
                Err(StreamError::Trivy(error) | StreamError::Report(error)) => Some(error),
                Err(StreamError::Delivery) => return Err(StreamError::Delivery),
            },
            Err(error) => Some(error),
        };
        writer.docker_target(container, &group_key, error).await
    }
}

async fn stream_output(
    writer: &mut Writer<'_>,
    phase: &str,
    mut output: File,
    group_key: Option<&str>,
) -> Result<(), StreamError> {
    let trace = Trace {
        request: Some(writer.request),
        phase,
    };
    let mut output = BufReader::new(&mut output);
    let mut line = Vec::new();
    let mut reported_packages = HashSet::new();
    while let Some((record, _)) = host_report::next_record(&mut output, &mut line, u64::MAX, trace)
        .await
        .map_err(|error| {
            log::warn!("{trace}: {error}");
            StreamError::Report("Could not read a record in the Trivy report.")
        })?
    {
        let finding = to_finding(record.finding);
        if !is_reportable_finding(&finding) {
            continue;
        }
        let (source, group_key) = if let Some(group_key) = group_key {
            (ReportSource::Docker, group_key.to_owned())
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
    use tokio::io::AsyncWriteExt;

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

    #[tokio::test]
    async fn filesystem_findings_belong_only_to_the_scanned_container() {
        let (sender, mut receiver) = mpsc::channel(8);
        let mut writer = Writer {
            request: Uuid::new_v4(),
            sender: &sender,
            targets: BatchBuffer::new(br#"{"kind":"targets","data":["#),
            findings: BatchBuffer::new(br#"{"kind":"findings","data":["#),
        };
        for (id, vulnerability) in [("first", "CVE-first"), ("second", "CVE-second")] {
            let group = format!("container:{id}");
            let mut output = File::from_std(tempfile::tempfile().unwrap());
            let line = serde_json::json!({"ecosystem":"alpine", "finding": {
                "VulnerabilityID": vulnerability, "PkgName": "pkg", "InstalledVersion": "1", "Severity": "HIGH"
            }});
            output
                .write_all(format!("{line}\n").as_bytes())
                .await
                .unwrap();
            output.rewind().await.unwrap();
            stream_output(&mut writer, "container filesystem", output, Some(&group))
                .await
                .unwrap();
            writer
                .docker_target(
                    Target {
                        key: id.into(),
                        name: id.into(),
                        version: "same-image".into(),
                        container: Some(id.into()),
                        error: None,
                        findings: Vec::new(),
                    },
                    &group,
                    None,
                )
                .await
                .unwrap();
        }
        writer.finish(ReportStatus::default()).await.unwrap();
        let mut groups = Vec::new();
        let mut findings = Vec::new();
        while let Ok(frame) = receiver.try_recv() {
            let Some(Payload::VulnerabilityChunk(chunk)) = frame.payload else {
                continue;
            };
            match serde_json::from_slice::<ReportBatch>(&chunk.data).unwrap() {
                ReportBatch::Targets(rows) => {
                    groups.extend(rows.into_iter().map(|row| row.group_key))
                }
                ReportBatch::Findings(rows) => {
                    findings.extend(rows.into_iter().map(|row| (row.group_key, row.finding.id)))
                }
                ReportBatch::Complete(_) => break,
            }
        }
        assert_eq!(groups, vec!["container:first", "container:second"]);
        assert_eq!(
            findings,
            vec![
                ("container:first".into(), "CVE-first".into()),
                ("container:second".into(), "CVE-second".into())
            ]
        );
    }
}

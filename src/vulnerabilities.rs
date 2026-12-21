use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    path::PathBuf,
    time::Duration,
};

use bollard::{API_DEFAULT_VERSION, Docker, query_parameters::ListContainersOptions};
use nodeye_agent::protocol::{
    AgentFrame, VulnerabilityChunk, VulnerabilityProgress, agent_frame::Payload,
    vulnerability_progress::Phase,
};
use nodeye_monitoring::vulnerabilities::{
    CHUNK_BYTES, Finding, LEGACY_MAX_REPORT, Report, SCAN_TIMEOUT, Section, Severity, Target,
};
use serde::Deserialize;
use tokio::{
    process::{ChildStdout, Command},
    sync::{Mutex, mpsc, watch},
    time::{Instant, MissedTickBehavior, interval, timeout},
};

use uuid::Uuid;

use crate::config::Config;

mod batched;
mod host_report;
mod rootfs;
mod trivy;
use trivy::Trace;

const DATABASE_CHECK_INTERVAL: Duration = Duration::from_secs(60 * 60);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(180);
const TRANSPORT_RESERVE: Duration = Duration::from_secs(30);

pub(crate) struct Scanner {
    cache: PathBuf,
    socket: PathBuf,
    root: PathBuf,
    last_db_check: Mutex<Option<Instant>>,
    monitoring: watch::Sender<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Output {
    results: Option<Vec<ResultSet>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ResultSet {
    vulnerabilities: Option<Vec<TrivyFinding>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TrivyFinding {
    #[serde(rename = "VulnerabilityID")]
    id: String,
    pkg_name: String,
    installed_version: String,
    #[serde(default)]
    fixed_version: String,
    severity: Severity,
    title: Option<String>,
}

struct ScanRun {
    id: Uuid,
    started: Instant,
    finished: bool,
}

impl Drop for ScanRun {
    fn drop(&mut self) {
        if !self.finished {
            log::warn!(
                "Trivy scan {} cancelled after {:.1}s",
                self.id,
                self.started.elapsed().as_secs_f64()
            );
        }
    }
}

impl Scanner {
    pub(crate) async fn new(config: &Config) -> Option<Self> {
        let mut command = Command::new("trivy");
        command
            .arg("--version")
            .env("TRIVY_DISABLE_TELEMETRY", "true")
            .env("TRIVY_SKIP_VERSION_CHECK", "true");
        let available = trivy::execute(
            &mut command,
            Trace {
                request: None,
                phase: "version check",
            },
            Instant::now() + Duration::from_secs(5),
            trivy::log_stdout,
        )
        .await
        .is_ok();
        if available {
            log::info!("Trivy detected; vulnerability scan capability enabled");
        } else {
            log::warn!("Trivy unavailable; vulnerability scan capability disabled");
        }
        available.then(|| Self {
            cache: config.database_path.with_file_name("trivy-cache"),
            last_db_check: Mutex::new(None),
            monitoring: watch::channel(false).0,
            socket: config.docker_socket.clone(),
            root: config
                .host_root
                .clone()
                .unwrap_or_else(|| PathBuf::from("/")),
        })
    }

    pub(crate) async fn send(
        &self,
        request: Uuid,
        sender: mpsc::Sender<AgentFrame>,
        batched: bool,
        container: String,
    ) {
        let mut run = ScanRun {
            id: request,
            started: Instant::now(),
            finished: false,
        };
        log::info!("Starting Trivy scan {request}");
        if batched || !container.is_empty() {
            self.send_batches(request, &sender, &container).await;
            run.finished = true;
            return;
        }
        let report = self.scan(request, &sender).await;
        send_progress(&sender, request, Phase::Report, 0, 0);
        let host_packages = report.host.targets.len();
        let containers = report.docker.targets.len();
        let findings = report
            .host
            .targets
            .iter()
            .chain(&report.docker.targets)
            .map(|target| target.findings.len())
            .sum::<usize>();
        let critical = report.critical().count();
        let partial = report.error.is_some() || report.partial();
        log::log!(
            if partial {
                log::Level::Warn
            } else {
                log::Level::Info
            },
            "Trivy scan {request} {} after {:.1}s (host packages: {host_packages}, containers: {containers}, findings: {findings}, unique critical findings: {critical})",
            if partial {
                "completed with errors"
            } else {
                "completed"
            },
            run.started.elapsed().as_secs_f64(),
        );
        let payload = match serde_json::to_vec(&report) {
            Ok(bytes) if bytes.len() <= LEGACY_MAX_REPORT => bytes,
            _ => {
                log::warn!(
                    "Trivy scan {request}: report exceeded the supported size; sending an error"
                );
                serde_json::to_vec(&failed("Update the Nodeye server to receive this scan."))
                    .expect("static error report is serializable")
            }
        };
        let request_id = request.to_string();
        log::info!(
            "Trivy scan {request}: sending report ({} bytes, {} chunks)",
            payload.len(),
            payload.len().div_ceil(CHUNK_BYTES)
        );
        for (index, data) in payload.chunks(CHUNK_BYTES).enumerate() {
            let frame = AgentFrame {
                payload: Some(Payload::VulnerabilityChunk(VulnerabilityChunk {
                    request_id: request_id.clone(),
                    data: data.to_vec(),
                    done: (index + 1) * CHUNK_BYTES >= payload.len(),
                    ..Default::default()
                })),
            };
            if !timeout(Duration::from_secs(10), sender.send(frame))
                .await
                .is_ok_and(|result| result.is_ok())
            {
                log::warn!(
                    "Trivy scan {request}: could not send report chunk {}",
                    index + 1
                );
                run.finished = true;
                return;
            }
        }
        log::info!("Trivy scan {request}: report queued for delivery to server");
        run.finished = true;
    }

    pub(crate) fn set_monitoring(&self, enabled: bool) {
        self.monitoring.send_replace(enabled);
    }

    pub(crate) async fn maintain_databases(&self) {
        let mut monitoring = self.monitoring.subscribe();
        let mut timer = interval(Duration::from_secs(60));
        timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            timer.tick().await;
            let enabled = *monitoring.borrow();
            if enabled {
                tokio::select! {
                    _ = self.refresh_if_due() => {},
                    _ = monitoring.wait_for(|enabled| !*enabled) => {},
                }
            }
        }
    }

    async fn refresh_if_due(&self) {
        // A scan holds this lock until all targets have used the same DB snapshot.
        let Ok(mut last_check) = self.last_db_check.try_lock() else {
            return;
        };
        if last_check.is_some_and(|last| last.elapsed() < DATABASE_CHECK_INTERVAL) {
            return;
        }
        *last_check = Some(Instant::now());
        let deadline = Instant::now() + 2 * COMMAND_TIMEOUT;
        let (vulnerability, java) = self.refresh_databases(None, deadline).await;
        if !vulnerability || !java {
            log::warn!("Trivy hourly database refresh failed; will retry at the next check");
        }
    }

    async fn refresh_databases(&self, request: Option<Uuid>, deadline: Instant) -> (bool, bool) {
        let vulnerability = self
            .run(
                request,
                "vulnerability database refresh",
                deadline,
                [OsStr::new("image"), OsStr::new("--download-db-only")],
                trivy::log_stdout,
            )
            .await
            .is_ok();
        let java = self
            .run(
                request,
                "Java database refresh",
                deadline,
                [OsStr::new("image"), OsStr::new("--download-java-db-only")],
                trivy::log_stdout,
            )
            .await
            .is_ok();
        (vulnerability, java)
    }

    async fn scan(&self, request: Uuid, sender: &mpsc::Sender<AgentFrame>) -> Report {
        let deadline = Instant::now() + SCAN_TIMEOUT - TRANSPORT_RESERVE;
        send_progress(sender, request, Phase::Databases, 0, 0);
        let mut last_check = self.last_db_check.lock().await;
        *last_check = Some(Instant::now());
        // Trivy checks its database freshness once for the whole scan batch.
        let (vulnerability, java) = self.refresh_databases(Some(request), deadline).await;
        if !vulnerability {
            return failed("Trivy could not refresh its vulnerability database.");
        }
        send_progress(sender, request, Phase::HostPackages, 0, 0);
        let host = self.host(request, deadline).await;
        send_progress(sender, request, Phase::DockerImages, 0, 0);
        let mut docker = self.docker(request, deadline, sender).await;
        if !java {
            log::warn!(
                "Trivy scan {request}: Java database refresh failed; reports may be incomplete"
            );
            const JAVA_ERROR: &str = "Trivy could not refresh its Java database.";
            docker.error.get_or_insert_with(|| JAVA_ERROR.to_owned());
        }
        Report {
            error: None,
            docker,
            host,
        }
    }

    async fn host_args(&self) -> Vec<OsString> {
        let mut args: Vec<_> = [
            "rootfs",
            // Trivy reads distribution-specific package metadata directly in OS-only mode.
            // Library detection would recursively traverse the host, including storage mounts.
            "--pkg-types",
            "os",
            "--format",
            "template",
            "--template",
            host_report::TEMPLATE,
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        for dir in [
            "proc",
            "sys",
            "dev",
            "run",
            "var/lib/docker",
            "var/lib/containerd",
            "var/lib/containers",
            "var/lib/kubelet",
            "var/lib/nodeye",
        ] {
            args.extend(["--skip-dirs".into(), self.root.join(dir).into_os_string()]);
        }
        if let Ok(Ok(info)) = timeout(Duration::from_secs(10), async {
            Docker::connect_with_unix(&self.socket.to_string_lossy(), 5, API_DEFAULT_VERSION)?
                .negotiate_version()
                .await?
                .info()
                .await
        })
        .await
            && let Some(root) = info.docker_root_dir
            && let Ok(root) = std::path::Path::new(&root).strip_prefix("/")
        {
            args.extend(["--skip-dirs".into(), self.root.join(root).into_os_string()]);
        }
        args.extend(scan_flags());
        args.push(self.root.as_os_str().into());
        args
    }

    async fn host(&self, request: Uuid, deadline: Instant) -> Section {
        let args = self.host_args().await;
        match self
            .run_host(request, deadline, args, host_report::read)
            .await
        {
            Ok(targets) => {
                let findings = targets
                    .iter()
                    .map(|target| target.findings.len())
                    .sum::<usize>();
                log::info!(
                    "Trivy scan {request}: host scan found {} packages and {findings} vulnerabilities",
                    targets.len()
                );
                Section {
                    targets,
                    error: None,
                }
            }
            Err(error) => section_error(error),
        }
    }

    async fn docker_images(
        &self,
        request: Uuid,
    ) -> Result<BTreeMap<String, Vec<Target>>, &'static str> {
        if tokio::fs::metadata(&self.socket)
            .await
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            log::info!(
                "Trivy scan {request}: Docker socket not present; skipping Docker image scan"
            );
            return Ok(BTreeMap::new());
        }
        log::info!("Trivy scan {request}: reading Docker container inventory");
        let containers = match timeout(Duration::from_secs(20), async {
            let client =
                Docker::connect_with_unix(&self.socket.to_string_lossy(), 10, API_DEFAULT_VERSION)?
                    .negotiate_version()
                    .await?;
            client
                .list_containers(Some(ListContainersOptions {
                    all: true,
                    ..Default::default()
                }))
                .await
        })
        .await
        {
            Ok(Ok(containers)) => containers,
            Ok(Err(error)) => {
                log::warn!(
                    "Trivy scan {request}: Docker inventory request failed: {}",
                    trivy::redact(&error.to_string())
                );
                return Err("Could not read Docker containers.");
            }
            Err(_) => {
                log::warn!("Trivy scan {request}: Docker inventory request timed out");
                return Err("Could not read Docker containers.");
            }
        };
        let mut images = BTreeMap::<_, Vec<Target>>::new();
        for container in containers {
            let (Some(id), Some(image)) = (container.id, container.image_id) else {
                continue;
            };
            let name = container
                .names
                .as_ref()
                .and_then(|names| names.first())
                .map(|name| name.trim_start_matches('/').to_owned())
                .unwrap_or_else(|| id.clone());
            images.entry(image).or_default().push(Target {
                key: name.clone(),
                name,
                version: clean(container.image.as_deref().unwrap_or_default()),
                container: Some(id),
                error: None,
                findings: Vec::new(),
            });
        }
        let container_count = images.values().map(Vec::len).sum::<usize>();
        log::info!(
            "Trivy scan {request}: scanning {} local images used by {container_count} containers",
            images.len()
        );
        Ok(images)
    }

    async fn docker(
        &self,
        request: Uuid,
        deadline: Instant,
        sender: &mpsc::Sender<AgentFrame>,
    ) -> Section {
        let images = match self.docker_images(request).await {
            Ok(images) => images,
            Err(error) => return section_error(error),
        };
        let mut targets = Vec::new();
        let mut used_bytes = 0usize;
        let image_count = u32::try_from(images.len()).unwrap_or(u32::MAX);
        for (index, (image, mut containers)) in images.into_iter().enumerate() {
            let current = u32::try_from(index + 1).unwrap_or(u32::MAX);
            send_progress(sender, request, Phase::DockerImages, current, image_count);
            let result = if valid_image(&image) {
                let mut args: Vec<_> = [
                    "image",
                    "--image-src",
                    "docker",
                    "--pkg-types",
                    "os,library",
                    "--format",
                    "json",
                ]
                .into_iter()
                .map(OsString::from)
                .collect();
                args.extend(scan_flags());
                args.push("--list-all-pkgs=false".into());
                // Use the ID that the container actually runs, even if the tag has moved.
                let phase = format!("Docker image {image}");
                args.push(image.as_str().into());
                self.run(
                    Some(request),
                    &phase,
                    deadline,
                    args.iter().map(OsString::as_os_str),
                    trivy::read_json::<Output>,
                )
                .await
                .map(|output| output.value)
            } else {
                log::warn!(
                    "Trivy scan {request}: Docker did not supply a valid local image ID for {} containers",
                    containers.len()
                );
                Err("Docker did not supply a valid local image ID.")
            };
            match result {
                Ok(result) => {
                    let findings = docker_findings(result);
                    let critical = findings
                        .iter()
                        .filter(|finding| finding.severity == Severity::Critical)
                        .count();
                    log::info!(
                        "Trivy scan {request}: image {image} has {} findings ({critical} critical), used by {} containers",
                        findings.len(),
                        containers.len()
                    );
                    if !store_legacy_findings(&mut containers, &mut used_bytes, findings) {
                        log::warn!(
                            "Trivy scan {request}: Docker report size limit reached for image {image} ({} containers)",
                            containers.len()
                        );
                    }
                }
                Err(error) => {
                    log::warn!(
                        "Trivy scan {request}: image {}: {error}; scanning container filesystems",
                        clean(&image)
                    );
                    for container in &mut containers {
                        let result = self
                            .run_container(
                                request,
                                deadline,
                                container.container.as_deref().unwrap_or_default(),
                                &["--format", "json", "--list-all-pkgs=false"],
                                trivy::read_json::<Output>,
                            )
                            .await;
                        match result {
                            Ok(output) => {
                                if !store_legacy_findings(
                                    std::slice::from_mut(container),
                                    &mut used_bytes,
                                    docker_findings(output),
                                ) {
                                    log::warn!(
                                        "Trivy scan {request}: Docker report size limit reached for container {}",
                                        clean(&container.key)
                                    );
                                }
                            }
                            Err(error) => container.error = Some(error.to_owned()),
                        }
                    }
                }
            }
            targets.extend(containers);
        }
        sort_targets(&mut targets);
        Section {
            targets,
            error: None,
        }
    }

    async fn run_host<T>(
        &self,
        request: Uuid,
        deadline: Instant,
        mut args: Vec<OsString>,
        read: impl AsyncFn(ChildStdout, Trace<'static>) -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        const PHASE: &str = "host package scan";
        let output = self
            .run(
                Some(request),
                PHASE,
                deadline,
                args.iter().map(OsString::as_os_str),
                &read,
            )
            .await?;
        if let Some(distro) = host_report::fallback_distro(&self.root, output.undetected_os).await {
            log::info!("Trivy scan {request}: retrying host scan with distribution {distro}");
            // The host root is the last argument from host_args; insert the override before it.
            let root = args.pop().expect("host scan has a root path");
            args.extend(["--distro".into(), distro.into(), root]);
            drop(output);
            return self
                .run(
                    Some(request),
                    PHASE,
                    deadline,
                    args.iter().map(OsString::as_os_str),
                    read,
                )
                .await
                .map(|output| output.value);
        }
        Ok(output.value)
    }

    async fn run<'a, 'args, T>(
        &self,
        request: Option<Uuid>,
        phase: &'a str,
        deadline: Instant,
        args: impl IntoIterator<Item = &'args OsStr>,
        read: impl AsyncFnOnce(ChildStdout, Trace<'a>) -> Result<T, &'static str>,
    ) -> Result<trivy::CommandOutput<T>, &'static str> {
        let deadline = deadline.min(Instant::now() + COMMAND_TIMEOUT);
        let trace = Trace { request, phase };
        let mut host = OsString::from("unix://");
        host.push(&self.socket);
        // The agent owns temporary files so cancelled scans also clean up.
        let scratch = tempfile::tempdir().map_err(|error| {
            log::warn!(
                "{trace}: could not create temporary storage: {}",
                error.kind()
            );
            "Could not create Trivy temporary storage."
        })?;
        let mut command = Command::new("trivy");
        command
            .args(["--cache-dir"])
            .arg(&self.cache)
            .args(["--timeout", "180s", "--config", ""]);
        if log::log_enabled!(log::Level::Debug) {
            command.arg("--debug");
        }
        command
            .args(args)
            .arg("--no-progress")
            .env("DOCKER_HOST", host)
            .env("TMPDIR", scratch.path())
            .env("TRIVY_DISABLE_TELEMETRY", "true")
            .env("TRIVY_SKIP_VERSION_CHECK", "true");
        trivy::execute(&mut command, trace, deadline, read).await
    }
}

fn docker_findings(output: Output) -> Vec<Finding> {
    let mut findings: Vec<_> = output
        .results
        .unwrap_or_default()
        .into_iter()
        .flat_map(|result| result.vulnerabilities.unwrap_or_default())
        .map(to_finding)
        .filter(is_reportable_finding)
        .collect();
    findings.sort_unstable();
    findings.dedup();
    findings
}

fn store_legacy_findings(
    containers: &mut [Target],
    used_bytes: &mut usize,
    findings: Vec<Finding>,
) -> bool {
    let finding_bytes =
        serde_json::to_vec(&findings).map_or(LEGACY_MAX_REPORT, |encoded| encoded.len());
    let needed = finding_bytes.saturating_mul(containers.len());
    if used_bytes.saturating_add(needed) > LEGACY_MAX_REPORT / 2 {
        for container in containers {
            container.error = Some("Update the Nodeye server to receive these findings.".into());
        }
        return false;
    }
    *used_bytes += needed;
    if let Some((last, others)) = containers.split_last_mut() {
        for container in others {
            container.findings.clone_from(&findings);
        }
        last.findings = findings;
    }
    true
}

fn send_progress(
    sender: &mpsc::Sender<AgentFrame>,
    request: Uuid,
    phase: Phase,
    image: u32,
    images: u32,
) {
    // A busy connection can skip progress frames without delaying the report.
    let _ = sender.try_send(AgentFrame {
        payload: Some(Payload::VulnerabilityChunk(VulnerabilityChunk {
            request_id: request.to_string(),
            progress: Some(VulnerabilityProgress {
                phase: phase.into(),
                image,
                images,
            }),
            ..Default::default()
        })),
    });
}

fn scan_flags() -> impl Iterator<Item = OsString> {
    [
        "--scanners",
        "vuln",
        "--severity",
        "HIGH,CRITICAL",
        "--detection-priority",
        "precise",
        "--ignore-status",
        "not_affected",
        "--skip-db-update",
        "--skip-java-db-update",
        "--offline-scan",
        "--parallel",
        "2",
        "--cache-backend",
        "memory",
        "--ignorefile",
        "/dev/null",
    ]
    .into_iter()
    .map(OsString::from)
}

fn valid_image(image: &str) -> bool {
    image.strip_prefix("sha256:").is_some_and(|digest| {
        digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

fn sort_targets(targets: &mut [Target]) {
    targets.sort_unstable_by(|a, b| {
        a.findings
            .first()
            .map(|finding| finding.severity)
            .unwrap_or(Severity::Unknown)
            .cmp(
                &b.findings
                    .first()
                    .map(|finding| finding.severity)
                    .unwrap_or(Severity::Unknown),
            )
            .then_with(|| a.findings.is_empty().cmp(&b.findings.is_empty()))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.key.cmp(&b.key))
    });
}

fn clean(value: &str) -> String {
    value
        .chars()
        .filter(|character| !character.is_control())
        .take(240)
        .collect()
}

fn to_finding(finding: TrivyFinding) -> Finding {
    Finding {
        severity: finding.severity,
        id: clean(&finding.id),
        package: clean(&finding.pkg_name),
        installed: clean(&finding.installed_version),
        fixed: clean(&finding.fixed_version),
        title: finding
            .title
            .map(|title| clean(title.trim()))
            .filter(|title| !title.is_empty()),
    }
}

fn is_reportable_finding(finding: &Finding) -> bool {
    matches!(finding.severity, Severity::Critical | Severity::High) && !finding.id.is_empty()
}

fn section_error(error: &str) -> Section {
    Section {
        error: Some(error.to_owned()),
        ..Default::default()
    }
}

fn failed(error: &str) -> Report {
    Report {
        error: Some(error.to_owned()),
        ..Default::default()
    }
}

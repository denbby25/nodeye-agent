pub(crate) mod processes;
mod telemetry;

use processes::Processes;

pub(crate) use telemetry::Telemetry;
use telemetry::observed_millis;

use std::{
    collections::BTreeMap,
    error::Error,
    fmt, io,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};

use nodeye_agent::protocol::{
    self as wire, AgentFrame, AgentHello, Capability, Heartbeat, MetricBatch, agent_frame::Payload,
    agent_gateway_client::AgentGatewayClient, server_frame,
};
use nodeye_monitoring::charts::{
    MAX_PARALLEL_DOCKER_HISTORY_READS, MAX_PARALLEL_HISTORY_READS, bandwidth_interface_name,
    limit_docker_history,
};
use prost::Message;
use prost_types::Timestamp;
use tokio::{sync::mpsc, time};
use tokio_stream::{Stream, StreamExt, wrappers::ReceiverStream};
use tonic::{
    Request, Status, Streaming,
    metadata::{Ascii, MetadataMap, MetadataValue},
    transport::Endpoint,
};
use uuid::Uuid;

use crate::{
    config::Config, remote_docker::RemoteDocker, repository::Repository,
    storage::directory::DirectoryReader, uptime::Uptime,
};

const HISTORY_SEND_TIMEOUT: Duration = Duration::from_secs(12);
const HISTORY_READ_BUCKETS: i64 = 16;
const STORAGE_BATCH_INTERVAL: Duration = Duration::from_millis(25);

struct Services<'a> {
    connected: Arc<AtomicBool>,
    remote: Arc<RemoteDocker>,
    uptime: Arc<Uptime>,
    host_proc: &'a Path,
    storage: Arc<DirectoryReader>,
    scanner: Option<Arc<crate::vulnerabilities::Scanner>>,
}

fn outbound_frames() -> (
    mpsc::Sender<AgentFrame>,
    mpsc::Sender<AgentFrame>,
    impl Stream<Item = AgentFrame>,
) {
    let (sender, receiver) = mpsc::channel(64);
    let (history_sender, history_receiver) = mpsc::channel(4);
    // Bulk history and storage transfers must leave room for heartbeats and interactive replies.
    let frames = ReceiverStream::new(receiver).merge(ReceiverStream::new(history_receiver));
    (sender, history_sender, frames)
}

pub async fn run(
    config: &Config,
    repository: &Repository,
    telemetry: &Telemetry,
    uptime: Arc<Uptime>,
    endpoint: Endpoint,
    authorization: MetadataValue<Ascii>,
    enrollment: &str,
) {
    let remote = Arc::new(RemoteDocker::new(
        config,
        repository.clone(),
        telemetry.inventory_changed.clone(),
    ));
    let uptime_push_url = uptime.listen(config).await;
    let services = Services {
        connected: Arc::default(),
        remote,
        uptime,
        host_proc: &config.host_proc,
        storage: Arc::new(DirectoryReader::new(config)),
        scanner: crate::vulnerabilities::Scanner::new(config)
            .await
            .map(Arc::new),
    };
    // Keep the background workers alive across connection retries. Dropping this
    // join set on agent shutdown also stops any in-flight Trivy subprocess.
    let mut workers = tokio::task::JoinSet::new();
    workers.spawn(crate::health::serve(services.connected.clone()));
    if let Some(scanner) = &services.scanner {
        let scanner = scanner.clone();
        workers.spawn(async move { scanner.maintain_databases().await });
    }
    let mut capabilities = vec![
        Capability::HostMetrics,
        Capability::HostProcesses,
        Capability::ActivityHistory,
        Capability::AgentData,
        Capability::AgentDataSnapshot,
        Capability::NetworkConnections,
        Capability::ConnectionHistory,
        Capability::ConnectionEvents,
        Capability::StorageDirectory,
        Capability::ProgressiveStorage,
        Capability::HostProcessNameSort,
        Capability::HostFilesystems,
        Capability::DockerMetrics,
        Capability::ContainerLogs,
        Capability::ContainerLifecycle,
        Capability::ContainerRecreate,
        Capability::ContainerRecreateLocal,
        Capability::ContainerRemove,
        Capability::MetricHistory,
        Capability::MetricHistorySeries,
        Capability::ChartStatistics,
        Capability::ProcessChartRankings,
        Capability::ParallelMetricHistory,
        Capability::ParallelDockerMetricHistory,
        Capability::DockerPrune,
        Capability::DockerPruneJournal,
        Capability::ImageUpdateCheck,
        Capability::Uptime,
    ];
    if config.secure_registry_connection() {
        capabilities.push(Capability::RegistryCredentials);
    }
    if config.monitor_host_network {
        capabilities.push(Capability::HostNetwork);
    }
    if services.scanner.is_some() {
        capabilities.push(Capability::VulnerabilityScan);
        capabilities.push(Capability::TargetedVulnerabilityScan);
    }
    if repository.events.is_some() {
        capabilities.push(Capability::ServerEvents);
    }
    let hello = AgentHello {
        agent_id: enrollment.into(),
        boot_id: telemetry.boot.clone(),
        agent_version: env!("CARGO_PKG_VERSION").into(),
        poll_interval_ms: 1_000,
        capabilities: capabilities.into_iter().map(|item| item as i32).collect(),
        uptime_push_url,
    };
    let mut backoff = 1;
    loop {
        let start = time::Instant::now();
        let outcome = connect(
            &endpoint,
            &authorization,
            &hello,
            telemetry,
            repository,
            &services,
        )
        .await;
        if outcome
            .as_ref()
            .is_err_and(|error| error.status.code() == tonic::Code::Unauthenticated)
        {
            services.uptime.revoke();
        }
        if start.elapsed() >= Duration::from_secs(30) {
            backoff = 1;
        }
        match outcome {
            Ok(()) => log::info!("Server connection closed; retrying in {backoff}s"),
            Err(error) => log::warn!("Server connection failed ({error}); retrying in {backoff}s"),
        }
        let jitter = u64::from(Uuid::new_v4().as_bytes()[0]) * 4;
        time::sleep(Duration::from_millis(backoff * 1000 + jitter)).await;
        backoff = (backoff * 2).min(30);
    }
}

struct SessionFailure {
    stage: &'static str,
    status: Status,
    cloudflare_ray: Option<String>,
    challenged: bool,
}

impl fmt::Display for SessionFailure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}: {:?}", self.stage, self.status.code())?;
        if let Some(ray) = &self.cloudflare_ray {
            write!(out, ", Cloudflare Ray {ray}")?;
        }
        if self.challenged {
            write!(out, ", Cloudflare challenge")?;
        }
        let mut io_kind = None;
        let mut source = self.status.source();
        while let Some(cause) = source {
            source = cause.source();
            if let Some(error) = cause.downcast_ref::<h2::Error>()
                && let Some(reason) = error.reason()
            {
                write!(out, ", HTTP/2 error {reason:?}")?;
                if error.is_remote() {
                    if error.is_reset() {
                        return write!(out, " (peer reset the stream)");
                    }
                    if error.is_go_away() {
                        return write!(out, " (peer sent GOAWAY)");
                    }
                }
                return Ok(());
            }
            if cause.is::<rustls::Error>() {
                return write!(out, ", TLS handshake failed");
            }
            if let Some(error) = cause.downcast_ref::<io::Error>() {
                if error
                    .get_ref()
                    .is_some_and(|inner| inner.is::<rustls::Error>())
                {
                    return write!(out, ", TLS handshake failed");
                }
                io_kind = Some(error.kind());
            }
        }
        if let Some(kind) = io_kind {
            return write!(out, ", I/O error {kind:?}");
        }
        // A proxy may return plain HTTP without a gRPC status. Keep only the status code.
        let message = self.status.message();
        if let Some(code) = message
            .strip_prefix("grpc-status header missing, mapped from HTTP status code ")
            .and_then(http_status)
        {
            return write!(out, ", HTTP {code} without gRPC status");
        }
        if message.starts_with("protocol error: missing grpc-status trailer") {
            return write!(out, ", missing grpc-status trailer");
        }
        if message.starts_with("protocol error: received message with invalid compression flag:") {
            write!(out, ", response body is not valid gRPC")?;
            if let Some(code) = message
                .split_once("while receiving response with status: ")
                .and_then(|(_, status)| status.split_whitespace().next())
                .and_then(http_status)
            {
                write!(out, " (HTTP {code})")?;
            }
            return Ok(());
        }
        if message == "Unexpected EOF decoding stream." {
            return write!(out, ", incomplete gRPC response frame");
        }
        if message.starts_with("h2 protocol error:") {
            return write!(out, ", HTTP/2 protocol error");
        }
        if message == "missing peer address" {
            return write!(out, ", API could not identify the connection peer");
        }
        Ok(())
    }
}

fn http_status(code: &str) -> Option<u16> {
    let number = code.parse::<u16>().ok()?;
    (code.len() == 3 && (100..=599).contains(&number)).then_some(number)
}

fn cloudflare_ray(metadata: &MetadataMap) -> Option<String> {
    let ray = metadata.get("cf-ray")?.to_str().ok()?;
    let (id, datacenter) = ray.split_once('-').unwrap_or((ray, ""));
    (id.len() == 16
        && id.bytes().all(|byte| byte.is_ascii_hexdigit())
        && (datacenter.is_empty()
            || datacenter.len() == 3 && datacenter.bytes().all(|byte| byte.is_ascii_uppercase())))
    .then(|| ray.to_owned())
}

async fn connect(
    endpoint: &Endpoint,
    authorization: &MetadataValue<Ascii>,
    hello: &AgentHello,
    telemetry: &Telemetry,
    repository: &Repository,
    services: &Services<'_>,
) -> Result<(), SessionFailure> {
    let channel = endpoint.connect().await.map_err(|error| {
        let mut status = Status::unavailable("cannot reach server");
        status.set_source(Arc::new(error));
        SessionFailure {
            stage: "connect",
            status,
            cloudflare_ray: None,
            challenged: false,
        }
    })?;
    let mut client = AgentGatewayClient::new(channel).max_encoding_message_size(512 * 1024);
    let (sender, history_sender, frames) = outbound_frames();
    let open_failed = |status| SessionFailure {
        stage: "OpenSession",
        status,
        cloudflare_ray: None,
        challenged: false,
    };
    queue(&sender, Payload::Hello(hello.clone())).map_err(open_failed)?;
    let mut request = Request::new(frames);
    request
        .metadata_mut()
        .insert("authorization", authorization.clone());
    let response = time::timeout(Duration::from_secs(10), client.open_session(request))
        .await
        .map_err(|_| open_failed(Status::deadline_exceeded("session setup timeout")))?
        .map_err(open_failed)?;
    let cloudflare_ray = cloudflare_ray(response.metadata());
    let challenged =
        response.metadata().get("cf-mitigated") == Some(&MetadataValue::from_static("challenge"));
    let result = drive(
        response.into_inner(),
        telemetry,
        &sender,
        &history_sender,
        repository,
        services,
    )
    .await;
    services.connected.store(false, Ordering::Relaxed);
    services.remote.close_all_logs();
    result.map_err(|status| SessionFailure {
        stage: "session stream",
        status,
        cloudflare_ray,
        challenged,
    })
}

async fn drive(
    mut inbound: Streaming<wire::ServerFrame>,
    telemetry: &Telemetry,
    sender: &mpsc::Sender<AgentFrame>,
    history_sender: &mpsc::Sender<AgentFrame>,
    repository: &Repository,
    services: &Services<'_>,
) -> Result<(), Status> {
    let Services {
        connected,
        remote,
        uptime,
        host_proc,
        storage,
        scanner,
    } = services;
    let processes = Processes::new(host_proc);
    let mut process_reads = tokio::task::JoinSet::new();
    let mut activity = tokio::task::JoinSet::new();
    let mut active_storage: Option<(String, tokio::task::AbortHandle)> = None;
    let mut latest = telemetry.updated.subscribe();
    let mut heartbeat = time::interval(Duration::from_secs(1));
    heartbeat.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    let mut report_usage = false;
    let reports = async {
        let mut interval = time::interval(Duration::from_secs(60));
        interval.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            report_agent_data(repository, sender).await;
        }
    };
    tokio::pin!(reports);
    let mut requested = false;
    let mut cursor_received = false;
    let mut sent = 0;
    let mut acked = 0;
    let mut inventory = 0;
    let mut history = tokio::task::JoinSet::new();
    let mut parallel_history = false;
    let mut operation_watches = tokio::task::JoinSet::new();
    let mut scans = tokio::task::JoinSet::new();
    let mut active_scan = None;
    let mut image_checks = tokio::task::JoinSet::new();
    let mut uptime_sent = 0;
    let mut uptime_synced = false;
    loop {
        tokio::select! {
            frame = inbound.message() => {
                let Some(frame) = frame? else { return Ok(()) };
                // Protobuf decodes an unknown oneof variant as an absent payload.
                match frame.payload {
                    Some(server_frame::Payload::WatchTelemetry(watch)) if watch.interval_ms == 1_000 => {
                        report_usage = watch.report_agent_data;
                        if let Some(zone) = &telemetry.log_zone
                            && !watch.time_zone.is_empty()
                        {
                            let current = *zone.borrow();
                            match watch.time_zone.parse() {
                                Ok(value) if current != value => {
                                    zone.send_replace(value);
                                    log::info!("Applied server log time zone {value}");
                                }
                                Ok(_) => {}
                                Err(_) => log::warn!("Server sent an invalid log time zone"),
                            }
                        }
                        if !requested {
                            log::info!("Connected to server");
                            connected.store(true, Ordering::Relaxed);
                            requested = true;
                        }
                    }
                    Some(server_frame::Payload::TelemetryAck(ack)) if ack.boot_id == telemetry.boot => {
                        if !cursor_received { sent = ack.through_sequence; }
                        if ack.through_sequence > sent { return Err(Status::invalid_argument("invalid server cursor")); }
                        acked = acked.max(ack.through_sequence);
                        cursor_received = true;
                    }
                    Some(server_frame::Payload::OpenLogs(request)) => remote.open_logs(request, sender),
                    Some(server_frame::Payload::CloseLogs(request)) => remote.close_logs(&request.stream_id),
                    Some(server_frame::Payload::CheckImage(request)) if image_checks.len() < 8 => {
                        let remote = remote.clone();
                        let sender = sender.clone();
                        image_checks.spawn(async move {
                            let result = remote.check_image(request).await;
                            let _ = time::timeout(Duration::from_secs(2), sender.send(AgentFrame {
                                payload: Some(Payload::ImageCheck(result)),
                            })).await;
                        });
                    }
                    Some(server_frame::Payload::VulnerabilityMonitoring(settings)) => {
                        if let Some(scanner) = scanner {
                            scanner.set_monitoring(settings.enabled);
                        }
                    }
                    Some(server_frame::Payload::ScanVulnerabilities(request)) => {
                        if let Some(result) = scans.try_join_next() {
                            if let Err(error) = result {
                                log::warn!("Vulnerability scan task {active_scan:?} ended unexpectedly: {error}");
                            }
                            active_scan = None;
                        }
                        if let Ok(id) = Uuid::parse_str(&request.request_id) {
                            log::info!("Received vulnerability scan request {id} from server");
                            if let Some(active) = active_scan {
                                log::warn!("Vulnerability scan {id} ignored; scan {active} is already running");
                            } else if let Some(scanner) = scanner {
                                active_scan = Some(id);
                                let scanner = scanner.clone();
                                let sender = history_sender.clone();
                                scans.spawn(async move { scanner.send(id, sender, request.batched_report, request.container_id).await });
                            } else {
                                log::warn!("Vulnerability scan {id} ignored; Trivy is unavailable");
                            }
                        } else {
                            log::warn!("Ignored vulnerability scan request with an invalid ID");
                        }
                    }
                    Some(server_frame::Payload::CancelVulnerabilityScan(request)) => {
                        if let Ok(id) = Uuid::parse_str(&request.request_id) {
                            if active_scan == Some(id) {
                                log::info!("Received cancellation request for vulnerability scan {id} from server");
                                scans.shutdown().await;
                                active_scan = None;
                            } else {
                                log::info!("Ignoring cancellation for inactive vulnerability scan {id}");
                            }
                        } else {
                            log::warn!("Ignored vulnerability scan cancellation with an invalid ID");
                        }
                    }
                    Some(server_frame::Payload::Execute(request)) => remote.execute(request, sender),
                    Some(server_frame::Payload::PruneDocker(request)) => remote.prune(request, sender).await,
                    Some(server_frame::Payload::ReadDockerPruneResult(request)) => {
                        remote.report_prune_result(&request.request_id, sender).await;
                    }
                    Some(server_frame::Payload::WatchOperation(request)) => {
                        if Uuid::parse_str(&request.operation_id).is_ok() {
                            while operation_watches.try_join_next().is_some() {}
                            if operation_watches.len() >= 32 {
                                return Err(Status::resource_exhausted("too many operation watches"));
                            }
                            operation_watches.spawn(remote.clone().watch_operation(request.operation_id, sender.clone()));
                        }
                    }
                    Some(server_frame::Payload::LoginAck(id)) => {
                        if let Some(events) = &repository.events {
                            events.acknowledge(id);
                        }
                    }
                    Some(server_frame::Payload::UptimeMonitors(value)) => {
                        uptime.replace(value.monitors);
                        uptime_synced = true;
                    }
                    Some(server_frame::Payload::UptimeAck(value)) if value.through_sequence <= uptime_sent => {
                        uptime.acknowledge(value.through_sequence);
                    }
                    Some(server_frame::Payload::ReadHostProcesses(request)) => {
                        while process_reads.try_join_next().is_some() {}
                        if process_reads.is_empty() {
                            let processes = processes.clone();
                            let sender = sender.clone();
                            process_reads.spawn(async move {
                                let response = processes.read(request).await;
                                let _ = time::timeout(Duration::from_secs(2), sender.send(AgentFrame {
                                    payload: Some(Payload::HostProcessPage(response)),
                                })).await;
                            });
                        } else {
                            queue(sender, Payload::HostProcessPage(wire::HostProcessPage {
                                request_id: request.request_id, failed: true, ..Default::default()
                            }))?;
                        }
                    }
                    Some(server_frame::Payload::ReadActivityHistory(request)) => {
                        while activity.try_join_next().is_some() {}
                        if let Some(wire::read_activity_history::Query::StorageDirectory(ref query)) = request.query
                            && query.progressive
                        {
                            if active_storage.as_ref().is_none_or(|(_, task)| task.is_finished()) {
                                let id = request.request_id.clone();
                                let task = activity.spawn(stream_storage(storage.clone(), id.clone(), query.clone(), history_sender.clone()));
                                active_storage = Some((id, task));
                            } else {
                                queue(sender, Payload::ActivityHistory(wire::ActivityHistory {
                                    request_id: request.request_id, result: None,
                                }))?;
                            }
                        } else if activity.is_empty() {
                            let repository = repository.clone();
                            let sender = sender.clone();
                            let storage = storage.clone();
                            activity.spawn(async move {
                                let response = match request.query {
                                    Some(wire::read_activity_history::Query::StorageDirectory(query)) => {
                                        let page = storage.read(&request.request_id, query).await;
                                        wire::ActivityHistory {
                                            request_id: request.request_id,
                                            result: Some(wire::activity_history::Result::StorageDirectory(page)),
                                        }
                                    }
                                    _ => repository.read_activity(request).await,
                                };
                                let _ = time::timeout(Duration::from_secs(2), sender.send(AgentFrame {
                                    payload: Some(Payload::ActivityHistory(response)),
                                })).await;
                            });
                        } else {
                            queue(sender, Payload::ActivityHistory(wire::ActivityHistory {
                                request_id: request.request_id, result: None,
                            }))?;
                        }
                    }
                    Some(server_frame::Payload::CancelStorageRead(request)) => {
                        if active_storage.as_ref().is_some_and(|(id, _)| id == &request.request_id)
                            && let Some((_, task)) = active_storage.take()
                        {
                            task.abort();
                        }
                    }
                    Some(server_frame::Payload::ReadMetricHistory(request)) => {
                        while history.try_join_next().is_some() {}
                        let limit = match (request.fields(), request.series()) {
                            (_, wire::MetricHistorySeries::Unspecified) => 1,
                            (wire::MetricHistoryFields::Host, _) => MAX_PARALLEL_HISTORY_READS,
                            (wire::MetricHistoryFields::Docker, _) => MAX_PARALLEL_DOCKER_HISTORY_READS,
                            _ => 1,
                        };
                        if history.is_empty() || (parallel_history && history.len() < limit) {
                            parallel_history = limit > 1;
                            let tail = telemetry.history_tail(&request, repository.history_start());
                            history.spawn(send_history(repository.clone(), history_sender.clone(), request, tail));
                        } else {
                            log::warn!("Rejected metric history request because its concurrency limit was reached");
                            queue(sender, Payload::MetricHistory(wire::MetricHistoryChunk {
                                request_id: request.request_id, failed: true, done: true, ..Default::default()
                            }))?;
                        }
                    }
                    _ => {}
                }
            }
            _ = latest.changed() => {},
            _ = process_reads.join_next(), if !process_reads.is_empty() => {},
            _ = activity.join_next(), if !activity.is_empty() => {},
            _ = history.join_next(), if !history.is_empty() => {},
            _ = operation_watches.join_next(), if !operation_watches.is_empty() => {},
            result = scans.join_next(), if !scans.is_empty() => {
                if let Some(Err(error)) = result {
                    log::warn!("Vulnerability scan task {active_scan:?} ended unexpectedly: {error}");
                }
                active_scan = None;
            },
            _ = image_checks.join_next(), if !image_checks.is_empty() => {},
            _ = &mut reports, if report_usage => unreachable!(),
            _ = heartbeat.tick() => {
                queue(sender, Payload::Heartbeat(Heartbeat {
                    agent_data: None,
                    login: repository.events.as_ref().and_then(|events| events.pending()),
                    connections_revision: Some(repository.connections.revision()),
                    server_events_revision: repository.events.as_ref().map(crate::events::Events::revision),
                    sent_at: Some(Timestamp::from(SystemTime::now())),
                }))?;
            }
        }
        if requested && cursor_received {
            telemetry.send(sender, &mut sent, acked, &mut inventory)?;
            if uptime_synced {
                uptime.forward(sender, &mut uptime_sent);
            }
        }
    }
}

pub(crate) async fn report_agent_data(repository: &Repository, sender: &mpsc::Sender<AgentFrame>) {
    // Keep the post-prune report ordered after any periodic read already in flight.
    let _guard = repository.reporting.lock().await;
    let data = match time::timeout(Duration::from_secs(3), repository.agent_data(false)).await {
        Ok(Ok(data)) => data,
        Ok(Err(error)) => {
            log::warn!("Could not read agent data: {error}");
            return;
        }
        Err(_) => {
            log::warn!("Agent data report timed out");
            return;
        }
    };
    let frame = AgentFrame {
        payload: Some(Payload::Heartbeat(Heartbeat {
            agent_data: Some(data),
            login: None,
            connections_revision: Some(repository.connections.revision()),
            server_events_revision: repository
                .events
                .as_ref()
                .map(crate::events::Events::revision),
            sent_at: Some(Timestamp::from(SystemTime::now())),
        })),
    };
    let _ = time::timeout(Duration::from_secs(2), sender.send(frame)).await;
}

async fn send_history(
    repository: Repository,
    sender: mpsc::Sender<AgentFrame>,
    request: wire::ReadMetricHistory,
    mut samples: BTreeMap<i64, MetricBatch>,
) {
    let fields = request.fields();
    let series = request.series();
    let id = request.request_id;
    let step = i64::from(request.step_seconds) * 1_000;
    let bounds = request.end_millis.checked_sub(request.start_millis);
    let valid = Uuid::parse_str(&id).is_ok()
        && request.start_millis > 0
        && step >= 30_000
        && (!request.process_rankings
            || (request.statistics && series.supports_process_rankings()))
        && (!request.statistics
            || (series.supports_statistics()
                && request.start_millis % 30_000 == 0
                && step % 30_000 == 0
                && request.end_millis % 30_000 == 0))
        && bounds.is_some_and(|span| span > 0 && span <= 30 * 86_400_000 && span <= step * 120);
    let complete = valid
        && time::timeout(HISTORY_SEND_TIMEOUT, async {
            let mut start = request.start_millis;
            while start < request.end_millis {
                // Release SQLite before sending so network backpressure cannot block sampling.
                let end = start + (request.end_millis - start).min(step * HISTORY_READ_BUCKETS);
                if request.statistics {
                    let buckets = repository
                        .statistics(series, start, end, step, &samples, request.limit_chart_rows)
                        .await
                        .map_err(|error| {
                            log::warn!("Metric statistics request {id} failed: {error}")
                        })
                        .ok()?;
                    let mut rankings = if request.process_rankings && !buckets.is_empty() {
                        repository
                            .process_chart_rankings(series, start, end, step)
                            .await
                            .map_err(|error| {
                                log::warn!(
                                    "Process rankings request {id} could not read SQLite: {error}"
                                )
                            })
                            .ok()
                    } else {
                        None
                    };
                    for mut bucket in buckets {
                        if let Some(rankings) = &mut rankings {
                            bucket.process_rankings =
                                Some(rankings.remove(&bucket.start_millis).unwrap_or_default());
                        }
                        let chunk = wire::MetricHistoryChunk {
                            request_id: id.clone(),
                            bucket: Some(bucket),
                            ..Default::default()
                        };
                        if chunk.encoded_len() > 512 * 1024 - 16 {
                            return None;
                        }
                        sender
                            .send(AgentFrame {
                                payload: Some(Payload::MetricHistory(chunk)),
                            })
                            .await
                            .ok()?;
                    }
                    start = end;
                    continue;
                }
                let rows = repository
                    .history(start, end, step)
                    .await
                    .map_err(|error| {
                        log::warn!("Metric history request {id} could not read SQLite: {error}");
                    })
                    .ok()?;
                let next_slot = (end - request.start_millis + step - 1) / step;
                let later = samples.split_off(&next_slot);
                let mut page = std::mem::replace(&mut samples, later);
                for row in rows {
                    let sample = MetricBatch::decode(row.as_slice()).ok()?;
                    let slot = (observed_millis(&sample)? - request.start_millis) / step;
                    page.entry(slot).or_insert(sample);
                }
                for mut sample in page.into_values() {
                    series.retain(&mut sample, request.gpu_id.as_deref());
                    compact_history_sample(&mut sample, fields, request.limit_chart_rows);
                    let chunk = wire::MetricHistoryChunk {
                        request_id: id.clone(),
                        sample: Some(sample),
                        bucket: None,
                        done: false,
                        failed: false,
                    };
                    if chunk.encoded_len() > 512 * 1024 - 16 {
                        return None;
                    }
                    sender
                        .send(AgentFrame {
                            payload: Some(Payload::MetricHistory(chunk)),
                        })
                        .await
                        .ok()?;
                }
                start = end;
            }
            Some(())
        })
        .await
        .ok()
        .flatten()
        .is_some();
    if !valid {
        log::warn!("Rejected invalid metric history request");
    } else if complete {
        log::info!("Metric history request {id} completed");
    } else {
        log::warn!("Metric history request {id} failed or timed out");
    }
    let _ = time::timeout(
        Duration::from_secs(1),
        sender.send(AgentFrame {
            payload: Some(Payload::MetricHistory(wire::MetricHistoryChunk {
                request_id: id,
                sample: None,
                done: true,
                failed: !complete,
                bucket: None,
            })),
        }),
    )
    .await;
}

// Stored samples also serve live telemetry. History only needs fields used by chart frames.
fn compact_history_sample(
    sample: &mut MetricBatch,
    fields: wire::MetricHistoryFields,
    limit_chart_rows: bool,
) {
    sample.boot_id.clear();
    sample.sequence = 0;
    match fields {
        wire::MetricHistoryFields::Host => {
            sample.containers.clear();
            sample.docker_inventory_available = false;
        }
        wire::MetricHistoryFields::Docker => sample.host = None,
        wire::MetricHistoryFields::Full => {}
    }
    if let Some(host) = sample.host.as_mut() {
        host.process_rankings = None;
        host.addresses.clear();
        host.uptime_seconds = None;
        if fields == wire::MetricHistoryFields::Host {
            host.filesystems.clear();
        } else if host.filesystems.len() > 1 {
            let mut found_root = false;
            host.filesystems.retain(|disk| {
                let first_root = disk.path == "/" && !found_root;
                found_root |= first_root;
                first_root
            });
        }
        if let Some(network) = host.network.as_mut() {
            if fields == wire::MetricHistoryFields::Host {
                network
                    .interfaces
                    .retain(|link| bandwidth_interface_name(&link.name));
                compact_chart_rates(network);
            }
            for link in &mut network.interfaces {
                link.received_bytes = 0;
                link.transmitted_bytes = 0;
                link.link_bits_per_second = None;
            }
        }
    }
    if fields == wire::MetricHistoryFields::Docker && limit_chart_rows {
        limit_docker_history(sample);
    } else {
        sample.containers.truncate(500);
    }
    for container in &mut sample.containers {
        container.observed_at = None;
        container.block_io = None;
        if fields == wire::MetricHistoryFields::Docker && container.host_cpu_percent.is_some() {
            container.cpu_percent = None;
        }
        if let Some(memory) = container.memory.as_mut() {
            memory.capacity_bytes = 0;
        }
        if let Some(network) = container.network.as_mut() {
            if fields == wire::MetricHistoryFields::Docker {
                compact_chart_rates(network);
            }
            for link in &mut network.interfaces {
                link.name.clear();
                link.received_bytes = 0;
                link.transmitted_bytes = 0;
                link.link_bits_per_second = None;
            }
        }
    }
}

// Scoped charts consume only summed byte rates. Keep missing directions absent.
fn compact_chart_rates(network: &mut wire::NetworkMetrics) {
    let receive = network
        .interfaces
        .iter()
        .filter_map(|link| link.receive_bytes_per_second)
        .filter(|value| value.is_finite())
        .reduce(|a, b| a + b);
    let transmit = network
        .interfaces
        .iter()
        .filter_map(|link| link.transmit_bytes_per_second)
        .filter(|value| value.is_finite())
        .reduce(|a, b| a + b);
    network.interfaces.clear();
    if receive.is_some() || transmit.is_some() {
        network.interfaces.push(wire::InterfaceMetrics {
            receive_bytes_per_second: receive,
            transmit_bytes_per_second: transmit,
            ..Default::default()
        });
    }
}

fn queue(sender: &mpsc::Sender<AgentFrame>, payload: Payload) -> Result<(), Status> {
    sender
        .try_send(AgentFrame {
            payload: Some(payload),
        })
        .map_err(|_| Status::resource_exhausted("outbound queue is full"))
}

async fn stream_storage(
    storage: Arc<DirectoryReader>,
    id: String,
    request: wire::ReadStorageDirectory,
    sender: mpsc::Sender<AgentFrame>,
) {
    let batch_limit = request.limit as usize;
    let (pages, mut receiver) = mpsc::channel(4);
    let read = storage.stream(&id, request, pages);
    tokio::pin!(read);
    let mut finished = false;
    let mut heartbeat = time::interval(Duration::from_secs(10));
    heartbeat.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    let mut pending = None;
    loop {
        let mut page = if let Some(page) = pending.take() {
            page
        } else {
            tokio::select! {
                _ = &mut read, if !finished => {
                    finished = true;
                    continue;
                }
                page = receiver.recv() => match page {
                    Some(page) => page,
                    None => return,
                },
                _ = heartbeat.tick() => wire::StoragePage::default(),
            }
        };
        // Coalesce fast folder measurements while flushing a slow walk promptly.
        // Listing batches and terminal/error frames retain their original order.
        if !page.listing && !page.done && !page.rows.is_empty() {
            let deadline = time::Instant::now() + STORAGE_BATCH_INTERVAL;
            while page.rows.len() < batch_limit {
                match time::timeout_at(deadline, receiver.recv()).await {
                    Ok(Some(next))
                        if !next.listing
                            && !next.done
                            && next.error() == wire::StorageReadError::Unspecified
                            && next.rows.len() <= batch_limit - page.rows.len() =>
                    {
                        page.partial |= next.partial;
                        page.rows.extend(next.rows);
                    }
                    Ok(Some(next)) => {
                        pending = Some(next);
                        break;
                    }
                    _ => break,
                }
            }
        }
        let done = page.done;
        let frame = AgentFrame {
            payload: Some(Payload::ActivityHistory(wire::ActivityHistory {
                request_id: id.clone(),
                result: Some(wire::activity_history::Result::StorageDirectory(page)),
            })),
        };
        if !matches!(
            time::timeout(HISTORY_SEND_TIMEOUT, sender.send(frame)).await,
            Ok(Ok(()))
        ) || done
        {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;
    use nodeye_monitoring::{
        charts::{Fields, Selection, Series, Window},
        commands::{Command, Operation, Request as MobileRequest},
        gateway::Gateway,
    };

    #[test]
    fn chart_history_sends_only_the_requested_metric_fields() {
        let full = MetricBatch {
            host: Some(wire::HostMetrics {
                temperatures: vec![wire::TemperatureSensor {
                    id: "cpu".into(),
                    name: "CPU".into(),
                    celsius: 52.5,
                }],
                ..Default::default()
            }),
            containers: (0..500)
                .map(|id| wire::ContainerMetrics {
                    docker_id: format!("container-{id:064}"),
                    host_cpu_percent: Some(5.0),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        let full_size = full.encoded_len();
        let mut host = full.clone();
        compact_history_sample(&mut host, wire::MetricHistoryFields::Host, false);
        assert_eq!(host.host, full.host);
        assert!(host.containers.is_empty());
        assert!(host.encoded_len() < full_size / 100);

        let mut web = full.clone();
        compact_history_sample(&mut web, wire::MetricHistoryFields::Docker, false);
        assert_eq!(web.containers.len(), 500);
        let mut docker = full;
        compact_history_sample(&mut docker, wire::MetricHistoryFields::Docker, true);
        assert!(docker.host.is_none());
        assert_eq!(
            docker.containers.len(),
            nodeye_monitoring::charts::DOCKER_CHART_LIMIT
        );
        assert_eq!(docker.containers[0].host_cpu_percent, Some(5.0));
        assert!(docker.encoded_len() < full_size / 20);
    }

    #[test]
    fn scoped_history_compacts_network_rates_without_changing_chart_values() {
        let network = wire::NetworkMetrics {
            interfaces: vec![
                wire::InterfaceMetrics {
                    name: "eth0".into(),
                    received_bytes: 5000,
                    receive_bytes_per_second: Some(12.0),
                    ..Default::default()
                },
                wire::InterfaceMetrics {
                    name: "eth1".into(),
                    receive_bytes_per_second: Some(8.0),
                    ..Default::default()
                },
                wire::InterfaceMetrics {
                    name: "docker0".into(),
                    receive_bytes_per_second: Some(100.0),
                    ..Default::default()
                },
            ],
        };
        let full = MetricBatch {
            host: Some(wire::HostMetrics {
                network: Some(network.clone()),
                filesystems: vec![wire::FilesystemMetrics {
                    path: "/".into(),
                    capacity_bytes: 5000,
                    ..Default::default()
                }],
                ..Default::default()
            }),
            containers: vec![
                wire::ContainerMetrics {
                    docker_id: "current".into(),
                    host_cpu_percent: Some(5.0),
                    cpu_percent: Some(20.0),
                    network: Some(network),
                    ..Default::default()
                },
                wire::ContainerMetrics {
                    docker_id: "legacy".into(),
                    cpu_percent: Some(40.0),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let project = |batch, fields| {
            nodeye_monitoring::charts::frame(
                &nodeye_monitoring::telemetry::metric_data(batch, chrono::DateTime::UNIX_EPOCH),
                Some(4),
                fields,
            )
        };
        for (wire_fields, fields) in [
            (wire::MetricHistoryFields::Host, Fields::Host),
            (wire::MetricHistoryFields::Docker, Fields::MobileDocker),
        ] {
            let expected = project(full.clone(), fields);
            let mut sample = full.clone();
            compact_history_sample(&mut sample, wire_fields, fields == Fields::MobileDocker);
            if fields == Fields::Host {
                let host = sample.host.as_ref().unwrap();
                assert!(host.filesystems.is_empty());
                assert_eq!(host.network.as_ref().unwrap().interfaces.len(), 1);
            } else {
                assert!(sample.containers[0].cpu_percent.is_none());
                assert_eq!(sample.containers[1].cpu_percent, Some(40.0));
                assert_eq!(
                    sample.containers[0]
                        .network
                        .as_ref()
                        .unwrap()
                        .interfaces
                        .len(),
                    1
                );
            }
            assert_eq!(project(sample, fields), expected);
        }
    }

    #[tokio::test]
    async fn statistics_are_opt_in_and_require_a_capable_peer() -> Result<(), Box<dyn Error>> {
        let repository = Repository::open(Path::new(":memory:"), 30).await?;
        let start = crate::repository::now_millis() / 30_000 * 30_000 - 30_000;
        let sample = |offset, value| MetricBatch {
            observed_at: Some(Timestamp::from(
                SystemTime::UNIX_EPOCH + Duration::from_millis((start + offset) as u64),
            )),
            host: Some(wire::HostMetrics {
                cpu_percent: Some(value),
                ..Default::default()
            }),
            containers: vec![wire::ContainerMetrics {
                docker_id: "worker".into(),
                host_cpu_percent: Some(value),
                ..Default::default()
            }],
            ..Default::default()
        };
        let telemetry = Telemetry::new(None);
        let persisted = VecDeque::from([sample(1000, 96.0), sample(2000, 12.0)]);
        repository.store(&persisted).await?;
        for batch in persisted {
            telemetry.push(batch, None);
        }
        telemetry.push(sample(3000, 6.0), None);
        for (offset, value) in [(1000, 96.0), (2000, 12.0), (3000, 6.0)] {
            repository
                .store_process_usage(
                    "test-boot",
                    start + offset,
                    &crate::repository::ProcessUsage {
                        cpu_available: true,
                        rows: vec![crate::repository::ProcessReading {
                            metric: wire::ProcessSort::Cpu,
                            pid: 42,
                            started: 1,
                            name: "worker".into(),
                            value,
                        }],
                        ..Default::default()
                    },
                )
                .await?;
        }
        let end = start + 30_000;
        for (capable, rankings_capable) in [(false, false), (true, false), (true, true)] {
            let gateway = Gateway::default();
            let agent = Uuid::new_v4();
            let (commands, mut incoming) = mpsc::channel(1);
            let (cancel, _cancelled) = tokio::sync::watch::channel(false);
            let mut capabilities = vec![
                Capability::MetricHistory.into(),
                Capability::MetricHistorySeries.into(),
            ];
            if capable {
                capabilities.push(Capability::ChartStatistics.into());
            }
            if rankings_capable {
                capabilities.push(Capability::ProcessChartRankings.into());
            }
            gateway.register(
                agent,
                &AgentHello {
                    capabilities,
                    ..Default::default()
                },
                commands,
                cancel,
                Arc::default(),
            )?;
            assert_eq!(gateway.chart_statistics(agent), capable);
            assert_eq!(gateway.process_chart_rankings(agent), rankings_capable);
            for (series, fields, key) in [
                ("cpu", Fields::Host, "cpu"),
                ("docker_cpu", Fields::MobileDocker, "worker"),
            ] {
                for (statistics, rankings) in [(false, false), (true, false), (true, true)] {
                    if rankings && fields != Fields::Host {
                        continue;
                    }
                    let mut chart = serde_json::json!({"series":series});
                    if statistics {
                        chart["statistics"] = true.into();
                    }
                    if rankings {
                        chart["process_rankings"] = true.into();
                    }
                    let request: MobileRequest<serde_json::Value> =
                        serde_json::from_value(serde_json::json!({
                            "id":Uuid::new_v4(), "op":"chart_history", "agent":agent,
                            "range":"1h", "end":end, "chart":chart
                        }))?;
                    let Operation::Monitoring(Command::ChartHistory(query)) = request.command
                    else {
                        panic!("invalid chart request");
                    };
                    let window = query.window(chrono::Utc::now(), fields).unwrap();
                    let history = gateway.history(agent, &window, None, fields, None, query.chart);
                    if statistics && !capable {
                        assert_eq!(history.await.unwrap_err().1, "statistics_unavailable");
                        assert!(incoming.try_recv().is_err());
                        continue;
                    }
                    if rankings && !rankings_capable {
                        assert_eq!(history.await.unwrap_err().1, "process_rankings_unavailable");
                        assert!(incoming.try_recv().is_err());
                        continue;
                    }
                    let peer = async {
                        let Some(server_frame::Payload::ReadMetricHistory(query)) =
                            incoming.recv().await.unwrap().unwrap().payload
                        else {
                            panic!("missing read")
                        };
                        assert_eq!(query.statistics, statistics);
                        assert_eq!(query.process_rankings, rankings);
                        assert_eq!(query.limit_chart_rows, fields == Fields::MobileDocker);
                        let tail = telemetry.history_tail(&query, repository.history_start());
                        let (sender, mut outgoing) = mpsc::channel(4);
                        send_history(repository.clone(), sender, query, tail).await;
                        while let Some(AgentFrame {
                            payload: Some(Payload::MetricHistory(chunk)),
                        }) = outgoing.recv().await
                        {
                            let (_, reply) = gateway.history_sender(agent, &chunk).unwrap();
                            reply.send(chunk).await.unwrap();
                        }
                    };
                    let (frames, ()) = tokio::join!(history, peer);
                    let frames = frames.unwrap();
                    assert_eq!(frames.len(), 1);
                    let frame = &frames[0];
                    if rankings {
                        assert_eq!(
                            frame["process_rankings"]["cpu"],
                            serde_json::json!([
                                {"pid":42,"name":"worker","average":38.0,"peak":96.0,"peak_at":start+1000}
                            ])
                        );
                    } else {
                        assert!(frame.get("process_rankings").is_none());
                    }
                    if statistics {
                        assert_eq!(
                            frame["statistics"][0],
                            serde_json::json!([key, null, 38.0, 96.0, start + 1000, 3])
                        );
                    } else {
                        assert!(frame.get("statistics").is_none());
                        if fields == Fields::Host {
                            assert_eq!(frame["cpu"], 6.0);
                        } else {
                            assert_eq!(
                                frame["containers"][0],
                                serde_json::json!([
                                    "worker", null, 6.0, null, null, null, null, null
                                ])
                            );
                        }
                    }
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn chart_history_completes_cpu_before_opening_memory() -> Result<(), Box<dyn Error>> {
        let repository = Repository::open(Path::new(":memory:"), 30).await?;
        let start = Timestamp::from(SystemTime::now()).seconds - 3_600;
        let sample_count = 120;
        let stored = (0..sample_count)
            .map(|slot| MetricBatch {
                observed_at: Some(Timestamp {
                    seconds: start + slot * 30,
                    nanos: 0,
                }),
                host: Some(wire::HostMetrics {
                    cpu_percent: Some(25.0),
                    memory: Some(wire::MemoryMetrics {
                        used_bytes: 64,
                        capacity_bytes: 128,
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .collect();
        repository.store(&stored).await?;

        let gateway = Gateway::default();
        let agent = Uuid::new_v4();
        let (commands, mut incoming) = mpsc::channel(1);
        let (cancel, _cancelled) = tokio::sync::watch::channel(false);
        gateway.register(
            agent,
            &AgentHello {
                capabilities: vec![
                    Capability::MetricHistory.into(),
                    Capability::MetricHistorySeries.into(),
                ],
                ..Default::default()
            },
            commands,
            cancel,
            Arc::default(),
        )?;
        let window = Window {
            start: start * 1_000,
            end: (start + sample_count * 30) * 1_000,
            step: 30,
        };
        let history = |series| {
            gateway.history(
                agent,
                &window,
                None,
                Fields::Host,
                None,
                Some(Selection {
                    statistics: false,
                    process_rankings: false,
                    series,
                    gpu_id: None,
                }),
            )
        };

        for series in [Series::Cpu, Series::Memory] {
            let agent_peer = async {
                let request = incoming.recv().await.unwrap().unwrap();
                let Some(server_frame::Payload::ReadMetricHistory(request)) = request.payload
                else {
                    panic!("expected a history command");
                };
                assert_eq!(request.series(), series);
                assert_eq!(
                    (request.start_millis, request.end_millis),
                    (window.start, window.end)
                );
                if series == Series::Cpu {
                    let busy = history(Series::Memory).await.unwrap_err();
                    assert_eq!(busy.1, "history_busy");
                    assert!(incoming.try_recv().is_err());
                }

                let (sender, mut outgoing) = mpsc::channel(4);
                let relay = async {
                    while let Some(AgentFrame {
                        payload: Some(Payload::MetricHistory(chunk)),
                    }) = outgoing.recv().await
                    {
                        let (_, reply) = gateway.history_sender(agent, &chunk).unwrap();
                        reply.send(chunk).await.unwrap();
                    }
                };
                tokio::join!(
                    send_history(repository.clone(), sender, request, BTreeMap::new()),
                    relay
                );
            };
            let (frames, ()) = time::timeout(Duration::from_secs(5), async {
                tokio::join!(history(series), agent_peer)
            })
            .await?;
            let frames = frames.unwrap();
            assert_eq!(frames.len(), sample_count as usize);
            assert!(frames.iter().all(|frame| match series {
                Series::Cpu => frame["cpu"] == 25.0 && frame.get("memory").is_none(),
                Series::Memory => frame["memory"]["used"] == 64 && frame.get("cpu").is_none(),
                _ => unreachable!("host charts exercised by this test"),
            }));
        }
        Ok(())
    }

    #[tokio::test]
    async fn large_storage_transfers_keep_heartbeats_moving() -> Result<(), Box<dyn Error>> {
        let (sender, bulk_sender, mut stream) = outbound_frames();
        let tmp = tempfile::tempdir()?;
        for index in 0..2_000 {
            std::fs::create_dir(tmp.path().join(format!("folder-{index}")))?;
        }
        let mut config = Config::default();
        config.storage_paths = Some(vec![tmp.path().to_owned()]);
        let request = wire::ReadStorageDirectory {
            mount: tmp.path().to_str().unwrap().into(),
            limit: 100,
            progressive: true,
            ..Default::default()
        };
        let transfer = tokio::spawn(stream_storage(
            Arc::new(DirectoryReader::new(&config)),
            Uuid::new_v4().to_string(),
            request,
            bulk_sender.clone(),
        ));
        time::timeout(Duration::from_secs(5), async {
            while bulk_sender.capacity() > 0 {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        assert!(!transfer.is_finished());
        // A blocked storage consumer must not occupy the control queue.
        queue(&sender, Payload::Heartbeat(Heartbeat::default()))?;
        let mut heartbeat = false;
        let mut listed = 0;
        let mut measured = 0;
        let mut measurement_frames = 0;
        let mut data_frames = 0;
        loop {
            let frame = time::timeout(Duration::from_secs(5), stream.next())
                .await?
                .unwrap();
            match frame.payload.unwrap() {
                Payload::Heartbeat(_) => {
                    assert!(data_frames <= 1);
                    heartbeat = true;
                }
                Payload::ActivityHistory(response) => {
                    let Some(wire::activity_history::Result::StorageDirectory(page)) =
                        response.result
                    else {
                        panic!("expected storage page");
                    };
                    assert_eq!(page.error(), wire::StorageReadError::Unspecified);
                    assert!(!page.partial);
                    assert!(page.rows.len() <= 100);
                    if page.listing {
                        assert_eq!(measured, 0);
                        listed += page.rows.len();
                    } else if !page.rows.is_empty() {
                        assert_eq!(listed, 2_000);
                        measured += page.rows.len();
                        measurement_frames += 1;
                    }
                    data_frames += 1;
                    if page.done {
                        break;
                    }
                }
                _ => panic!("unexpected outbound frame"),
            }
        }
        transfer.await?;
        assert!(heartbeat);
        assert_eq!(listed, 2_000);
        assert_eq!(measured, 2_000);
        assert!(measurement_frames < measured);
        Ok(())
    }

    #[tokio::test]
    async fn history_backpressure_keeps_heartbeats_moving() -> Result<(), Box<dyn Error>> {
        let (sender, history_sender, mut stream) = outbound_frames();
        let repository = Repository::open(Path::new(":memory:"), 30).await?;
        let start = Timestamp::from(SystemTime::now()).seconds - 3_600;
        let stored = (0..120)
            .map(|slot| MetricBatch {
                boot_id: "live-only-id".into(),
                sequence: slot as u64 + 1,
                observed_at: Some(Timestamp {
                    seconds: start + slot * 30,
                    nanos: 0,
                }),
                host: Some(wire::HostMetrics {
                    swap: Some(wire::MemoryMetrics {
                        used_bytes: 128,
                        capacity_bytes: 2048,
                    }),
                    temperatures: vec![wire::TemperatureSensor {
                        id: "cpu".into(),
                        name: "CPU".into(),
                        celsius: 52.5,
                    }],
                    ..Default::default()
                }),
                containers: vec![wire::ContainerMetrics {
                    docker_id: "docker-id".into(),
                    cpu_percent: Some(275.0),
                    memory: Some(wire::MemoryMetrics {
                        used_bytes: 64,
                        capacity_bytes: 1024,
                    }),
                    disk_io: Some(wire::DiskRates {
                        read_bytes_per_second: 0.0,
                        write_bytes_per_second: 1024.0,
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .collect::<VecDeque<_>>();
        let mut tail = stored.back().unwrap().clone();
        tail.host
            .as_mut()
            .unwrap()
            .swap
            .as_mut()
            .unwrap()
            .used_bytes = 256;
        // Confirm the live tail still wins when the last bucket also exists on disk.
        repository.store(&stored).await?;
        let samples = BTreeMap::from([(119, tail)]);
        let request = wire::ReadMetricHistory {
            request_id: Uuid::new_v4().to_string(),
            start_millis: start * 1_000,
            end_millis: start * 1_000 + 120 * 30_000,
            step_seconds: 30,
            ..Default::default()
        };
        let transfer = tokio::spawn(send_history(
            repository,
            history_sender.clone(),
            request,
            samples,
        ));
        time::timeout(Duration::from_secs(2), async {
            while history_sender.capacity() > 0 {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        assert!(!transfer.is_finished());
        queue(&sender, Payload::Heartbeat(Heartbeat::default()))?;

        let mut count = 0;
        let mut heartbeat = false;
        loop {
            let frame = time::timeout(Duration::from_secs(2), stream.next())
                .await?
                .unwrap();
            match frame.payload.unwrap() {
                Payload::Heartbeat(_) => {
                    assert!(count <= 1);
                    heartbeat = true;
                }
                Payload::MetricHistory(chunk) if chunk.done => {
                    assert!(!chunk.failed);
                    break;
                }
                Payload::MetricHistory(chunk) => {
                    let sample = chunk.sample.unwrap();
                    assert!(sample.boot_id.is_empty());
                    assert_eq!(sample.observed_at.unwrap().seconds, start + count * 30);
                    let host = sample.host.unwrap();
                    let swap = host.swap.unwrap();
                    assert_eq!(swap.used_bytes, if count == 119 { 256 } else { 128 });
                    assert_eq!(swap.capacity_bytes, 2048);
                    assert_eq!(host.temperatures[0].celsius, 52.5);
                    let container = &sample.containers[0];
                    assert_eq!(container.cpu_percent, Some(275.0));
                    assert_eq!(container.memory.as_ref().unwrap().used_bytes, 64);
                    assert_eq!(container.memory.as_ref().unwrap().capacity_bytes, 0);
                    assert_eq!(container.disk_io.unwrap().write_bytes_per_second, 1024.0);
                    count += 1;
                }
                _ => panic!("Unexpected outbound frame"),
            }
        }
        transfer.await?;
        assert!(heartbeat);
        assert_eq!(count, 120);
        Ok(())
    }

    #[test]
    fn reports_the_http_status_and_hides_unrecognized_server_messages() {
        let failure = |message| SessionFailure {
            stage: "OpenSession",
            status: Status::internal(message),
            cloudflare_ray: None,
            challenged: false,
        };
        assert_eq!(
            failure("grpc-status header missing, mapped from HTTP status code 400").to_string(),
            "OpenSession: Internal, HTTP 400 without gRPC status"
        );
        assert_eq!(
            failure("protocol error: received message with invalid compression flag: 60 (valid flags are 0 and 1) while receiving response with status: 400 Bad Request").to_string(),
            "OpenSession: Internal, response body is not valid gRPC (HTTP 400)"
        );
        assert_eq!(
            failure("unexpected response containing private data").to_string(),
            "OpenSession: Internal"
        );
    }

    #[test]
    fn reports_the_http2_failure_reason_without_logging_the_source_text() {
        let mut status = Status::internal("unexpected response containing private data");
        status.set_source(Arc::new(h2::Error::from(h2::Reason::INTERNAL_ERROR)));
        let failure = SessionFailure {
            stage: "session stream",
            status,
            cloudflare_ray: None,
            challenged: false,
        };
        assert_eq!(
            failure.to_string(),
            "session stream: Internal, HTTP/2 error INTERNAL_ERROR"
        );
    }

    #[test]
    fn accepts_only_ray_ids_with_a_safe_format() {
        let mut metadata = MetadataMap::new();
        metadata.insert("cf-ray", MetadataValue::from_static("abcdef0123456789-MNL"));
        assert_eq!(
            cloudflare_ray(&metadata).as_deref(),
            Some("abcdef0123456789-MNL")
        );
        metadata.insert(
            "cf-ray",
            MetadataValue::from_static("arbitrary response metadata"),
        );
        assert_eq!(cloudflare_ray(&metadata), None);
    }
}

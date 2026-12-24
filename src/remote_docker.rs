use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use bollard::{
    API_DEFAULT_VERSION, Docker,
    errors::Error as DockerClientError,
    models::{ContainerInspectResponse, CreateImageInfo},
    query_parameters::{CreateImageOptionsBuilder, LogsOptions},
};
use futures_util::StreamExt;
use nodeye_agent::protocol::{
    AgentFrame, CheckImageUpdate, ConsoleChannel, ConsoleChunk, ContainerAction, ContainerLogChunk,
    ContainerLogEvent, ContainerOperationEvent, DockerError, DockerErrorCode, DockerPrune,
    DockerPruneResult, ExecuteContainerOperation, ImageCheckResult, LogStreamEnd,
    OpenContainerLogs, OperationOutcome, OperationPhase, OperationProgress, OperationResult,
    agent_frame::Payload, container_log_event::Event as LogEvent,
    container_operation_event::Event as OperationEvent,
};
use prost::Message;
use prost_types::Timestamp;
use tokio::{
    sync::{Semaphore, mpsc},
    task::JoinHandle,
    time,
};
use uuid::Uuid;

use crate::{
    config::Config, docker_identity, docker_resources, image_updates, recreate,
    repository::Repository,
};

pub struct RemoteDocker {
    socket: String,
    database_path: PathBuf,
    repository: Repository,
    inventory_changed: Arc<AtomicBool>,
    execution: Arc<Semaphore>,
    logs: Mutex<HashMap<String, JoinHandle<()>>>,
}

impl RemoteDocker {
    pub fn new(
        config: &Config,
        repository: Repository,
        inventory_changed: Arc<AtomicBool>,
    ) -> Self {
        Self {
            socket: config.docker_socket.to_string_lossy().into_owned(),
            database_path: repository
                .journal
                .connect_options()
                .get_filename()
                .to_owned(),
            repository,
            inventory_changed,
            execution: Arc::new(Semaphore::new(1)),
            logs: Mutex::new(HashMap::new()),
        }
    }

    fn client(&self) -> Result<Docker, bollard::errors::Error> {
        Docker::connect_with_socket(&self.socket, 30, API_DEFAULT_VERSION)
    }

    pub async fn check_image(&self, request: CheckImageUpdate) -> ImageCheckResult {
        let CheckImageUpdate {
            request_id,
            expected_docker_id,
            deadline,
            registry_credential,
        } = request;
        let mut reply = ImageCheckResult {
            request_id,
            docker_id: expected_docker_id,
            ..Default::default()
        };
        if Uuid::parse_str(&reply.request_id).is_err() || !docker_id(&reply.docker_id) {
            return reply;
        }
        let budget = deadline
            .and_then(|stamp| SystemTime::try_from(stamp).ok())
            .and_then(|deadline| deadline.duration_since(SystemTime::now()).ok())
            .unwrap_or_default()
            .min(Duration::from_secs(15));
        if let Ok(Ok(Some(checked))) = time::timeout(budget, async {
            image_updates::check(
                &self.client()?,
                &reply.docker_id,
                registry_credential.as_ref(),
            )
            .await
        })
        .await
        {
            reply.image_reference = checked.reference;
            reply.update_available = Some(!checked.matches);
            reply.current_digest = checked.current;
            reply.registry_digest = Some(checked.registry);
            log::info!(
                "Docker image check {} completed (update available: {})",
                reply.request_id,
                !checked.matches
            );
        } else {
            log::warn!("Docker image check {} was inconclusive", reply.request_id);
        }
        reply
    }

    pub fn close_logs(&self, stream: &str) {
        if let Some(task) = self.logs.lock().expect("log tasks").remove(stream) {
            task.abort();
            log::info!("Closed Docker log stream {stream}");
        }
    }

    pub fn close_all_logs(&self) {
        for (_, task) in self.logs.lock().expect("log tasks").drain() {
            task.abort();
        }
    }

    pub fn open_logs(&self, request: OpenContainerLogs, sender: &mpsc::Sender<AgentFrame>) {
        let mut logs = self.logs.lock().expect("log tasks");
        logs.retain(|_, task| !task.is_finished());
        let id = request.stream_id;
        let target = request.expected_docker_id;
        if Uuid::parse_str(&id).is_err() || logs.contains_key(&id) {
            return;
        }
        if logs.len() >= 8 || !docker_id(&target) || request.resume_after.is_some() {
            log::warn!("Docker log stream {id} was rejected");
            let _ = sender.try_send(log_end(
                id,
                Some(error(
                    DockerErrorCode::PolicyDenied,
                    "Log stream is unavailable.",
                )),
            ));
            return;
        }
        let Ok(client) = self.client() else {
            log::warn!("Docker unavailable for log stream {id}");
            let _ = sender.try_send(log_end(
                id,
                Some(error(
                    DockerErrorCode::DaemonUnavailable,
                    "Docker is unavailable.",
                )),
            ));
            return;
        };
        let sender = sender.clone();
        logs.insert(id.clone(), tokio::spawn(async move {
            log::info!("Opened Docker log stream {id}");
            let options = LogsOptions {
                stdout: true, stderr: true, follow: request.follow, timestamps: true,
                tail: request.tail_lines.clamp(1, 200).to_string(), ..Default::default()
            };
            let mut logs = client.logs(&target, Some(options));
            let mut end = None;
            let window_duration = Duration::from_secs(1);
            let mut allowance = 24;
            let mut window = time::Instant::now();
            while let Some(item) = logs.next().await {
                let Ok(output) = item else {
                    end = Some(error(DockerErrorCode::EngineFailure, "Docker log stream ended with an error."));
                    break;
                };
                let channel = match &output {
                    bollard::container::LogOutput::StdOut { .. } => ConsoleChannel::Stdout,
                    bollard::container::LogOutput::StdErr { .. } => ConsoleChannel::Stderr,
                    _ => ConsoleChannel::Combined,
                };
                let bytes = output.into_bytes();
                for data in bytes.chunks(4096) {
                    if allowance == 0 || window.elapsed() >= window_duration {
                        // Docker can return the entire initial tail in one burst.
                        time::sleep_until(window + window_duration).await;
                        window = time::Instant::now();
                        allowance = 24;
                    }
                    if sender.capacity() < 16 {
                        end = Some(error(DockerErrorCode::PolicyDenied, "Log output exceeded the live stream limit. Reopen the logs to continue."));
                        break;
                    }
                    allowance -= 1;
                    let event = LogEvent::Chunk(ContainerLogChunk {
                        observed_at: Some(Timestamp::from(SystemTime::now())),
                        output: Some(ConsoleChunk { channel: channel as i32, data: data.to_vec() }),
                        resume_cursor: Vec::new(),
                    });
                    if sender.try_send(log_frame(id.clone(), event)).is_err() {
                        log::warn!("Docker log stream {id} lost its receiver");
                        return;
                    }
                }
                if end.is_some() { break; }
            }
            if let Some(error) = &end {
                log::warn!("Docker log stream {id} ended ({:?})", error.code());
            } else {
                log::info!("Docker log stream {id} ended");
            }
            let _ = time::timeout(Duration::from_secs(2), sender.send(log_end(id, end))).await;
        }));
    }

    pub fn execute(
        self: &Arc<Self>,
        request: ExecuteContainerOperation,
        sender: &mpsc::Sender<AgentFrame>,
    ) {
        if Uuid::parse_str(&request.operation_id).is_err() {
            return;
        }
        let Ok(permit) = self.execution.clone().try_acquire_owned() else {
            log::warn!(
                "Docker operation {} rejected because the agent is busy",
                request.operation_id
            );
            let _ = sender.try_send(operation_frame(
                request.operation_id,
                result(
                    OperationOutcome::Rejected,
                    DockerErrorCode::PolicyDenied,
                    "Another Docker action is in progress.",
                ),
            ));
            return;
        };
        let sender = sender.clone();
        let service = self.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let id = request.operation_id.clone();
            log::info!("Started Docker operation {id}");
            let mut reporter = Reporter::new(&id, &sender);
            let outcome = service.perform(request, &mut reporter).await;
            let code = outcome.error.as_ref().map(|error| error.code());
            match outcome.outcome() {
                OperationOutcome::Succeeded if code.is_none() => {
                    log::info!("Docker operation {id} succeeded")
                }
                state => log::warn!(
                    "Docker operation {id} ended with {state:?} (Docker error: {code:?})"
                ),
            }
            let _ = sender.send(operation_frame(id, outcome)).await;
        });
    }

    pub async fn prune(
        self: &Arc<Self>,
        mut request: DockerPrune,
        sender: &mpsc::Sender<AgentFrame>,
    ) {
        if Uuid::parse_str(&request.request_id).is_err() {
            log::warn!("Rejected prune request with an invalid ID");
            return;
        }
        let mut result = DockerPruneResult {
            request_id: std::mem::take(&mut request.request_id),
            ..Default::default()
        };
        let history = request.history_keep_days.is_some() || request.clear_agent_data;
        if history {
            result.history_rows_removed = Some(0);
        }
        match self.repository.claim_prune(&result.request_id).await {
            Ok(true) => {}
            Ok(false) => {
                log::info!(
                    "Looking up the existing result for prune {}",
                    result.request_id
                );
                self.report_prune_result(&result.request_id, sender).await;
                return;
            }
            Err(error) => {
                log::error!("Could not journal prune {}: {error}", result.request_id);
                result.rejection = "The agent could not journal this action.".into();
                if let Err(error) = sender.try_send(prune_frame(result)) {
                    log::warn!("Could not queue prune rejection: {error}");
                }
                return;
            }
        }
        if history {
            let sender = sender.clone();
            let service = self.clone();
            tokio::spawn(async move {
                let result = service
                    .repository
                    .prune_history(request, result.request_id)
                    .await;
                crate::session::report_agent_data(&service.repository, &sender).await;
                queue_prune_result(&sender, result).await;
            });
            return;
        }
        let Ok(permit) = self.execution.clone().try_acquire_owned() else {
            result.rejection = "Another Docker action is in progress.".into();
            self.send_prune_result(result, sender).await;
            return;
        };
        let client = self.client();
        let socket = self.socket.clone();
        let sender = sender.clone();
        let inventory_changed = self.inventory_changed.clone();
        let service = self.clone();
        tokio::spawn(async move {
            let _permit = permit;
            log::info!("Started Docker prune {}", result.request_id);
            let docker = time::timeout(Duration::from_secs(3), async {
                client?.negotiate_version().await
            })
            .await;
            if let Ok(Ok(client)) = docker {
                result.steps = docker_resources::prune(&client, &socket, request).await;
                inventory_changed.store(true, Ordering::Relaxed);
            } else {
                result.rejection = "Docker is unavailable.".into();
            }
            service.send_prune_result(result, &sender).await;
        });
    }

    pub async fn report_prune_result(&self, id: &str, sender: &mpsc::Sender<AgentFrame>) {
        if Uuid::parse_str(id).is_err() {
            return;
        }
        match self.repository.prune_result(id).await {
            Ok(Some(result)) => match sender.try_send(prune_frame(result)) {
                Ok(()) => log::info!("Queued stored prune result {id}"),
                Err(error) => log::warn!("Could not queue stored prune result {id}: {error}"),
            },
            Ok(None) => {}
            Err(error) => log::warn!("Could not read prune result {id}: {error}"),
        }
    }

    async fn send_prune_result(
        &self,
        result: DockerPruneResult,
        sender: &mpsc::Sender<AgentFrame>,
    ) {
        if let Err(error) = self.repository.finish_prune(&result).await {
            log::error!(
                "Could not store Docker prune result {}: {error}",
                result.request_id
            );
        } else {
            let id = &result.request_id;
            let completed = result.steps.iter().filter(|step| step.completed).count();
            let total = result.steps.len();
            if result.rejection.is_empty() && completed == total && completed > 0 {
                log::info!("Stored Docker prune {id} result ({completed} steps completed)");
            } else {
                log::warn!(
                    "Stored incomplete Docker prune {id} result ({completed}/{total} steps completed)"
                );
            }
        }
        queue_prune_result(sender, result).await;
    }

    /// Wait for the active mutation to release its journal entry before reporting the outcome.
    /// The session owns this future so disconnecting also releases pending lookups.
    pub async fn watch_operation(self: Arc<Self>, id: String, sender: mpsc::Sender<AgentFrame>) {
        let Ok(Ok(_permit)) =
            time::timeout(Duration::from_secs(300), self.execution.acquire()).await
        else {
            return;
        };
        if let Ok(Some((request, state))) = self.repository.operation(&id).await {
            let mut reporter = Reporter::new(&id, &sender);
            let outcome = match state {
                Some(bytes) => {
                    reporter.replay(&self.repository).await;
                    OperationResult::decode(bytes.as_slice()).unwrap_or_else(|_| unknown())
                }
                None => self.read_interrupted(&request, &mut reporter).await,
            };
            drop(_permit);
            let _ = sender.send(operation_frame(id, outcome)).await;
        }
    }

    async fn read_interrupted(
        &self,
        request: &[u8],
        reporter: &mut Reporter<'_>,
    ) -> OperationResult {
        reporter.replay(&self.repository).await;
        if let (Ok(request), Ok(client)) =
            (ExecuteContainerOperation::decode(request), self.client())
            && matches!(
                request.action(),
                ContainerAction::PullAndRecreateRunning | ContainerAction::RecreateLocal
            )
            && let Some(deadline) = request
                .deadline
                .and_then(|stamp| SystemTime::try_from(stamp).ok())
            && let Ok(remaining) = deadline.duration_since(SystemTime::now())
        {
            return recreate::wait_for_result(
                &client,
                &self.repository,
                reporter,
                time::Instant::now() + remaining.min(Duration::from_secs(285)),
            )
            .await;
        }
        unknown()
    }

    async fn perform(
        &self,
        request: ExecuteContainerOperation,
        reporter: &mut Reporter<'_>,
    ) -> OperationResult {
        // Registry secrets are transient. Recovery only needs the operation identity and target.
        let bytes = ExecuteContainerOperation {
            registry_credential: None,
            ..request.clone()
        }
        .encode_to_vec();
        let id = &request.operation_id;
        match self.repository.claim_operation(id, &bytes).await {
            Ok(true) => {}
            Ok(false) => {
                return match self.repository.operation(id).await {
                    Ok(Some((previous, _))) if previous != bytes => result(
                        OperationOutcome::Rejected,
                        DockerErrorCode::OperationConflict,
                        "The operation ID is already in use.",
                    ),
                    Ok(Some((_, Some(previous)))) => {
                        reporter.replay(&self.repository).await;
                        OperationResult::decode(previous.as_slice()).unwrap_or_else(|_| unknown())
                    }
                    Ok(Some((previous, None))) => self.read_interrupted(&previous, reporter).await,
                    _ => unknown(),
                };
            }
            Err(_) => {
                log::error!("Could not journal Docker operation {id} before execution");
                return result(
                    OperationOutcome::Rejected,
                    DockerErrorCode::PolicyDenied,
                    "The agent could not journal this action.",
                );
            }
        }
        let outcome = self.call_docker(&request, reporter).await;
        self.inventory_changed.store(true, Ordering::Relaxed);
        // A lost worker response may still be written by the detached process.
        if outcome.outcome() != OperationOutcome::Unknown
            && self
                .repository
                .finish_operation(id, &outcome.encode_to_vec())
                .await
                .is_err()
        {
            log::error!("Could not store the result of Docker operation {id}");
            return unknown();
        }
        outcome
    }

    async fn call_docker(
        &self,
        request: &ExecuteContainerOperation,
        reporter: &mut Reporter<'_>,
    ) -> OperationResult {
        let action = ContainerAction::try_from(request.action).unwrap_or_default();
        if !matches!(
            action,
            ContainerAction::Start
                | ContainerAction::Stop
                | ContainerAction::Restart
                | ContainerAction::PullAndRecreateRunning
                | ContainerAction::RecreateLocal
                | ContainerAction::Remove
                | ContainerAction::PullImage
        ) {
            return result(
                OperationOutcome::Rejected,
                DockerErrorCode::NotSupported,
                "This Docker action is unavailable.",
            );
        }
        if request.automatic && action == ContainerAction::RecreateLocal {
            return result(
                OperationOutcome::Rejected,
                DockerErrorCode::PolicyDenied,
                "Automatic updates require pulling the image.",
            );
        }
        let target = &request.expected_docker_id;
        if !docker_id(target)
            || (action == ContainerAction::PullImage) != request.image_reference.is_some()
        {
            return result(
                OperationOutcome::Rejected,
                DockerErrorCode::TargetChanged,
                "An exact container ID is required.",
            );
        }
        let Some(deadline) = request
            .deadline
            .and_then(|stamp| SystemTime::try_from(stamp).ok())
            .and_then(|deadline| deadline.duration_since(SystemTime::now()).ok())
        else {
            return result(
                OperationOutcome::Rejected,
                DockerErrorCode::DeadlineExceeded,
                "The action expired before execution.",
            );
        };
        let Ok(client) = self.client() else {
            return result(
                OperationOutcome::Failed,
                DockerErrorCode::DaemonUnavailable,
                "Docker is unavailable.",
            );
        };
        let recreate = matches!(
            action,
            ContainerAction::PullAndRecreateRunning | ContainerAction::RecreateLocal
        );
        let budget = if recreate || action == ContainerAction::PullImage {
            285
        } else {
            40
        };
        let expires = time::Instant::now() + deadline.min(Duration::from_secs(budget));
        reporter.step(OperationPhase::CheckingTarget, "Checking the container");
        let current = match time::timeout_at(expires, client.inspect_container(target, None)).await
        {
            Ok(Ok(current)) if current.id.as_deref() == Some(target) => current,
            Ok(Ok(_)) => {
                return result(
                    OperationOutcome::Rejected,
                    DockerErrorCode::TargetChanged,
                    "The container no longer matches this action.",
                );
            }
            Ok(Err(_)) => {
                return result(
                    OperationOutcome::Rejected,
                    DockerErrorCode::EngineFailure,
                    "Docker could not inspect this container.",
                );
            }
            Err(_) => {
                return result(
                    OperationOutcome::Rejected,
                    DockerErrorCode::DeadlineExceeded,
                    "The action expired before execution.",
                );
            }
        };
        let labels = current
            .config
            .as_ref()
            .and_then(|config| config.labels.as_ref());
        if docker_identity::is_worker(labels)
            || (matches!(action, ContainerAction::Stop | ContainerAction::Remove)
                && docker_identity::inspected_agent(&current))
        {
            return result(
                OperationOutcome::Rejected,
                DockerErrorCode::PolicyDenied,
                "This action is unavailable for a Nodeye agent or its replacement worker.",
            );
        }
        if let Some(reference) = &request.image_reference {
            if current.config.and_then(|config| config.image).as_ref() != Some(reference) {
                return result(
                    OperationOutcome::Rejected,
                    DockerErrorCode::TargetChanged,
                    "The container no longer uses this image tag.",
                );
            }
            let tag = if reference
                .rsplit('/')
                .next()
                .is_some_and(|name| name.contains(':'))
            {
                reference.clone()
            } else {
                format!("{reference}:latest")
            };
            reporter.step(OperationPhase::Pulling, "Pulling the updated image");
            return match time::timeout_at(
                expires,
                pull_image(
                    &client,
                    &tag,
                    reporter,
                    request.registry_credential.as_ref(),
                ),
            )
            .await
            {
                Ok(Ok(())) => success(),
                Ok(Err(message)) => result(
                    OperationOutcome::Failed,
                    DockerErrorCode::EngineFailure,
                    &message,
                ),
                Err(_) => unknown(),
            };
        }
        if recreate {
            let owner = docker_identity::own_id();
            let self_update = owner == Some(target);
            if owner.is_none() && docker_identity::inspected_agent(&current) {
                return result(
                    OperationOutcome::Rejected,
                    DockerErrorCode::NotSupported,
                    "Nodeye could not identify the agent container for a safe replacement.",
                );
            }
            if let (Some(owner), Ok(id)) = (owner, Uuid::parse_str(&request.operation_id)) {
                return recreate::launch(
                    &client,
                    &self.repository,
                    (&self.database_path, Path::new(&self.socket)),
                    (owner, id),
                    (request, current),
                    reporter,
                    expires,
                )
                .await;
            }
            let plan =
                match recreate::prepare(&client, request, &current, self_update, reporter, expires)
                    .await
                {
                    Ok(Some(plan)) => plan,
                    Ok(None) => return success(),
                    Err(outcome) => return *outcome,
                };
            // A native agent is already independent of the Docker containers it manages.
            return recreate::replace(
                &client,
                target,
                plan,
                |phase, message| {
                    reporter.step(phase, message);
                    std::future::ready(())
                },
                expires,
            )
            .await;
        }
        if action == ContainerAction::Remove {
            return time::timeout_at(
                expires,
                remove_container(&client, target, &current, reporter),
            )
            .await
            .unwrap_or_else(|_| unknown());
        }
        let (phase, message) = match action {
            ContainerAction::Start => (OperationPhase::Starting, "Starting the container"),
            ContainerAction::Stop => (OperationPhase::Stopping, "Stopping the container"),
            ContainerAction::Restart => (OperationPhase::Restarting, "Restarting the container"),
            _ => unreachable!(),
        };
        reporter.step(phase, message);
        match time::timeout_at(expires, async {
            match action {
                ContainerAction::Start => client.start_container(target, None).await,
                ContainerAction::Stop => client.stop_container(target, None).await,
                ContainerAction::Restart => client.restart_container(target, None).await,
                _ => unreachable!(),
            }
        })
        .await
        {
            Ok(Ok(())) => {
                reporter.step(OperationPhase::Verifying, "Checking the container state");
                let running = action != ContainerAction::Stop;
                match time::timeout_at(expires, wait_for_state(&client, target, running)).await {
                    Ok(true) => success(),
                    _ => unknown(),
                }
            }
            Ok(Err(bollard::errors::Error::DockerResponseServerError { .. })) => result(
                OperationOutcome::Failed,
                DockerErrorCode::EngineFailure,
                "Docker reported that the action failed.",
            ),
            Ok(Err(_)) | Err(_) => unknown(),
        }
    }
}

async fn queue_prune_result(sender: &mpsc::Sender<AgentFrame>, result: DockerPruneResult) {
    let id = result.request_id.clone();
    match time::timeout(Duration::from_secs(2), sender.send(prune_frame(result))).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => log::warn!("Could not queue prune result {id}: agent stream closed"),
        Err(_) => log::warn!("Timed out queuing prune result {id} after 2 seconds"),
    }
}

fn prune_frame(result: DockerPruneResult) -> AgentFrame {
    AgentFrame {
        payload: Some(Payload::DockerPruneResult(result)),
    }
}

async fn remove_container(
    client: &Docker,
    target: &str,
    current: &ContainerInspectResponse,
    reporter: &mut Reporter<'_>,
) -> OperationResult {
    if current.state.as_ref().is_some_and(|state| {
        state.running == Some(true) || state.paused == Some(true) || state.restarting == Some(true)
    }) {
        reporter.step(OperationPhase::Stopping, "Stopping the container");
        match client.stop_container(target, None).await {
            Ok(()) => {
                if current
                    .host_config
                    .as_ref()
                    .is_some_and(|host| host.auto_remove == Some(true))
                {
                    // Docker owns the removal for containers started with --rm.
                    reporter.step(
                        OperationPhase::Verifying,
                        "Checking that Docker removed the container",
                    );
                    return wait_for_removal(client, target).await;
                }
            }
            Err(DockerClientError::DockerResponseServerError {
                status_code: 304, ..
            }) => {}
            Err(DockerClientError::DockerResponseServerError { .. }) => {
                return result(
                    OperationOutcome::Failed,
                    DockerErrorCode::EngineFailure,
                    "Docker could not stop the container before removal.",
                );
            }
            Err(_) => return unknown(),
        }
    }

    reporter.step(OperationPhase::Removing, "Removing the container");
    // Docker retains the volumes and rejects removal if the container has started again.
    match client.remove_container(target, None).await {
        Ok(()) => success(),
        Err(DockerClientError::DockerResponseServerError { .. }) => result(
            OperationOutcome::Failed,
            DockerErrorCode::EngineFailure,
            "Docker could not remove the container. Check its current state.",
        ),
        Err(_) => unknown(),
    }
}

async fn wait_for_removal(client: &Docker, target: &str) -> OperationResult {
    for attempt in 0..6 {
        if matches!(
            client.inspect_container(target, None).await,
            Err(DockerClientError::DockerResponseServerError {
                status_code: 404,
                ..
            })
        ) {
            return success();
        }
        if attempt < 5 {
            time::sleep(Duration::from_secs(1)).await;
        }
    }
    unknown()
}

fn docker_id(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn error(code: DockerErrorCode, message: &str) -> DockerError {
    DockerError {
        code: code as i32,
        message: message.into(),
    }
}

pub(crate) fn result(
    outcome: OperationOutcome,
    code: DockerErrorCode,
    message: &str,
) -> OperationResult {
    OperationResult {
        outcome: outcome as i32,
        error: Some(error(code, message)),
        ..Default::default()
    }
}

pub(crate) fn unknown() -> OperationResult {
    result(
        OperationOutcome::Unknown,
        DockerErrorCode::Unspecified,
        "The action result is unknown. Check the current container state before retrying.",
    )
}

fn log_frame(stream_id: String, event: LogEvent) -> AgentFrame {
    AgentFrame {
        payload: Some(Payload::Log(ContainerLogEvent {
            stream_id,
            event: Some(event),
        })),
    }
}

fn log_end(id: String, error: Option<DockerError>) -> AgentFrame {
    log_frame(id, LogEvent::End(LogStreamEnd { error }))
}

fn operation_frame(operation_id: String, result: OperationResult) -> AgentFrame {
    AgentFrame {
        payload: Some(Payload::Operation(ContainerOperationEvent {
            operation_id,
            sequence: i64::MAX as u64,
            observed_at: Some(Timestamp::from(SystemTime::now())),
            event: Some(OperationEvent::Result(result)),
        })),
    }
}

pub(crate) struct Reporter<'a> {
    id: &'a str,
    sender: &'a mpsc::Sender<AgentFrame>,
    sequence: u64,
}

impl<'a> Reporter<'a> {
    pub(crate) fn new(id: &'a str, sender: &'a mpsc::Sender<AgentFrame>) -> Self {
        Self {
            id,
            sender,
            sequence: 0,
        }
    }

    pub(crate) fn operation_id(&self) -> &str {
        self.id
    }

    pub(crate) fn next_sequence(&self) -> u64 {
        self.sequence + 1
    }

    pub(crate) async fn replay(&mut self, repository: &Repository) {
        let Ok(events) = repository.operation_progress(self.id, self.sequence).await else {
            return;
        };
        for event in events {
            let sequence = event.sequence;
            if !matches!(
                time::timeout(
                    Duration::from_secs(2),
                    self.sender.send(AgentFrame {
                        payload: Some(Payload::Operation(event)),
                    }),
                )
                .await,
                Ok(Ok(()))
            ) {
                break;
            }
            self.sequence = sequence;
        }
    }

    pub fn step(&mut self, phase: OperationPhase, message: &str) {
        self.sequence += 1;
        let _ = self.sender.try_send(AgentFrame {
            payload: Some(Payload::Operation(progress_event(
                self.id,
                self.sequence,
                phase,
                message,
            ))),
        });
    }

    pub fn output(&mut self, text: &str) {
        self.sequence += 1;
        let bytes = text.as_bytes();
        let bytes = &bytes[..bytes.len().min(4096)];
        let _ = self.sender.try_send(AgentFrame {
            payload: Some(Payload::Operation(ContainerOperationEvent {
                operation_id: self.id.to_owned(),
                sequence: self.sequence,
                observed_at: Some(Timestamp::from(SystemTime::now())),
                event: Some(OperationEvent::Output(ConsoleChunk {
                    channel: ConsoleChannel::Stdout as i32,
                    data: bytes.to_vec(),
                })),
            })),
        });
    }
}

pub(crate) fn progress_event(
    id: &str,
    sequence: u64,
    phase: OperationPhase,
    message: &str,
) -> ContainerOperationEvent {
    ContainerOperationEvent {
        operation_id: id.into(),
        sequence,
        observed_at: Some(Timestamp::from(SystemTime::now())),
        event: Some(OperationEvent::Progress(OperationProgress {
            phase: phase as i32,
            message: message.into(),
            ..Default::default()
        })),
    }
}

pub(crate) fn success() -> OperationResult {
    OperationResult {
        outcome: OperationOutcome::Succeeded as i32,
        ..Default::default()
    }
}

pub(crate) async fn wait_for_state(client: &Docker, target: &str, running: bool) -> bool {
    for attempt in 0..6 {
        match client.inspect_container(target, None).await {
            Ok(container)
                if container.state.as_ref().is_some_and(|state| {
                    state.running == Some(running)
                        && state.restarting != Some(true)
                        && (!running || state.paused != Some(true))
                }) =>
            {
                return true;
            }
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) if !running => return true,
            _ => {}
        }
        if attempt < 5 {
            time::sleep(Duration::from_secs(1)).await;
        }
    }
    false
}

#[derive(Default)]
pub(crate) struct PullOutput {
    last: Option<String>,
    last_at: Option<Instant>,
}

impl PullOutput {
    fn observe(&mut self, now: Instant, line: &str) -> bool {
        if self.last.as_deref() == Some(line) {
            return false;
        }
        let terminal = [
            "Pull complete",
            "Already exists",
            "Download complete",
            "Verifying Checksum",
        ]
        .iter()
        .any(|marker| line.contains(marker));
        if !terminal
            && self
                .last_at
                .is_some_and(|last| now.duration_since(last) < Duration::from_millis(100))
        {
            return false;
        }
        self.last = Some(line.to_owned());
        self.last_at = Some(now);
        true
    }
}

pub(crate) async fn pull_image(
    client: &Docker,
    reference: &str,
    reporter: &mut Reporter<'_>,
    supplied: Option<&nodeye_agent::protocol::RegistryCredential>,
) -> Result<(), String> {
    let options = CreateImageOptionsBuilder::new()
        .from_image(reference)
        .build();
    let credentials = crate::registry_auth::resolve(reference, supplied).await?;
    let mut stream = client.create_image(Some(options), None, credentials);
    let mut output = PullOutput::default();
    while let Some(item) = stream.next().await {
        let info = item.map_err(pull_failure)?;
        if let Some(message) = pull_error(&info) {
            return Err(message);
        }
        if let Some(line) = pull_line(&info) {
            let line = match supplied {
                Some(credential) if !credential.password.is_empty() => {
                    line.replace(&credential.password, "[redacted]")
                }
                _ => line,
            };
            if output.observe(Instant::now(), &line) {
                reporter.output(&format!("{line}\n"));
            }
        }
    }
    Ok(())
}

fn human_bytes(bytes: i64) -> String {
    if bytes <= 0 {
        return "0B".into();
    }
    const UNITS: [&str; 5] = ["B", "kB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes}B")
    } else {
        format!("{value:.1}{}", UNITS[unit])
    }
}

fn pull_line(info: &CreateImageInfo) -> Option<String> {
    let status = info.status.as_deref()?.trim();
    if status.is_empty() {
        return None;
    }
    let layer = info
        .id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty());
    let progress = info.progress_detail.as_ref().and_then(|detail| {
        let current = detail.current.filter(|current| *current > 0)?;
        Some(match detail.total.filter(|total| *total > 0) {
            Some(total) => format!("{}/{}", human_bytes(current), human_bytes(total)),
            None => human_bytes(current),
        })
    });
    Some(match (layer, progress) {
        (Some(layer), Some(progress)) => format!("{layer}: {status} {progress}"),
        (Some(layer), None) => format!("{layer}: {status}"),
        (None, Some(progress)) => format!("{status} {progress}"),
        (None, None) => status.to_owned(),
    })
}

fn pull_failure(error: DockerClientError) -> String {
    let (status, message) = match &error {
        DockerClientError::DockerResponseServerError {
            status_code,
            message,
        } => (*status_code, message.as_str()),
        DockerClientError::DockerStreamError { error } => (0, error.as_str()),
        _ => (0, ""),
    };
    pull_failure_message(status, message).into()
}

fn pull_failure_message(status: u16, message: &str) -> &'static str {
    let message = message.to_ascii_lowercase();
    if matches!(status, 401 | 403)
        || [
            "unauthorized",
            "authentication required",
            "access denied",
            "pull access denied",
            "no basic auth credentials",
            "forbidden",
        ]
        .iter()
        .any(|marker| message.contains(marker))
    {
        "Registry authentication failed. Check Docker credentials."
    } else if message.contains("manifest unknown") {
        "The configured image could not be found in the registry."
    } else {
        "Docker could not pull the image."
    }
}

fn pull_error(info: &CreateImageInfo) -> Option<String> {
    let message = info.error_detail.as_ref()?.message.as_deref()?;
    Some(pull_failure_message(0, message).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bollard::models::{CreateImageInfo, ErrorDetail, ProgressDetail};

    #[test]
    fn human_bytes_uses_decimal_units() {
        assert_eq!(human_bytes(999), "999B");
        assert_eq!(human_bytes(1_500), "1.5kB");
        assert_eq!(human_bytes(12_300_000), "12.3MB");
        assert_eq!(human_bytes(-1), "0B");
    }

    #[test]
    fn pull_line_includes_layer_status_and_progress() {
        let info = CreateImageInfo {
            id: Some("3f4a2b1c".into()),
            status: Some("Downloading".into()),
            progress_detail: Some(ProgressDetail {
                current: Some(12_300_000),
                total: Some(45_600_000),
            }),
            ..Default::default()
        };
        assert_eq!(
            pull_line(&info).as_deref(),
            Some("3f4a2b1c: Downloading 12.3MB/45.6MB")
        );
    }

    #[test]
    fn pull_line_skips_empty_status_and_reports_errors() {
        assert_eq!(pull_line(&CreateImageInfo::default()), None);
        let failed = CreateImageInfo {
            error_detail: Some(ErrorDetail {
                message: Some("manifest unknown".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            pull_error(&failed).as_deref(),
            Some("The configured image could not be found in the registry.")
        );
        assert_eq!(
            pull_failure(DockerClientError::DockerStreamError {
                error: "unauthorized: secret-value".into()
            }),
            "Registry authentication failed. Check Docker credentials."
        );
    }

    #[test]
    fn pull_output_dedupes_and_throttles_but_keeps_terminal_lines() {
        let base = std::time::Instant::now();
        let mut output = PullOutput::default();
        assert!(output.observe(base, "a: Downloading 1MB/2MB"));
        assert!(!output.observe(base + Duration::from_millis(20), "a: Downloading 1MB/2MB"));
        assert!(!output.observe(base + Duration::from_millis(20), "a: Downloading 2MB/2MB"));
        assert!(output.observe(base + Duration::from_millis(120), "a: Downloading 2MB/2MB"));
        assert!(output.observe(base + Duration::from_millis(130), "a: Pull complete"));
    }

    #[tokio::test]
    async fn reporter_output_sends_a_console_chunk() {
        let (sender, mut receiver) = mpsc::channel(4);
        let mut reporter = Reporter::new("op", &sender);
        reporter.output("hello\n");
        let frame = receiver.recv().await.expect("frame");
        let Some(Payload::Operation(event)) = frame.payload else {
            panic!("operation frame");
        };
        assert_eq!(event.sequence, 1);
        let Some(OperationEvent::Output(chunk)) = event.event else {
            panic!("output chunk");
        };
        assert_eq!(chunk.channel, ConsoleChannel::Stdout as i32);
        assert_eq!(chunk.data, b"hello\n");
    }
}

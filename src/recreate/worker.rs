use std::{
    collections::HashMap,
    ffi::OsString,
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, SystemTime},
};

use bollard::{
    API_DEFAULT_VERSION, Docker,
    errors::Error,
    models::{
        ContainerCreateBody, ContainerInspectResponse, HealthConfig, HostConfig, Mount,
        MountPointTypeEnum, MountTypeEnum,
    },
    query_parameters::CreateContainerOptionsBuilder,
};
use nodeye_agent::protocol::{
    ContainerAction, ExecuteContainerOperation, OperationPhase, OperationResult,
};
use nodeye_monitoring::docker::exact_docker_id;
use prost::Message;
use serde::{Deserialize, Serialize};
use tokio::time::{self, Instant};
use uuid::Uuid;

use super::{
    RECOVERY_BUDGET, Replacement, cutoff, failed, prepare, replace, timed_out_before_replacement,
    unsupported,
};
use crate::{
    docker_identity::{AGENT_BINARY, WORKER_LABEL, is_worker},
    remote_docker::{Reporter, progress_event, success, unknown},
    repository::{self, Repository},
};

pub(crate) const WORKER_COMMAND: &str = "recreate-worker";
const SOCKET: &str = "/var/run/docker.sock";
const POLL_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Deserialize, Serialize)]
pub(super) struct Job {
    pub(super) id: Uuid,
    pub(super) database: PathBuf,
    pub(super) expires: SystemTime,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Handoff {
    pub(super) plan: Replacement,
    pub(super) handoff_sequence: u64,
}

pub(crate) async fn launch(
    client: &Docker,
    repository: &Repository,
    (database, socket): (&Path, &Path),
    (owner, id): (&str, Uuid),
    (request, current): (&ExecuteContainerOperation, ContainerInspectResponse),
    reporter: &mut Reporter<'_>,
    expires: Instant,
) -> OperationResult {
    let Some(launch_by) = cutoff(expires, RECOVERY_BUDGET + Duration::from_secs(8)) else {
        return timed_out_before_replacement();
    };
    // A worker running from the old agent image would keep it in use during
    // cleanup. Only a self-update may run the worker from the prepared image.
    let prepared = if owner == request.expected_docker_id {
        match prepare(client, request, &current, true, reporter, expires).await {
            Ok(Some(plan)) => Some(plan),
            Ok(None) => return success(),
            Err(outcome) => return *outcome,
        }
    } else {
        None
    };
    reporter.step(
        OperationPhase::Recreating,
        "Preparing the replacement worker",
    );
    let name = worker_name(id);
    let start_by = launch_by.min(Instant::now() + Duration::from_secs(12));
    let create = time::timeout_at(start_by, async {
        let owner = client.inspect_container(owner, None).await.ok()?;
        let database = tokio::fs::canonicalize(database).await.ok()?;
        let socket = tokio::fs::canonicalize(socket).await.ok()?;
        let journal_mount = find_mount(&owner, database.parent()?, false).await?;
        let socket_mount = find_mount(&owner, &socket, true).await?;
        let config = owner.config?;
        let job = Job {
            id,
            database,
            expires: SystemTime::now() + expires.saturating_duration_since(Instant::now()),
        };
        let command = serde_json::to_string(&job).ok()?;
        let body = ContainerCreateBody {
            image: prepared
                .as_ref()
                .map(|plan| plan.pulled_image.clone())
                .or(owner.image),
            entrypoint: Some(vec![AGENT_BINARY.into()]),
            cmd: Some(vec![WORKER_COMMAND.into(), command]),
            user: config.user,
            labels: Some(HashMap::from([(WORKER_LABEL.into(), "true".into())])),
            healthcheck: Some(HealthConfig {
                test: Some(vec!["NONE".into()]),
                ..Default::default()
            }),
            host_config: Some(HostConfig {
                auto_remove: Some(true),
                network_mode: Some("none".into()),
                mounts: Some(vec![journal_mount, socket_mount]),
                group_add: owner.host_config.and_then(|host| host.group_add),
                ..Default::default()
            }),
            ..Default::default()
        };
        let options = CreateContainerOptionsBuilder::new().name(&name).build();
        Some(client.create_container(Some(options), body).await)
    })
    .await;
    let worker = match create {
        Ok(Some(Ok(worker))) => worker.id,
        Ok(None) => return unsupported(),
        Ok(Some(Err(Error::DockerResponseServerError {
            status_code: 409, ..
        }))) => {
            // An earlier dispatch may still own this operation.
            return wait_for_result(client, repository, reporter, expires).await;
        }
        _ => {
            remove_unstarted_worker(client, &name).await;
            return failed("Docker could not create the replacement worker.");
        }
    };
    log::info!("Starting detached Docker replacement worker {id}");
    if !matches!(
        time::timeout_at(start_by, client.start_container(&worker, None)).await,
        Ok(Ok(()))
    ) {
        // Docker can finish handling start after the client times out. Removing
        // without force leaves a worker that is already running in charge.
        if client.remove_container(&worker, None).await.is_ok() {
            return failed("Docker could not start the replacement worker.");
        }
    }
    // For other containers the worker can still start while the agent pulls.
    let plan = match prepared {
        Some(plan) => plan,
        None => match prepare(client, request, &current, false, reporter, expires).await {
            Ok(Some(plan)) => plan,
            Ok(None) => return success(),
            Err(outcome) => return *outcome,
        },
    };
    let ready = time::timeout_at(launch_by, async {
        loop {
            if matches!(
                repository.worker_is_ready(reporter.operation_id()).await,
                Ok(true)
            ) {
                return true;
            }
            if matches!(
                client.inspect_container(&worker, None).await,
                Err(Error::DockerResponseServerError {
                    status_code: 404,
                    ..
                })
            ) {
                return false;
            }
            time::sleep(POLL_INTERVAL).await;
        }
    })
    .await
    .unwrap_or(false);
    if !ready {
        return failed("The replacement worker could not connect to Docker and become ready.");
    }
    let handoff_event = progress_event(
        reporter.operation_id(),
        reporter.next_sequence(),
        OperationPhase::Recreating,
        "Handing off to the replacement worker",
    );
    let handoff = Handoff {
        plan,
        handoff_sequence: handoff_event.sequence,
    };
    let Ok(handoff) = serde_json::to_vec(&handoff) else {
        return failed("Could not prepare the replacement worker handoff.");
    };
    if !matches!(
        repository.release_worker(&handoff, &handoff_event).await,
        Ok(true)
    ) {
        return failed("Could not hand off the operation to the replacement worker.");
    }
    wait_for_result(client, repository, reporter, expires).await
}

async fn find_mount(owner: &ContainerInspectResponse, path: &Path, socket: bool) -> Option<Mount> {
    let mut best = None;
    for mount in owner.mounts.iter().flatten() {
        let Some(destination) = mount.destination.as_deref() else {
            continue;
        };
        let Ok(root) = tokio::fs::canonicalize(destination).await else {
            continue;
        };
        let Ok(relative) = path.strip_prefix(&root) else {
            continue;
        };
        if best
            .as_ref()
            .is_none_or(|(length, _)| root.as_os_str().len() > *length)
        {
            best = Some((
                root.as_os_str().len(),
                (mount, root.clone(), relative.to_owned()),
            ));
        }
    }
    let (_, (mount, root, relative)) = best?;
    if socket {
        let mut source = PathBuf::from(mount.source.as_deref()?);
        if !relative.as_os_str().is_empty() {
            source.push(relative);
        }
        return (mount.typ == Some(MountPointTypeEnum::BIND)).then_some(Mount {
            typ: Some(MountTypeEnum::BIND),
            source: Some(source.to_str()?.into()),
            target: Some(SOCKET.into()),
            read_only: Some(true),
            ..Default::default()
        });
    }
    if mount.rw != Some(true) {
        return None;
    }
    let (kind, source) = match mount.typ? {
        MountPointTypeEnum::BIND => (MountTypeEnum::BIND, mount.source.as_ref()?),
        MountPointTypeEnum::VOLUME => (MountTypeEnum::VOLUME, mount.name.as_ref()?),
        _ => return None,
    };
    let original = owner
        .host_config
        .as_ref()?
        .mounts
        .iter()
        .flatten()
        .find(|item| item.target.as_deref() == mount.destination.as_deref());
    Some(Mount {
        typ: Some(kind),
        source: Some(source.clone()),
        target: Some(root.to_str()?.into()),
        volume_options: original.and_then(|item| item.volume_options.clone()),
        ..Default::default()
    })
}

fn worker_name(id: impl std::fmt::Display) -> String {
    format!("nodeye-recreate-{id}")
}

async fn remove_unstarted_worker(client: &Docker, name: &str) {
    if let Ok(container) = client.inspect_container(name, None).await
        && is_worker(
            container
                .config
                .as_ref()
                .and_then(|config| config.labels.as_ref()),
        )
        && let Some(id) = container.id
    {
        let _ = client.remove_container(&id, None).await;
    }
}

pub(crate) async fn wait_for_result(
    client: &Docker,
    repository: &Repository,
    reporter: &mut Reporter<'_>,
    expires: Instant,
) -> OperationResult {
    let id = reporter.operation_id().to_owned();
    let name = worker_name(&id);
    let read = || async {
        let (_, outcome) = repository.operation(&id).await.ok()??;
        OperationResult::decode(outcome?.as_slice()).ok()
    };
    let outcome = time::timeout_at(expires + Duration::from_secs(6), async {
        loop {
            let outcome = read().await;
            reporter.replay(repository).await;
            if let Some(outcome) = outcome {
                return Some(outcome);
            }
            if matches!(
                client.inspect_container(&name, None).await,
                Err(Error::DockerResponseServerError {
                    status_code: 404,
                    ..
                })
            ) {
                // The worker saves the result before exiting. It can disappear
                // after the first read but before this inspection.
                let outcome = read().await;
                reporter.replay(repository).await;
                return outcome;
            }
            time::sleep(Duration::from_millis(500)).await;
        }
    })
    .await;
    outcome.ok().flatten().unwrap_or_else(unknown)
}

pub(crate) fn worker_main(argument: Option<OsString>) -> ExitCode {
    let job = argument
        .as_deref()
        .and_then(|arg| arg.to_str())
        .and_then(|arg| serde_json::from_str(arg).ok());
    let Some(job) = job else {
        log::error!("Invalid Docker replacement job");
        return ExitCode::FAILURE;
    };
    match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime.block_on(run(job, SOCKET)),
        Err(_) => ExitCode::FAILURE,
    }
}

pub(super) async fn run(job: Job, socket: &str) -> ExitCode {
    let id = job.id.to_string();
    let expires = Instant::now()
        + job
            .expires
            .duration_since(SystemTime::now())
            .unwrap_or_default()
            .min(Duration::from_secs(285));
    let Ok(journal) = repository::open_operation_journal(&job.database).await else {
        log::error!("Could not open the Docker operation journal for {id}");
        return ExitCode::FAILURE;
    };
    let Ok(Some((request, None))) = repository::operation(&journal, &id).await else {
        log::error!("No pending Docker operation journal entry for {id}");
        return ExitCode::FAILURE;
    };
    let Ok(request) = ExecuteContainerOperation::decode(request.as_slice()) else {
        return ExitCode::FAILURE;
    };
    let target = &request.expected_docker_id;
    if request.operation_id != id
        || !matches!(
            request.action(),
            ContainerAction::PullAndRecreateRunning | ContainerAction::RecreateLocal
        )
        || !exact_docker_id(target)
    {
        return ExitCode::FAILURE;
    }
    let Some(ready_by) = cutoff(expires, RECOVERY_BUDGET + Duration::from_secs(6)) else {
        return ExitCode::FAILURE;
    };
    let ready_client = time::timeout_at(ready_by, async {
        let client = Docker::connect_with_unix(socket, 30, API_DEFAULT_VERSION).ok()?;
        client.ping().await.ok()?;
        if !repository::mark_worker_ready(&journal, &id).await.ok()? {
            return None;
        }
        loop {
            match repository::worker_handoff(&journal, &id).await.ok()? {
                Some(Some(bytes)) => {
                    let handoff: Handoff = serde_json::from_slice(&bytes).ok()?;
                    return Some((client, handoff));
                }
                Some(None) => time::sleep(POLL_INTERVAL).await,
                None => return None,
            }
        }
    })
    .await;
    let Ok(Some((client, handoff))) = ready_client else {
        log::warn!("Docker replacement worker {id} exited before handoff");
        return ExitCode::FAILURE;
    };
    let mut sequence = handoff.handoff_sequence;
    let outcome = replace(
        &client,
        target,
        handoff.plan,
        |phase, message| {
            log::info!("Docker replacement {id} ({phase:?}): {message}");
            sequence += 1;
            let event = progress_event(&id, sequence, phase, message);
            let journal = &journal;
            async move {
                if let Err(error) = repository::save_operation_progress(journal, &event).await {
                    log::warn!("Could not store Docker replacement progress: {error}");
                }
            }
        },
        expires,
    )
    .await;
    let encoded = outcome.encode_to_vec();
    for attempt in 0..5 {
        if repository::finish_operation(&journal, &id, &encoded)
            .await
            .is_ok()
        {
            log::info!(
                "Stored Docker replacement {id} result ({:?})",
                outcome.outcome()
            );
            return ExitCode::SUCCESS;
        }
        if attempt < 4 {
            time::sleep(Duration::from_millis(500)).await;
        }
    }
    log::error!("Could not save the Docker replacement {id} result");
    ExitCode::FAILURE
}

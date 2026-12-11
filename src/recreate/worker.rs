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
    RECOVERY_BUDGET, Replacement, cutoff, failed, replace, timed_out_before_replacement,
    unsupported,
};
use crate::{
    docker_identity::{AGENT_BINARY, WORKER_LABEL, is_worker},
    remote_docker::{Reporter, unknown},
    repository::{self, Repository},
};

pub(crate) const WORKER_COMMAND: &str = "recreate-worker";
const SOCKET: &str = "/var/run/docker.sock";

#[derive(Deserialize, Serialize)]
pub(super) struct Job {
    pub(super) id: Uuid,
    pub(super) database: PathBuf,
    pub(super) expires: SystemTime,
    pub(super) plan: Replacement,
}

pub(crate) async fn launch(
    client: &Docker,
    repository: &Repository,
    (database, socket): (&Path, &Path),
    (owner, id): (&str, Uuid),
    plan: Replacement,
    reporter: &mut Reporter<'_>,
    expires: Instant,
) -> OperationResult {
    let Some(launch_by) = cutoff(expires, RECOVERY_BUDGET + Duration::from_secs(8)) else {
        return timed_out_before_replacement();
    };
    let name = worker_name(id);
    let create = time::timeout_at(launch_by, async {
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
            plan,
        };
        let command = serde_json::to_string(&job).ok()?;
        let body = ContainerCreateBody {
            image: owner.image,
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
            return wait_for_result(client, repository, id, expires).await;
        }
        _ => {
            remove_unstarted_worker(client, &name).await;
            return failed("Docker could not create the replacement worker.");
        }
    };
    reporter.step(
        OperationPhase::Recreating,
        "Handing off to the replacement worker",
    );
    log::info!("Starting detached Docker replacement worker {id}");
    if !matches!(
        time::timeout_at(launch_by, client.start_container(&worker, None)).await,
        Ok(Ok(()))
    ) {
        // Docker can finish handling start after the client times out. Removing
        // without force leaves a worker that is already running in charge.
        if client.remove_container(&worker, None).await.is_ok() {
            return failed("Docker could not start the replacement worker.");
        }
    }
    wait_for_result(client, repository, id, expires).await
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

fn worker_name(id: Uuid) -> String {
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
    id: Uuid,
    expires: Instant,
) -> OperationResult {
    let name = worker_name(id);
    let id = id.to_string();
    let read = || async {
        let (_, outcome) = repository.operation(&id).await.ok()??;
        OperationResult::decode(outcome?.as_slice()).ok()
    };
    let outcome = time::timeout_at(expires + Duration::from_secs(6), async {
        loop {
            if let Some(outcome) = read().await {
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
                return read().await;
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
        || request.action() != ContainerAction::PullAndRecreateRunning
        || !exact_docker_id(target)
    {
        return ExitCode::FAILURE;
    }
    let outcome = match Docker::connect_with_unix(socket, 30, API_DEFAULT_VERSION) {
        Ok(client) => {
            replace(
                &client,
                target,
                job.plan,
                |phase: OperationPhase, message| {
                    log::info!("Docker replacement {id} ({phase:?}): {message}");
                },
                expires,
            )
            .await
        }
        Err(_) => failed("Docker is unavailable to the replacement worker."),
    };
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

use std::{future::Future, time::Duration};

use serde::{Deserialize, Serialize};

use bollard::{
    Docker,
    errors::Error,
    models::{
        ContainerCreateBody, ContainerInspectResponse, EndpointSettings, MountPointTypeEnum,
        NetworkingConfig,
    },
    query_parameters::{
        CreateContainerOptionsBuilder, ListContainersOptions, RemoveContainerOptionsBuilder,
        RemoveImageOptionsBuilder, RenameContainerOptionsBuilder,
    },
};
use nodeye_agent::protocol::{
    ContainerAction, DockerErrorCode, ExecuteContainerOperation, OperationOutcome, OperationPhase,
    OperationResult,
};
use tokio::time::{self, Instant};
use uuid::Uuid;

use crate::remote_docker::{Reporter, pull_image, result, success, wait_for_state};

mod worker;
pub(crate) use worker::{WORKER_COMMAND, launch, wait_for_result, worker_main};

const RECOVERY_BUDGET: Duration = Duration::from_secs(30);
const IMAGE_CLEANUP_BUDGET: Duration = Duration::from_secs(5);

#[derive(Deserialize, Serialize)]
pub(crate) struct Replacement {
    name: String,
    reference: String,
    original_image: Option<String>,
    pulled_image: String,
    running: bool,
    start: bool,
    self_update: bool,
}

pub(crate) async fn prepare(
    client: &Docker,
    request: &ExecuteContainerOperation,
    current: &ContainerInspectResponse,
    self_update: bool,
    reporter: &mut Reporter<'_>,
    expires: Instant,
) -> Result<Option<Replacement>, Box<OperationResult>> {
    let target = request.expected_docker_id.as_str();
    let automatic = request.automatic;
    let pull = request.action() == ContainerAction::PullAndRecreateRunning;
    let name = container_name(current).ok_or_else(unsupported)?;
    let body = replacement_config(current).ok_or_else(unsupported)?;
    let image = body
        .image
        .as_deref()
        .filter(|image| !image.is_empty())
        .ok_or_else(unsupported)?;
    let reference = if image.contains('@')
        || image
            .rsplit('/')
            .next()
            .is_some_and(|part| part.contains(':'))
    {
        image.to_owned()
    } else {
        format!("{image}:latest")
    };
    // Reserve time for the detached worker and rollback before preparing the image.
    let prepare_by = cutoff(expires, RECOVERY_BUDGET + Duration::from_secs(20))
        .ok_or_else(timed_out_before_replacement)?;
    if pull {
        reporter.step(OperationPhase::Pulling, "Pulling the configured image");
        match time::timeout_at(
            prepare_by,
            pull_image(
                client,
                &reference,
                reporter,
                request.registry_credential.as_ref(),
            ),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(message)) => return Err(failed(&message).into()),
            Err(_) => return Err(timed_out_before_replacement().into()),
        }
    } else {
        reporter.step(
            OperationPhase::CheckingTarget,
            "Checking the locally cached image",
        );
    }
    let latest = time::timeout_at(prepare_by, client.inspect_container(target, None))
        .await
        .map_err(|_| timed_out_before_replacement())?
        .map_err(|_| {
            failed("Docker could not verify the original container while preparing the image.")
        })?;
    if latest.id.as_deref() != Some(target)
        || latest.name != current.name
        || latest.image != current.image
        || replacement_config(&latest).as_ref() != Some(&body)
    {
        return Err(target_changed().into());
    }
    let running = stable_running(&latest).ok_or_else(unsupported)?;
    let pulled_image = time::timeout_at(prepare_by, client.inspect_image(&reference))
        .await
        .map_err(|_| timed_out_before_replacement())?
        .ok()
        .and_then(|image| image.id)
        .ok_or_else(|| {
            failed(if pull {
                "Docker could not verify the pulled image."
            } else {
                "The configured image is unavailable locally. Enable Re-pull image to download it."
            })
        })?;
    if automatic && latest.image.as_ref() == Some(&pulled_image) {
        return Ok(None);
    }
    Ok(Some(Replacement {
        name: name.to_owned(),
        reference: image.to_owned(),
        original_image: latest.image,
        pulled_image,
        running,
        start: running || !automatic,
        self_update,
    }))
}

fn container_name(container: &ContainerInspectResponse) -> Option<&str> {
    container
        .name
        .as_deref()
        .map(|name| name.trim_start_matches('/'))
        .filter(|name| !name.is_empty())
}

fn stable_running(container: &ContainerInspectResponse) -> Option<bool> {
    let state = container.state.as_ref()?;
    if [state.paused, state.restarting, state.dead].contains(&Some(true)) {
        return None;
    }
    state.running
}

fn cutoff(expires: Instant, reserve: Duration) -> Option<Instant> {
    expires
        .checked_sub(reserve)
        .filter(|cutoff| *cutoff > Instant::now())
}

fn target_changed() -> OperationResult {
    result(
        OperationOutcome::Rejected,
        DockerErrorCode::TargetChanged,
        "The original container changed while preparing the replacement.",
    )
}

pub(crate) async fn replace<F: Future<Output = ()>>(
    client: &Docker,
    target: &str,
    plan: Replacement,
    mut step: impl FnMut(OperationPhase, &'static str) -> F,
    expires: Instant,
) -> OperationResult {
    let Some(replace_by) = cutoff(expires, RECOVERY_BUDGET) else {
        return timed_out_before_replacement();
    };
    let current = match time::timeout_at(replace_by, client.inspect_container(target, None)).await {
        Ok(Ok(current)) => current,
        Ok(Err(_)) => return failed("Docker could not inspect the original container."),
        Err(_) => return timed_out_before_replacement(),
    };
    let Some(mut body) = replacement_config(&current) else {
        return unsupported();
    };
    if current.id.as_deref() != Some(target)
        || container_name(&current) != Some(plan.name.as_str())
        || current.image != plan.original_image
        || body.image.as_ref() != Some(&plan.reference)
        || stable_running(&current) != Some(plan.running)
    {
        return target_changed();
    }
    // Docker assigns the new container its own hostname when no custom one is set.
    if body
        .hostname
        .as_deref()
        .is_some_and(|hostname| Some(hostname) == target.get(..12))
    {
        body.hostname = None;
    }
    let name = plan.name.as_str();
    let running = plan.running;
    let start_replacement = plan.start;
    let backup = format!("nodeye-backup-{}", Uuid::new_v4());
    if running {
        let remaining = replace_by.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return timed_out_before_replacement();
        }
        step(OperationPhase::Stopping, "Stopping the original container").await;
        // Stopping can take longer than the common Docker client deadline when
        // the container has a longer graceful shutdown period.
        let stop_client = client.clone().with_timeout(remaining.max(client.timeout()));
        match time::timeout_at(replace_by, stop_client.stop_container(target, None)).await {
            Ok(Ok(())) => {}
            Ok(Err(Error::DockerResponseServerError { .. })) => {
                return failed("Docker could not stop the original container.");
            }
            stopped => {
                let code = if stopped.is_err() {
                    DockerErrorCode::DeadlineExceeded
                } else {
                    DockerErrorCode::EngineFailure
                };
                step(
                    OperationPhase::Recreating,
                    "Checking the original container",
                )
                .await;
                return recover(
                    expires,
                    code,
                    "Docker did not confirm the original container stopped.",
                    async {
                        // Docker may finish stopping the container after the request ends.
                        wait_for_state(client, target, false).await
                            && restart_original(client, target).await
                    },
                )
                .await;
            }
        }
    }

    let mut replacement = None;
    let replaced = time::timeout_at(replace_by, async {
        if plan.self_update
            && !client
                .inspect_container(target, None)
                .await
                .is_ok_and(|original| {
                    original
                        .state
                        .is_some_and(|state| state.exit_code == Some(0))
                })
        {
            return Err("The original agent did not confirm a clean shutdown.");
        }
        step(
            OperationPhase::Recreating,
            "Creating the replacement container",
        )
        .await;
        rename(client, target, &backup)
            .await
            .map_err(|_| "Docker could not rename the original container.")?;
        let options = CreateContainerOptionsBuilder::new().name(name).build();
        let created = client
            .create_container(Some(options), body)
            .await
            .map_err(|_| "Docker could not create the replacement container.")?;
        let id = replacement.insert(created.id);

        let inspected = client
            .inspect_container(id, None)
            .await
            .map_err(|_| "Docker could not inspect the replacement container.")?;
        if inspected.image.as_ref() != Some(&plan.pulled_image) {
            return Err("The image changed before Docker created the replacement container.");
        }

        if start_replacement {
            step(
                OperationPhase::Starting,
                "Starting the replacement container",
            )
            .await;
            client
                .start_container(id, None)
                .await
                .map_err(|_| "Docker could not start the replacement container.")?;
        }
        step(
            OperationPhase::Verifying,
            "Checking the replacement container state",
        )
        .await;
        let verified = if start_replacement {
            wait_for_state(client, id, true).await
                && (!plan.self_update || agent_stays_running(client, id).await)
        } else {
            inspected
                .state
                .is_some_and(|state| state.running == Some(false))
        };
        verified
            .then_some(())
            .ok_or("Docker could not verify the replacement container state.")
    })
    .await;
    let problem = match replaced {
        Ok(Ok(())) => None,
        Ok(Err(message)) => Some((DockerErrorCode::EngineFailure, message)),
        Err(_) => Some((
            DockerErrorCode::DeadlineExceeded,
            "The container replacement timed out.",
        )),
    };
    if let Some((code, message)) = problem {
        step(
            OperationPhase::Recreating,
            "Restoring the original container",
        )
        .await;
        let mut outcome = recover(
            expires,
            code,
            message,
            rollback(
                client,
                target,
                name,
                &backup,
                replacement.as_deref(),
                running,
            ),
        )
        .await;
        if outcome.outcome() == OperationOutcome::Unknown {
            outcome.replacement_docker_id = replacement;
        }
        return outcome;
    }
    // Docker's default remove preserves volumes. Keep the replacement running
    // even if cleanup of the stopped original fails.
    let cleanup = time::timeout_at(expires, client.remove_container(target, None)).await;
    let mut outcome = success();
    let cleanup_message = if !matches!(cleanup, Ok(Ok(()))) {
        outcome.error =
            failed("Docker did not confirm removal of the stopped original container.").error;
        "Cleanup skipped. Original container removal unconfirmed."
    } else {
        match plan.original_image.as_deref() {
            Some(image) if image != plan.pulled_image => {
                step(OperationPhase::Removing, "Cleaning up the old image").await;
                cleanup_image(client, image, expires).await
            }
            Some(_) => "Same image reused.",
            None => "Cleanup skipped. Missing image ID.",
        }
    };
    step(OperationPhase::Removing, cleanup_message).await;
    OperationResult {
        replacement_docker_id: replacement,
        ..outcome
    }
}

async fn cleanup_image(client: &Docker, image: &str, expires: Instant) -> &'static str {
    let deadline = expires.min(Instant::now() + IMAGE_CLEANUP_BUDGET);
    let cleanup = time::timeout_at(deadline, async {
        // Always target the old ID. Its former tag may now point to the replacement.
        let remove = |force| {
            let options = RemoveImageOptionsBuilder::new()
                .force(force)
                .noprune(true)
                .build();
            client.remove_image(image, Some(options), None)
        };
        let removed = match remove(false).await {
            Err(Error::DockerResponseServerError {
                status_code: 409, ..
            }) => {
                // Multiple tags can cause a conflict even on an unused image.
                // Force bypasses Docker's stopped-container check, so check all
                // containers by image ID before retrying.
                let users = client
                    .list_containers(Some(ListContainersOptions {
                        all: true,
                        filters: Some([("ancestor".into(), vec![image.to_owned()])].into()),
                        ..Default::default()
                    }))
                    .await;
                let Ok(users) = users else {
                    return Ok("Image removal unconfirmed.");
                };
                if users
                    .iter()
                    .any(|container| container.image_id.as_deref() == Some(image))
                {
                    return Ok("Old image in use.");
                }
                if users
                    .iter()
                    .any(|container| container.image_id.as_deref().is_none_or(str::is_empty))
                {
                    return Ok("Image removal unconfirmed.");
                }
                remove(true).await?
            }
            result => result?,
        };
        Ok(if removed.iter().any(|item| item.deleted.is_some()) {
            "Removed the old image."
        } else {
            "Image removal unconfirmed."
        })
    })
    .await;
    match cleanup {
        Ok(Ok(message)) => message,
        Ok(Err(Error::DockerResponseServerError {
            status_code: 404, ..
        })) => "Old image already removed.",
        Ok(Err(Error::DockerResponseServerError {
            status_code: 409, ..
        })) => "Image removal conflict.",
        Ok(Err(_)) => "Image removal unconfirmed.",
        Err(_) => "Image cleanup timed out.",
    }
}

async fn agent_stays_running(client: &Docker, id: &str) -> bool {
    // Give a new agent time to open its journal and detect immediate crash loops.
    time::sleep(Duration::from_secs(4)).await;
    client
        .inspect_container(id, None)
        .await
        .is_ok_and(|container| {
            stable_running(&container) == Some(true)
                && container.restart_count.unwrap_or_default() == 0
        })
}

fn replacement_config(current: &ContainerInspectResponse) -> Option<ContainerCreateBody> {
    let mut host = current.host_config.clone()?;
    let config = current.config.as_ref()?;
    if host.auto_remove == Some(true)
        || host
            .volumes_from
            .as_ref()
            .is_some_and(|sources| !sources.is_empty())
        || config
            .labels
            .as_ref()
            .is_some_and(|labels| labels.contains_key("com.docker.swarm.task.id"))
    {
        return None;
    }
    let mut body: ContainerCreateBody =
        serde_json::from_value(serde_json::to_value(config).ok()?).ok()?;
    // Bollard decodes these Docker object keys into vectors in hash map order.
    for entries in [&mut body.exposed_ports, &mut body.volumes]
        .into_iter()
        .flatten()
    {
        entries.sort_unstable();
    }
    let mut volume_mounts: Vec<_> = current
        .mounts
        .iter()
        .flatten()
        .filter(|mount| mount.typ == Some(MountPointTypeEnum::VOLUME))
        .collect();
    // Docker can list mounts in different orders. Keep generated bindings stable.
    volume_mounts.sort_unstable_by_key(|&mount| mount.destination.as_deref());
    for mount in volume_mounts {
        let destination = mount.destination.as_deref()?;
        let volume = mount.name.as_deref()?;
        if let Some(spec) = host
            .mounts
            .iter_mut()
            .flatten()
            .find(|spec| spec.target.as_deref() == Some(destination))
        {
            spec.source = Some(volume.to_owned());
            continue;
        }
        let binds = host.binds.get_or_insert_with(Vec::new);
        let access = if mount.rw == Some(false) { "ro" } else { "rw" };
        if let Some(binding) = binds.iter_mut().find(|binding| {
            let (source, target) = binding.split_once(':').unwrap_or((binding.as_str(), ""));
            source == destination || target.split(':').next() == Some(destination)
        }) {
            if binding.split(':').next() == Some(destination) {
                *binding = format!("{volume}:{destination}:{access}");
            }
        } else {
            binds.push(format!("{volume}:{destination}:{access}"));
        }
    }
    let endpoints = current
        .network_settings
        .as_ref()
        .and_then(|settings| settings.networks.as_ref());
    if let Some(endpoints) = endpoints.filter(|endpoints| !endpoints.is_empty()) {
        body.networking_config = Some(NetworkingConfig {
            endpoints_config: Some(
                endpoints
                    .iter()
                    .map(|(name, endpoint)| {
                        (
                            name.clone(),
                            EndpointSettings {
                                ipam_config: endpoint.ipam_config.clone(),
                                links: endpoint.links.clone(),
                                aliases: endpoint.aliases.clone(),
                                driver_opts: endpoint.driver_opts.clone(),
                                gw_priority: endpoint.gw_priority,
                                ..Default::default()
                            },
                        )
                    })
                    .collect(),
            ),
        });
    }
    body.host_config = Some(host);
    Some(body)
}

async fn rename(client: &Docker, id: &str, name: &str) -> Result<(), Error> {
    client
        .rename_container(id, RenameContainerOptionsBuilder::new().name(name).build())
        .await
}

async fn rollback(
    client: &Docker,
    original: &str,
    name: &str,
    backup: &str,
    replacement: Option<&str>,
    running: bool,
) -> bool {
    // Only remove the exact replacement Docker reported, preserving its volumes.
    if let Some(id) = replacement
        && !matches!(
            client
                .remove_container(
                    id,
                    Some(RemoveContainerOptionsBuilder::new().force(true).build())
                )
                .await,
            Ok(())
                | Err(Error::DockerResponseServerError {
                    status_code: 404,
                    ..
                })
        )
    {
        return false;
    }
    let Ok(current) = client.inspect_container(original, None).await else {
        return false;
    };
    match current
        .name
        .as_deref()
        .map(|name| name.trim_start_matches('/'))
    {
        Some(actual) if actual == name => {}
        Some(actual) if actual == backup && rename(client, original, name).await.is_ok() => {}
        _ => return false,
    }
    !running || restart_original(client, original).await
}

async fn restart_original(client: &Docker, original: &str) -> bool {
    client.start_container(original, None).await.is_ok()
        && wait_for_state(client, original, true).await
}

async fn recover(
    expires: Instant,
    code: DockerErrorCode,
    message: &str,
    restore: impl Future<Output = bool>,
) -> OperationResult {
    let (outcome, recovery) = if matches!(time::timeout_at(expires, restore).await, Ok(true)) {
        (
            OperationOutcome::Failed,
            "The original container was restored.",
        )
    } else {
        (
            OperationOutcome::Unknown,
            "Nodeye could not confirm recovery. Check the containers before retrying.",
        )
    };
    result(outcome, code, &format!("{message} {recovery}"))
}

fn timed_out_before_replacement() -> OperationResult {
    result(
        OperationOutcome::Failed,
        DockerErrorCode::DeadlineExceeded,
        "The update timed out before the original container was stopped or replaced.",
    )
}

fn unsupported() -> OperationResult {
    result(
        OperationOutcome::Rejected,
        DockerErrorCode::NotSupported,
        "Nodeye could not safely recreate this container configuration.",
    )
}

fn failed(message: &str) -> OperationResult {
    result(
        OperationOutcome::Failed,
        DockerErrorCode::EngineFailure,
        message,
    )
}

#[cfg(test)]
mod tests {
    use std::{future::pending, process::ExitCode, sync::Arc, time::SystemTime};

    use axum::{
        Router,
        extract::State,
        http::{Method, StatusCode, Uri},
        response::IntoResponse,
    };
    use bollard::API_DEFAULT_VERSION;
    use prost::Message;
    use serde_json::json;
    use tokio::{net::UnixListener, sync::Mutex};

    use super::*;
    use crate::repository::Repository;

    const ORIGINAL: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const ORIGINAL_IMAGE: &str = "sha256:original";

    #[derive(Default)]
    struct DockerFixture {
        name: String,
        original_running: bool,
        mounts: Vec<serde_json::Value>,
        worker_image: Option<String>,
        block_create: bool,
        create_requested: bool,
        replacement_removed: bool,
        original_removed: bool,
        replacement_runs: bool,
        image_removal_status: StatusCode,
        image_users: Vec<serde_json::Value>,
        image_removal_forces: Vec<bool>,
    }

    impl DockerFixture {
        fn original(&self) -> serde_json::Value {
            json!({
                "Id": ORIGINAL, "Name": self.name, "Image": ORIGINAL_IMAGE,
                "Config": {"Image": "example:latest"}, "HostConfig": {}, "Mounts": self.mounts,
                "State": {"Running": self.original_running, "ExitCode": 0}
            })
        }
    }

    async fn docker_request(
        State(fixture): State<Arc<Mutex<DockerFixture>>>,
        method: Method,
        uri: Uri,
        body: axum::body::Bytes,
    ) -> impl IntoResponse {
        let mut fixture = fixture.lock().await;
        let empty = (StatusCode::NO_CONTENT, String::new());
        if uri.path().ends_with("/_ping") {
            return (StatusCode::OK, "OK".into());
        }
        let path = uri.path().replace(ORIGINAL, "original");
        match (method, path.as_str()) {
            (Method::POST, "/images/create") => {
                (StatusCode::OK, "{\"status\":\"Pulled\"}\n".into())
            }
            (Method::GET, "/images/example:latest/json") => {
                (StatusCode::OK, json!({"Id": "sha256:pulled"}).to_string())
            }
            (Method::GET, "/containers/json") => {
                let params = url::form_urlencoded::parse(uri.query().unwrap().as_bytes())
                    .collect::<std::collections::HashMap<_, _>>();
                assert_eq!(params["all"], "true");
                assert_eq!(
                    params["filters"],
                    json!({"ancestor": [ORIGINAL_IMAGE]}).to_string()
                );
                (StatusCode::OK, json!(fixture.image_users).to_string())
            }
            (Method::DELETE, "/images/sha256:original") => {
                assert!(fixture.original_removed);
                let query = uri.query().unwrap();
                let force = query.split('&').any(|option| option == "force=true");
                assert!(query.split('&').any(|option| option == "noprune=true"));
                fixture.image_removal_forces.push(force);
                let status = if force {
                    StatusCode::OK
                } else {
                    fixture.image_removal_status
                };
                let response = if status == StatusCode::OK {
                    json!([{"Deleted": ORIGINAL_IMAGE}])
                } else {
                    json!({"message": "image removal refused"})
                };
                (status, response.to_string())
            }
            (Method::GET, "/containers/original/json") => {
                (StatusCode::OK, fixture.original().to_string())
            }
            (Method::GET, "/containers/agent/json") => (
                StatusCode::OK,
                json!({"Id": "agent", "Image": "sha256:agent", "Config": {},
                    "HostConfig": {}, "Mounts": fixture.mounts})
                .to_string(),
            ),
            (Method::POST, "/containers/original/stop") => {
                fixture.original_running = false;
                empty
            }
            (Method::POST, "/containers/original/rename") => {
                let name = uri.query().unwrap().strip_prefix("name=").unwrap();
                fixture.name = format!("/{name}");
                empty
            }
            (Method::DELETE, "/containers/original") => {
                assert!(!fixture.original_running);
                fixture.original_removed = true;
                empty
            }
            (Method::POST, "/containers/create")
                if uri
                    .query()
                    .is_some_and(|q| q.starts_with("name=nodeye-recreate-")) =>
            {
                let config: ContainerCreateBody = serde_json::from_slice(&body).unwrap();
                fixture.worker_image = config.image;
                // Reject the worker before handoff. The original must stay up.
                (
                    StatusCode::BAD_REQUEST,
                    json!({"message": "worker unavailable"}).to_string(),
                )
            }
            (Method::POST, "/containers/create") => {
                assert!(!fixture.original_running);
                assert!(fixture.name.starts_with("/nodeye-backup-"));
                fixture.create_requested = true;
                if fixture.block_create {
                    drop(fixture);
                    pending().await
                } else {
                    (
                        StatusCode::CREATED,
                        json!({"Id": "replacement", "Warnings": []}).to_string(),
                    )
                }
            }
            (Method::POST, "/containers/replacement/start") => empty,
            (Method::GET, "/containers/replacement/json") => (
                StatusCode::OK,
                json!({"Id": "replacement", "Image": "sha256:pulled",
                    "State": {"Running": fixture.replacement_runs, "ExitCode": 1}})
                .to_string(),
            ),
            (Method::DELETE, "/containers/replacement") => {
                let query = uri.query().unwrap();
                assert!(query.split('&').any(|option| option == "force=true"));
                assert!(query.split('&').any(|option| option == "v=false"));
                fixture.replacement_removed = true;
                empty
            }
            (Method::POST, "/containers/original/start") => {
                assert_eq!(fixture.name, "/service");
                assert!(fixture.block_create || fixture.replacement_removed);
                fixture.original_running = true;
                empty
            }
            _ => (StatusCode::NOT_FOUND, String::new()),
        }
    }

    async fn assert_original_restored(
        block_create: bool,
        time_to_replace: Duration,
        code: DockerErrorCode,
    ) {
        let directory = tempfile::tempdir_in("/tmp").unwrap();
        let socket = directory.path().join("docker.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let client =
            Docker::connect_with_unix(socket.to_str().unwrap(), 30, API_DEFAULT_VERSION).unwrap();
        let fixture = Arc::new(Mutex::new(DockerFixture {
            name: "/service".into(),
            original_running: true,
            block_create,
            ..Default::default()
        }));
        let router = Router::new()
            .fallback(docker_request)
            .with_state(fixture.clone());
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let expires = Instant::now() + time_to_replace + RECOVERY_BUDGET;
        let plan = Replacement {
            name: "service".into(),
            reference: "example:latest".into(),
            original_image: Some(ORIGINAL_IMAGE.into()),
            pulled_image: "sha256:pulled".into(),
            running: true,
            start: true,
            self_update: false,
        };
        let outcome = replace(
            &client,
            ORIGINAL,
            plan,
            |_, _| std::future::ready(()),
            expires,
        )
        .await;
        server.abort();
        assert_eq!(outcome.outcome(), OperationOutcome::Failed);
        let error = outcome.error.unwrap();
        assert_eq!(error.code(), code);
        assert!(
            error
                .message
                .ends_with("The original container was restored.")
        );
        let restored = fixture.lock().await;
        assert!(restored.create_requested);
        assert_eq!(restored.name, "/service");
        assert!(restored.original_running);
        assert_eq!(restored.replacement_removed, !block_create);
        assert!(!restored.original_removed);
        assert!(restored.image_removal_forces.is_empty());
    }

    #[test]
    fn replacement_config_is_stable_across_inspections() {
        let inspect = json!({
            "Config": {
                "Image": "example:latest",
                "ExposedPorts": {"443/tcp": {}, "53/udp": {}, "80/tcp": {}},
                "Volumes": {"/logs": {}, "/cache": {}}
            },
            "HostConfig": {"Binds": ["settings:/settings:ro"]},
            "Mounts": [
                {"Type": "volume", "Name": "log-data", "Destination": "/logs", "RW": true},
                {"Type": "volume", "Name": "cache-data", "Destination": "/cache", "RW": false}
            ]
        });
        let first: ContainerInspectResponse = serde_json::from_value(inspect.clone()).unwrap();
        let mut second: ContainerInspectResponse = serde_json::from_value(inspect).unwrap();
        second.mounts.as_mut().unwrap().reverse();

        let body = replacement_config(&first).unwrap();
        assert!(replacement_config(&second).as_ref() == Some(&body));
        assert_eq!(body.exposed_ports.unwrap(), ["443/tcp", "53/udp", "80/tcp"]);
        assert_eq!(body.volumes.unwrap(), ["/cache", "/logs"]);
        assert_eq!(
            body.host_config.unwrap().binds.unwrap(),
            [
                "settings:/settings:ro",
                "cache-data:/cache:ro",
                "log-data:/logs:rw"
            ]
        );

        second.mounts.as_mut().unwrap()[0].rw = Some(true);
        assert!(replacement_config(&first) != replacement_config(&second));
    }

    #[tokio::test]
    async fn cached_recreation_prepares_without_pulling_and_requires_a_local_image() {
        let current = json!({
            "Id": ORIGINAL,
            "Name": "/private-service",
            "Image": "sha256:original",
            "Config": {"Image": "registry.example/private:latest"},
            "HostConfig": {},
            "State": {"Running": true}
        });
        for available in [true, false] {
            let directory = tempfile::tempdir_in("/tmp").unwrap();
            let socket = directory.path().join("docker.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let client =
                Docker::connect_with_unix(socket.to_str().unwrap(), 30, API_DEFAULT_VERSION)
                    .unwrap();
            let response = current.clone();
            let router = Router::new().fallback(move |method: Method, uri: Uri| {
                let response = response.clone();
                async move {
                    assert_eq!(method, Method::GET);
                    if uri.path().contains("/containers/") {
                        (StatusCode::OK, axum::Json(response))
                    } else if available && uri.path().contains("/images/") {
                        (StatusCode::OK, axum::Json(json!({"Id": "sha256:cached"})))
                    } else {
                        (
                            StatusCode::NOT_FOUND,
                            axum::Json(json!({"message": "image missing"})),
                        )
                    }
                }
            });
            let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
            let (sender, _receiver) = tokio::sync::mpsc::channel(8);
            let mut reporter = Reporter::new("cached", &sender);
            let request = ExecuteContainerOperation {
                expected_docker_id: ORIGINAL.into(),
                action: ContainerAction::RecreateLocal.into(),
                ..Default::default()
            };
            let result = prepare(
                &client,
                &request,
                &serde_json::from_value(current.clone()).unwrap(),
                false,
                &mut reporter,
                Instant::now() + Duration::from_secs(90),
            )
            .await;
            if available {
                let plan = result.unwrap().unwrap();
                assert_eq!(plan.pulled_image, "sha256:cached");
                assert_eq!(plan.reference, "registry.example/private:latest");
            } else {
                let Err(outcome) = result else {
                    panic!("missing local image should fail");
                };
                assert_eq!(outcome.outcome(), OperationOutcome::Failed);
            }
            server.abort();
        }
    }

    #[tokio::test]
    async fn replacement_exiting_after_start_restores_original() {
        assert_original_restored(
            false,
            Duration::from_secs(15),
            DockerErrorCode::EngineFailure,
        )
        .await;
    }

    #[tokio::test]
    async fn replacement_timeout_leaves_time_to_restore_original() {
        assert_original_restored(
            true,
            Duration::from_secs(1),
            DockerErrorCode::DeadlineExceeded,
        )
        .await;
    }

    #[tokio::test]
    async fn replacement_removes_unused_tagged_images_and_respects_other_containers() {
        for (image_removal_status, image_users, attempts, message) in [
            (
                StatusCode::OK,
                vec![],
                vec![false],
                "Removed the old image.",
            ),
            (
                StatusCode::CONFLICT,
                vec![],
                vec![false, true],
                "Removed the old image.",
            ),
            (
                StatusCode::CONFLICT,
                vec![json!({"ImageID": ORIGINAL_IMAGE, "State": "running"})],
                vec![false],
                "Old image in use.",
            ),
            (
                StatusCode::CONFLICT,
                vec![json!({"ImageID": ORIGINAL_IMAGE, "State": "exited"})],
                vec![false],
                "Old image in use.",
            ),
            (
                StatusCode::CONFLICT,
                vec![json!({"State": "exited"})],
                vec![false],
                "Image removal unconfirmed.",
            ),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                vec![],
                vec![false],
                "Image removal unconfirmed.",
            ),
        ] {
            let directory = tempfile::tempdir_in("/tmp").unwrap();
            let socket = directory.path().join("docker.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let client =
                Docker::connect_with_unix(socket.to_str().unwrap(), 30, API_DEFAULT_VERSION)
                    .unwrap();
            let fixture = Arc::new(Mutex::new(DockerFixture {
                name: "/service".into(),
                original_running: true,
                replacement_runs: true,
                image_removal_status,
                image_users,
                ..Default::default()
            }));
            let router = Router::new()
                .fallback(docker_request)
                .with_state(fixture.clone());
            let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
            let plan = Replacement {
                name: "service".into(),
                reference: "example:latest".into(),
                original_image: Some(ORIGINAL_IMAGE.into()),
                pulled_image: "sha256:pulled".into(),
                running: true,
                start: true,
                self_update: false,
            };
            let mut messages = Vec::new();
            let outcome = replace(
                &client,
                ORIGINAL,
                plan,
                |_, message| {
                    messages.push(message);
                    std::future::ready(())
                },
                Instant::now() + RECOVERY_BUDGET + Duration::from_secs(15),
            )
            .await;
            assert_eq!(outcome.outcome(), OperationOutcome::Succeeded);
            assert!(outcome.error.is_none());
            assert!(messages.ends_with(&["Cleaning up the old image", message]));
            assert_eq!(fixture.lock().await.image_removal_forces, attempts);
            server.abort();
        }
    }

    #[tokio::test]
    async fn only_self_replacements_start_the_worker_from_the_prepared_image() {
        let directory = tempfile::tempdir_in("/tmp").unwrap();
        let socket = directory.path().join("docker.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let client =
            Docker::connect_with_unix(socket.to_str().unwrap(), 30, API_DEFAULT_VERSION).unwrap();
        let agent = Repository::open(&directory.path().join("agent.sqlite3"), 30)
            .await
            .unwrap();
        let fixture = Arc::new(Mutex::new(DockerFixture {
            name: "/nodeye-agent".into(),
            original_running: true,
            mounts: vec![
                json!({"Type": "volume", "Name": "data", "Destination": directory.path(), "RW": true}),
                json!({"Type": "bind", "Source": "/var/run/docker.sock", "Destination": socket}),
            ],
            ..Default::default()
        }));
        let router = Router::new()
            .fallback(docker_request)
            .with_state(fixture.clone());
        let daemon = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        for (owner, action, expected) in [
            (
                ORIGINAL,
                ContainerAction::PullAndRecreateRunning,
                "sha256:pulled",
            ),
            (ORIGINAL, ContainerAction::RecreateLocal, "sha256:pulled"),
            ("agent", ContainerAction::RecreateLocal, "sha256:agent"),
        ] {
            let id = Uuid::new_v4();
            let request = ExecuteContainerOperation {
                operation_id: id.to_string(),
                expected_docker_id: ORIGINAL.into(),
                action: action.into(),
                registry_credential: Some(nodeye_agent::protocol::RegistryCredential {
                    registry: "docker.io".into(),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let (sender, _receiver) = tokio::sync::mpsc::channel(8);
            let current = client.inspect_container(ORIGINAL, None).await.unwrap();
            let outcome = launch(
                &client,
                &agent,
                (agent.journal.connect_options().get_filename(), &socket),
                (owner, id),
                (&request, current),
                &mut Reporter::new(&request.operation_id, &sender),
                Instant::now() + Duration::from_secs(90),
            )
            .await;
            let mut state = fixture.lock().await;
            assert_eq!(state.worker_image.take().as_deref(), Some(expected));
            assert_eq!(outcome.outcome(), OperationOutcome::Failed);
            assert!(state.original_running);
            assert!(state.image_removal_forces.is_empty());
        }
        daemon.abort();
    }

    #[tokio::test]
    async fn detached_worker_records_self_update_for_the_next_agent_process() {
        let directory = tempfile::tempdir_in("/tmp").unwrap();
        let socket = directory.path().join("docker.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let fixture = Arc::new(Mutex::new(DockerFixture {
            name: "/service".into(),
            original_running: true,
            replacement_runs: true,
            ..Default::default()
        }));
        let router = Router::new()
            .fallback(docker_request)
            .with_state(fixture.clone());
        let daemon = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let database = directory.path().join("agent.sqlite3");
        let id = Uuid::new_v4();
        let operation = ExecuteContainerOperation {
            operation_id: id.to_string(),
            expected_docker_id: ORIGINAL.into(),
            action: ContainerAction::PullAndRecreateRunning.into(),
            ..Default::default()
        };
        let agent = Repository::open(&database, 30).await.unwrap();
        assert!(
            agent
                .claim_operation(&operation.operation_id, &operation.encode_to_vec())
                .await
                .unwrap()
        );
        let job = worker::Job {
            id,
            database: agent.journal.connect_options().get_filename().to_owned(),
            expires: SystemTime::now() + RECOVERY_BUDGET + Duration::from_secs(20),
        };
        let handoff = worker::Handoff {
            handoff_sequence: 3,
            plan: Replacement {
                name: "service".into(),
                reference: "example:latest".into(),
                original_image: Some(ORIGINAL_IMAGE.into()),
                pulled_image: "sha256:pulled".into(),
                running: true,
                start: true,
                self_update: true,
            },
        };
        let id_text = id.to_string();
        let worker_task =
            tokio::spawn(async move { worker::run(job, socket.to_str().unwrap()).await });
        time::timeout(Duration::from_secs(5), async {
            while !agent.worker_is_ready(&id_text).await.unwrap() {
                time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        assert!(fixture.lock().await.original_running);
        let event = crate::remote_docker::progress_event(
            &id_text,
            handoff.handoff_sequence,
            OperationPhase::Recreating,
            "Handing off to the replacement worker",
        );
        assert!(
            agent
                .release_worker(&serde_json::to_vec(&handoff).unwrap(), &event)
                .await
                .unwrap()
        );
        drop(agent);
        assert_eq!(worker_task.await.unwrap(), ExitCode::SUCCESS);
        let socket = directory.path().join("docker.sock");
        let next_agent = Repository::open(&database, 30).await.unwrap();
        let client =
            Docker::connect_with_unix(socket.to_str().unwrap(), 30, API_DEFAULT_VERSION).unwrap();
        let operation_id = id.to_string();
        let (sender, mut receiver) = tokio::sync::mpsc::channel(8);
        let mut reporter = Reporter::new(&operation_id, &sender);
        let result = wait_for_result(&client, &next_agent, &mut reporter, Instant::now()).await;
        let mut messages = Vec::new();
        while let Ok(frame) = receiver.try_recv() {
            use nodeye_agent::protocol::{agent_frame::Payload, container_operation_event::Event};
            let Some(Payload::Operation(event)) = frame.payload else {
                panic!("Expected an operation event");
            };
            let Some(Event::Progress(progress)) = event.event else {
                panic!("Expected operation progress");
            };
            messages.push((event.sequence, progress.message));
        }
        assert_eq!(
            messages,
            [
                (3, "Handing off to the replacement worker".into()),
                (4, "Stopping the original container".into()),
                (5, "Creating the replacement container".into()),
                (6, "Starting the replacement container".into()),
                (7, "Checking the replacement container state".into()),
                (8, "Cleaning up the old image".into()),
                (9, "Removed the old image.".into()),
            ]
        );
        assert_eq!(result.outcome(), OperationOutcome::Succeeded);
        assert_eq!(result.replacement_docker_id.as_deref(), Some("replacement"));
        assert_eq!(fixture.lock().await.image_removal_forces, [false]);
        daemon.abort();
    }
}

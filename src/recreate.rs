use std::{future::Future, time::Duration};

use bollard::{
    Docker,
    errors::Error,
    models::{
        ContainerCreateBody, ContainerInspectResponse, EndpointSettings, MountPointTypeEnum,
        NetworkingConfig,
    },
    query_parameters::{CreateContainerOptionsBuilder, RenameContainerOptionsBuilder},
};
use nodeye_agent::protocol::{DockerErrorCode, OperationOutcome, OperationPhase, OperationResult};
use tokio::time::{self, Instant};
use uuid::Uuid;

use crate::remote_docker::{Reporter, pull_image, result, success, wait_for_state};

const RECOVERY_BUDGET: Duration = Duration::from_secs(30);

pub(crate) async fn run(
    client: &Docker,
    target: &str,
    current: ContainerInspectResponse,
    automatic: bool,
    reporter: &mut Reporter<'_>,
    expires: Instant,
) -> OperationResult {
    let Some(name) = current
        .name
        .as_deref()
        .map(|name| name.trim_start_matches('/'))
        .filter(|name| !name.is_empty())
    else {
        return unsupported();
    };
    // Stopping the agent's own container would terminate the operation before it can replace it.
    if automatic
        && current
            .config
            .as_ref()
            .and_then(|config| config.hostname.as_deref())
            .is_some_and(|hostname| std::env::var("HOSTNAME").as_deref() == Ok(hostname))
    {
        return unsupported();
    }
    let Some(body) = replacement_config(&current) else {
        return unsupported();
    };
    let Some(image) = body.image.as_deref().filter(|image| !image.is_empty()) else {
        return unsupported();
    };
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
    // Keep time to restore the original before the operation deadline.
    let Some(replace_by) = expires
        .checked_sub(RECOVERY_BUDGET)
        .filter(|cutoff| *cutoff > Instant::now())
    else {
        return timed_out_before_replacement();
    };
    reporter.step(OperationPhase::Pulling, "Pulling the configured image");
    match time::timeout_at(replace_by, pull_image(client, &reference, reporter)).await {
        Ok(Ok(())) => {}
        Ok(Err(message)) => return failed(&message),
        Err(_) => return timed_out_before_replacement(),
    }
    let latest = match time::timeout_at(replace_by, client.inspect_container(target, None)).await {
        Ok(Ok(latest)) => latest,
        Ok(Err(_)) => {
            return failed(
                "Docker could not verify the original container after pulling the image.",
            );
        }
        Err(_) => return timed_out_before_replacement(),
    };
    if latest.id.as_deref() != Some(target)
        || latest.name != current.name
        || replacement_config(&latest).as_ref() != Some(&body)
    {
        return result(
            OperationOutcome::Rejected,
            DockerErrorCode::TargetChanged,
            "The original container changed while Docker was pulling the image.",
        );
    }
    if automatic {
        if latest.state.as_ref().is_none_or(|state| {
            state.paused == Some(true) || state.restarting == Some(true) || state.dead == Some(true)
        }) {
            return unsupported();
        }
        let pulled = match time::timeout_at(replace_by, client.inspect_image(&reference)).await {
            Ok(Ok(pulled)) => pulled,
            Ok(Err(_)) => return failed("Docker could not verify the pulled image."),
            Err(_) => return timed_out_before_replacement(),
        };
        if pulled.id.is_some() && pulled.id == latest.image {
            return success();
        }
    }
    let running = latest
        .state
        .and_then(|state| state.running)
        .unwrap_or(false);
    let start_replacement = running || !automatic;
    let backup = format!("nodeye-backup-{}", Uuid::new_v4());
    if running {
        let remaining = replace_by.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return timed_out_before_replacement();
        }
        reporter.step(OperationPhase::Stopping, "Stopping the original container");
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
                reporter.step(
                    OperationPhase::Recreating,
                    "Checking the original container",
                );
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
        reporter.step(
            OperationPhase::Recreating,
            "Creating the replacement container",
        );
        rename(client, target, &backup)
            .await
            .map_err(|_| "Docker could not rename the original container.")?;
        let options = CreateContainerOptionsBuilder::new().name(name).build();
        let created = client
            .create_container(Some(options), body)
            .await
            .map_err(|_| "Docker could not create the replacement container.")?;
        let id = replacement.insert(created.id);

        if start_replacement {
            reporter.step(
                OperationPhase::Starting,
                "Starting the replacement container",
            );
            client
                .start_container(id, None)
                .await
                .map_err(|_| "Docker could not start the replacement container.")?;
        }
        reporter.step(
            OperationPhase::Verifying,
            "Checking the replacement container state",
        );
        let verified = if start_replacement {
            wait_for_state(client, id, true).await
        } else {
            client
                .inspect_container(id, None)
                .await
                .is_ok_and(|container| {
                    container
                        .state
                        .is_some_and(|state| state.running == Some(false))
                })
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
        reporter.step(
            OperationPhase::Recreating,
            "Restoring the original container",
        );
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
    if !matches!(cleanup, Ok(Ok(()))) {
        outcome.error =
            failed("Docker did not confirm removal of the stopped original container.").error;
    }
    OperationResult {
        replacement_docker_id: replacement,
        ..outcome
    }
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
    // Only remove the exact replacement Docker reported, preserving its volumes
    // and letting Docker reject removal if the replacement is running.
    if let Some(id) = replacement
        && !matches!(
            client.remove_container(id, None).await,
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
    use std::{future::pending, sync::Arc};

    use axum::{
        Router,
        extract::State,
        http::{Method, StatusCode, Uri},
        response::IntoResponse,
    };
    use bollard::API_DEFAULT_VERSION;
    use serde_json::json;
    use tokio::{
        net::UnixListener,
        sync::{Mutex, mpsc},
    };

    use super::*;

    struct DockerFixture {
        name: String,
        original_running: bool,
        block_create: bool,
        create_requested: bool,
        replacement_removed: bool,
    }

    impl DockerFixture {
        fn original(&self) -> serde_json::Value {
            json!({
                "Id": "original", "Name": self.name,
                "Config": {"Image": "example:latest"}, "HostConfig": {},
                "State": {"Running": self.original_running}
            })
        }
    }

    async fn docker_request(
        State(fixture): State<Arc<Mutex<DockerFixture>>>,
        method: Method,
        uri: Uri,
    ) -> impl IntoResponse {
        let mut fixture = fixture.lock().await;
        let empty = (StatusCode::NO_CONTENT, String::new());
        match (method, uri.path()) {
            (Method::POST, "/images/create") => {
                (StatusCode::OK, "{\"status\":\"Pulled\"}\n".into())
            }
            (Method::GET, "/containers/original/json") => {
                (StatusCode::OK, fixture.original().to_string())
            }
            (Method::POST, "/containers/original/stop") => {
                fixture.original_running = false;
                empty
            }
            (Method::POST, "/containers/original/rename") => {
                let name = uri.query().unwrap().strip_prefix("name=").unwrap();
                fixture.name = format!("/{name}");
                empty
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
                json!({"Id": "replacement", "State": {"Running": false, "ExitCode": 1}})
                    .to_string(),
            ),
            (Method::DELETE, "/containers/replacement") => {
                assert!(uri.query().is_none());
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
            create_requested: false,
            replacement_removed: false,
        }));
        let current = serde_json::from_value(fixture.lock().await.original()).unwrap();
        let router = Router::new()
            .fallback(docker_request)
            .with_state(fixture.clone());
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let (tx, _rx) = mpsc::channel(16);
        let mut reporter = Reporter::new("update", &tx);

        let expires = Instant::now() + time_to_replace + RECOVERY_BUDGET;
        let outcome = run(&client, "original", current, false, &mut reporter, expires).await;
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
}

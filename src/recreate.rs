use bollard::{
    Docker,
    errors::Error,
    models::{
        ContainerCreateBody, ContainerInspectResponse, EndpointSettings, MountPointTypeEnum,
        NetworkingConfig,
    },
    query_parameters::{
        CreateContainerOptionsBuilder, CreateImageOptionsBuilder, RenameContainerOptionsBuilder,
    },
};
use futures_util::TryStreamExt;
use nodeye_agent::protocol::{DockerErrorCode, OperationOutcome, OperationPhase, OperationResult};
use uuid::Uuid;

use crate::remote_docker::{Reporter, result, success, unknown, wait_for_state};

pub(crate) async fn run(
    client: &Docker,
    target: &str,
    current: ContainerInspectResponse,
    automatic: bool,
    reporter: &mut Reporter<'_>,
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
    reporter.step(OperationPhase::Pulling, "Pulling the configured image");
    let pull = client.create_image(
        Some(
            CreateImageOptionsBuilder::new()
                .from_image(&reference)
                .build(),
        ),
        None,
        None,
    );
    if pull.try_for_each(|_| async { Ok(()) }).await.is_err() {
        return failed("Docker could not pull the configured image.");
    }
    let Ok(latest) = client.inspect_container(target, None).await else {
        return failed("Docker could not verify the original container after pulling the image.");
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
        let Ok(pulled) = client.inspect_image(&reference).await else {
            return failed("Docker could not verify the pulled image.");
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
        reporter.step(OperationPhase::Stopping, "Stopping the original container");
        if let Err(error) = client.stop_container(target, None).await {
            return mutation_failure(error, "Docker could not stop the original container.");
        }
    }

    reporter.step(
        OperationPhase::Recreating,
        "Creating the replacement container",
    );
    if let Err(error) = rename(client, target, &backup).await {
        if matches!(error, Error::DockerResponseServerError { .. }) && running {
            let _ = client.start_container(target, None).await;
        }
        return mutation_failure(error, "Docker could not rename the original container.");
    }
    let options = CreateContainerOptionsBuilder::new().name(name).build();
    let replacement = match client.create_container(Some(options), body).await {
        Ok(container) => container.id,
        Err(Error::DockerResponseServerError { .. }) => {
            return rollback(client, target, name, None, running, reporter).await;
        }
        Err(_) => return unknown(),
    };

    if start_replacement {
        reporter.step(
            OperationPhase::Starting,
            "Starting the replacement container",
        );
        match client.start_container(&replacement, None).await {
            Ok(()) => {}
            Err(Error::DockerResponseServerError { .. }) => {
                return rollback(client, target, name, Some(&replacement), running, reporter).await;
            }
            Err(_) => {
                return OperationResult {
                    replacement_docker_id: Some(replacement),
                    ..unknown()
                };
            }
        }
    }
    reporter.step(
        OperationPhase::Verifying,
        "Checking the replacement container state",
    );
    let verified = if start_replacement {
        wait_for_state(client, &replacement, true).await
    } else {
        client
            .inspect_container(&replacement, None)
            .await
            .is_ok_and(|container| {
                container
                    .state
                    .is_some_and(|state| state.running == Some(false))
            })
    };
    if !verified {
        return OperationResult {
            replacement_docker_id: Some(replacement),
            ..unknown()
        };
    }
    // Docker's default remove preserves volumes. Keep the replacement running
    // even if cleanup of the stopped original fails.
    let cleanup = client.remove_container(target, None).await;
    let mut outcome = success();
    if cleanup.is_err() {
        outcome.error = failed("Docker kept the stopped original container.").error;
    }
    OperationResult {
        replacement_docker_id: Some(replacement),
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
    for mount in current
        .mounts
        .iter()
        .flatten()
        .filter(|mount| mount.typ == Some(MountPointTypeEnum::VOLUME))
    {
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
    replacement: Option<&str>,
    running: bool,
    reporter: &mut Reporter<'_>,
) -> OperationResult {
    reporter.step(
        OperationPhase::Recreating,
        "Restoring the original container",
    );
    if let Some(id) = replacement
        && client.remove_container(id, None).await.is_err()
    {
        return unknown();
    }
    if rename(client, original, name).await.is_err()
        || running && client.start_container(original, None).await.is_err()
    {
        return unknown();
    }
    failed("The replacement failed. The original container was restored.")
}

fn mutation_failure(error: Error, message: &str) -> OperationResult {
    if matches!(error, Error::DockerResponseServerError { .. }) {
        failed(message)
    } else {
        unknown()
    }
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

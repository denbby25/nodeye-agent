//! Linux monitoring agent. Host sampling continues while the server session reconnects.

mod collector;
mod config;
mod connections;
mod docker;
mod docker_identity;
mod docker_resources;
mod events;
mod gpu;
mod health;
mod host;
mod image_updates;
mod logging;
mod network;
mod recreate;
mod registry_auth;
mod remote_docker;
mod repository;
mod sensors;
mod session;
mod storage;
mod uptime;
mod vulnerabilities;
use nodeye_monitoring::uptime_settings;

use std::{env, error::Error, process::ExitCode, time::Duration};

use chrono_tz::Tz;
use tokio::{signal, sync::watch};

use crate::{
    config::Config,
    repository::Repository,
    uptime::{PendingReports, Uptime},
};

fn main() -> ExitCode {
    if env::args().nth(1).as_deref() == Some("--healthcheck") {
        return health::check();
    }
    if env::args().nth(1).as_deref() == Some(recreate::WORKER_COMMAND) {
        let _ = logging::init(Tz::UTC);
        return recreate::worker_main(env::args_os().nth(2));
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    let override_value = env::var_os("TZ").filter(|value| !value.is_empty());
    let override_zone = override_value
        .as_ref()
        .and_then(|value| value.to_str())
        .and_then(|value| value.parse::<Tz>().ok());
    let zone = logging::init(override_zone.unwrap_or(Tz::UTC));
    log::info!("Starting nodeye-agent");
    if override_value.is_some() && override_zone.is_none() {
        log::warn!("Invalid TZ; using the server time zone when connected");
    }
    match run(override_zone.is_none().then_some(zone)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            log::error!("Agent stopped: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(log_zone: Option<watch::Sender<Tz>>) -> Result<(), Box<dyn Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(serve(log_zone));
    // A filesystem probe may still be blocked inside the OS during shutdown.
    runtime.shutdown_timeout(Duration::from_secs(2));
    result
}

async fn serve(log_zone: Option<watch::Sender<Tz>>) -> Result<(), Box<dyn Error>> {
    let config = Config::load()?;
    let server_endpoint = config.server_endpoint()?;
    let enrollment = config.enrollment_id()?;
    let authorization = config.server_authorization()?;
    let telemetry = session::Telemetry::new(log_zone);
    let mut repository = Repository::open(&config.database_path, config.retention_days).await?;
    repository.connections =
        connections::Connections::start(&config, &enrollment, &repository.journal).await;
    match events::Events::start(&config, &enrollment, &repository.journal).await {
        Ok(events) => repository.events = Some(events),
        Err(error) => log::warn!("Server events unavailable: {error}"),
    }
    log::info!("SQLite ready and migrations checked");
    log::info!("Connecting to server at {}", server_endpoint.uri());

    let mut terminate = signal::unix::signal(signal::unix::SignalKind::terminate())?;
    let pending = PendingReports::load(&config.database_path, &enrollment).await?;
    let (uptime, uptime_task) = Uptime::start(&config, pending);
    let shutdown = async {
        tokio::select! {
            result = signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    };
    let collected = tokio::select! {
        result = repository.run_retention() => result,
        result = collector::run(&config, &repository, &telemetry, shutdown) => result,
        _ = session::run(&config, &repository, &telemetry, uptime.clone(), server_endpoint, authorization, &enrollment) => Ok(()),
    };
    uptime_task.abort();
    let _ = uptime_task.await;
    uptime.checkpoint(&config, enrollment).await?;
    collected?;
    log::info!("Agent shut down");
    Ok(())
}

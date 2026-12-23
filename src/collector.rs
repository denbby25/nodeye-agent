use std::{
    collections::VecDeque,
    future::Future,
    io,
    time::{Duration, SystemTime},
};

use nodeye_agent::protocol::MetricBatch;
use prost_types::Timestamp;
use tokio::{
    sync::watch,
    time::{self, Instant, MissedTickBehavior},
};

use crate::{
    config::Config,
    docker::DockerSampler,
    gpu::GpuSampler,
    host::HostSampler,
    repository::Repository,
    sensors::TemperatureSampler,
    session::{Telemetry, processes::record_process_usage},
};

const POLL_INTERVAL: Duration = Duration::from_secs(1);
const FLUSH_INTERVAL: Duration = Duration::from_secs(60);
const MAX_BUFFERED_SAMPLES: usize = 120;

pub(crate) async fn run(
    config: &Config,
    repository: &Repository,
    telemetry: &Telemetry,
    shutdown: impl Future<Output = io::Result<()>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut host = HostSampler::new(config);
    let mut temperatures = TemperatureSampler::new(config.host_sys.clone());
    let mut gpus = GpuSampler::new(config.host_sys.clone());
    let mut docker = DockerSampler::new(
        config,
        telemetry.inventory_changed.clone(),
        repository.clone(),
    );

    let (process_rankings, process_snapshot) = watch::channel(None);
    let process_history = tokio::spawn(record_process_usage(
        config.host_proc.clone(),
        config.host_root.clone(),
        config.monitor_host_network,
        telemetry.boot.clone(),
        repository.clone(),
        process_rankings,
    ));

    let mut sequence = 0;
    let start = Instant::now();
    let mut polling = time::interval_at(start, POLL_INTERVAL);
    polling.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut writing = time::interval_at(start + FLUSH_INTERVAL, FLUSH_INTERVAL);
    writing.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut pending = VecDeque::with_capacity(MAX_BUFFERED_SAMPLES);
    let mut last_write_error = None;
    let mut dropped = 0;
    tokio::pin!(shutdown);

    let signal = loop {
        tokio::select! {
            biased;
            result = &mut shutdown => break result,
            _ = writing.tick() => {
                if dropped > 0 {
                    log::warn!("Dropped {dropped} metric samples while SQLite writes were unavailable");
                    dropped = 0;
                }
                match repository.store(&pending).await {
                    Ok(()) => {
                        pending.clear();
                        if last_write_error.take().is_some() {
                            log::info!("SQLite metrics storage resumed");
                        }
                    }
                    Err(error) => {
                        let error = error.to_string();
                        if last_write_error.as_ref() != Some(&error) {
                            log::error!("SQLite metrics storage failed: {error}");
                            last_write_error = Some(error);
                        }
                    }
                }
            }
            _ = polling.tick() => {
                sequence += 1;
                let observed_at = Timestamp::from(SystemTime::now());
                let deadline = Instant::now() + config.poll_timeout();
                let (host_metrics, (inventory, containers), readings, gpu_readings) = tokio::join!(
                    host.poll(deadline),
                    docker.poll(deadline, observed_at),
                    temperatures.poll(deadline),
                    gpus.poll(deadline),
                );
                let docker_inventory_available = inventory.is_some();
                let observed_ms = observed_at.seconds * 1_000 + i64::from(observed_at.nanos) / 1_000_000;
                let rankings = process_snapshot.borrow().as_ref()
                    .filter(|(at, _)| observed_ms.abs_diff(*at) < 1_000)
                    .map(|(_, rankings)| rankings.clone());
                if pending.len() == MAX_BUFFERED_SAMPLES {
                    pending.pop_front();
                    dropped += 1;
                }
                let mut batch = MetricBatch {
                    boot_id: telemetry.boot.clone(),
                    sequence,
                    observed_at: Some(observed_at),
                    host: host_metrics.map(|mut metrics| {
                        metrics.temperatures = readings;
                        metrics.gpus = gpu_readings;
                        metrics.process_rankings = rankings;
                        metrics
                    }),
                    containers,
                    docker_inventory_available,
                };
                telemetry.push(batch.clone(), inventory);
                // Process history already stores the underlying readings.
                if let Some(host) = &mut batch.host {
                    host.process_rankings = None;
                }
                pending.push_back(batch);
            }
        }
    };

    process_history.abort();
    let _ = process_history.await;
    if dropped > 0 {
        log::warn!("Dropped {dropped} metric samples while SQLite writes were unavailable");
    }
    repository.store(&pending).await?;
    signal?;
    Ok(())
}

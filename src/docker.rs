use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use bollard::{
    API_DEFAULT_VERSION, Docker,
    errors::Error::RequestTimeoutError,
    models::{
        ContainerCpuStats, ContainerInspectResponse, ContainerStatsResponse, ContainerSummary,
        EndpointSettings, EventMessage,
    },
    query_parameters::{EventsOptions, ListContainersOptions, StatsOptions},
};
use futures_util::{StreamExt, stream};
use nodeye_agent::protocol::{
    BlockIoMetrics, ContainerAddress, ContainerHealth, ContainerMetrics, ContainerRecord,
    ContainerState, DiskRates, DockerEvent, DockerHost, DockerResources, InterfaceMetrics,
    InventorySnapshot, MemoryMetrics, PublishedPort,
};
use prost::Message;
use prost_types::Timestamp;
use tokio::task::JoinHandle;

use crate::{
    config::Config, docker_identity, docker_resources, network::NetworkSample,
    repository::Repository,
};

const MAX_INVENTORY_PAYLOAD: usize = 512 * 1024 - 16;
const EVENT_RETRY_INTERVAL: Duration = Duration::from_secs(5);
const MIN_DISK_SCAN_INTERVAL: Duration = Duration::from_secs(3);

struct Counters {
    started_at: Option<Timestamp>,
    cpu: Option<CpuCounters>,
    network: Option<NetworkSample>,
    disk: Option<(BlockIoMetrics, Instant)>,
}

#[derive(Clone, Copy)]
struct CpuCounters {
    container: u64,
    system: u64,
    logical_cpus: Option<u32>,
}

impl CpuCounters {
    fn host_percent_since(self, previous: Self) -> Option<f64> {
        let usage = self.container.checked_sub(previous.container)?;
        let system = self.system.checked_sub(previous.system)?;
        (system > 0).then(|| 100.0 * usage as f64 / system as f64)
    }
}

pub(crate) struct DockerSampler {
    socket: String,
    concurrency: usize,
    client: Option<Docker>,
    host: Option<DockerHost>,
    inventory_changed: Arc<AtomicBool>,
    events_task: Option<JoinHandle<()>>,
    repository: Repository,
    next_events_attempt: tokio::time::Instant,
    resources: Option<DockerResources>,
    resources_task: Option<JoinHandle<DockerResources>>,
    next_resources: tokio::time::Instant,
    disk_usage: docker_resources::DiskUsage,
    disk_usage_task: Option<JoinHandle<docker_resources::DiskUsage>>,
    last_disk_scan: Option<tokio::time::Instant>,
    disk_usage_dirty: bool,
    previous: HashMap<String, Counters>,
    image_references: HashMap<String, String>,
    next_offset: usize,
    last_error: Option<String>,
}

impl Drop for DockerSampler {
    fn drop(&mut self) {
        if let Some(task) = &self.events_task {
            task.abort();
        }
    }
}

fn changes_inventory(action: &str) -> bool {
    matches!(
        action,
        "create"
            | "destroy"
            | "rename"
            | "delete"
            | "tag"
            | "untag"
            | "pull"
            | "load"
            | "import"
            | "prune"
            | "connect"
            | "disconnect"
            | "mount"
            | "unmount"
    )
}

fn docker_event(event: EventMessage) -> Option<(i64, DockerEvent)> {
    let action = event.action?;
    // Exec events can embed command arguments. The activity list needs only resource changes.
    if action.starts_with("exec_") || action.is_empty() {
        return None;
    }
    let resource_type = event.typ?.to_string();
    let nanos = event
        .time_nano
        .filter(|value| *value > 0)
        .or_else(|| event.time?.checked_mul(1_000_000_000))
        .filter(|value| *value > 0)?;
    let (resource_id, name) = event.actor.map_or_else(
        || (String::new(), String::new()),
        |mut actor| {
            let name = actor
                .attributes
                .as_mut()
                .and_then(|attributes| attributes.remove("name"));
            (actor.id.unwrap_or_default(), name.unwrap_or_default())
        },
    );
    Some((
        nanos,
        DockerEvent {
            observed_at_millis: nanos / 1_000_000,
            resource_type,
            action: action.chars().take(64).collect(),
            resource_id: resource_id.chars().take(128).collect(),
            name: name.chars().take(160).collect(),
        },
    ))
}

impl DockerSampler {
    pub fn new(
        config: &Config,
        inventory_changed: Arc<AtomicBool>,
        repository: Repository,
    ) -> Self {
        Self {
            socket: config.docker_socket.to_string_lossy().into_owned(),
            concurrency: config.docker_concurrency,
            client: None,
            host: None,
            inventory_changed,
            events_task: None,
            repository,
            next_events_attempt: tokio::time::Instant::now(),
            resources: None,
            resources_task: None,
            next_resources: tokio::time::Instant::now(),
            disk_usage: docker_resources::DiskUsage::default(),
            disk_usage_task: None,
            last_disk_scan: None,
            disk_usage_dirty: true,
            previous: HashMap::new(),
            image_references: HashMap::new(),
            next_offset: 0,
            last_error: None,
        }
    }

    pub async fn poll(
        &mut self,
        deadline: tokio::time::Instant,
        observed_at: Timestamp,
    ) -> (Option<InventorySnapshot>, Vec<ContainerMetrics>) {
        let result = tokio::time::timeout_at(deadline, self.inventory()).await;
        let mut containers = match result {
            Ok(Ok(containers))
                if containers
                    .iter()
                    .all(|item| item.id.as_ref().is_some_and(|id| !id.is_empty())) =>
            {
                containers
            }
            Ok(Ok(_)) => return self.unavailable("Docker returned inventory without IDs".into()),
            Ok(Err(RequestTimeoutError)) | Err(_) => {
                // A slow listing can recover on the next poll. Keep the background
                // refreshes on their existing schedules to avoid adding Docker load.
                self.log_inventory_error("Docker inventory poll timed out".into());
                return (None, Vec::new());
            }
            Ok(Err(error)) => return self.unavailable(error.to_string()),
        };
        if self.last_error.take().is_some() {
            log::info!("Docker inventory collection resumed");
        }
        containers.retain(|item| !docker_identity::is_worker(item.labels.as_ref()));
        self.watch_events();
        if self.inventory_changed.swap(false, Ordering::Relaxed) {
            self.next_resources = tokio::time::Instant::now();
            self.disk_usage_dirty = true;
        }
        // Rotate the initial target so a busy daemon does not starve later
        // containers when the cycle deadline expires.
        if !containers.is_empty() {
            let offset = self.next_offset % containers.len();
            containers.rotate_left(offset);
        }

        let mut snapshot = InventorySnapshot {
            observed_at: Some(observed_at),
            containers: containers.iter().map(container_record).collect(),
            docker_host: None,
            resources: None,
        };
        let present: HashSet<_> = snapshot
            .containers
            .iter()
            .map(|record| record.docker_id.as_str())
            .collect();
        self.image_references
            .retain(|id, _| present.contains(id.as_str()));
        for record in &mut snapshot.containers {
            if let Some(reference) = self.image_references.get(&record.docker_id) {
                record.image_reference.clone_from(reference);
            }
        }
        let eligible: HashSet<_> = snapshot
            .containers
            .iter()
            .filter(|record| has_stats(record.state()))
            .map(|record| record.docker_id.as_str())
            .collect();
        self.previous.retain(|id, _| eligible.contains(id.as_str()));
        let client = self.client.as_ref().expect("Docker client initialized");
        let mut metrics = Vec::new();
        let mut completed = 0;
        let sample = async {
            let requests = stream::iter(containers.iter().enumerate().map(|(index, item)| {
                let id = item.id.as_deref().expect("Docker inventory ID verified");
                sample_container(client, index, id, container_state(item))
            }))
            .buffer_unordered(self.concurrency);
            tokio::pin!(requests);
            while let Ok(Some((index, inspection, stats))) =
                tokio::time::timeout_at(deadline, requests.next()).await
            {
                completed += 1;
                let record = &mut snapshot.containers[index];
                if let Some(inspection) = &inspection {
                    // Docker's list replaces the configured tag with an image ID after retagging.
                    if !self.image_references.contains_key(&record.docker_id)
                        && let Some(reference) = inspection
                            .config
                            .as_ref()
                            .and_then(|config| config.image.as_ref())
                    {
                        self.image_references
                            .insert(record.docker_id.clone(), reference.clone());
                        record.image_reference.clone_from(reference);
                    }
                    enrich_record(record, inspection);
                    record.nodeye_agent |= docker_identity::inspected_agent(inspection);
                }
                if let Some(stats) = stats {
                    let previous = self.previous.get(&record.docker_id);
                    let (sample, counters) = container_metrics(record, stats, previous);
                    self.previous.insert(record.docker_id.clone(), counters);
                    metrics.push(sample);
                }
            }
        };
        sample.await;
        self.next_offset = self.next_offset.wrapping_add(completed.max(1));

        snapshot
            .containers
            .sort_unstable_by(|left, right| left.docker_id.cmp(&right.docker_id));
        metrics.sort_unstable_by(|left, right| left.docker_id.cmp(&right.docker_id));
        self.refresh_host(deadline).await;
        self.refresh_resources(&snapshot.containers).await;
        snapshot.docker_host = self.host.clone();
        snapshot.resources = self.resources.clone();
        self.refresh_disk_usage(&mut snapshot).await;
        if let Some(volumes) = snapshot
            .resources
            .as_mut()
            .and_then(|resources| resources.volumes.as_mut())
        {
            let mut names: HashMap<&str, Vec<&str>> = HashMap::new();
            for container in &containers {
                let Some(name) = container.names.as_ref().and_then(|names| names.first()) else {
                    continue;
                };
                for mount in container.mounts.iter().flatten() {
                    if mount.typ == Some(bollard::models::MountPointTypeEnum::VOLUME)
                        && let Some(volume) = mount.name.as_deref()
                    {
                        names
                            .entry(volume)
                            .or_default()
                            .push(name.trim_start_matches('/'));
                    }
                }
            }
            for volume in &mut volumes.items {
                if let Some(mut attached) = names.remove(volume.id.as_str()) {
                    attached.sort_unstable();
                    attached.dedup();
                    volume.containers = attached.into_iter().map(str::to_owned).collect();
                }
            }
        }

        if snapshot.encoded_len() > MAX_INVENTORY_PAYLOAD {
            // Preserve the resource list when mount paths push the frame over its limit.
            if let Some(volumes) = snapshot
                .resources
                .as_mut()
                .and_then(|resources| resources.volumes.as_mut())
            {
                for volume in &mut volumes.items {
                    volume.mountpoint.clear();
                }
            }
            if snapshot.encoded_len() > MAX_INVENTORY_PAYLOAD {
                // Keep existing inventory usable when address metadata does not fit.
                for container in &mut snapshot.containers {
                    container.addresses.clear();
                }
                if let Some(networks) = snapshot
                    .resources
                    .as_mut()
                    .and_then(|resources| resources.networks.as_mut())
                {
                    for network in &mut networks.items {
                        network.pools.clear();
                    }
                }
            }
            if snapshot.encoded_len() > MAX_INVENTORY_PAYLOAD {
                snapshot.resources = None;
            }
        }
        (Some(snapshot), metrics)
    }

    async fn inventory(&mut self) -> Result<Vec<ContainerSummary>, bollard::errors::Error> {
        if self.client.is_none() {
            let client = Docker::connect_with_unix(&self.socket, 1, API_DEFAULT_VERSION)?;
            self.client = Some(client.negotiate_version().await?);
        }
        let client = self.client.as_ref().expect("Docker client initialized");
        client
            .list_containers(Some(ListContainersOptions {
                all: true,
                ..ListContainersOptions::default()
            }))
            .await
    }

    async fn refresh_host(&mut self, deadline: tokio::time::Instant) {
        if self.host.is_some() {
            return;
        }
        if let Some(client) = &self.client
            && let Ok(Ok(info)) = tokio::time::timeout_at(deadline, client.info()).await
        {
            self.host = Some(DockerHost {
                name: info.name.unwrap_or_default(),
                operating_system: info.operating_system.unwrap_or_default(),
                engine_version: info.server_version.unwrap_or_default(),
                logical_cpus: info.ncpu.and_then(|value| u32::try_from(value).ok()),
            });
        }
    }

    fn watch_events(&mut self) {
        let now = tokio::time::Instant::now();
        if now < self.next_events_attempt
            || self
                .events_task
                .as_ref()
                .is_some_and(|task| !task.is_finished())
        {
            return;
        }
        let Some(client) = self.client.clone() else {
            return;
        };
        self.next_events_attempt = now + EVENT_RETRY_INTERVAL;
        let changed = self.inventory_changed.clone();
        let repository = self.repository.clone();
        self.events_task = Some(tokio::spawn(async move {
            let filters = HashMap::from([(
                "type".into(),
                ["container", "image", "volume", "network"]
                    .map(str::to_owned)
                    .to_vec(),
            )]);
            let mut events = client.events(Some(EventsOptions {
                filters: Some(filters),
                ..Default::default()
            }));
            let mut storage_failed = false;
            while let Some(Ok(message)) = events.next().await {
                if message.action.as_deref().is_some_and(changes_inventory) {
                    changed.store(true, Ordering::Relaxed);
                }
                if let Some((nanos, event)) = docker_event(message) {
                    let result = repository.store_docker_event(nanos, &event).await;
                    if !storage_failed && let Err(error) = &result {
                        log::warn!("Could not record Docker events: {error}");
                    }
                    storage_failed = result.is_err();
                }
            }
        }));
    }

    async fn refresh_resources(&mut self, containers: &[ContainerRecord]) {
        if let Some(task) = self.resources_task.take_if(|task| task.is_finished()) {
            self.resources = task.await.ok();
        }
        let now = tokio::time::Instant::now();
        if self.resources_task.is_none()
            && now >= self.next_resources
            && let Some(client) = &self.client
        {
            self.next_resources = now + docker_resources::LIST_INTERVAL;
            let client = client.clone().with_timeout(docker_resources::LIST_TIMEOUT);
            let image_references = docker_resources::ImageReferences::from_containers(containers);
            // Large image inventories can outlast the one-second metrics poll.
            self.resources_task = Some(tokio::spawn(async move {
                let deadline = tokio::time::Instant::now() + docker_resources::LIST_TIMEOUT;
                docker_resources::list(&client, &image_references, deadline).await
            }));
        }
    }

    async fn refresh_disk_usage(&mut self, snapshot: &mut InventorySnapshot) {
        if let Some(task) = self.disk_usage_task.take_if(|task| task.is_finished()) {
            self.disk_usage = task.await.unwrap_or_default();
        }
        let now = tokio::time::Instant::now();
        let interval = if self.disk_usage_dirty {
            MIN_DISK_SCAN_INTERVAL
        } else {
            docker_resources::VOLUME_SIZE_INTERVAL
        };
        if self.disk_usage_task.is_none()
            && self
                .last_disk_scan
                .is_none_or(|last| now - last >= interval)
            && let Some(client) = &self.client
        {
            self.last_disk_scan = Some(now);
            self.disk_usage_dirty = false;
            let socket = self.socket.clone();
            let version = client.client_version();
            let image_references =
                docker_resources::ImageReferences::from_containers(&snapshot.containers);
            // Keep Docker's disk scan outside the one-second collection cycle.
            self.disk_usage_task = Some(tokio::spawn(async move {
                tokio::time::timeout(
                    docker_resources::VOLUME_SIZE_TIMEOUT,
                    docker_resources::disk_usage(&socket, version, &image_references),
                )
                .await
                .ok()
                .flatten()
                .unwrap_or_default()
            }));
        }
        let Some(resources) = snapshot.resources.as_mut() else {
            return;
        };
        resources.images_usage = self.disk_usage.image_summary;
        resources.volumes_usage = self.disk_usage.volume_summary;
        if let Some(volumes) = resources.volumes.as_mut() {
            for volume in &mut volumes.items {
                if let Some(usage) = self.disk_usage.volumes.get(&volume.id) {
                    volume.size_bytes = u64::try_from(usage.size).ok();
                    volume.unused = (usage.ref_count >= 0).then_some(usage.ref_count == 0);
                }
            }
        }
    }

    fn log_inventory_error(&mut self, error: String) {
        if self.last_error.as_ref() != Some(&error) {
            log::warn!("Docker inventory unavailable: {error}");
            self.last_error = Some(error);
        }
    }

    fn unavailable(&mut self, error: String) -> (Option<InventorySnapshot>, Vec<ContainerMetrics>) {
        self.log_inventory_error(error);
        self.client = None;
        self.host = None;
        if let Some(task) = self.events_task.take() {
            task.abort();
        }
        self.next_events_attempt = tokio::time::Instant::now();
        self.resources = None;
        if let Some(task) = self.resources_task.take() {
            task.abort();
        }
        self.next_resources = tokio::time::Instant::now();
        self.disk_usage = docker_resources::DiskUsage::default();
        if let Some(task) = self.disk_usage_task.take() {
            task.abort();
        }
        self.last_disk_scan = None;
        self.disk_usage_dirty = true;
        self.previous.clear();
        self.image_references.clear();
        (None, Vec::new())
    }
}

fn container_state(container: &ContainerSummary) -> ContainerState {
    use bollard::models::ContainerSummaryStateEnum as State;
    match container.state {
        Some(State::CREATED) => ContainerState::Created,
        Some(State::RUNNING) => ContainerState::Running,
        Some(State::PAUSED) => ContainerState::Paused,
        Some(State::RESTARTING) => ContainerState::Restarting,
        Some(State::EXITED) => ContainerState::Exited,
        Some(State::DEAD) => ContainerState::Dead,
        Some(State::REMOVING) => ContainerState::Removing,
        _ => ContainerState::Unspecified,
    }
}

fn container_health(container: &ContainerSummary) -> ContainerHealth {
    // Docker can report unhealthy when it shuts down a container's health monitor.
    if container_state(container) != ContainerState::Running {
        return ContainerHealth::Unspecified;
    }

    use bollard::models::ContainerSummaryHealthStatusEnum as Health;
    match container.health.as_ref().and_then(|health| health.status) {
        Some(Health::HEALTHY) => ContainerHealth::Healthy,
        Some(Health::UNHEALTHY) => ContainerHealth::Unhealthy,
        Some(Health::STARTING) => ContainerHealth::Starting,
        Some(Health::NONE) => ContainerHealth::None,
        _ => {
            // Older Docker APIs report health only in the summary status text.
            let suffix = container
                .status
                .as_deref()
                .and_then(|status| status.rsplit_once(" ("))
                .and_then(|(_, suffix)| suffix.strip_suffix(')'));
            match suffix {
                Some("healthy") => ContainerHealth::Healthy,
                Some("unhealthy") => ContainerHealth::Unhealthy,
                Some("health: starting") => ContainerHealth::Starting,
                _ => ContainerHealth::Unspecified,
            }
        }
    }
}

fn container_record(container: &ContainerSummary) -> ContainerRecord {
    let mut ports: Vec<_> = container
        .ports
        .iter()
        .flatten()
        .filter_map(|port| {
            Some(PublishedPort {
                ip: port.ip.as_deref()?.parse::<IpAddr>().ok()?.to_string(),
                port: u32::from(port.public_port?),
                protocol: port
                    .typ
                    .map(|protocol| protocol.to_string())
                    .unwrap_or_default(),
            })
        })
        .collect();
    sort_ports(&mut ports);
    ContainerRecord {
        docker_id: container.id.clone().unwrap_or_default(),
        name: container
            .names
            .as_ref()
            .and_then(|names| names.first())
            .map(|name| name.trim_start_matches('/').to_owned())
            .unwrap_or_default(),
        image_reference: container.image.clone().unwrap_or_default(),
        image_id: container.image_id.clone().unwrap_or_default(),
        nodeye_agent: docker_identity::is_agent(
            container.id.as_deref(),
            container.image.as_deref(),
            container.labels.as_ref(),
        ),
        state: container_state(container).into(),
        health: container_health(container).into(),
        ports,
        addresses: container
            .network_settings
            .as_ref()
            .and_then(|settings| settings.networks.as_ref())
            .map_or_else(Vec::new, container_addresses),
        ..ContainerRecord::default()
    }
}

fn container_addresses(networks: &HashMap<String, EndpointSettings>) -> Vec<ContainerAddress> {
    let mut addresses: Vec<_> = networks
        .iter()
        .flat_map(|(network, endpoint)| {
            [
                endpoint.ip_address.as_deref(),
                endpoint.global_ipv6_address.as_deref(),
            ]
            .into_iter()
            .flatten()
            .filter_map(move |value| {
                let ip = value.parse::<IpAddr>().ok()?;
                (!ip.is_unspecified()).then(|| ContainerAddress {
                    network: network[..network.floor_char_boundary(384)].to_owned(),
                    ip: ip.to_string(),
                })
            })
        })
        .collect();
    addresses.sort_unstable_by(|left, right| {
        (&left.network, &left.ip).cmp(&(&right.network, &right.ip))
    });
    addresses.dedup();
    addresses
}

fn started_at(inspection: Option<&ContainerInspectResponse>) -> Option<Timestamp> {
    let timestamp: Timestamp = inspection?
        .state
        .as_ref()?
        .started_at
        .as_deref()?
        .parse()
        .ok()?;
    // Docker uses January 1, year 1 for containers that have never started.
    (timestamp.seconds > -62_135_596_800).then_some(timestamp)
}

fn sort_ports(ports: &mut Vec<PublishedPort>) {
    ports.sort_unstable_by(|left, right| {
        (&left.ip, left.port, &left.protocol).cmp(&(&right.ip, right.port, &right.protocol))
    });
    ports.dedup();
}

fn enrich_record(record: &mut ContainerRecord, inspection: &ContainerInspectResponse) {
    if record.addresses.is_empty()
        && let Some(networks) = inspection
            .network_settings
            .as_ref()
            .and_then(|settings| settings.networks.as_ref())
    {
        record.addresses = container_addresses(networks);
    }
    // Docker may omit active port mappings from the summary of a stopped container.
    if record.ports.is_empty()
        && let Some(bindings) = inspection
            .host_config
            .as_ref()
            .and_then(|host| host.port_bindings.as_ref())
    {
        record.ports = bindings
            .iter()
            .flat_map(|(port, bindings)| {
                bindings.iter().flatten().filter_map(move |binding| {
                    let (_, protocol) = port.split_once('/')?;
                    let ip = binding
                        .host_ip
                        .as_deref()
                        .filter(|ip| !ip.is_empty())
                        .unwrap_or("0.0.0.0");
                    let port = binding.host_port.as_deref()?.parse::<u16>().ok()?;
                    (port > 0).then_some(PublishedPort {
                        ip: ip.parse::<IpAddr>().ok()?.to_string(),
                        port: port.into(),
                        protocol: protocol.to_owned(),
                    })
                })
            })
            .collect();
        sort_ports(&mut record.ports);
    }
    record.started_at = started_at(Some(inspection));
    record.restart_count = inspection
        .restart_count
        .and_then(|count| count.try_into().ok());
    if matches!(
        record.state(),
        ContainerState::Exited | ContainerState::Dead
    ) && let Some(code) = inspection.state.as_ref().and_then(|state| state.exit_code)
    {
        record.exit_code = i32::try_from(code).ok();
    }
}

fn has_stats(state: ContainerState) -> bool {
    matches!(state, ContainerState::Running | ContainerState::Paused)
}

async fn sample_container(
    client: &Docker,
    index: usize,
    id: &str,
    state: ContainerState,
) -> (
    usize,
    Option<ContainerInspectResponse>,
    Option<ContainerStatsResponse>,
) {
    let stats = async {
        if !has_stats(state) {
            return None;
        }
        let samples = client.stats(
            id,
            Some(StatsOptions {
                stream: false,
                one_shot: true,
            }),
        );
        tokio::pin!(samples);
        samples.next().await?.ok()
    };
    let (inspection, stats) = tokio::join!(client.inspect_container(id, None), stats);
    (index, inspection.ok(), stats)
}

fn container_metrics(
    record: &ContainerRecord,
    stats: ContainerStatsResponse,
    previous: Option<&Counters>,
) -> (ContainerMetrics, Counters) {
    let started_at = record.started_at;
    let previous = previous.filter(|old| old.started_at == started_at);
    let now = Instant::now();
    let cpu = stats.cpu_stats.as_ref().and_then(cpu_counters);
    let host_cpu_percent = cpu
        .zip(previous.and_then(|old| old.cpu))
        .and_then(|(current, previous)| current.host_percent_since(previous));
    let network = stats.networks.map(|interfaces| {
        let interfaces = interfaces
            .into_iter()
            .filter_map(|(name, stats)| {
                Some(InterfaceMetrics {
                    name,
                    received_bytes: stats.rx_bytes?,
                    transmitted_bytes: stats.tx_bytes?,
                    ..InterfaceMetrics::default()
                })
            })
            .collect();
        NetworkSample::new(now, interfaces)
    });
    let block_io = stats
        .blkio_stats
        .and_then(|stats| stats.io_service_bytes_recursive)
        .map(|entries| {
            let mut metrics = BlockIoMetrics::default();
            let mut available = false;
            for entry in entries {
                match (entry.op.as_deref(), entry.value) {
                    (Some(op), Some(value)) if op.eq_ignore_ascii_case("read") => {
                        metrics.read_bytes = metrics.read_bytes.saturating_add(value);
                        available = true;
                    }
                    (Some(op), Some(value)) if op.eq_ignore_ascii_case("write") => {
                        metrics.write_bytes = metrics.write_bytes.saturating_add(value);
                        available = true;
                    }
                    _ => {}
                }
            }
            (metrics, available)
        });
    let disk = block_io
        .filter(|(_, available)| *available)
        .map(|(counters, _)| (counters, now));
    let disk_io = disk
        .as_ref()
        .zip(previous.and_then(|old| old.disk.as_ref()))
        .and_then(|(current, previous)| disk_rates(current, previous));
    let metrics = ContainerMetrics {
        docker_id: record.docker_id.clone(),
        name: (!record.name.is_empty()).then(|| record.name.clone()),
        host_cpu_percent,
        cpu_percent: host_cpu_percent
            .zip(cpu.and_then(|counters| counters.logical_cpus))
            .map(|(percent, cores)| percent * f64::from(cores)),
        memory: stats.memory_stats.and_then(|memory| {
            let used = memory.usage?;
            let inactive = memory
                .stats
                .as_ref()
                .and_then(|stats| {
                    stats
                        .get("total_inactive_file")
                        .or_else(|| stats.get("inactive_file"))
                })
                .copied()
                .unwrap_or_default();
            Some(MemoryMetrics {
                used_bytes: used.checked_sub(inactive).unwrap_or(used),
                capacity_bytes: memory.limit.filter(|limit| *limit > 0)?,
            })
        }),
        network: network
            .as_ref()
            .map(|network| network.metrics(previous.and_then(|old| old.network.as_ref()))),
        block_io: block_io.map(|(counters, _)| counters),
        disk_io,
        // Both gateways use the enclosing metric batch's timestamp.
        observed_at: None,
    };
    (
        metrics,
        Counters {
            started_at,
            cpu,
            network,
            disk,
        },
    )
}

fn disk_rates(
    (current, time): &(BlockIoMetrics, Instant),
    (previous, previous_time): &(BlockIoMetrics, Instant),
) -> Option<DiskRates> {
    let seconds = time.checked_duration_since(*previous_time)?.as_secs_f64();
    if seconds == 0.0 {
        return None;
    }
    Some(DiskRates {
        read_bytes_per_second: current.read_bytes.checked_sub(previous.read_bytes)? as f64
            / seconds,
        write_bytes_per_second: current.write_bytes.checked_sub(previous.write_bytes)? as f64
            / seconds,
    })
}

fn cpu_counters(stats: &ContainerCpuStats) -> Option<CpuCounters> {
    let usage = stats.cpu_usage.as_ref()?;
    let logical_cpus = stats.online_cpus.filter(|cores| *cores > 0).or_else(|| {
        u32::try_from(usage.percpu_usage.as_ref()?.len())
            .ok()
            .filter(|cores| *cores > 0)
    });
    Some(CpuCounters {
        container: usage.total_usage?,
        system: stats.system_cpu_usage?,
        logical_cpus,
    })
}

#[cfg(test)]
mod tests {
    use std::{
        future::pending,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };

    use axum::{Json, Router, routing::get};
    use bollard::{API_DEFAULT_VERSION, Docker, models::ContainerSummary};
    use nodeye_agent::protocol::{
        BlockIoMetrics, ContainerHealth, ContainerState, DockerHost, DockerResources,
    };
    use prost_types::Timestamp;
    use tokio::{net::UnixListener, time::Instant};

    use super::{CpuCounters, DockerSampler, container_record, disk_rates, enrich_record};
    use crate::config::Config;

    #[test]
    fn container_addresses_include_assigned_ipv4_and_ipv6() {
        let summary = serde_json::from_value(serde_json::json!({
            "NetworkSettings": {"Networks": {
                "edge": {"IPAddress": "172.22.0.10", "GlobalIPv6Address": "fd00:0::10"},
                "host": {"IPAddress": "", "Gateway": "172.22.0.1"},
                "invalid": {"IPAddress": "0.0.0.0", "GlobalIPv6Address": "bad"}
            }}
        }))
        .unwrap();
        let record = container_record(&summary);
        let addresses: Vec<_> = record
            .addresses
            .iter()
            .map(|address| (address.network.as_str(), address.ip.as_str()))
            .collect();
        assert_eq!(addresses, [("edge", "172.22.0.10"), ("edge", "fd00::10")]);

        let inspection = serde_json::from_value(serde_json::json!({
            "NetworkSettings": {"Networks": {"fallback": {"IPAddress": "172.24.0.2"}}}
        }))
        .unwrap();
        let mut record = container_record(&ContainerSummary::default());
        enrich_record(&mut record, &inspection);
        assert_eq!(record.addresses[0].network, "fallback");
        assert_eq!(record.addresses[0].ip, "172.24.0.2");
    }

    #[test]
    fn docker_inventory_reads_health_from_modern_and_legacy_summaries() {
        for (status, structured, expected) in [
            ("Up 5 seconds (unhealthy)", None, ContainerHealth::Unhealthy),
            ("Up 5 seconds (healthy)", None, ContainerHealth::Healthy),
            (
                "Up 5 seconds (health: starting)",
                None,
                ContainerHealth::Starting,
            ),
            ("Up 5 seconds", None, ContainerHealth::Unspecified),
            (
                "Up 5 seconds (unhealthy)",
                Some("healthy"),
                ContainerHealth::Healthy,
            ),
            (
                "Up 5 seconds (unhealthy)",
                Some("none"),
                ContainerHealth::None,
            ),
        ] {
            let mut json = serde_json::json!({"State": "running", "Status": status});
            if let Some(health) = structured {
                json["Health"] = serde_json::json!({"Status": health});
            }
            let summary = serde_json::from_value(json).unwrap();
            assert_eq!(container_record(&summary).health(), expected, "{status}");
        }
    }

    #[test]
    fn stopped_container_does_not_report_health() {
        let inspection = serde_json::from_value(serde_json::json!({
            "State": {"Status": "exited", "ExitCode": 1, "Health": {"Status": "unhealthy"}}
        }))
        .unwrap();
        for health in [None, Some("none"), Some("unhealthy")] {
            let mut summary =
                serde_json::json!({"State": "exited", "Status": "Exited (1) 5 seconds ago"});
            if let Some(health) = health {
                summary["Health"] = serde_json::json!({"Status": health});
            }
            let summary = serde_json::from_value(summary).unwrap();
            let mut record = container_record(&summary);
            enrich_record(&mut record, &inspection);
            assert_eq!(record.state(), ContainerState::Exited);
            assert_eq!(record.health(), ContainerHealth::Unspecified);
            assert_eq!(record.exit_code, Some(1));
        }
    }

    #[tokio::test]
    async fn inventory_timeout_preserves_client_and_refresh_schedule() {
        let directory = tempfile::tempdir_in("/tmp").unwrap();
        let socket = directory.path().join("docker.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let first_request = Arc::new(AtomicBool::new(true));
        let app = Router::new().route(
            "/containers/json",
            get({
                let first_request = first_request.clone();
                move || async move {
                    if first_request.swap(false, Ordering::Relaxed) {
                        pending::<()>().await;
                    }
                    Json(Vec::<ContainerSummary>::new())
                }
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let repository =
            crate::repository::Repository::open(&directory.path().join("agent.sqlite"), 30)
                .await
                .unwrap();
        let mut sampler = DockerSampler::new(&Config::default(), Arc::default(), repository);
        sampler.socket = socket.to_str().unwrap().into();
        sampler.client =
            Some(Docker::connect_with_unix(&sampler.socket, 1, API_DEFAULT_VERSION).unwrap());
        sampler.host = Some(DockerHost::default());
        sampler.resources = Some(DockerResources::default());
        let now = Instant::now();
        let next_refresh = now + Duration::from_secs(10);
        sampler.next_events_attempt = next_refresh;
        sampler.next_resources = next_refresh;
        sampler.last_disk_scan = Some(now);
        sampler.disk_usage_dirty = false;

        let (inventory, metrics) = sampler
            .poll(now + Duration::from_millis(500), Timestamp::default())
            .await;
        assert!(
            !first_request.load(Ordering::Relaxed),
            "the list request never reached the fixture: {:?}",
            sampler.last_error
        );
        assert!(inventory.is_none());
        assert!(metrics.is_empty());

        let (inventory, _) = sampler
            .poll(
                Instant::now() + Duration::from_secs(2),
                Timestamp::default(),
            )
            .await;
        let inventory = inventory.expect("the next poll should reuse the Docker client");
        assert!(inventory.docker_host.is_some());
        assert!(inventory.resources.is_some());
        assert_eq!(sampler.next_resources, next_refresh);
        assert_eq!(sampler.last_disk_scan, Some(now));
        assert!(sampler.last_error.is_none());
        server.abort();
    }

    #[test]
    fn docker_cpu_measures_host_capacity_from_counter_deltas() {
        let before = CpuCounters {
            container: 100,
            system: 400,
            logical_cpus: None,
        };
        let after = CpuCounters {
            container: 200,
            system: 800,
            logical_cpus: None,
        };
        assert_eq!(after.host_percent_since(before), Some(25.0));
        assert_eq!(before.host_percent_since(after), None);
        assert_eq!(after.host_percent_since(after), None);
    }

    #[test]
    fn docker_disk_rates_use_elapsed_time_and_skip_counter_resets() {
        let time = std::time::Instant::now();
        let before = (
            BlockIoMetrics {
                read_bytes: 1000,
                write_bytes: 500,
            },
            time,
        );
        let after = (
            BlockIoMetrics {
                read_bytes: 6000,
                write_bytes: 3500,
            },
            time + Duration::from_secs(2),
        );
        let rates = disk_rates(&after, &before).unwrap();
        assert_eq!(rates.read_bytes_per_second, 2500.0);
        assert_eq!(rates.write_bytes_per_second, 1500.0);
        assert!(disk_rates(&after, &after).is_none());
        assert!(disk_rates(&(before.0, after.1 + Duration::from_secs(1)), &after).is_none());
    }
}

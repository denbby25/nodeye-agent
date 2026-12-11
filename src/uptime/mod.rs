mod checks;
mod reports;

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use axum::{
    Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::get,
};
use bollard::{API_DEFAULT_VERSION, Docker};
use chrono::Utc;
use nodeye_agent::protocol::{AgentFrame, UptimeMonitor, UptimeResult, agent_frame::Payload};
use serde::Deserialize;
use tokio::{
    net::TcpListener,
    sync::{mpsc, watch},
    task::{JoinHandle, JoinSet},
    time::{self, Instant},
};
use uuid::Uuid;

pub(crate) use reports::PendingReports;

use crate::{
    config::Config,
    uptime_settings::{INTERVAL_SECONDS, Kind, MAX_MONITORS, MAX_SETTINGS_BYTES, Settings},
};

const MAX_BUFFER: usize = 512;
const CONCURRENCY: usize = 16;

pub struct Uptime {
    assignments: watch::Sender<Vec<UptimeMonitor>>,
    results: Mutex<Results>,
    push: Mutex<HashMap<String, Option<(Instant, bool)>>>,
    push_enabled: AtomicBool,
}

#[derive(Default)]
struct Results {
    sequence: u64,
    pending: VecDeque<UptimeResult>,
}

struct Check {
    version: i32,
    target: String,
    settings: Settings,
    interval: Duration,
    next: Instant,
    running: bool,
    failures: u32,
    health: Health,
    recovered_once: bool,
    members: Vec<Uuid>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Health {
    Pending,
    Up,
    Down,
}

type Finished = (Uuid, i32, checks::Outcome, i64);

impl Uptime {
    pub fn start(config: &Config, pending: PendingReports) -> (Arc<Self>, JoinHandle<()>) {
        let (assignments, changes) = watch::channel(Vec::new());
        let sequence = pending.results.last().map_or(0, |report| report.sequence);
        let uptime = Arc::new(Self {
            assignments,
            results: Mutex::new(Results {
                sequence,
                pending: pending.results.into(),
            }),
            push: Mutex::default(),
            push_enabled: AtomicBool::new(false),
        });
        let docker = Docker::connect_with_socket(
            &config.docker_socket.to_string_lossy(),
            30,
            API_DEFAULT_VERSION,
        )
        .ok();
        let task = tokio::spawn(uptime.clone().run(changes, checks::Clients::new(docker)));
        (uptime, task)
    }

    pub async fn checkpoint(&self, config: &Config, enrollment: String) -> std::io::Result<()> {
        let pending = {
            let mut results = self.results.lock().expect("uptime buffer");
            PendingReports {
                enrollment,
                results: std::mem::take(&mut results.pending).into(),
            }
        };
        pending.save(&config.database_path).await
    }

    pub async fn listen(self: &Arc<Self>, config: &Config) -> Option<String> {
        let bind = config.uptime_push_bind?;
        let listener = match TcpListener::bind(bind).await {
            Ok(listener) => listener,
            Err(error) => {
                log::error!("Could not start the uptime push listener: {error}");
                return None;
            }
        };
        let address = listener.local_addr().ok()?;
        self.push_enabled.store(true, Ordering::Relaxed);
        let router = Router::new()
            .route("/uptime/push/{token}", get(push).post(push))
            .with_state(self.clone());
        tokio::spawn(async move {
            log::info!("Listening for uptime pushes on {address}");
            if let Err(error) = axum::serve(listener, router).await {
                log::error!("Uptime push listener stopped: {error}");
            }
        });
        config
            .uptime_push_url
            .clone()
            .or_else(|| (!address.ip().is_unspecified()).then(|| format!("http://{address}")))
    }

    pub fn replace(&self, assignments: Vec<UptimeMonitor>) {
        if assignments.len() > MAX_MONITORS {
            log::warn!("Ignored an uptime assignment batch that exceeded {MAX_MONITORS} monitors");
            return;
        }
        self.assignments.send_if_modified(|last| {
            if *last == assignments {
                return false;
            }
            *last = assignments;
            true
        });
    }

    pub fn revoke(&self) {
        self.replace(Vec::new());
        self.results.lock().expect("uptime buffer").pending.clear();
        self.push.lock().expect("uptime push monitors").clear();
    }

    pub fn acknowledge(&self, through: u64) {
        let mut results = self.results.lock().expect("uptime buffer");
        while results
            .pending
            .front()
            .is_some_and(|item| item.sequence <= through)
        {
            results.pending.pop_front();
        }
    }

    pub fn forward(&self, sender: &mpsc::Sender<AgentFrame>, sent: &mut u64) {
        let results = self.results.lock().expect("uptime buffer");
        let after = *sent;
        for result in results
            .pending
            .iter()
            .filter(|value| value.sequence > after)
            .take(8)
        {
            if sender.capacity() < 16
                || sender
                    .try_send(AgentFrame {
                        payload: Some(Payload::UptimeResult(result.clone())),
                    })
                    .is_err()
            {
                return;
            }
            *sent = result.sequence;
        }
    }

    async fn run(
        self: Arc<Self>,
        mut changes: watch::Receiver<Vec<UptimeMonitor>>,
        clients: checks::Clients,
    ) {
        let clients = Arc::new(clients);
        let mut ticks = time::interval(Duration::from_millis(250));
        ticks.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        let mut jobs = JoinSet::<Finished>::new();
        let mut checks: HashMap<Uuid, Check> = HashMap::new();
        loop {
            tokio::select! {
                Ok(()) = changes.changed() => {
                    checks = self.reconcile(&changes.borrow_and_update(), checks);
                    log::debug!("Applied {} uptime monitor assignments", checks.len());
                }
                _ = ticks.tick() => {
                    let now = Instant::now();
                    let groups: Vec<_> = checks.iter().filter(|(_, check)| check.settings.kind == Kind::Group && check.next <= now)
                        .map(|(&id, check)| (id, group_outcome(&check.members, &checks))).collect();
                    for (id, outcome) in groups {
                        if let Some(check) = checks.get_mut(&id) {
                            self.finish(id, check, outcome, Utc::now().timestamp_millis());
                        }
                    }
                    let mut due: Vec<_> = checks.iter_mut().filter(|(_, check)| check.settings.kind != Kind::Group && !check.running && check.next <= now).collect();
                    due.sort_unstable_by_key(|(_, check)| check.next);
                    for (&id, check) in due.into_iter().take(CONCURRENCY.saturating_sub(jobs.len())) {
                        check.running = true;
                        let version = check.version;
                        let target = check.target.clone();
                        let settings = check.settings.clone();
                        let clients = clients.clone();
                        let passive = (settings.kind == Kind::Push).then(|| self.push_status(&target, check.interval));
                        jobs.spawn(async move {
                            let outcome = if let Some(up) = passive {
                                checks::Outcome::passive(up, "Push received", "No healthy push received")
                            } else {
                                clients.run(&target, &settings).await
                            };
                            (id, version, outcome, Utc::now().timestamp_millis())
                        });
                    }
                }
                Some(result) = jobs.join_next() => {
                    match result {
                        Ok((id, version, outcome, observed)) => {
                            if let Some(check) = checks.get_mut(&id).filter(|check| check.version == version) {
                                self.finish(id, check, outcome, observed);
                            }
                        }
                        Err(error) => {
                            log::error!("Uptime worker failed: {error}");
                            for check in checks.values_mut() {
                                check.running = false;
                            }
                            jobs.shutdown().await;
                        }
                    }
                }
            }
        }
    }

    fn reconcile(
        &self,
        definitions: &[UptimeMonitor],
        mut previous: HashMap<Uuid, Check>,
    ) -> HashMap<Uuid, Check> {
        let mut next = HashMap::new();
        let mut tokens = HashMap::new();
        let mut push = self.push.lock().expect("uptime push monitors");
        for definition in definitions {
            if definition.settings_json.len() > MAX_SETTINGS_BYTES
                || !INTERVAL_SECONDS.contains(&definition.interval_seconds)
            {
                continue;
            }
            let (Ok(id), Ok(settings)) = (
                Uuid::parse_str(&definition.id),
                serde_json::from_str::<Settings>(&definition.settings_json),
            ) else {
                continue;
            };
            if settings.validate(&definition.target).is_err() {
                log::warn!("Ignored invalid uptime monitor {id}");
                continue;
            }
            let interval = Duration::from_secs(u64::from(definition.interval_seconds));
            let is_push = settings.kind == Kind::Push;
            if is_push {
                if !self.push_enabled.load(Ordering::Relaxed) {
                    continue;
                }
                tokens.insert(
                    definition.target.clone(),
                    push.remove(&definition.target).flatten(),
                );
            }
            let entry = previous
                .remove(&id)
                .filter(|old| old.version == definition.version)
                .unwrap_or_else(|| Check {
                    version: definition.version,
                    target: definition.target.clone(),
                    members: settings
                        .members
                        .iter()
                        .filter_map(|id| Uuid::parse_str(id).ok())
                        .collect(),
                    settings,
                    interval,
                    next: Instant::now() + if is_push { interval } else { Duration::ZERO },
                    running: false,
                    failures: 0,
                    health: Health::Pending,
                    recovered_once: false,
                });
            next.insert(id, entry);
        }
        *push = tokens;
        next
    }

    fn push_status(&self, target: &str, interval: Duration) -> bool {
        self.push
            .lock()
            .expect("uptime push monitors")
            .get(target)
            .copied()
            .flatten()
            .is_some_and(|(time, up)| up && time.elapsed() <= interval)
    }

    fn finish(
        &self,
        id: Uuid,
        check: &mut Check,
        mut outcome: checks::Outcome,
        observed_millis: i64,
    ) {
        if check.settings.upside_down {
            outcome.invert();
        }
        let previous = check.health;
        check.running = false;
        if outcome.pending {
            check.health = Health::Pending;
            check.failures = 0;
            check.recovered_once = false;
        } else if outcome.latency_ms.is_some() {
            check.failures = 0;
            if check.health != Health::Down || check.recovered_once {
                check.health = Health::Up;
            }
            check.recovered_once = true;
        } else {
            check.failures = check.failures.saturating_add(1);
            check.recovered_once = false;
            if check.failures > check.settings.retries {
                check.health = Health::Down;
            }
        }
        match (previous, check.health) {
            (Health::Down, Health::Up) => log::info!("Uptime monitor {id} recovered"),
            (previous, Health::Down) if previous != Health::Down => {
                log::warn!(
                    "Uptime monitor {id} went down after {} failures",
                    check.failures
                );
            }
            (previous, health) if previous != health => {
                log::debug!("Uptime monitor {id} changed to {health:?}");
            }
            _ => {}
        }
        let wait = if (1..=check.settings.retries).contains(&check.failures) {
            Duration::from_secs(u64::from(check.settings.retry_interval))
        } else {
            check.interval
        };
        check.next = Instant::now() + wait;
        let mut results = self.results.lock().expect("uptime buffer");
        results.sequence += 1;
        if results.pending.len() == MAX_BUFFER {
            results.pending.pop_front();
        }
        let sequence = results.sequence;
        results.pending.push_back(UptimeResult {
            sequence,
            id: id.to_string(),
            version: check.version,
            observed_millis,
            latency_ms: outcome.latency_ms,
            message: outcome.message,
            certificate_days: outcome.certificate_days,
            pending: outcome.pending,
        });
    }
}

fn group_outcome(members: &[Uuid], checks: &HashMap<Uuid, Check>) -> checks::Outcome {
    let mut statuses = members
        .iter()
        .filter_map(|id| checks.get(id))
        .filter(|check| check.settings.kind != Kind::Group)
        .map(|check| check.health)
        .peekable();
    let empty = statuses.peek().is_none();
    let mut pending = empty;
    for health in statuses {
        match health {
            Health::Down => return checks::Outcome::passive(false, "", "A group member is down"),
            Health::Pending => pending = true,
            Health::Up => {}
        }
    }
    let mut outcome = checks::Outcome::passive(
        !pending,
        "All active group members are up",
        "Waiting for group member results",
    );
    outcome.pending = pending;
    outcome
}

#[derive(Deserialize)]
struct PushQuery {
    status: Option<String>,
}

async fn push(
    State(uptime): State<Arc<Uptime>>,
    Path(token): Path<String>,
    Query(query): Query<PushQuery>,
) -> StatusCode {
    let status = match query.status.as_deref() {
        None | Some("up") => true,
        Some("down") => false,
        _ => return StatusCode::BAD_REQUEST,
    };
    let mut monitors = uptime.push.lock().expect("uptime push monitors");
    match monitors.get_mut(&token) {
        Some(value) => {
            *value = Some((Instant::now(), status));
            StatusCode::NO_CONTENT
        }
        None => StatusCode::NOT_FOUND,
    }
}

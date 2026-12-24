#[cfg(any(target_os = "linux", test))]
mod flow;
#[cfg(any(target_os = "linux", test))]
mod history;
#[cfg(target_os = "linux")]
mod netlink;
mod query;
#[cfg(any(target_os = "linux", test))]
mod sockets;

use crate::config::Config;
use nodeye_agent::protocol::{ConnectionCollection, NetworkConnections, ReadNetworkConnections};
use sqlx::SqlitePool;
use std::sync::{
    Arc,
    atomic::{AtomicI32, AtomicI64, Ordering},
};

const MAX_ROWS: i64 = 500_000;
const RETENTION: i64 = 30 * 86_400_000_000;

#[derive(Default, Clone)]
pub(crate) struct Connections {
    pub(crate) pool: Option<SqlitePool>,
    pub(crate) history_path: std::path::PathBuf,
    collection: Arc<AtomicI32>,
    marker: Arc<AtomicI64>,
    history_start: Arc<AtomicI64>,
}

impl Connections {
    pub async fn start(config: &Config, enrollment: &str, journal: &SqlitePool) -> Self {
        let monitor = Self::default();
        if !config.monitor_host_network {
            monitor.set_collection(ConnectionCollection::Disabled);
            return monitor;
        }
        #[cfg(target_os = "linux")]
        {
            let mut path = config.database_path.as_os_str().to_owned();
            path.push(format!(".{enrollment}.connections.sqlite3"));
            let history_path = std::path::PathBuf::from(path);
            let db = async {
                let current =
                    crate::repository::history_files::current_path(journal, &history_path).await?;
                open(&current).await
            }
            .await;
            match db {
                Ok(pool) => {
                    let active = Self {
                        pool: Some(pool.clone()),
                        history_path,
                        ..monitor
                    };
                    tokio::spawn(active.clone().run(pool));
                    return active;
                }
                Err(error) => log::warn!("Connection history unavailable: {error}"),
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (enrollment, journal);
        monitor
    }

    fn set_collection(&self, state: ConnectionCollection) {
        if self.collection.swap(state as i32, Ordering::Relaxed) != state as i32 {
            self.marker.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn start_history_at(&self, micros: i64) {
        self.history_start.store(micros, Ordering::Release);
    }

    pub(crate) fn history_cleared(&self) {
        self.marker.fetch_add(1, Ordering::Relaxed);
    }

    pub fn revision(&self) -> i64 {
        self.marker.load(Ordering::Relaxed)
    }

    pub(crate) async fn prune_batch(&self, now: i64) -> Result<u64, sqlx::Error> {
        self.prune_to_limit(now, MAX_ROWS).await
    }

    async fn prune_to_limit(&self, now: i64, limit: i64) -> Result<u64, sqlx::Error> {
        let Some(pool) = &self.pool else { return Ok(0) };
        let mut tx = pool.begin().await?;
        let expired_events = sqlx::query(
            "DELETE FROM connection_event WHERE revision IN (
              SELECT revision FROM connection_event WHERE revision < ? ORDER BY revision LIMIT 1000
            )",
        )
        .bind(now - RETENTION)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        let excess_events = sqlx::query(
            "DELETE FROM connection_event WHERE revision IN (
              SELECT revision FROM connection_event ORDER BY revision
              LIMIT (SELECT min(1000,max(0,events-?)) FROM retention)
            )",
        )
        .bind(limit)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        let mut deleted = sqlx::query(
            "DELETE FROM connection WHERE revision IN
            (SELECT revision FROM connection WHERE revision < ? ORDER BY revision LIMIT 1000)",
        )
        .bind(now - RETENTION)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        deleted += sqlx::query(
            "DELETE FROM connection WHERE revision IN (
                SELECT revision FROM connection ORDER BY revision
                LIMIT (SELECT min(1000,max(0,retained-?)) FROM retention)
            )",
        )
        .bind(limit)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        deleted = deleted.max(expired_events + excess_events);
        if deleted > 0 {
            self.marker.fetch_add(1, Ordering::Relaxed);
        }
        Ok(deleted)
    }

    pub async fn read(
        &self,
        request: ReadNetworkConnections,
    ) -> Result<NetworkConnections, sqlx::Error> {
        let mut page = match &self.pool {
            Some(db) => query::read(db, request).await?,
            None => NetworkConnections::default(),
        };
        page.collection = self.collection.load(Ordering::Relaxed);
        Ok(page)
    }

    #[cfg(target_os = "linux")]
    async fn run(self, db: SqlitePool) {
        use std::time::Duration;
        use tokio::{sync::mpsc, time};
        let mut logged = false;
        loop {
            let (tx, rx) = mpsc::channel(4096);
            let listener = tokio::task::spawn_blocking(move || netlink::listen(&tx));
            let error = match self.write_batches(&db, rx).await {
                Ok(()) => listener
                    .await
                    .map_err(std::io::Error::other)
                    .and_then(|r| r)
                    .err()
                    .unwrap_or_else(|| std::io::ErrorKind::UnexpectedEof.into()),
                Err(error) => std::io::Error::other(error),
            };
            let denied = error.kind() == std::io::ErrorKind::PermissionDenied;
            if !logged
                || self.collection.load(Ordering::Relaxed) == ConnectionCollection::Active as i32
            {
                log::warn!("Conntrack monitoring unavailable: {error}");
                logged = true;
            }
            self.set_collection(if denied {
                ConnectionCollection::PermissionDenied
            } else {
                ConnectionCollection::Unavailable
            });
            // Re-subscribe and take a fresh dump after socket overflow, a
            // truncated/interrupted dump or a failed write.
            time::sleep(Duration::from_secs(if denied { 300 } else { 2 })).await;
        }
    }

    #[cfg(any(target_os = "linux", test))]
    async fn write_batches(
        &self,
        pool: &SqlitePool,
        mut rx: tokio::sync::mpsc::Receiver<history::Event>,
    ) -> Result<(), sqlx::Error> {
        use tokio::time::{Duration, Instant, MissedTickBehavior, interval_at};

        const BATCH_SIZE: usize = 256;
        let mut writer = history::Writer::new(self.history_start.clone());
        writer.revision = sqlx::query_scalar("SELECT coalesce(max(revision),0) FROM connection")
            .fetch_one(pool)
            .await?;
        writer.event_revision =
            sqlx::query_scalar("SELECT coalesce(max(revision),0) FROM connection_event")
                .fetch_one(pool)
                .await?;
        let mut batch = Vec::with_capacity(BATCH_SIZE);
        let second = Duration::from_secs(1);
        let mut flush = interval_at(Instant::now() + second, second);
        flush.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            let remaining = BATCH_SIZE - batch.len();
            tokio::select! {
                count = rx.recv_many(&mut batch, remaining) => {
                    if count == 0 && batch.is_empty() {
                        break;
                    }
                    if count > 0 && batch.len() < BATCH_SIZE {
                        continue;
                    }
                }
                _ = flush.tick() => {
                    if batch.is_empty() {
                        continue;
                    }
                }
            }
            let previous = writer.revision.max(writer.event_revision);
            writer.apply(pool, &batch).await?;
            let latest = writer.revision.max(writer.event_revision);
            if previous != latest {
                self.marker.store(latest, Ordering::Relaxed);
            }
            if batch.iter().any(|e| matches!(e, history::Event::End(_)))
                && self.collection.load(Ordering::Relaxed) != ConnectionCollection::Active as i32
            {
                self.set_collection(ConnectionCollection::Active);
                log::info!("Started conntrack monitoring");
            }
            batch.clear();
        }
        Ok(())
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) async fn open(
    path: &std::path::Path,
) -> Result<SqlitePool, Box<dyn std::error::Error + Send + Sync>> {
    use sqlx::sqlite::{
        SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous,
    };
    use std::time::Duration;
    tokio::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(path)
        .await?;
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .pragma("journal_size_limit", "4194304")
        .pragma("wal_autocheckpoint", "512")
        .busy_timeout(Duration::from_secs(2));
    let pool = SqlitePoolOptions::new()
        .max_connections(2)
        .connect_with(options)
        .await?;
    sqlx::migrate!("./connection-migrations").run(&pool).await?;
    Ok(pool)
}

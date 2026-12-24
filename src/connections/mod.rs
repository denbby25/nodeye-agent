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

    #[cfg(target_os = "linux")]
    async fn write_batches(
        &self,
        pool: &SqlitePool,
        mut rx: tokio::sync::mpsc::Receiver<history::Event>,
    ) -> Result<(), sqlx::Error> {
        let mut writer = history::Writer::new(self.history_start.clone());
        writer.revision = sqlx::query_scalar("SELECT coalesce(max(revision),0) FROM connection")
            .fetch_one(pool)
            .await?;
        let mut batch = Vec::with_capacity(256);
        while let Some(first) = rx.recv().await {
            batch.push(first);
            if rx.len() < 255 {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            while batch.len() < 256
                && let Ok(event) = rx.try_recv()
            {
                batch.push(event);
            }
            let previous = writer.revision;
            writer.apply(pool, &batch).await?;
            if previous != writer.revision {
                self.marker.store(writer.revision, Ordering::Relaxed);
            }
            if batch.iter().any(|e| matches!(e, history::Event::End))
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
    let mut migrations = sqlx::migrate!("./connection-migrations");
    if let Err(error) = migrations.run(&pool).await {
        // The rollback retired status history and event tracking. Their schemas
        // are additive, so the original connection table is still usable.
        if !matches!(error, sqlx::migrate::MigrateError::VersionMissing(3 | 4)) {
            return Err(error.into());
        }
        let versions: Vec<i64> = sqlx::query_scalar("SELECT version FROM _sqlx_migrations")
            .fetch_all(&pool)
            .await?;
        if versions
            .iter()
            .any(|&v| !migrations.version_exists(v) && !matches!(v, 3 | 4))
        {
            return Err(error.into());
        }
        migrations.set_ignore_missing(true).run(&pool).await?;
    }
    Ok(pool)
}

//! Full prunes switch the active SQLite files in one journal commit. The
//! collection pools keep their identity, including in existing worker tasks.

use std::{
    io,
    path::{Path, PathBuf},
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

use nodeye_agent::protocol::DockerPruneResult;
use prost::Message;
use sqlx::{
    Connection, Sqlite, SqliteConnection, SqlitePool,
    migrate::Migrator,
    pool::PoolConnection,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};
use tokio::fs;

use super::{Repository, now_millis};

pub(crate) fn sibling(path: &Path, suffix: &str) -> PathBuf {
    if path == Path::new(":memory:") {
        return path.to_owned();
    }
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

pub(crate) async fn open_state(
    path: &Path,
    migrations: Migrator,
) -> Result<SqlitePool, sqlx::Error> {
    if path != Path::new(":memory:") {
        fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(path)
            .await?;
    }
    let db = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(path)
                .journal_mode(SqliteJournalMode::Wal)
                .busy_timeout(Duration::from_secs(2)),
        )
        .await?;
    migrations.run(&db).await?;
    Ok(db)
}

fn key(base: &Path) -> &[u8] {
    base.file_name().unwrap_or_default().as_encoded_bytes()
}

fn slot(base: &Path, alternate: bool) -> PathBuf {
    if alternate {
        sibling(base, ".alternate")
    } else {
        base.to_owned()
    }
}

// Only unlink the inactive file marked by our own journal. Never unlink a
// live database, even if a previous prune was interrupted during cleanup.
async fn cleanup(journal: &SqlitePool, base: &Path, alternate: bool) -> Result<(), sqlx::Error> {
    let retired = slot(base, !alternate);
    for suffix in ["-wal", "-shm", "-journal", ""] {
        match fs::remove_file(sibling(&retired, suffix)).await {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    sqlx::query("UPDATE history_file SET cleanup=false WHERE name=? AND alternate=?")
        .bind(key(base))
        .bind(alternate)
        .execute(journal)
        .await?;
    Ok(())
}

pub(crate) async fn current_path(
    journal: &SqlitePool,
    base: &Path,
) -> Result<PathBuf, sqlx::Error> {
    let record: Option<(bool, bool)> =
        sqlx::query_as("SELECT alternate,cleanup FROM history_file WHERE name=?")
            .bind(key(base))
            .fetch_optional(journal)
            .await?;
    let Some((alternate, pending)) = record else {
        return Ok(base.to_owned());
    };
    let current = slot(base, alternate);
    fs::metadata(&current).await?;
    if pending {
        cleanup(journal, base, alternate).await?;
        log::info!("Completed deferred history database cleanup");
    }
    Ok(current)
}

struct Replacement<'a> {
    base: &'a Path,
    pool: &'a SqlitePool,
    alternate: bool,
    options: SqliteConnectOptions,
    held: Vec<PoolConnection<Sqlite>>,
    count: &'static str,
}

impl<'a> Replacement<'a> {
    async fn prepare(
        journal: &SqlitePool,
        base: &'a Path,
        pool: &'a SqlitePool,
        migrations: Migrator,
        count: &'static str,
    ) -> Result<Self, sqlx::Error> {
        let current = current_path(journal, base).await?;
        if current != pool.connect_options().get_filename() || base == Path::new(":memory:") {
            return Err(sqlx::Error::Protocol("Invalid active history file".into()));
        }
        let alternate = current == base;
        let next = slot(base, alternate);
        // Journal the inactive slot before creating it so interruption during
        // migrations can be recovered without guessing which file is live.
        for suffix in ["", "-wal", "-shm", "-journal"] {
            if fs::try_exists(sibling(&next, suffix)).await? {
                return Err(io::Error::from(io::ErrorKind::AlreadyExists).into());
            }
        }
        sqlx::query(
            "INSERT INTO history_file(name,cleanup) VALUES(?,true)
             ON CONFLICT(name) DO UPDATE SET cleanup=true",
        )
        .bind(key(base))
        .execute(journal)
        .await?;
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&next)
            .await?;
        let options = (*pool.connect_options())
            .clone()
            .filename(next)
            .create_if_missing(false);
        let fresh = pool.options().clone().connect_with(options.clone()).await?;
        let migrated = migrations.run(&fresh).await;
        fresh.close().await;
        migrated?;
        Ok(Self {
            base,
            pool,
            alternate,
            options,
            held: Vec::new(),
            count,
        })
    }

    // Holding every permit gates all readers and writers, including tasks
    // which already cloned the pool. No database is renamed while open.
    async fn pause(&mut self) -> Result<u64, sqlx::Error> {
        for _ in 0..self.pool.options().get_max_connections() {
            self.held.push(self.pool.acquire().await?);
        }
        let count: i64 = sqlx::query_scalar(self.count)
            .fetch_one(&mut *self.held[0])
            .await?;
        Ok(count as u64)
    }

    fn activate(self) -> Retired {
        self.pool.set_connect_options(self.options);
        Retired {
            base: self.base.to_owned(),
            alternate: self.alternate,
            connections: self.held.into_iter().map(PoolConnection::detach).collect(),
        }
    }
}

struct Retired {
    base: PathBuf,
    alternate: bool,
    connections: Vec<SqliteConnection>,
}

impl Retired {
    async fn remove(self, journal: &SqlitePool) -> Result<(), sqlx::Error> {
        for connection in self.connections {
            connection.close().await?;
        }
        cleanup(journal, &self.base, self.alternate).await
    }
}

impl Repository {
    pub(super) async fn clear_history(
        &self,
        result: &mut DockerPruneResult,
    ) -> Result<(), sqlx::Error> {
        // Only another full clear needs to wait for previous file disposal.
        let cleanup_guard = self.history_cleanup.clone().lock_owned().await;
        let metrics = Replacement::prepare(
            &self.journal,
            &self.history_path,
            &self.pool,
            sqlx::migrate!(),
            "SELECT metrics+charts+samples+spans+docker_events FROM agent_data_counts WHERE id=1",
        )
        .await?;
        let mut files = vec![metrics];
        if let Some(events) = &self.events {
            files.push(
                Replacement::prepare(
                    &self.journal,
                    &events.history_path,
                    &events.db,
                    sqlx::migrate!("./event-migrations"),
                    "SELECT coalesce(sum(retained),0) FROM event_limit",
                )
                .await?,
            );
        }
        if let Some(pool) = &self.connections.pool {
            files.push(
                Replacement::prepare(
                    &self.journal,
                    &self.connections.history_path,
                    pool,
                    sqlx::migrate!("./connection-migrations"),
                    "SELECT retained FROM retention",
                )
                .await?,
            );
        }

        let mut rows = 0;
        for file in &mut files {
            rows += file.pause().await?;
        }
        let cutoff = now_millis();
        let mut completed = result.clone();
        completed.history_rows_removed = Some(rows);
        completed.rejection.clear();
        let mut tx = self.journal.begin().await?;
        for file in &files {
            sqlx::query(
                "UPDATE history_file SET alternate=? WHERE name=? AND alternate<>? RETURNING name",
            )
            .bind(file.alternate)
            .bind(key(file.base))
            .bind(file.alternate)
            .fetch_one(&mut *tx)
            .await?;
        }
        sqlx::query("UPDATE docker_prune SET result=? WHERE id=? AND result IS NULL RETURNING id")
            .bind(completed.encode_to_vec())
            .bind(&result.request_id)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;

        // No fallible or asynchronous work between commit and switching all
        // pools. Queued writers recheck their timestamps on the new files.
        *result = completed;
        self.history_start.store(cutoff, Ordering::Release);
        if let Some(events) = &self.events {
            events.start_history_at(cutoff);
            events.history_cleared();
        }
        self.connections.start_history_at(cutoff * 1_000);
        self.connections.history_cleared();
        let retired: Vec<_> = files.into_iter().map(Replacement::activate).collect();
        // Filesystem block reclamation can take seconds on a slow volume.
        // The durable cleanup flag also covers a shutdown during disposal.
        let journal = self.journal.clone();
        let id = result.request_id.clone();
        tokio::spawn(async move {
            let _guard = cleanup_guard;
            let started = Instant::now();
            let total = retired.len();
            let mut removed = 0;
            for file in retired {
                match file.remove(&journal).await {
                    Ok(()) => removed += 1,
                    Err(error) => {
                        log::warn!("Agent history prune {id} deferred database cleanup: {error}")
                    }
                }
            }
            log::info!(
                "Agent history prune {id} removed {removed}/{total} retired databases in {:.2} ms",
                started.elapsed().as_secs_f64() * 1_000.0
            );
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodeye_agent::protocol::DockerPrune;
    use uuid::Uuid;

    #[tokio::test]
    async fn file_switch_and_result_survive_restart_and_a_second_clear()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let base = dir.path().join("agent.sqlite3");
        let mut repo = Repository::open(&base, 30).await?;
        assert!(repo.claim_operation("running", b"work").await?);
        for alternate in [true, false] {
            let id = Uuid::new_v4().to_string();
            assert!(repo.claim_prune(&id).await?);
            let result = repo
                .prune_history(
                    DockerPrune {
                        clear_agent_data: true,
                        ..Default::default()
                    },
                    id.clone(),
                )
                .await;
            assert!(result.rejection.is_empty(), "{result:?}");
            assert_eq!(result.history_rows_removed, Some(u64::from(!alternate)));
            drop(repo.history_cleanup.lock().await);
            let current = slot(&base, alternate);
            let retired = slot(&base, !alternate);
            assert_eq!(repo.pool.connect_options().get_filename(), current);
            assert!(!retired.try_exists()?);
            sqlx::query("INSERT INTO metric_batches(observed_at_millis,batch) VALUES(?,X'01')")
                .bind(now_millis())
                .execute(&repo.pool)
                .await?;
            repo.pool.close().await;

            // Simulate a shutdown after activation but before unlinking.
            fs::write(&retired, b"old").await?;
            sqlx::query("UPDATE history_file SET cleanup=true")
                .execute(&repo.journal)
                .await?;
            repo.journal.close().await;
            repo = Repository::open(&base, 30).await?;
            assert!(!retired.try_exists()?);
            assert_eq!(repo.agent_data(false).await?.metrics.unwrap().rows, 1);
            assert_eq!(repo.prune_result(&id).await?, Some(result));
            assert!(!repo.claim_prune(&id).await?);
            assert_eq!(
                repo.operation("running").await?,
                Some((b"work".to_vec(), None))
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn failed_switch_keeps_live_history_and_disposes_only_staged_files()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let base = dir.path().join("agent.sqlite3");
        let repo = Repository::open(&base, 30).await?;
        sqlx::query("INSERT INTO metric_batches(observed_at_millis,batch) VALUES(?,X'01')")
            .bind(now_millis())
            .execute(&repo.pool)
            .await?;
        let next = slot(&base, true);
        fs::write(&next, b"unrelated").await?;
        let mut result = DockerPruneResult {
            request_id: Uuid::new_v4().to_string(),
            ..Default::default()
        };
        assert!(repo.clear_history(&mut result).await.is_err());
        assert_eq!(fs::read(&next).await?, b"unrelated");
        fs::remove_file(&next).await?;

        // No claimed request. Activation must roll back with the result.
        assert!(repo.clear_history(&mut result).await.is_err());
        assert!(next.try_exists()?);
        assert_eq!(repo.history_start(), 0);
        repo.pool.close().await;
        repo.journal.close().await;
        let repo = Repository::open(&base, 30).await?;
        assert!(!next.try_exists()?);
        assert_eq!(repo.agent_data(false).await?.metrics.unwrap().rows, 1);
        Ok(())
    }
}

mod activity;
mod agent_data;
mod statistics;
pub(crate) use activity::{PROCESS_SAMPLE_INTERVAL_MILLIS, ProcessReading, ProcessUsage};

use std::{collections::VecDeque, io, path::Path, time::Duration};

use nodeye_agent::protocol::{ContainerOperationEvent, DockerPruneResult, MetricBatch};
use prost::Message;
use prost_types::Timestamp;
use sqlx::{
    QueryBuilder, SqliteConnection, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};

const MILLIS_PER_DAY: i64 = 86_400_000;
const PRUNE_BATCH_SIZE: i64 = 1_000;
const PRUNE_JOURNAL_RETENTION_SECONDS: i64 = 7 * 24 * 60 * 60;

#[derive(Clone)]
pub(crate) struct Repository {
    pub connections: crate::connections::Connections,
    pub events: Option<crate::events::Events>,
    pool: SqlitePool,
    pub(crate) reporting: std::sync::Arc<tokio::sync::Mutex<()>>,
    history_start: std::sync::Arc<std::sync::atomic::AtomicI64>,
    history_prune: std::sync::Arc<tokio::sync::Mutex<()>>,
    retention_millis: i64,
}

impl Repository {
    pub async fn open(
        path: &Path,
        retention_days: u32,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            tokio::fs::create_dir_all(parent).await?;
        }
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(Duration::from_millis(500));
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_millis(750))
            .connect_with(options)
            .await?;
        sqlx::migrate!().run(&pool).await?;
        let retention_millis = MILLIS_PER_DAY * i64::from(retention_days);
        {
            let mut connection = pool.acquire().await?;
            let cutoff = now_millis() - retention_millis;
            while prune(&mut connection, cutoff).await? == PRUNE_BATCH_SIZE as u64 {}
        }
        Ok(Self {
            connections: Default::default(),
            events: None,
            pool,
            reporting: Default::default(),
            history_start: Default::default(),
            history_prune: Default::default(),
            retention_millis,
        })
    }

    pub async fn claim_operation(&self, id: &str, request: &[u8]) -> Result<bool, sqlx::Error> {
        let result = sqlx::query(
            "INSERT INTO container_operation (id,request) VALUES (?,?) ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(request)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    pub async fn operation(
        &self,
        id: &str,
    ) -> Result<Option<(Vec<u8>, Option<Vec<u8>>)>, sqlx::Error> {
        operation(&self.pool, id).await
    }

    pub async fn worker_is_ready(&self, id: &str) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT worker_ready FROM container_operation WHERE id=? AND result IS NULL",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map(Option::unwrap_or_default)
    }

    pub async fn release_worker(
        &self,
        handoff: &[u8],
        event: &ContainerOperationEvent,
    ) -> Result<bool, sqlx::Error> {
        let mut transaction = self.pool.begin().await?;
        let updated = sqlx::query(
            "UPDATE container_operation SET worker_handoff=?
             WHERE id=? AND worker_ready AND worker_handoff IS NULL AND result IS NULL",
        )
        .bind(handoff)
        .bind(&event.operation_id)
        .execute(&mut *transaction)
        .await?;
        if updated.rows_affected() != 1 {
            return Ok(false);
        }
        save_operation_progress(&mut *transaction, event).await?;
        transaction.commit().await?;
        Ok(true)
    }

    pub async fn operation_progress(
        &self,
        id: &str,
        after: u64,
    ) -> Result<Vec<ContainerOperationEvent>, sqlx::Error> {
        sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT event FROM container_operation_progress
             WHERE operation_id=? AND sequence>? ORDER BY sequence",
        )
        .bind(id)
        .bind(after as i64)
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(|bytes| {
            ContainerOperationEvent::decode(bytes.as_slice())
                .map_err(|error| sqlx::Error::Decode(Box::new(error)))
        })
        .collect()
    }

    pub async fn finish_operation(&self, id: &str, result: &[u8]) -> Result<(), sqlx::Error> {
        finish_operation(&self.pool, id, result).await
    }

    pub async fn claim_prune(&self, id: &str) -> Result<bool, sqlx::Error> {
        let result = sqlx::query("INSERT INTO docker_prune (id) VALUES (?) ON CONFLICT DO NOTHING")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() == 1)
    }

    pub async fn prune_result(&self, id: &str) -> Result<Option<DockerPruneResult>, sqlx::Error> {
        // A running history prune checkpoints each committed batch for crash recovery.
        // Only return those checkpoints after the worker has stopped.
        let Ok(_guard) = self.history_prune.try_lock() else {
            return Ok(None);
        };
        let result = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT result FROM docker_prune WHERE id=? AND result IS NOT NULL",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        result
            .map(|bytes| DockerPruneResult::decode(bytes.as_slice()))
            .transpose()
            .map_err(|error| sqlx::Error::Decode(Box::new(error)))
    }

    pub async fn finish_prune(&self, result: &DockerPruneResult) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE docker_prune SET result=? WHERE id=? AND result IS NULL")
            .bind(result.encode_to_vec())
            .bind(&result.request_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn history(
        &self,
        start: i64,
        end: i64,
        step: i64,
    ) -> Result<Vec<Vec<u8>>, sqlx::Error> {
        sqlx::query_scalar(
            "WITH RECURSIVE slots(start) AS (
                 VALUES (?1) UNION ALL SELECT start + ?3 FROM slots WHERE start + ?3 < ?2
             )
             SELECT batch FROM slots JOIN metric_batches ON id = (
                 SELECT sample.id FROM metric_batches sample
                 WHERE sample.observed_at_millis >= slots.start
                    AND sample.observed_at_millis < min(slots.start + ?3, ?2)
                 ORDER BY sample.observed_at_millis DESC, sample.id DESC LIMIT 1
             ) ORDER BY slots.start",
        )
        .bind(start)
        .bind(end)
        .bind(step)
        .fetch_all(&self.pool)
        .await
    }

    pub(crate) fn history_start(&self) -> i64 {
        self.history_start
            .load(std::sync::atomic::Ordering::Acquire)
    }

    pub async fn store(&self, metrics: &VecDeque<MetricBatch>) -> Result<(), sqlx::Error> {
        if metrics.is_empty() {
            return Ok(());
        }

        // Sampling keeps up to two minutes in memory. Check the boundary after
        // taking the same SQLite write lock as the prune, including on retries.
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let start = self.history_start();
        let mut rows = Vec::with_capacity(metrics.len());
        for batch in metrics {
            let timestamp = batch.observed_at.as_ref().ok_or_else(|| {
                sqlx::Error::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing metric timestamp",
                ))
            })?;
            let at = timestamp_millis(timestamp);
            if at >= start {
                rows.push((at, batch));
            }
        }
        if rows.is_empty() {
            return tx.commit().await;
        }
        QueryBuilder::new("INSERT INTO metric_batches (observed_at_millis, batch) ")
            .push_values(&rows, |mut row, (observed_at, batch)| {
                row.push_bind(*observed_at).push_bind(batch.encode_to_vec());
            })
            .build()
            .persistent(false)
            .execute(&mut *tx)
            .await?;
        statistics::store(&mut tx, &rows).await?;
        prune(&mut tx, now_millis() - self.retention_millis).await?;
        sqlx::query("DELETE FROM container_operation WHERE created_at < unixepoch() - 2592000")
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM docker_prune WHERE created_at < unixepoch() - ?")
            .bind(PRUNE_JOURNAL_RETENTION_SECONDS)
            .execute(&mut *tx)
            .await?;
        tx.commit().await
    }
}

async fn prune(connection: &mut SqliteConnection, cutoff: i64) -> Result<u64, sqlx::Error> {
    sqlx::query("DELETE FROM chart_statistics WHERE start_ms < ? AND last_ms < ?")
        .bind(cutoff)
        .bind(cutoff)
        .execute(&mut *connection)
        .await?;
    let result = sqlx::query(
        "DELETE FROM metric_batches WHERE id IN (
             SELECT id FROM metric_batches WHERE observed_at_millis < ?
             ORDER BY observed_at_millis LIMIT ?
         )",
    )
    .bind(cutoff)
    .bind(PRUNE_BATCH_SIZE)
    .execute(connection)
    .await?;
    Ok(result.rows_affected())
}

pub(crate) fn now_millis() -> i64 {
    timestamp_millis(&Timestamp::from(std::time::SystemTime::now()))
}

fn timestamp_millis(timestamp: &Timestamp) -> i64 {
    timestamp.seconds * 1_000 + i64::from(timestamp.nanos / 1_000_000)
}

// The worker opens the existing journal without migrating or pruning the database.
pub(crate) async fn open_operation_journal(path: &Path) -> Result<SqlitePool, sqlx::Error> {
    SqlitePoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(2))
        .connect_with(
            SqliteConnectOptions::new()
                .filename(path)
                .busy_timeout(Duration::from_secs(1)),
        )
        .await
}

pub(crate) async fn operation(
    pool: &SqlitePool,
    id: &str,
) -> Result<Option<(Vec<u8>, Option<Vec<u8>>)>, sqlx::Error> {
    sqlx::query_as("SELECT request,result FROM container_operation WHERE id=?")
        .bind(id)
        .fetch_optional(pool)
        .await
}

pub(crate) async fn mark_worker_ready(pool: &SqlitePool, id: &str) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query(
        "UPDATE container_operation SET worker_ready=TRUE
         WHERE id=? AND NOT worker_ready AND result IS NULL",
    )
    .bind(id)
    .execute(pool)
    .await?;
    Ok(updated.rows_affected() == 1)
}

pub(crate) async fn worker_handoff(
    pool: &SqlitePool,
    id: &str,
) -> Result<Option<Option<Vec<u8>>>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT worker_handoff FROM container_operation WHERE id=? AND result IS NULL",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
}

pub(crate) async fn save_operation_progress<'a>(
    connection: impl sqlx::SqliteExecutor<'a>,
    event: &ContainerOperationEvent,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO container_operation_progress (operation_id, sequence, event) VALUES (?,?,?)",
    )
    .bind(&event.operation_id)
    .bind(event.sequence as i64)
    .bind(event.encode_to_vec())
    .execute(connection)
    .await?;
    Ok(())
}

pub(crate) async fn finish_operation(
    pool: &SqlitePool,
    id: &str,
    result: &[u8],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE container_operation SET result=?,worker_handoff=NULL WHERE id=? AND result IS NULL",
    )
    .bind(result)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodeye_agent::protocol::DockerPruneStep;

    #[tokio::test]
    async fn migrates_existing_state_and_recovers_prune_after_reopen()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("agent.sqlite3");
        let old = SqlitePool::connect_with(
            SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true),
        )
        .await?;
        sqlx::raw_sql(include_str!("../migrations/0001_agent_state.sql"))
            .execute(&old)
            .await?;
        sqlx::query("INSERT INTO container_operation (id,request) VALUES ('previous',X'01')")
            .execute(&old)
            .await?;
        old.close().await;

        let repository = Repository::open(&path, 30).await?;
        assert_eq!(
            repository.operation("previous").await?,
            Some((vec![1], None))
        );
        let id = uuid::Uuid::new_v4().to_string();
        assert!(repository.claim_prune(&id).await?);
        assert!(!repository.claim_prune(&id).await?);
        assert!(repository.prune_result(&id).await?.is_none());
        let result = DockerPruneResult {
            request_id: id.clone(),
            steps: vec![DockerPruneStep {
                completed: true,
                removed: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        repository.finish_prune(&result).await?;
        repository.pool.close().await;

        let repository = Repository::open(&path, 30).await?;
        assert!(!repository.claim_prune(&id).await?);
        assert_eq!(repository.prune_result(&id).await?, Some(result));
        Ok(())
    }

    #[tokio::test]
    async fn reads_old_samples_using_the_latest_measurement_in_each_slot()
    -> Result<(), Box<dyn std::error::Error>> {
        let repository = Repository::open(Path::new(":memory:"), 30).await?;
        let start = now_millis() - 29 * MILLIS_PER_DAY;
        let metrics = [-1, 1, 29_999, 90_000, 120_000]
            .into_iter()
            .enumerate()
            .map(|(index, offset)| {
                let millis = start + offset;
                MetricBatch {
                    sequence: index as u64 + 1,
                    observed_at: Some(Timestamp {
                        seconds: millis / 1_000,
                        nanos: (millis % 1_000) as i32 * 1_000_000,
                    }),
                    ..MetricBatch::default()
                }
            })
            .collect();
        repository.store(&metrics).await?;
        let rows = repository.history(start, start + 120_000, 30_000).await?;
        let sequences = rows
            .iter()
            .map(|row| MetricBatch::decode(row.as_slice()).map(|batch| batch.sequence))
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(sequences, [3, 4]);
        Ok(())
    }

    #[tokio::test]
    async fn rolls_back_the_entire_batch_when_metrics_write_fails()
    -> Result<(), Box<dyn std::error::Error>> {
        let repository = Repository::open(Path::new(":memory:"), 30).await?;
        let pool = &repository.pool;
        let timestamp = Timestamp::from(std::time::SystemTime::now());
        let metrics = (1..=60)
            .map(|sequence| MetricBatch {
                sequence,
                observed_at: Some(timestamp),
                ..MetricBatch::default()
            })
            .collect();
        sqlx::raw_sql(
            "CREATE TRIGGER reject_metric BEFORE INSERT ON metric_batches
             WHEN (SELECT count(*) FROM metric_batches) >= 30
             BEGIN
                 SELECT RAISE(FAIL, 'test metrics write failure');
             END;",
        )
        .execute(pool)
        .await?;

        assert!(repository.store(&metrics).await.is_err());
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM metric_batches")
            .fetch_one(pool)
            .await?;
        assert_eq!(count, 0);

        sqlx::query("DROP TRIGGER reject_metric")
            .execute(pool)
            .await?;
        repository.store(&metrics).await?;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM metric_batches")
            .fetch_one(pool)
            .await?;
        assert_eq!(count, 60);
        Ok(())
    }
}

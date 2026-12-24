use std::time::{Duration, Instant};

use nodeye_agent::protocol::{AgentData, DatabaseUsage, DockerPrune, DockerPruneResult};
use nodeye_monitoring::docker::HISTORY_KEEP_DAYS;
use prost::Message;
use sqlx::{Connection, SqliteConnection, SqlitePool, sqlite::SqliteConnectOptions};

use super::{MILLIS_PER_DAY, PROCESS_SAMPLE_INTERVAL_MILLIS, Repository, now_millis};

const USED_BYTES: &str = "SELECT (page_count - freelist_count) * page_size
    FROM pragma_page_count, pragma_freelist_count, pragma_page_size";

async fn usage(db: &SqlitePool, count: &'static str) -> Result<DatabaseUsage, sqlx::Error> {
    let mut tx = db.begin().await?;
    let rows: i64 = sqlx::query_scalar(count).fetch_one(&mut *tx).await?;
    let used: i64 = sqlx::query_scalar(USED_BYTES).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    Ok(DatabaseUsage {
        rows: rows as u64,
        used_bytes: used as u64,
    })
}

impl Repository {
    pub(super) async fn agent_data(&self) -> Result<AgentData, sqlx::Error> {
        // Counts can span millions of readings. Keep the single writer available for sampling.
        let options = SqliteConnectOptions::new()
            .filename(self.pool.connect_options().get_filename())
            .read_only(true);
        let mut db = SqliteConnection::connect_with(&options).await?;
        let deadline = Instant::now() + Duration::from_secs(7);
        db.lock_handle()
            .await?
            .set_progress_handler(10_000, move || Instant::now() < deadline);
        let mut tx = db.begin().await?;
        let used: i64 = sqlx::query_scalar(USED_BYTES).fetch_one(&mut *tx).await?;
        type Counts = (i64, i64, i64, i64, i64, Option<i64>);
        let (metrics, charts, samples, spans, docker_events, oldest): Counts =
            sqlx::query_as("SELECT
                (SELECT count(*) FROM metric_batches),
                (SELECT count(*) FROM chart_statistics),
                (SELECT count(*) FROM process_usage_snapshot),
                (SELECT count(*) FROM process_usage_span),
                (SELECT count(*) FROM docker_event),
                (SELECT min(t) FROM (
                    SELECT min(observed_at_millis) t FROM metric_batches UNION ALL
                    SELECT min(observed_at_millis) FROM process_usage_snapshot UNION ALL
                    SELECT min(last_slot) * ? FROM process_usage_span UNION ALL
                    SELECT last_ms FROM (SELECT last_ms FROM chart_statistics ORDER BY start_ms LIMIT 1)
                ))")
            .bind(PROCESS_SAMPLE_INTERVAL_MILLIS)
            .fetch_one(&mut *tx).await?;
        tx.commit().await?;
        let events = match &self.events {
            Some(events) => Some(
                usage(
                    &events.db,
                    "SELECT coalesce(sum(retained),0) FROM event_limit",
                )
                .await?,
            ),
            None => None,
        };
        let connections = match &self.connections.pool {
            Some(pool) => Some(usage(pool, "SELECT retained FROM retention").await?),
            None => None,
        };
        let age = now_millis()
            .saturating_sub(oldest.unwrap_or(i64::MAX))
            .max(0);
        Ok(AgentData {
            metrics: Some(DatabaseUsage {
                rows: metrics as u64,
                used_bytes: used as u64,
            }),
            chart_rows: charts as u64,
            process_samples: samples as u64,
            process_spans: spans as u64,
            docker_events: docker_events as u64,
            history_days: (age / MILLIS_PER_DAY) as u32,
            events,
            connections,
        })
    }

    pub(crate) async fn prune_history(
        &self,
        request: DockerPrune,
        id: String,
    ) -> DockerPruneResult {
        let mut result = DockerPruneResult {
            request_id: id,
            history_rows_removed: Some(0),
            rejection: "History pruning did not finish.".into(),
            ..Default::default()
        };
        let days = request.history_keep_days.unwrap_or_default();
        let guard = self.history_prune.try_lock();
        if !HISTORY_KEEP_DAYS.contains(&days)
            || request.containers
            || request.images
            || request.all_unused_images
            || request.networks
            || request.volumes
            || request.build_cache
        {
            result.rejection = "Invalid history prune options.".into();
        } else if guard.is_err() {
            result.rejection = "History pruning is already in progress.".into();
        } else {
            self.remove_history(days, &mut result).await;
        }
        if let Err(error) = sqlx::query("UPDATE docker_prune SET result=? WHERE id=?")
            .bind(result.encode_to_vec())
            .bind(&result.request_id)
            .execute(&self.pool)
            .await
        {
            log::error!(
                "Could not store history prune result {}: {error}",
                result.request_id
            );
        }
        drop(guard);
        log::info!(
            "Agent history prune {} removed {} rows",
            result.request_id,
            result.history_rows_removed.unwrap_or_default()
        );
        result
    }

    async fn remove_history(&self, days: u32, result: &mut DockerPruneResult) {
        let cutoff = now_millis() - i64::from(days) * MILLIS_PER_DAY;
        let deadline = Instant::now() + Duration::from_secs(80);
        log::info!(
            "Pruning agent history older than {days} days ({})",
            result.request_id
        );
        let mut total = 0;
        for (sql, before) in [
            (
                "DELETE FROM metric_batches WHERE id IN (
                SELECT id FROM metric_batches WHERE observed_at_millis < ? LIMIT 1000)",
                cutoff,
            ),
            (
                "DELETE FROM chart_statistics WHERE (series,width_ms,start_ms) IN (
                SELECT series,width_ms,start_ms FROM chart_statistics
                WHERE start_ms < ?1 AND last_ms < ?1 LIMIT 1000)",
                cutoff,
            ),
            (
                "DELETE FROM process_usage_snapshot WHERE slot IN (
                SELECT slot FROM process_usage_snapshot WHERE observed_at_millis < ? LIMIT 1000)",
                cutoff,
            ),
            (
                "DELETE FROM process_usage_span WHERE (last_slot,metric,boot_id,pid,started) IN (
                SELECT last_slot,metric,boot_id,pid,started FROM process_usage_span
                WHERE last_slot < ? LIMIT 5000)",
                cutoff / PROCESS_SAMPLE_INTERVAL_MILLIS,
            ),
        ] {
            loop {
                if Instant::now() >= deadline {
                    log::warn!(
                        "Agent history prune {} reached its time limit",
                        result.request_id
                    );
                    return;
                }
                match self.delete_history_batch(sql, before, total, result).await {
                    Ok(0) => break,
                    Ok(rows) => {
                        total += rows;
                        result.history_rows_removed = Some(total);
                    }
                    Err(error) => {
                        log::warn!("Agent history prune {} failed: {error}", result.request_id);
                        return;
                    }
                }
            }
        }
        result.rejection.clear();
    }

    async fn delete_history_batch(
        &self,
        sql: &'static str,
        before: i64,
        total: u64,
        result: &DockerPruneResult,
    ) -> Result<u64, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        let rows = sqlx::query(sql)
            .bind(before)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if rows > 0 {
            // Journal a partial result atomically with every batch, including on process exit.
            let mut checkpoint = result.clone();
            checkpoint.history_rows_removed = Some(total + rows);
            sqlx::query("UPDATE docker_prune SET result=? WHERE id=? RETURNING id")
                .bind(checkpoint.encode_to_vec())
                .bind(&result.request_id)
                .fetch_one(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[tokio::test]
    async fn history_prune_preserves_recent_and_operational_data()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("agent.sqlite3");
        let repo = Repository::open(&path, 30).await?;
        let recent = now_millis();
        let old = recent - 8 * MILLIS_PER_DAY;
        for time in [old, recent] {
            sqlx::query(
                "INSERT INTO metric_batches(observed_at_millis,batch) VALUES (?,zeroblob(8192))",
            )
            .bind(time)
            .execute(&repo.pool)
            .await?;
            sqlx::query("INSERT INTO chart_statistics VALUES(1,30000,?,?,X'01')")
                .bind(time)
                .bind(time)
                .execute(&repo.pool)
                .await?;
            sqlx::query("INSERT INTO process_usage_snapshot(slot,observed_at_millis,cpu_available,memory_available) VALUES (?,?,1,1)")
                .bind(time / 1000)
                .bind(time)
                .execute(&repo.pool)
                .await?;
            sqlx::query("INSERT INTO process_usage_span VALUES(1,'boot',1,1,?,?,'proc',2)")
                .bind(old / 1000)
                .bind(time / 1000)
                .execute(&repo.pool)
                .await?;
        }
        sqlx::query("INSERT INTO docker_event VALUES(1,'container','start','id','app')")
            .execute(&repo.pool)
            .await?;
        let before = repo.agent_data().await?;
        assert_eq!(before.metrics.unwrap().rows, 2);
        assert_eq!(before.history_days, 8);
        assert!(before.events.is_none() && before.connections.is_none());
        let id = Uuid::new_v4().to_string();
        assert!(repo.claim_prune(&id).await?);
        let result = repo
            .prune_history(
                DockerPrune {
                    history_keep_days: Some(7),
                    ..Default::default()
                },
                id.clone(),
            )
            .await;
        assert!(result.rejection.is_empty());
        assert_eq!(result.history_rows_removed, Some(4));
        assert!(!repo.claim_prune(&id).await?);
        let after = repo.agent_data().await?;
        assert_eq!(after.metrics.unwrap().rows, 1);
        assert!(after.metrics.unwrap().used_bytes < before.metrics.unwrap().used_bytes);
        assert_eq!(
            (
                after.chart_rows,
                after.process_samples,
                after.process_spans,
                after.docker_events
            ),
            (1, 1, 1, 1)
        );
        assert_eq!(after.history_days, 0);
        repo.pool.close().await;
        let reopened = Repository::open(&path, 30).await?;
        assert_eq!(reopened.prune_result(&id).await?, Some(result));
        Ok(())
    }

    #[tokio::test]
    async fn invalid_or_unjournaled_prunes_never_remove_rows()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let repo = Repository::open(&dir.path().join("metrics.sqlite3"), 30).await?;
        sqlx::query("INSERT INTO metric_batches(observed_at_millis,batch) VALUES (0,X'01')")
            .execute(&repo.pool)
            .await?;
        for (days, images) in [(0, false), (7, true), (1, false)] {
            let id = Uuid::new_v4().to_string();
            if days != 1 {
                repo.claim_prune(&id).await?;
            }
            let result = repo
                .prune_history(
                    DockerPrune {
                        history_keep_days: Some(days),
                        images,
                        ..Default::default()
                    },
                    id,
                )
                .await;
            assert!(!result.rejection.is_empty());
            assert_eq!(result.history_rows_removed, Some(0));
        }
        assert_eq!(repo.agent_data().await?.metrics.unwrap().rows, 1);
        Ok(())
    }
}

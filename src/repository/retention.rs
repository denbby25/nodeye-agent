//! Retention runs on wall-clock boundaries, independently of collection and reconnects.
use std::time::Duration;

use nodeye_monitoring::activity::DOCKER_EVENT_LIMIT;
use tokio::time::{self, Instant};

use super::{MILLIS_PER_DAY, PROCESS_SAMPLE_INTERVAL_MILLIS, Repository, now_millis};

const PERIOD_MS: i64 = 30_000;
const BATCH_BUDGET: Duration = Duration::from_secs(2);

const METRICS: &str = "DELETE FROM metric_batches WHERE id IN (
    SELECT id FROM metric_batches WHERE observed_at_millis < ? LIMIT 1000)";
const CHARTS: &str = "DELETE FROM chart_statistics WHERE (series,width_ms,start_ms) IN (
    SELECT series,width_ms,start_ms FROM chart_statistics
    WHERE start_ms < ?1 AND last_ms < ?1 LIMIT 1000)";
const SAMPLES: &str = "DELETE FROM process_usage_snapshot WHERE slot IN (
    SELECT slot FROM process_usage_snapshot WHERE observed_at_millis < ? LIMIT 1000)";
const SPANS: &str =
    "DELETE FROM process_usage_span WHERE (last_slot,metric,boot_id,pid,started) IN (
    SELECT last_slot,metric,boot_id,pid,started FROM process_usage_span
    WHERE last_slot < ? LIMIT 5000)";

// Older clients can explicitly prune this subset of history by age.
pub(super) fn history_batches(cutoff: i64) -> [(&'static str, i64); 4] {
    [
        (METRICS, cutoff),
        (CHARTS, cutoff),
        (SAMPLES, cutoff),
        (SPANS, cutoff / PROCESS_SAMPLE_INTERVAL_MILLIS),
    ]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Cleanup {
    Metrics,
    Charts,
    Samples,
    Spans,
    DockerEvents,
    ServerEvents,
    Connections,
    Operations,
    PruneResults,
}

// Seconds within each half minute. Leave time between jobs for foreground writes.
const SCHEDULE: [(i64, Cleanup); 9] = [
    (0, Cleanup::Metrics),
    (3, Cleanup::Charts),
    (6, Cleanup::Samples),
    (9, Cleanup::Spans),
    (12, Cleanup::DockerEvents),
    (15, Cleanup::ServerEvents),
    (18, Cleanup::Connections),
    (21, Cleanup::Operations),
    (24, Cleanup::PruneResults),
];

fn next_cleanup(now: i64) -> (i64, Cleanup) {
    let phase = now.rem_euclid(PERIOD_MS);
    for (second, job) in SCHEDULE {
        let delay = second * 1_000 - phase;
        if delay > 0 {
            return (now + delay, job);
        }
    }
    (now + PERIOD_MS - phase, SCHEDULE[0].1)
}

impl Repository {
    pub(crate) async fn run_retention(&self) -> ! {
        loop {
            // Recalculate after each job. Never run missed ticks in a burst at startup.
            let now = now_millis();
            let (scheduled, job) = next_cleanup(now);
            time::sleep(Duration::from_millis((scheduled - now) as u64)).await;
            let now = now_millis();
            if !(scheduled..scheduled + 1_000).contains(&now) {
                log::warn!("Skipped scheduled {job:?} cleanup after a clock change or delay");
                continue;
            }
            // The job logs failures with its committed count. Keep the schedule running.
            let _ = self.clean(job, scheduled).await;
        }
    }

    pub(super) async fn clean(&self, job: Cleanup, now: i64) -> Result<(), sqlx::Error> {
        let started = Instant::now();
        let mut removed = 0;
        // A slow catch-up resumes at the next scheduled slot. Release the writer
        // between batches and yield to any manual prune already in progress.
        let outcome = loop {
            if (job == Cleanup::ServerEvents && self.events.is_none())
                || (job == Cleanup::Connections && self.connections.pool.is_none())
            {
                break "skipped because the history database is unavailable";
            }
            if started.elapsed() >= BATCH_BUDGET {
                break "paused at the time limit";
            }
            if self.history_prune.try_lock().is_err() {
                break "deferred for a manual prune or result lookup";
            }
            let rows = self.expire_batch(job, now).await.inspect_err(|error| {
                log::warn!(
                    "Scheduled {job:?} cleanup failed after removing {removed} rows in {:.2} ms: {error}",
                    started.elapsed().as_secs_f64() * 1_000.0
                );
            })?;
            removed += rows;
            if rows < 1_000 {
                break "completed";
            }
            tokio::task::yield_now().await;
        };
        log::info!(
            "Scheduled {job:?} cleanup {outcome} (removed {removed} rows in {:.2} ms)",
            started.elapsed().as_secs_f64() * 1_000.0
        );
        Ok(())
    }

    async fn expire_batch(&self, job: Cleanup, now: i64) -> Result<u64, sqlx::Error> {
        let cutoff = now - self.retention_millis;
        let (pool, sql, before) = match job {
            Cleanup::Metrics => (&self.pool, METRICS, cutoff),
            Cleanup::Charts => (&self.pool, CHARTS, cutoff),
            Cleanup::Samples => (&self.pool, SAMPLES, cutoff),
            Cleanup::Spans => (&self.pool, SPANS, cutoff / PROCESS_SAMPLE_INTERVAL_MILLIS),
            Cleanup::DockerEvents => return self.expire_docker_events(cutoff).await,
            Cleanup::ServerEvents => {
                let Some(events) = &self.events else {
                    return Ok(0);
                };
                return events.prune_batch(now).await;
            }
            Cleanup::Connections => return self.connections.prune_batch(now * 1_000).await,
            // Recovery journals have independent lifetimes.
            Cleanup::Operations => (
                &self.journal,
                "DELETE FROM container_operation WHERE rowid IN (
                    SELECT rowid FROM container_operation WHERE created_at < ? LIMIT 1000)",
                (now - 30 * MILLIS_PER_DAY) / 1_000,
            ),
            Cleanup::PruneResults => (
                &self.journal,
                "DELETE FROM docker_prune WHERE rowid IN (
                    SELECT rowid FROM docker_prune WHERE created_at < ? LIMIT 1000)",
                (now - 7 * MILLIS_PER_DAY) / 1_000,
            ),
        };
        Ok(sqlx::query(sql)
            .bind(before)
            .execute(pool)
            .await?
            .rows_affected())
    }

    async fn expire_docker_events(&self, cutoff: i64) -> Result<u64, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        let mut removed = sqlx::query(
            "DELETE FROM docker_event WHERE (observed_at_nanos,resource_type,action,resource_id) IN (
                SELECT observed_at_nanos,resource_type,action,resource_id FROM docker_event
                WHERE observed_at_nanos < ? LIMIT 1000
            )",
        )
        .bind(cutoff.saturating_mul(1_000_000))
        .execute(&mut *tx)
        .await?
        .rows_affected();
        removed += sqlx::query(
            "DELETE FROM docker_event WHERE (observed_at_nanos,resource_type,action,resource_id) IN (
                SELECT observed_at_nanos,resource_type,action,resource_id FROM docker_event
                ORDER BY observed_at_nanos DESC,resource_type DESC,action DESC,resource_id DESC
                LIMIT 1000 OFFSET ?
            )",
        )
        .bind(DOCKER_EVENT_LIMIT as i64)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repository::MetricBatch;

    #[test]
    fn checks_follow_wall_time_and_skip_missed_slots() {
        // Starting on a boundary must also wait for the next scheduled job.
        assert_eq!(next_cleanup(30_000), (33_000, Cleanup::Charts));
        assert_eq!(next_cleanup(53_999), (54_000, Cleanup::PruneResults));
        assert_eq!(next_cleanup(59_300), (60_000, Cleanup::Metrics));
        let mut now = 59_999;
        for minute in [60_000, 90_000, 120_000] {
            for (second, job) in SCHEDULE {
                let expected = minute + second * 1_000;
                assert_eq!(next_cleanup(now), (expected, job));
                now = expected + 1_856;
            }
        }
    }

    #[tokio::test]
    async fn startup_and_writes_leave_expiry_to_scheduled_batches()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("agent.sqlite");
        let now = now_millis() / 1_000 * 1_000;
        let cutoff = now - 30 * MILLIS_PER_DAY;
        let repo = Repository::open(&path, 30).await?;
        sqlx::query(
            "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<2001)
             INSERT INTO metric_batches(observed_at_millis,batch) SELECT ?-i,X'00' FROM n",
        )
        .bind(cutoff)
        .execute(&repo.pool)
        .await?;
        repo.pool.close().await;
        repo.journal.close().await;

        let repo = Repository::open(&path, 30).await?;
        let metrics = [cutoff, now].map(|at| MetricBatch {
            observed_at: Some(prost_types::Timestamp {
                seconds: at / 1_000,
                nanos: 0,
            }),
            ..Default::default()
        });
        repo.store(&metrics.into()).await?;
        let count = || {
            sqlx::query_scalar::<_, i64>("SELECT metrics FROM agent_data_counts")
                .fetch_one(&repo.pool)
        };
        assert_eq!(count().await?, 2003);
        let manual = repo.history_prune.lock().await;
        repo.clean(Cleanup::Metrics, now).await?;
        assert_eq!(count().await?, 2003);
        drop(manual);

        assert_eq!(repo.expire_batch(Cleanup::Metrics, now).await?, 1000);
        repo.clean(Cleanup::Metrics, now).await?;
        assert_eq!(count().await?, 2);
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT observed_at_millis FROM metric_batches ORDER BY observed_at_millis"
            )
            .fetch_all(&repo.pool)
            .await?,
            [cutoff, now]
        );
        repo.clean(Cleanup::Metrics, now + PERIOD_MS).await?;
        assert_eq!(count().await?, 1);
        Ok(())
    }

    #[tokio::test]
    async fn only_expired_history_in_the_scheduled_store_is_removed()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let dir = tempfile::tempdir()?;
        let mut repo = Repository::open(&dir.path().join("agent.sqlite"), 30)
            .await
            .unwrap();
        repo.events = Some(crate::events::fixture(dir.path()).await?);
        repo.connections.pool =
            Some(crate::connections::open(&dir.path().join("connections")).await?);
        let logs = &repo.events.as_ref().unwrap().db;
        let network = repo.connections.pool.as_ref().unwrap();
        let now = now_millis() / 1_000 * 1_000;
        let cutoff = now - 30 * MILLIS_PER_DAY;
        sqlx::query("INSERT INTO cursors.position VALUES ('journal','cursor')")
            .execute(logs)
            .await?;
        for at in [cutoff - 1_000, cutoff] {
            sqlx::query("INSERT INTO chart_statistics VALUES (1,30000,?1,?1,X'00')")
                .bind(at)
                .execute(&repo.pool)
                .await?;
            sqlx::query("INSERT INTO process_usage_snapshot(slot,observed_at_millis,cpu_available,memory_available) VALUES (?1/1000,?1,1,1)")
                .bind(at).execute(&repo.pool).await?;
            sqlx::query("INSERT INTO process_usage_span VALUES (1,'boot',1,1,?1-1,?1,'proc',1)")
                .bind(at / 1_000)
                .execute(&repo.pool)
                .await?;
            sqlx::query("INSERT INTO docker_event VALUES (?,'container','start','id','app')")
                .bind(at * 1_000_000)
                .execute(&repo.pool)
                .await?;
            sqlx::query(
                "INSERT INTO event(observed,category,level,service,message,ip,fingerprint,source)
                 VALUES (?,'other','info','app','message','','key','journal')",
            )
            .bind(at)
            .execute(logs)
            .await?;
            sqlx::query("INSERT INTO connection(id,revision,source,source_port,destination,destination_port,
                direction,protocol,status,kernel_state,outcome) VALUES(?1,?1,'src',10,'dest',80,'in','tcp','closed','','')")
                .bind(at * 1_000).execute(network).await?;
            sqlx::query(
                "INSERT INTO container_operation(id,request,created_at) VALUES (?1,X'01',?1)",
            )
            .bind(at / 1_000)
            .execute(&repo.journal)
            .await?;
            sqlx::query("INSERT INTO docker_prune(id,created_at) VALUES (?1,?1)")
                .bind((at + 23 * MILLIS_PER_DAY) / 1_000)
                .execute(&repo.journal)
                .await?;
        }
        repo.clean(Cleanup::Charts, now).await?;
        let data = repo.agent_data(false).await?;
        assert_eq!(
            (
                data.chart_rows,
                data.process_samples,
                data.process_spans,
                data.docker_events
            ),
            (1, 2, 2, 2)
        );
        assert_eq!(
            (data.events.unwrap().rows, data.connections.unwrap().rows),
            (2, 2)
        );

        for (_, job) in SCHEDULE {
            repo.clean(job, now).await?;
        }
        let data = repo.agent_data(false).await?;
        assert_eq!(
            (
                data.chart_rows,
                data.process_samples,
                data.process_spans,
                data.docker_events
            ),
            (1, 1, 1, 1)
        );
        assert_eq!(
            (data.events.unwrap().rows, data.connections.unwrap().rows),
            (1, 1)
        );
        assert_eq!(
            sqlx::query_scalar::<_, String>("SELECT cursor FROM cursors.position")
                .fetch_one(logs)
                .await?,
            "cursor"
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT created_at FROM container_operation")
                .fetch_all(&repo.journal)
                .await?,
            [cutoff / 1_000]
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT created_at FROM docker_prune")
                .fetch_all(&repo.journal)
                .await?,
            [(now - 7 * MILLIS_PER_DAY) / 1_000]
        );
        Ok(())
    }
}

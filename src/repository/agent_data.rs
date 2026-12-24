use std::time::{Duration, Instant};

use nodeye_agent::protocol::{AgentData, DatabaseUsage, DockerPrune, DockerPruneResult};
use nodeye_monitoring::docker::HISTORY_KEEP_DAYS;
use prost::Message;
use sqlx::{Connection, SqliteConnection, SqlitePool, sqlite::SqliteConnectOptions};

use super::{MILLIS_PER_DAY, PROCESS_SAMPLE_INTERVAL_MILLIS, Repository, now_millis};

const STORAGE: &str = "SELECT (page_count - freelist_count) * page_size, page_count * page_size
    FROM pragma_page_count, pragma_freelist_count, pragma_page_size";

async fn usage(
    db: Option<&SqlitePool>,
    count: &'static str,
) -> Result<Option<DatabaseUsage>, sqlx::Error> {
    let Some(db) = db else { return Ok(None) };
    let mut tx = db.begin().await?;
    let rows: i64 = sqlx::query_scalar(count).fetch_one(&mut *tx).await?;
    let (used, allocated): (i64, i64) = sqlx::query_as(STORAGE).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    Ok(Some(DatabaseUsage {
        rows: rows as u64,
        allocated_bytes: allocated as u64,
        used_bytes: used as u64,
    }))
}

impl Repository {
    pub(crate) async fn agent_data(&self, include_age: bool) -> Result<AgentData, sqlx::Error> {
        // Keep reads independent of the single writer during retention and pruning.
        let options = SqliteConnectOptions::new()
            .filename(self.pool.connect_options().get_filename())
            .read_only(true);
        let mut db = SqliteConnection::connect_with(&options).await?;
        let deadline = Instant::now() + Duration::from_secs(7);
        db.lock_handle()
            .await?
            .set_progress_handler(10_000, move || Instant::now() < deadline);
        let mut tx = db.begin().await?;
        let (used, allocated): (i64, i64) = sqlx::query_as(STORAGE).fetch_one(&mut *tx).await?;
        type Counts = (i64, i64, i64, i64, i64, Option<i64>);
        let (metrics, charts, samples, spans, docker_events, oldest): Counts =
            sqlx::query_as("SELECT metrics, charts, samples, spans, docker_events,
                CASE WHEN ? THEN (SELECT min(t) FROM (
                    SELECT min(observed_at_millis) t FROM metric_batches UNION ALL
                    SELECT min(observed_at_millis) FROM process_usage_snapshot UNION ALL
                    SELECT min(last_slot) * ? FROM process_usage_span UNION ALL
                    SELECT last_ms FROM (SELECT last_ms FROM chart_statistics ORDER BY start_ms LIMIT 1)
                )) END
                FROM agent_data_counts WHERE id = 1")
            .bind(include_age)
            .bind(PROCESS_SAMPLE_INTERVAL_MILLIS)
            .fetch_one(&mut *tx).await?;
        tx.commit().await?;
        let (events, connections) = tokio::try_join!(
            usage(
                self.events.as_ref().map(|events| &events.db),
                "SELECT coalesce(sum(retained),0) FROM event_limit",
            ),
            usage(
                self.connections.pool.as_ref(),
                "SELECT retained FROM retention"
            ),
        )?;
        let age = now_millis()
            .saturating_sub(oldest.unwrap_or(i64::MAX))
            .max(0);
        Ok(AgentData {
            metrics: Some(DatabaseUsage {
                rows: metrics as u64,
                allocated_bytes: allocated as u64,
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
        let valid_scope = match request.history_keep_days {
            Some(days) => !request.clear_agent_data && HISTORY_KEEP_DAYS.contains(&days),
            None => request.clear_agent_data,
        };
        let guard = self.history_prune.try_lock();
        if !valid_scope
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
            // A periodic report must never publish a mix of partly cleared databases.
            let _report = self.reporting.lock().await;
            if let Err(error) = self
                .remove_history(request.history_keep_days, &mut result)
                .await
            {
                log::warn!("Agent history prune {} failed: {error}", result.request_id);
            } else {
                result.rejection.clear();
            }
            if request.clear_agent_data {
                if let Some(events) = &self.events {
                    events.history_cleared();
                }
                self.connections.history_cleared();
            }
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

    async fn remove_history(
        &self,
        days: Option<u32>,
        result: &mut DockerPruneResult,
    ) -> Result<(), sqlx::Error> {
        let deadline = Instant::now() + Duration::from_secs(80);
        // A private connection keeps attached databases off the telemetry writer.
        let options = SqliteConnectOptions::new()
            .filename(self.pool.connect_options().get_filename())
            .busy_timeout(Duration::from_secs(2));
        let mut db = SqliteConnection::connect_with(&options).await?;
        let cutoff = if let Some(days) = days {
            now_millis() - i64::from(days) * MILLIS_PER_DAY
        } else {
            self.attach_history(&mut db).await?;
            // All three writers use BEGIN IMMEDIATE before checking the cutoff.
            let tx = db.begin_with("BEGIN IMMEDIATE").await?;
            let cutoff = now_millis();
            self.begin_clear(tx, cutoff, result).await?;
            cutoff
        };
        self.remove_before(&mut db, cutoff, days.is_none(), deadline, result)
            .await
    }

    async fn attach_history(&self, db: &mut SqliteConnection) -> Result<(), sqlx::Error> {
        for (pool, sql) in [
            (
                self.events.as_ref().map(|events| &events.db),
                "ATTACH DATABASE ? AS logs",
            ),
            (
                self.connections.pool.as_ref(),
                "ATTACH DATABASE ? AS network",
            ),
        ] {
            if let Some(pool) = pool {
                sqlx::query(sql)
                    .bind(
                        pool.connect_options()
                            .get_filename()
                            .to_string_lossy()
                            .into_owned(),
                    )
                    .execute(&mut *db)
                    .await?;
            }
        }
        Ok(())
    }

    async fn begin_clear(
        &self,
        mut tx: sqlx::Transaction<'_, sqlx::Sqlite>,
        cutoff: i64,
        result: &mut DockerPruneResult,
    ) -> Result<(), sqlx::Error> {
        let slot = cutoff / PROCESS_SAMPLE_INTERVAL_MILLIS;
        // Retire open buckets before new samples can merge with their old totals.
        let mut rows = sqlx::query("DELETE FROM chart_statistics WHERE start_ms>=? AND last_ms<?")
            .bind(cutoff - super::statistics::LONG)
            .bind(cutoff)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        let old_slot =
            sqlx::query("DELETE FROM process_usage_snapshot WHERE slot=? AND observed_at_millis<?")
                .bind(slot)
                .bind(cutoff)
                .execute(&mut *tx)
                .await?
                .rows_affected();
        if old_slot > 0 {
            rows += old_slot
                + sqlx::query("DELETE FROM process_usage_span WHERE last_slot=?")
                    .bind(slot)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
        }
        if self.events.is_some() {
            sqlx::query("DELETE FROM logs.failed_login_minute WHERE minute=? AND observed<?")
                .bind(cutoff / 60_000)
                .bind(cutoff)
                .execute(&mut *tx)
                .await?;
        }
        let checkpoint = checkpoint(&mut tx, result, rows).await?;
        self.history_start
            .store(cutoff, std::sync::atomic::Ordering::Release);
        if let Some(events) = &self.events {
            events.start_history_at(cutoff);
        }
        self.connections.start_history_at(cutoff * 1_000);
        tx.commit().await?;
        *result = checkpoint;
        Ok(())
    }

    async fn remove_before(
        &self,
        db: &mut SqliteConnection,
        cutoff: i64,
        clear_all: bool,
        deadline: Instant,
        result: &mut DockerPruneResult,
    ) -> Result<(), sqlx::Error> {
        let mut batches = vec![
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
        ];
        if clear_all {
            batches.push((
                "DELETE FROM docker_event WHERE (observed_at_nanos,resource_type,action,resource_id) IN (
                    SELECT observed_at_nanos,resource_type,action,resource_id FROM docker_event
                    WHERE observed_at_nanos < ? LIMIT 1000)",
                cutoff * 1_000_000,
            ));
            if self.events.is_some() {
                batches.push((
                    "DELETE FROM logs.event WHERE id IN (
                    SELECT id FROM logs.event WHERE observed < ? LIMIT 1000)",
                    cutoff,
                ));
            }
            if self.connections.pool.is_some() {
                // Use the latest change, since an existing flow can be updated during pruning.
                batches.push((
                    "DELETE FROM network.connection WHERE revision IN (
                    SELECT revision FROM network.connection WHERE revision < ? LIMIT 1000)",
                    cutoff * 1_000,
                ));
            }
        }
        for (sql, before) in batches {
            loop {
                if Instant::now() >= deadline {
                    return Err(sqlx::Error::Io(std::io::ErrorKind::TimedOut.into()));
                }
                let mut tx = db.begin().await?;
                let rows = sqlx::query(sql)
                    .bind(before)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
                if rows == 0 {
                    tx.commit().await?;
                    break;
                }
                let next = checkpoint(&mut tx, result, rows).await?;
                tx.commit().await?;
                *result = next;
            }
        }
        if clear_all {
            if self.events.is_some() {
                // Auxiliary security summaries are not additional displayed history rows.
                for sql in [
                    "DELETE FROM logs.failed_login_minute WHERE minute IN (
                        SELECT minute FROM logs.failed_login_minute WHERE minute<=?1/60000 AND observed<?1 LIMIT 1000)",
                    "DELETE FROM logs.blocked_address WHERE ip IN (
                        SELECT ip FROM logs.blocked_address WHERE observed<? LIMIT 1000)",
                ] {
                    while sqlx::query(sql)
                        .bind(cutoff)
                        .execute(&mut *db)
                        .await?
                        .rows_affected() == 1000
                    {
                        if Instant::now() >= deadline {
                            return Err(sqlx::Error::Io(std::io::ErrorKind::TimedOut.into()));
                        }
                    }
                }
            }
            // Deletes of uncounted pre-upgrade rows can consume increments made
            // during the clear. Only the fresh rows now remain. Reconcile them
            // in one write statement, never scanning the old history.
            sqlx::query(
                "UPDATE agent_data_counts SET
                metrics=(SELECT count(*) FROM metric_batches),
                charts=(SELECT count(*) FROM chart_statistics),
                samples=(SELECT count(*) FROM process_usage_snapshot),
                spans=(SELECT count(*) FROM process_usage_span),
                docker_events=(SELECT count(*) FROM docker_event)
                WHERE id=1",
            )
            .execute(&mut *db)
            .await?;
        }
        Ok(())
    }
}

// Persist progress in the same transaction as the deletions it describes.
async fn checkpoint(
    db: &mut SqliteConnection,
    result: &DockerPruneResult,
    rows: u64,
) -> Result<DockerPruneResult, sqlx::Error> {
    let mut next = result.clone();
    next.history_rows_removed = Some(result.history_rows_removed.unwrap_or_default() + rows);
    sqlx::query("UPDATE docker_prune SET result=? WHERE id=? RETURNING id")
        .bind(next.encode_to_vec())
        .bind(&result.request_id)
        .fetch_one(db)
        .await?;
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[tokio::test]
    async fn counters_track_updates_duplicates_and_retention_without_recounting()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::repository::{ProcessReading, ProcessUsage};
        use nodeye_agent::protocol::{DockerEvent, ProcessSort};

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("agent.sqlite3");
        let mut repo = Repository::open(&path, 30).await?;
        let start = now_millis() / 360_000 * 360_000 - 2 * MILLIS_PER_DAY;
        let usage = ProcessUsage {
            cpu_available: true,
            rows: vec![ProcessReading {
                metric: ProcessSort::Cpu,
                pid: 1,
                started: 1,
                name: "worker".into(),
                value: 3.0,
            }],
            ..Default::default()
        };
        // The second sample extends the same span and updates both chart buckets.
        for time in [start, start + 1000, start + 1000] {
            repo.store_process_usage("boot", time, &usage).await?;
            repo.store_docker_event(1, &DockerEvent::default()).await?;
        }
        let data = repo.agent_data(true).await?;
        assert_eq!(data.process_samples, 2);
        assert_eq!(data.process_spans, 1);
        assert_eq!(data.chart_rows, 2);
        assert_eq!(data.docker_events, 1);

        let mut tx = repo.pool.begin().await?;
        sqlx::query("DELETE FROM process_usage_span")
            .execute(&mut *tx)
            .await?;
        tx.rollback().await?;
        assert_eq!(repo.agent_data(true).await?.process_spans, 1);

        // The first write after expiry removes the old samples and span.
        repo.retention_millis = MILLIS_PER_DAY;
        repo.store_process_usage("boot", now_millis(), &usage)
            .await?;
        let after = repo.agent_data(true).await?;
        assert_eq!((after.process_samples, after.process_spans), (1, 1));
        Ok(())
    }

    #[tokio::test]
    async fn history_prune_preserves_recent_and_operational_data()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("agent.sqlite3");
        // Simulate an upgrade with data in every history table.
        let old_db = SqlitePool::connect_with(
            SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true),
        )
        .await?;
        sqlx::migrate!().run_to(9, &old_db).await?;
        let recent = now_millis();
        let old = recent - 8 * MILLIS_PER_DAY;
        for time in [old, recent] {
            sqlx::query(
                "INSERT INTO metric_batches(observed_at_millis,batch) VALUES (?,zeroblob(8192))",
            )
            .bind(time)
            .execute(&old_db)
            .await?;
            sqlx::query("INSERT INTO chart_statistics VALUES(1,30000,?,?,X'01')")
                .bind(time)
                .bind(time)
                .execute(&old_db)
                .await?;
            sqlx::query("INSERT INTO process_usage_snapshot(slot,observed_at_millis,cpu_available,memory_available) VALUES (?,?,1,1)")
                .bind(time / 1000)
                .bind(time)
                .execute(&old_db)
                .await?;
            sqlx::query("INSERT INTO process_usage_span VALUES(1,'boot',1,1,?,?,'proc',2)")
                .bind(old / 1000)
                .bind(time / 1000)
                .execute(&old_db)
                .await?;
        }
        sqlx::query("INSERT INTO docker_event VALUES(1,'container','start','id','app')")
            .execute(&old_db)
            .await?;
        old_db.close().await;
        let repo = Repository::open(&path, 30).await?;
        let before = repo.agent_data(true).await?;
        assert_eq!(before.metrics.unwrap().rows, 0);
        assert_eq!(
            (
                before.chart_rows,
                before.process_samples,
                before.process_spans,
                before.docker_events
            ),
            (0, 0, 0, 0)
        );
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
        let after = repo.agent_data(true).await?;
        assert_eq!(after.metrics.unwrap().rows, 0);
        assert_eq!(
            after.metrics.unwrap().allocated_bytes,
            before.metrics.unwrap().allocated_bytes
        );
        assert!(after.metrics.unwrap().used_bytes < before.metrics.unwrap().used_bytes);
        assert_eq!(
            (
                after.chart_rows,
                after.process_samples,
                after.process_spans,
                after.docker_events
            ),
            (0, 0, 0, 0)
        );
        assert_eq!(after.history_days, 0);
        repo.pool.close().await;
        let reopened = Repository::open(&path, 30).await?;
        assert_eq!(reopened.prune_result(&id).await?, Some(result));
        Ok(())
    }

    #[tokio::test]
    async fn clear_all_resets_each_database_and_preserves_operational_state()
    -> Result<(), Box<dyn std::error::Error>> {
        use nodeye_agent::protocol::agent_frame::Payload;
        let dir = tempfile::tempdir()?;
        let mut repo = Repository::open(&dir.path().join("agent.sqlite"), 30).await?;
        repo.events = Some(crate::events::fixture(dir.path()).await.unwrap());
        repo.connections.pool = Some(
            crate::connections::open(&dir.path().join("connections.sqlite"))
                .await
                .unwrap(),
        );
        let logs = &repo.events.as_ref().unwrap().db;
        let network = repo.connections.pool.as_ref().unwrap();

        assert!(repo.claim_operation("pending", b"request").await?);
        sqlx::raw_sql("WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<1001)
            INSERT INTO metric_batches SELECT i,i,zeroblob(4096) FROM n;
            INSERT INTO chart_statistics VALUES(1,30000,1,1,X'01');
            INSERT INTO process_usage_snapshot(slot,observed_at_millis,cpu_available,memory_available) VALUES (1,1,1,1);
            INSERT INTO process_usage_span VALUES(1,'boot',1,1,1,1,'proc',2);
            INSERT INTO docker_event VALUES(1,'container','start','id','app');").execute(&repo.pool).await?;
        sqlx::raw_sql(
            "INSERT INTO position VALUES('journal','cursor');
            INSERT INTO event(observed,category,level,service,message,ip,fingerprint,source)
                VALUES(1,'failed_login','warn','ssh','failure','test','key','journal');
            INSERT INTO failed_login_minute VALUES(1,1,5);
            INSERT INTO blocked_address VALUES('test',1);",
        )
        .execute(logs)
        .await?;
        sqlx::query("INSERT INTO connection(id,revision,flow,source,source_port,destination,destination_port,
            direction,protocol,status,kernel_state,outcome) VALUES(1,1,'live','src',10,'dest',80,'in','tcp','active','','')")
            .execute(network).await?;
        let before = repo.agent_data(false).await?;
        assert_eq!(before.metrics.unwrap().rows, 1001);
        assert_eq!(before.events.unwrap().rows, 1);
        assert_eq!(before.connections.unwrap().rows, 1);
        for usage in [before.metrics, before.events, before.connections]
            .into_iter()
            .flatten()
        {
            assert!(usage.allocated_bytes >= usage.used_bytes && usage.used_bytes > 0);
        }
        let id = Uuid::new_v4().to_string();
        let service = std::sync::Arc::new(crate::remote_docker::RemoteDocker::new(
            &crate::config::Config::default(),
            repo.clone(),
            Default::default(),
        ));
        let (sender, mut receiver) = tokio::sync::mpsc::channel(2);
        service
            .prune(
                DockerPrune {
                    request_id: id.clone(),
                    clear_agent_data: true,
                    ..Default::default()
                },
                &sender,
            )
            .await;
        drop(sender);
        // The server must receive fresh totals before it acknowledges the pruning request.
        let Some(Payload::Heartbeat(heartbeat)) = receiver.recv().await.unwrap().payload else {
            panic!("missing post-prune snapshot")
        };
        let Some(Payload::DockerPruneResult(result)) = receiver.recv().await.unwrap().payload
        else {
            panic!("missing prune response")
        };
        assert!(result.rejection.is_empty(), "{result:?}");
        assert_eq!(result.history_rows_removed, Some(1007));
        assert_eq!(repo.prune_result(&id).await?, Some(result));
        assert_eq!(
            repo.operation("pending").await?,
            Some((b"request".to_vec(), None))
        );
        assert_eq!(
            sqlx::query_scalar::<_, String>("SELECT cursor FROM position")
                .fetch_one(logs)
                .await?,
            "cursor"
        );
        assert_eq!(
            sqlx::query_as::<_, (i64, i64)>(
                "SELECT failed_logins,blocked_ips FROM security_totals"
            )
            .fetch_one(logs)
            .await?,
            (0, 0)
        );
        let after = heartbeat.agent_data.unwrap();
        assert_eq!(
            after.metrics.unwrap().rows
                + after.chart_rows
                + after.process_samples
                + after.process_spans
                + after.docker_events,
            0
        );
        assert_eq!(after.events.unwrap().rows, 0);
        assert_eq!(after.connections.unwrap().rows, 0);
        assert!(after.metrics.unwrap().used_bytes < before.metrics.unwrap().used_bytes);
        sqlx::query("INSERT INTO metric_batches(observed_at_millis,batch) VALUES (1,X'01')")
            .execute(&repo.pool)
            .await?;
        assert_eq!(repo.agent_data(false).await?.metrics.unwrap().rows, 1);
        Ok(())
    }

    #[tokio::test]
    async fn writes_during_clear_keep_only_new_samples_and_their_summaries()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::repository::{ProcessReading, ProcessUsage};
        use nodeye_agent::protocol::{
            DockerEvent, HostMetrics, MetricBatch, MetricBucket, ProcessSort,
        };

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("agent.sqlite");
        let mut repo = Repository::open(&path, 30).await?;
        repo.events = Some(crate::events::fixture(dir.path()).await.unwrap());
        repo.connections.pool = Some(
            crate::connections::open(&dir.path().join("network.sqlite"))
                .await
                .unwrap(),
        );
        let logs = &repo.events.as_ref().unwrap().db;
        let network = repo.connections.pool.as_ref().unwrap();
        // Deliberately split a second, a minute and both chart widths.
        let at = now_millis() / 360_000 * 360_000 - 360_000 + 1_500;
        let sample = |ms: i64, cpu| MetricBatch {
            observed_at: Some((std::time::UNIX_EPOCH + Duration::from_millis(ms as u64)).into()),
            host: Some(HostMetrics {
                cpu_percent: Some(cpu),
                ..Default::default()
            }),
            ..Default::default()
        };
        let usage = ProcessUsage {
            cpu_available: true,
            rows: vec![ProcessReading {
                metric: ProcessSort::Cpu,
                pid: 1,
                started: 1,
                name: "worker".into(),
                value: 3.0,
            }],
            ..Default::default()
        };
        repo.store(&[sample(at - 1, 90.)].into()).await?;
        repo.store_process_usage("boot", at - 1000, &usage).await?;
        repo.store_docker_event(1, &DockerEvent::default()).await?;
        // Simulate history written before the counters were introduced.
        sqlx::query("UPDATE agent_data_counts SET metrics=0,spans=0,docker_events=0")
            .execute(&repo.pool)
            .await?;
        sqlx::query("INSERT INTO failed_login_minute VALUES(?1/60000,?1,5)")
            .bind(at - 1)
            .execute(logs)
            .await?;
        sqlx::query("INSERT INTO connection(id,revision,flow,source,source_port,destination,destination_port,
            direction,protocol,status,kernel_state,outcome) VALUES(1,1,'live','src',10,'dest',80,'in','tcp','active','','')")
            .execute(network).await?;

        let mut db =
            SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&path)).await?;
        repo.attach_history(&mut db).await?;
        let mut result = DockerPruneResult {
            request_id: Uuid::new_v4().to_string(),
            history_rows_removed: Some(0),
            ..Default::default()
        };
        assert!(repo.claim_prune(&result.request_id).await?);
        let tx = db.begin_with("BEGIN IMMEDIATE").await?;
        // Queue a flush before publishing the cutoff. Once SQLite releases
        // the writer it must recheck both the raw batch and chart inputs.
        let writer = repo.clone();
        let buffered = [sample(at - 1, 80.), sample(at, 10.)].into();
        let flush = writer.store(&buffered);
        tokio::pin!(flush);
        tokio::select! {
            biased;
            _ = &mut flush => panic!("writer bypassed the prune lock"),
            result = repo.begin_clear(tx, at, &mut result) => result?,
        }
        flush.await?;
        // The other collectors can commit while the prune is between batches.
        writer.store_process_usage("boot", at - 1, &usage).await?;
        writer.store_process_usage("boot", at, &usage).await?;
        for nanos in [at * 1_000_000 - 1, at * 1_000_000] {
            writer
                .store_docker_event(nanos, &DockerEvent::default())
                .await?;
        }
        sqlx::query("INSERT INTO failed_login_minute VALUES(?1/60000,?1,1)")
            .bind(at)
            .execute(logs)
            .await?;
        sqlx::query("INSERT INTO blocked_address VALUES('test',?)")
            .bind(at)
            .execute(logs)
            .await?;
        sqlx::query(
            "INSERT INTO event(observed,category,level,service,message,ip,fingerprint,source)
            VALUES(?,'failed_login','warn','ssh','failure','test','key','journal')",
        )
        .bind(at)
        .execute(logs)
        .await?;
        sqlx::query("UPDATE connection SET revision=? WHERE id=1")
            .bind(at * 1000)
            .execute(network)
            .await?;
        repo.remove_before(
            &mut db,
            at,
            true,
            Instant::now() + Duration::from_secs(5),
            &mut result,
        )
        .await?;

        let data = repo.agent_data(false).await?;
        assert_eq!(data.metrics.unwrap().rows, 1);
        assert_eq!(
            (
                data.chart_rows,
                data.process_samples,
                data.process_spans,
                data.docker_events
            ),
            (4, 1, 1, 1)
        );
        assert_eq!(
            (data.events.unwrap().rows, data.connections.unwrap().rows),
            (1, 1)
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT observed_at_millis FROM metric_batches")
                .fetch_one(&repo.pool)
                .await?,
            at
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT first_slot FROM process_usage_span")
                .fetch_one(&repo.pool)
                .await?,
            at / 1000
        );
        let pages: Vec<Vec<u8>> =
            sqlx::query_scalar("SELECT bucket FROM chart_statistics WHERE series>0")
                .fetch_all(&repo.pool)
                .await?;
        assert_eq!(pages.len(), 2);
        for page in pages {
            let row = MetricBucket::decode(page.as_slice())?.rows.pop().unwrap();
            assert_eq!((row.count, row.sum), (1, 10.));
        }
        assert_eq!(
            sqlx::query_as::<_, (i64, i64)>(
                "SELECT failed_logins,blocked_ips FROM security_totals"
            )
            .fetch_one(logs)
            .await?,
            (1, 1)
        );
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
        for (days, images, clear_agent_data) in [
            (0, false, false),
            (7, true, false),
            (7, false, true),
            (1, false, false),
        ] {
            let id = Uuid::new_v4().to_string();
            if days != 1 {
                repo.claim_prune(&id).await?;
            }
            let result = repo
                .prune_history(
                    DockerPrune {
                        history_keep_days: Some(days),
                        images,
                        clear_agent_data,
                        ..Default::default()
                    },
                    id,
                )
                .await;
            assert!(!result.rejection.is_empty());
            assert_eq!(result.history_rows_removed, Some(0));
        }
        // A missing journal row rolls back the opening transaction. It must
        // not install a cutoff that silently drops subsequent buffered data.
        let result = repo
            .prune_history(
                DockerPrune {
                    clear_agent_data: true,
                    ..Default::default()
                },
                Uuid::new_v4().to_string(),
            )
            .await;
        assert!(!result.rejection.is_empty());
        assert_eq!(repo.history_start(), 0);
        assert_eq!(repo.agent_data(true).await?.metrics.unwrap().rows, 1);
        Ok(())
    }
}

use nodeye_agent::protocol::{
    ActivityHistory, DockerEvent, DockerEvents, ProcessPeak, ProcessPeaks, ProcessSort,
    ReadActivityHistory, activity_history::Result as Reply, read_activity_history::Query,
};
use nodeye_monitoring::activity::{DOCKER_EVENT_LIMIT, MAX_PROCESS_WINDOW_MILLIS, PROCESS_LIMIT};
use sqlx::QueryBuilder;
use uuid::Uuid;

use super::{Repository, now_millis};

pub(crate) const PROCESS_SAMPLE_INTERVAL_MILLIS: i64 = 1_000;

#[derive(Default)]
pub(crate) struct ProcessUsage {
    pub cpu_available: bool,
    pub memory_available: bool,
    pub rows: Vec<ProcessReading>,
}

pub(crate) struct ProcessReading {
    pub metric: ProcessSort,
    pub pid: u32,
    pub started: u64,
    pub name: String,
    pub value: f64,
}

impl Repository {
    pub(crate) async fn store_process_usage(
        &self,
        boot: &str,
        observed_at: i64,
        usage: &ProcessUsage,
    ) -> Result<(), sqlx::Error> {
        let slot = observed_at / PROCESS_SAMPLE_INTERVAL_MILLIS;
        let mut tx = self.pool.begin().await?;
        let inserted = sqlx::query(
            "INSERT INTO process_usage_snapshot VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(slot)
        .bind(observed_at)
        .bind(usage.cpu_available)
        .bind(usage.memory_available)
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() == 0 {
            return tx.commit().await;
        }

        // Extend unchanged readings across adjacent slots to keep stable processes compact.
        for batch in usage.rows.chunks(1_000) {
            QueryBuilder::new(
                "WITH snapshot(boot_id, slot) AS (VALUES (",
            )
            .push_bind(boot)
            .push(", ")
            .push_bind(slot)
            .push(")), readings(metric, pid, started, name, value) AS (")
            .push_values(batch, |mut statement, row| {
                statement
                    .push_bind(row.metric as i32)
                    .push_bind(i64::from(row.pid))
                    .push_bind(row.started as i64)
                    .push_bind(&row.name)
                    .push_bind(row.value);
            })
            .push(
                ") INSERT INTO process_usage_span
                   (metric, boot_id, pid, started, first_slot, last_slot, name, value)
                 SELECT r.metric, s.boot_id, r.pid, r.started,
                        coalesce(p.first_slot, s.slot), coalesce(p.last_slot, s.slot), r.name, r.value
                 FROM snapshot s CROSS JOIN readings r LEFT JOIN process_usage_span p
                   ON p.last_slot = s.slot - 1 AND p.metric = r.metric AND p.boot_id = s.boot_id
                  AND p.pid = r.pid AND p.started = r.started AND p.name = r.name AND p.value = r.value
                 WHERE true ON CONFLICT DO UPDATE SET last_slot = (SELECT slot FROM snapshot)",
            )
            .build()
            .persistent(false)
            .execute(&mut *tx)
            .await?;
        }
        // Bound catch-up work after an agent has been offline.
        let cutoff = now_millis() - self.retention_millis;
        sqlx::query("DELETE FROM process_usage_snapshot WHERE observed_at_millis < ?")
            .bind(cutoff)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "DELETE FROM process_usage_span WHERE (last_slot, metric, boot_id, pid, started) IN (
                 SELECT last_slot, metric, boot_id, pid, started FROM process_usage_span
                 WHERE last_slot < (SELECT min(slot) FROM process_usage_snapshot) LIMIT 20000
             )",
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await
    }

    pub(crate) async fn store_docker_event(
        &self,
        nanos: i64,
        event: &DockerEvent,
    ) -> Result<(), sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO docker_event (observed_at_nanos, resource_type, action, resource_id, name)
             VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(nanos)
        .bind(&event.resource_type)
        .bind(&event.action)
        .bind(&event.resource_id)
        .bind(&event.name)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM docker_event
             WHERE (observed_at_nanos, resource_type, action, resource_id) IN (
                 SELECT observed_at_nanos, resource_type, action, resource_id FROM docker_event
                 ORDER BY observed_at_nanos DESC, resource_type DESC, action DESC, resource_id DESC
                 LIMIT -1 OFFSET ?
             )",
        )
        .bind(DOCKER_EVENT_LIMIT as i64)
        .execute(&mut *tx)
        .await?;
        tx.commit().await
    }

    pub(crate) async fn read_activity(&self, request: ReadActivityHistory) -> ActivityHistory {
        let id = request.request_id;
        let result = if Uuid::parse_str(&id).is_err() {
            Ok(None)
        } else {
            self.activity(request.query).await
        };
        ActivityHistory {
            request_id: id,
            result: result.unwrap_or_else(|error| {
                log::warn!("Could not load local activity history: {error}");
                None
            }),
        }
    }

    async fn activity(&self, query: Option<Query>) -> Result<Option<Reply>, sqlx::Error> {
        match query {
            Some(Query::ProcessPeaks(request)) => {
                let span = request.end_millis.checked_sub(request.start_millis);
                if request.start_millis <= 0
                    || !span.is_some_and(|value| (1..=MAX_PROCESS_WINDOW_MILLIS).contains(&value))
                    || !matches!(request.metric(), ProcessSort::Cpu | ProcessSort::Memory)
                {
                    return Ok(None);
                }
                // Count all valid snapshots, including those where the process was absent or idle.
                if request.statistics {
                    return self.process_statistics(&request).await.map(Some);
                }
                // Group by lifetime because Linux can reuse PIDs. MAX selects the latest name.
                let rows = sqlx::query_as::<_, (u32, String, f64)>(
                    "WITH window AS (
                         SELECT min(slot) AS first, max(slot) AS last,
                                count(*) FILTER (WHERE CASE ?1 WHEN ?2 THEN cpu_available
                                                         ELSE memory_available END) AS samples
                         FROM process_usage_snapshot
                         WHERE observed_at_millis BETWEEN ?3 AND ?4
                     ), averages AS (
                         SELECT pid, name, boot_id, started,
                                sum(value * (min(last_slot, last) - max(first_slot, first) + 1))
                                    / samples AS average, max(last_slot) AS latest
                         FROM window CROSS JOIN process_usage_span
                         WHERE samples > 0 AND metric = ?1 AND last_slot >= first AND first_slot <= last
                         GROUP BY boot_id, pid, started
                     )
                     SELECT pid, name, average FROM averages
                     ORDER BY average DESC, pid, boot_id, started LIMIT ?5",
                )
                .bind(request.metric)
                .bind(ProcessSort::Cpu as i32)
                .bind(request.start_millis.max(now_millis() - self.retention_millis))
                .bind(request.end_millis)
                .bind(PROCESS_LIMIT as i64)
                .fetch_all(&self.pool)
                .await?;
                Ok(Some(Reply::ProcessPeaks(ProcessPeaks {
                    rows: rows
                        .into_iter()
                        .map(|(pid, name, value)| ProcessPeak {
                            pid,
                            name,
                            value,
                            ..Default::default()
                        })
                        .collect(),
                })))
            }
            Some(Query::ServerEvents(query)) => match &self.events {
                Some(events) => events
                    .read(query)
                    .await
                    .map(|page| Some(Reply::ServerEvents(page))),
                None => Ok(None),
            },
            Some(Query::DockerEvents(_)) => {
                let rows = sqlx::query_as::<_, (i64, String, String, String, String)>(
                    "SELECT observed_at_nanos / 1000000, resource_type, action, resource_id, name
                     FROM docker_event ORDER BY observed_at_nanos DESC, resource_type DESC, action DESC, resource_id DESC LIMIT ?",
                )
                .bind(DOCKER_EVENT_LIMIT as i64)
                .fetch_all(&self.pool)
                .await?;
                Ok(Some(Reply::DockerEvents(DockerEvents {
                    rows: rows
                        .into_iter()
                        .map(
                            |(observed_at_millis, resource_type, action, resource_id, name)| {
                                DockerEvent {
                                    observed_at_millis,
                                    resource_type,
                                    action,
                                    resource_id,
                                    name,
                                }
                            },
                        )
                        .collect(),
                })))
            }
            Some(Query::StorageDirectory(_)) | None => Ok(None),
        }
    }

    async fn process_statistics(
        &self,
        request: &nodeye_agent::protocol::ReadProcessPeaks,
    ) -> Result<Reply, sqlx::Error> {
        // SQLite selects the unaggregated slot from a row containing the sole
        // MAX aggregate. Clamp a span that started before this window.
        let rows = sqlx::query_as::<_, (u32, String, f64, f64, i64)>(
            "WITH bounds AS (
                SELECT min(slot) AS first,max(slot) AS last,
                       count(*) FILTER (WHERE CASE ?1 WHEN ?2 THEN cpu_available ELSE memory_available END) AS samples
                FROM process_usage_snapshot WHERE observed_at_millis>=?3 AND observed_at_millis<?4
             ), ranked AS (
                SELECT pid,name,boot_id,started,
                       sum(value*(min(last_slot,last)-max(first_slot,first)+1))/samples AS average,
                       max(value) AS peak,max(first_slot,first) AS peak_slot
                FROM bounds CROSS JOIN process_usage_span
                WHERE samples>0 AND metric=?1 AND last_slot>=first AND first_slot<=last
                GROUP BY boot_id,pid,started
             )
             SELECT pid,name,average,peak,observed_at_millis FROM ranked
             JOIN process_usage_snapshot ON slot=peak_slot
             ORDER BY CASE WHEN ?5 THEN peak ELSE average END DESC,pid,boot_id,started LIMIT ?6",
        )
        .bind(request.metric)
        .bind(ProcessSort::Cpu as i32)
        .bind(request.start_millis.max(now_millis() - self.retention_millis))
        .bind(request.end_millis)
        .bind(request.by_peak)
        .bind(PROCESS_LIMIT as i64)
        .fetch_all(&self.pool)
        .await?;
        Ok(Reply::ProcessPeaks(ProcessPeaks {
            rows: rows
                .into_iter()
                .map(|(pid, name, value, peak, at)| ProcessPeak {
                    pid,
                    name,
                    value,
                    peak: Some(peak),
                    peak_at_millis: Some(at),
                })
                .collect(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use nodeye_agent::protocol::{ReadDockerEvents, ReadProcessPeaks};

    use super::*;

    #[tokio::test]
    async fn legacy_and_new_process_queries_span_a_sampling_upgrade()
    -> Result<(), Box<dyn std::error::Error>> {
        use nodeye_agent::protocol::{AgentHello, Capability, server_frame::Payload};
        use nodeye_monitoring::{activity, gateway::Gateway};
        use serde_json::json;
        use tokio::sync::{mpsc, watch};

        let repo = Repository::open(Path::new(":memory:"), 30).await?;
        let start = now_millis() - 60_000;
        let metric = ProcessSort::Cpu as i32;
        // Reproduce a retained row whose slot uses the previous ten-second cadence.
        sqlx::query("INSERT INTO process_usage_snapshot VALUES (?, ?, 1, 1)")
            .bind(start / 10_000)
            .bind(start)
            .execute(&repo.pool)
            .await?;
        sqlx::query(
            "INSERT INTO process_usage_span VALUES (?1, 'boot', 12, 1, ?2, ?2, 'app', 30.0)",
        )
        .bind(metric)
        .bind(start / 10_000)
        .execute(&repo.pool)
        .await?;
        let mut usage = ProcessUsage {
            cpu_available: true,
            rows: vec![ProcessReading {
                metric: ProcessSort::Cpu,
                pid: 12,
                started: 1,
                name: "app".into(),
                value: 90.0,
            }],
            ..Default::default()
        };
        repo.store_process_usage("boot", start + 10_000, &usage)
            .await?;
        usage.rows[0].value = 6.0;
        repo.store_process_usage("boot", start + 11_000, &usage)
            .await?;

        let gateway = Gateway::default();
        let agent = Uuid::new_v4();
        let (commands, mut incoming) = mpsc::channel(1);
        let (cancel, _cancelled) = watch::channel(false);
        gateway.register(
            agent,
            &AgentHello {
                capabilities: vec![
                    Capability::ActivityHistory.into(),
                    Capability::ChartStatistics.into(),
                ],
                ..Default::default()
            },
            commands,
            cancel,
            Default::default(),
        )?;
        let end = start + 12_000;
        for (query, expected) in [
            (
                json!({"kind":"process_peaks","range":"1h","metric":"cpu","end":end}),
                json!({"pid":12,"name":"app","value":42.0}),
            ),
            (
                json!({"kind":"process_statistics","metric":"cpu","start":start,"end":end,"by_peak":true}),
                json!({"pid":12,"name":"app","average":42.0,"peak":90.0,"peak_at":start + 10_000}),
            ),
        ] {
            let read = activity::read(&gateway, agent, serde_json::from_value(query)?);
            let peer = async {
                let Some(Payload::ReadActivityHistory(request)) =
                    incoming.recv().await.unwrap().unwrap().payload
                else {
                    panic!("missing process history request");
                };
                gateway
                    .finish_activity(agent, repo.read_activity(request).await)
                    .await;
            };
            let (response, ()) = tokio::join!(read, peer);
            assert_eq!(response.unwrap(), json!({"processes":[expected]}));
        }
        Ok(())
    }

    #[tokio::test]
    async fn ranks_the_twenty_highest_window_averages_by_metric()
    -> Result<(), Box<dyn std::error::Error>> {
        let repository = Repository::open(Path::new(":memory:"), 30).await?;
        let interval = PROCESS_SAMPLE_INTERVAL_MILLIS;
        let start = (now_millis() / interval - 361) * interval + 250;
        let end = start + interval * 360;
        let reading = |metric, pid, started, name: &str, value| ProcessReading {
            metric,
            pid,
            started,
            name: name.into(),
            value,
        };
        for index in -1..=360 {
            let mut usage = ProcessUsage {
                cpu_available: index != 170,
                memory_available: true,
                ..ProcessUsage::default()
            };
            for (metric, scale, available) in [
                (ProcessSort::Cpu, 1.0, usage.cpu_available),
                (ProcessSort::Memory, 1000.0, usage.memory_available),
            ] {
                if !available {
                    continue;
                }
                usage.rows.extend([
                    reading(metric, 7, 1, "steady", 8.0 * scale),
                    reading(metric, 3, 2, "worker", 3.0 * scale),
                ]);
                if index == 0 {
                    usage.rows.extend([
                        reading(metric, 3, 5, "reused pid", 100.0 * scale),
                        reading(metric, 9, 1, "burst", 96.0 * scale),
                    ]);
                } else if !(0..360).contains(&index) {
                    usage
                        .rows
                        .push(reading(metric, 7, 2, "out of range", 100.0 * scale));
                }
                for pid in 10..=30 {
                    usage
                        .rows
                        .push(reading(metric, pid, 1, "light", 0.5 * scale));
                }
            }
            // The last snapshot shares the end slot but falls outside the selected time range.
            let observed_at = start + interval * index + i64::from(index == 360);
            repository
                .store_process_usage("boot", observed_at, &usage)
                .await?;
        }
        let spans: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM process_usage_span WHERE pid = 7 AND started = 1",
        )
        .fetch_one(&repository.pool)
        .await?;
        assert_eq!(spans, 3, "unchanged readings should extend adjacent spans");

        for (metric, scale) in [(ProcessSort::Cpu, 1.0), (ProcessSort::Memory, 1000.0)] {
            let result = repository
                .activity(Some(Query::ProcessPeaks(ReadProcessPeaks {
                    start_millis: start,
                    end_millis: end,
                    metric: metric.into(),
                    ..Default::default()
                })))
                .await?;
            let Some(Reply::ProcessPeaks(averages)) = result else {
                panic!("expected process averages");
            };
            assert_eq!(averages.rows.len(), PROCESS_LIMIT);
            assert_eq!(averages.rows[0].name, "steady");
            assert_eq!(averages.rows[0].value, 8.0 * scale);
            assert_eq!(averages.rows[1].name, "worker");
            assert_eq!(averages.rows[1].value, 3.0 * scale);
            assert_eq!(averages.rows[19].pid, 27);
            assert_eq!(averages.rows[19].value, 0.5 * scale);
            assert!(averages.rows.iter().all(|row| row.name != "reused pid"));
            assert!(
                averages
                    .rows
                    .windows(2)
                    .all(|rows| rows[0].value >= rows[1].value)
            );

            let result = repository
                .activity(Some(Query::ProcessPeaks(ReadProcessPeaks {
                    start_millis: start,
                    end_millis: start + interval - 1,
                    metric: metric.into(),
                    ..Default::default()
                })))
                .await?;
            let Some(Reply::ProcessPeaks(averages)) = result else {
                panic!("expected process averages");
            };
            assert_eq!(averages.rows[0].name, "reused pid");
            assert_eq!(averages.rows[1].name, "burst");
            assert_eq!(averages.rows[1].value, 96.0 * scale);
            let ranked = repository
                .process_statistics(&ReadProcessPeaks {
                    metric: metric.into(),
                    start_millis: start,
                    end_millis: start + 10 * interval,
                    statistics: true,
                    by_peak: true,
                })
                .await?;
            let Reply::ProcessPeaks(peaks) = ranked else {
                panic!("missing process statistics")
            };
            assert_eq!(peaks.rows[1].name, "burst");
            assert_eq!(peaks.rows[1].peak, Some(96.0 * scale));
            assert_eq!(peaks.rows[1].value, 96.0 * scale / 10.0);
            assert_eq!(peaks.rows[1].peak_at_millis, Some(start));
            let ranked = repository
                .process_statistics(&ReadProcessPeaks {
                    metric: metric.into(),
                    start_millis: start + interval,
                    end_millis: start + 20 * interval,
                    statistics: true,
                    by_peak: false,
                })
                .await?;
            let Reply::ProcessPeaks(steady) = ranked else {
                panic!("missing process statistics")
            };
            assert_eq!(steady.rows[0].name, "steady");
            assert_eq!(steady.rows[0].peak_at_millis, Some(start + interval));
        }
        Ok(())
    }

    #[tokio::test]
    async fn bounds_and_deduplicates_docker_history() -> Result<(), Box<dyn std::error::Error>> {
        let repository = Repository::open(Path::new(":memory:"), 30).await?;
        let first = now_millis() * 1_000_000;
        let event = DockerEvent {
            resource_type: "container".into(),
            action: "start".into(),
            resource_id: "container-id".into(),
            ..Default::default()
        };
        for index in 0..=DOCKER_EVENT_LIMIT as i64 {
            let time = first + index * 1_000_000;
            repository.store_docker_event(time, &event).await?;
            repository.store_docker_event(time, &event).await?;
        }
        let result = repository
            .activity(Some(Query::DockerEvents(ReadDockerEvents {})))
            .await?;
        let Some(Reply::DockerEvents(events)) = result else {
            panic!("expected Docker events");
        };
        assert_eq!(events.rows.len(), DOCKER_EVENT_LIMIT);
        assert_eq!(
            events.rows[0].observed_at_millis,
            first / 1_000_000 + DOCKER_EVENT_LIMIT as i64
        );
        assert_eq!(
            events.rows.last().unwrap().observed_at_millis,
            first / 1_000_000 + 1
        );
        Ok(())
    }
}

use nodeye_agent::protocol::{
    ActivityHistory, DockerEvent, DockerEvents, ProcessPeak, ProcessPeaks, ProcessSort,
    ReadActivityHistory, activity_history::Result as Reply, read_activity_history::Query,
};
use nodeye_monitoring::activity::{DOCKER_EVENT_LIMIT, MAX_PROCESS_WINDOW_MILLIS, PROCESS_LIMIT};
use sqlx::QueryBuilder;
use uuid::Uuid;

use super::{Repository, now_millis};

pub(crate) struct ProcessReading {
    pub metric: ProcessSort,
    pub pid: u32,
    pub started: u64,
    pub name: String,
    pub value: f64,
}

impl Repository {
    pub(crate) async fn store_process_peaks(
        &self,
        boot: &str,
        observed_at: i64,
        rows: &[ProcessReading],
    ) -> Result<(), sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        if !rows.is_empty() {
            QueryBuilder::new(
                "INSERT INTO process_peak_sample
                 (observed_at_millis, metric, boot_id, pid, started, name, value) ",
            )
            .push_values(rows, |mut statement, row| {
                statement
                    .push_bind(observed_at)
                    .push_bind(row.metric as i32)
                    .push_bind(boot)
                    .push_bind(i64::from(row.pid))
                    .push_bind(row.started as i64)
                    .push_bind(&row.name)
                    .push_bind(row.value);
            })
            .build()
            .persistent(false)
            .execute(&mut *tx)
            .await?;
        }
        // Bound catch-up work after an agent has been offline.
        sqlx::query(
            "DELETE FROM process_peak_sample WHERE rowid IN (
                 SELECT rowid FROM process_peak_sample WHERE observed_at_millis < ? LIMIT 20000
             )",
        )
        .bind(now_millis() - self.retention_millis)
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
                // Group by lifetime as Linux can reuse a PID. SQLite takes the name
                // from the row that contributed MAX(value).
                let rows = sqlx::query_as::<_, (u32, String, f64)>(
                    "SELECT pid, name, max(value) AS peak FROM process_peak_sample
                     WHERE metric = ? AND observed_at_millis >= ? AND observed_at_millis <= ?
                     GROUP BY boot_id, pid, started ORDER BY peak DESC, pid, boot_id, started LIMIT ?",
                )
                .bind(request.metric)
                .bind(request.start_millis.max(now_millis() - self.retention_millis))
                .bind(request.end_millis)
                .bind(PROCESS_LIMIT as i64)
                .fetch_all(&self.pool)
                .await?;
                Ok(Some(Reply::ProcessPeaks(ProcessPeaks {
                    rows: rows
                        .into_iter()
                        .map(|(pid, name, value)| ProcessPeak { pid, name, value })
                        .collect(),
                })))
            }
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
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use nodeye_agent::protocol::{ReadDockerEvents, ReadProcessPeaks};

    use super::*;

    #[tokio::test]
    async fn ranks_window_peaks_by_metric_without_merging_reused_pids()
    -> Result<(), Box<dyn std::error::Error>> {
        let repository = Repository::open(Path::new(":memory:"), 30).await?;
        let start = now_millis() - 60_000;
        let cpu = |pid, started, name: &str, value| ProcessReading {
            metric: ProcessSort::Cpu,
            pid,
            started,
            name: name.into(),
            value,
        };
        repository
            .store_process_peaks("boot", start - 1, &[cpu(3, 1, "out of range", 100.0)])
            .await?;
        repository
            .store_process_peaks(
                "boot",
                start,
                &[cpu(3, 2, "first", 60.0), cpu(7, 1, "second", 70.0)],
            )
            .await?;
        repository
            .store_process_peaks(
                "boot",
                start + 10_000,
                &[
                    cpu(3, 2, "first", 15.0),
                    cpu(3, 5, "new process", 20.0),
                    ProcessReading {
                        metric: ProcessSort::Memory,
                        ..cpu(9, 7, "memory", 300.0)
                    },
                ],
            )
            .await?;
        let result = repository
            .activity(Some(Query::ProcessPeaks(ReadProcessPeaks {
                start_millis: start,
                end_millis: start + 10_000,
                metric: ProcessSort::Cpu.into(),
            })))
            .await?;
        let Some(Reply::ProcessPeaks(peaks)) = result else {
            panic!("expected process peaks");
        };
        assert_eq!(
            peaks
                .rows
                .iter()
                .map(|row| (row.pid, row.name.as_str(), row.value))
                .collect::<Vec<_>>(),
            [
                (7, "second", 70.0),
                (3, "first", 60.0),
                (3, "new process", 20.0)
            ],
        );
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

use super::{Repository, timestamp_millis};
use nodeye_agent::protocol::{MetricBatch, MetricBucket, MetricStatistic, NetworkMetrics};
use nodeye_monitoring::charts::{Series, bandwidth_interface_name};
use prost::Message;
use sqlx::SqliteConnection;
use std::collections::{BTreeMap, HashMap, VecDeque};

// All historical chart intervals are multiples of 30 seconds. Use six-minute
// summaries for the interiors of long intervals, retaining exact edges.
const SHORT: i64 = 30_000;
const LONG: i64 = 360_000;

#[derive(Default)]
struct Bucket {
    rows: HashMap<String, MetricStatistic>,
    last: i64,
}

impl Bucket {
    fn add(&mut self, id: &str, name: Option<&str>, value: Option<f64>, time: i64) {
        let Some(value) = value.filter(|v| v.is_finite() && *v >= 0.0) else {
            return;
        };
        let row = match self.rows.get_mut(id) {
            Some(row) => row,
            None => self
                .rows
                .entry(id.to_owned())
                .or_insert_with(|| MetricStatistic {
                    id: id.to_owned(),
                    name: name.map(str::to_owned),
                    ..Default::default()
                }),
        };
        if row.count == 0 || value > row.peak {
            row.peak = value;
            row.peak_at_millis = time;
        }
        row.count += 1;
        row.sum += value;
        self.last = self.last.max(time);
    }

    fn merge(&mut self, other: MetricBucket) {
        for incoming in other.rows {
            if let Some(row) = self.rows.get_mut(&incoming.id) {
                if incoming.peak > row.peak
                    || (incoming.peak == row.peak && incoming.peak_at_millis < row.peak_at_millis)
                {
                    row.peak = incoming.peak;
                    row.peak_at_millis = incoming.peak_at_millis;
                }
                row.sum += incoming.sum;
                row.count += incoming.count;
            } else {
                self.rows.insert(incoming.id.clone(), incoming);
            }
        }
    }

    fn finish(self, start_millis: i64) -> MetricBucket {
        let mut rows: Vec<_> = self.rows.into_values().collect();
        rows.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        MetricBucket {
            start_millis,
            rows,
            process_rankings: None,
        }
    }
}

fn rates(network: &NetworkMetrics, host: bool) -> (Option<f64>, Option<f64>) {
    let interfaces = network
        .interfaces
        .iter()
        .filter(|link| !host || bandwidth_interface_name(&link.name));
    (
        interfaces
            .clone()
            .filter_map(|link| link.receive_bytes_per_second)
            .reduce(|a, b| a + b),
        interfaces
            .filter_map(|link| link.transmit_bytes_per_second)
            .reduce(|a, b| a + b),
    )
}

fn visit(batch: &MetricBatch, mut add: impl FnMut(Series, &str, Option<&str>, Option<f64>)) {
    if let Some(host) = &batch.host {
        add(Series::Cpu, "cpu", None, host.cpu_percent);
        for (id, usage) in [("memory", &host.memory), ("swap", &host.swap)] {
            if let Some(memory) = usage {
                add(Series::Memory, id, None, Some(memory.used_bytes as f64));
            }
        }
        if let Some(network) = &host.network {
            let (rx, tx) = rates(network, true);
            add(Series::Bandwidth, "receive", None, rx);
            add(Series::Bandwidth, "transmit", None, tx);
        }
        if let Some(io) = host.root_disk {
            add(
                Series::DiskIo,
                "diskRead",
                None,
                Some(io.read_bytes_per_second),
            );
            add(
                Series::DiskIo,
                "diskWrite",
                None,
                Some(io.write_bytes_per_second),
            );
        }
    }
    for c in &batch.containers {
        let id = &c.docker_id;
        let name = c.name.as_deref();
        add(
            Series::DockerCpu,
            id,
            name,
            c.host_cpu_percent.filter(|v| *v <= 100.0),
        );
        if let Some(memory) = c.memory {
            add(
                Series::DockerMemory,
                id,
                name,
                Some(memory.used_bytes as f64),
            );
        }
        if let Some(network) = &c.network {
            let (rx, tx) = rates(network, false);
            let total = rx.into_iter().chain(tx).reduce(|a, b| a + b);
            add(Series::DockerNetwork, id, name, total);
        }
        if let Some(io) = c.disk_io {
            add(
                Series::DockerDiskIo,
                id,
                name,
                Some(io.read_bytes_per_second + io.write_bytes_per_second),
            );
        }
    }
}

pub(super) async fn store(
    conn: &mut SqliteConnection,
    batches: &VecDeque<MetricBatch>,
) -> Result<(), sqlx::Error> {
    let mut pages = BTreeMap::<(i32, i64, i64), Bucket>::new();
    for batch in batches {
        let Some(ts) = &batch.observed_at else {
            continue;
        };
        let time = timestamp_millis(ts);
        visit(batch, |series, id, name, value| {
            for width in [SHORT, LONG] {
                pages
                    .entry((series as i32, width, time - time % width))
                    .or_default()
                    .add(id, name, value, time);
            }
        });
    }
    for ((series, width, start), mut page) in pages {
        if page.rows.is_empty() {
            continue;
        }
        if let Some(existing) = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT bucket FROM chart_statistics WHERE series=? AND width_ms=? AND start_ms=?",
        )
        .bind(series)
        .bind(width)
        .bind(start)
        .fetch_optional(&mut *conn)
        .await?
        {
            page.merge(decode(existing)?);
        }
        sqlx::query(
            "INSERT OR REPLACE INTO chart_statistics (series, width_ms, start_ms, last_ms, bucket)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(series)
        .bind(width)
        .bind(start)
        .bind(page.last)
        .bind(page.finish(start).encode_to_vec())
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

fn decode(data: Vec<u8>) -> Result<MetricBucket, sqlx::Error> {
    MetricBucket::decode(data.as_slice()).map_err(|err| sqlx::Error::Decode(Box::new(err)))
}

impl Repository {
    pub(crate) async fn statistics(
        &self,
        series: Series,
        start: i64,
        end: i64,
        step: i64,
        tail: &BTreeMap<i64, MetricBatch>,
    ) -> Result<Vec<MetricBucket>, sqlx::Error> {
        let mut buckets = BTreeMap::<i64, Bucket>::new();
        let slot = |time: i64| start + ((time - start) / step) * step;
        let mut last_stored = 0;
        // Bound each read and release SQLite before combining the payloads.
        let mut from = start;
        while from < end {
            let to = (from + step).min(end);
            let left = ((from + LONG - 1) / LONG * LONG).min(to);
            let right = (to / LONG * LONG).max(left);
            let rows = sqlx::query_as::<_, (i64, Vec<u8>)>(
                "SELECT last_ms, bucket FROM chart_statistics
                 WHERE series=?1 AND width_ms=?2 AND start_ms>=?4 AND start_ms<?5
                 UNION ALL SELECT last_ms, bucket FROM chart_statistics
                 WHERE series=?1 AND width_ms=?3 AND start_ms>=?5 AND start_ms<?6
                 UNION ALL SELECT last_ms, bucket FROM chart_statistics
                 WHERE series=?1 AND width_ms=?2 AND start_ms>=?6 AND start_ms<?7",
            )
            .bind(series as i32)
            .bind(SHORT)
            .bind(LONG)
            .bind(from)
            .bind(left)
            .bind(right)
            .bind(to)
            .fetch_all(&self.pool)
            .await?;
            for (last, data) in rows {
                last_stored = last_stored.max(last);
                buckets.entry(from).or_default().merge(decode(data)?);
            }
            from = to;
        }
        // The replay buffer overlaps persisted history. Include only fresh samples.
        for (&time, batch) in tail.range(start..end) {
            if time <= last_stored {
                continue;
            }
            visit(batch, |metric, id, name, value| {
                if metric == series {
                    buckets
                        .entry(slot(time))
                        .or_default()
                        .add(id, name, value, time);
                }
            });
        }
        Ok(buckets
            .into_iter()
            .filter(|(_, b)| !b.rows.is_empty())
            .map(|(start, b)| {
                let mut bucket = b.finish(start);
                bucket.rows.truncate(500);
                bucket
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodeye_agent::protocol::{
        ContainerMetrics, DiskRates, HostMetrics, InterfaceMetrics, MemoryMetrics,
    };
    use std::{
        path::Path,
        time::{Duration, SystemTime},
    };

    #[tokio::test]
    async fn merges_edges_and_interior_without_summing_independent_peaks()
    -> Result<(), Box<dyn std::error::Error>> {
        let repo = Repository::open(Path::new(":memory:"), 30).await?;
        let start = crate::repository::now_millis() / LONG * LONG - 3 * LONG + SHORT;
        let sample = |offset: i64, rx: f64, tx: f64| {
            let network = Some(NetworkMetrics {
                interfaces: vec![InterfaceMetrics {
                    name: "eth0".into(),
                    receive_bytes_per_second: Some(rx),
                    transmit_bytes_per_second: Some(tx),
                    ..Default::default()
                }],
            });
            let disk = Some(DiskRates {
                read_bytes_per_second: rx,
                write_bytes_per_second: tx,
            });
            let memory = Some(MemoryMetrics {
                used_bytes: rx as u64,
                capacity_bytes: 100,
            });
            MetricBatch {
                observed_at: Some(
                    (SystemTime::UNIX_EPOCH + Duration::from_millis((start + offset) as u64))
                        .into(),
                ),
                host: Some(HostMetrics {
                    network: network.clone(),
                    memory,
                    swap: memory,
                    root_disk: disk,
                    ..Default::default()
                }),
                containers: vec![ContainerMetrics {
                    docker_id: "app".into(),
                    network,
                    memory,
                    disk_io: disk,
                    ..Default::default()
                }],
                ..Default::default()
            }
        };
        repo.store(&VecDeque::from([
            sample(-1000, 99.0, 99.0),
            sample(0, 12.0, 4.0),
            sample(LONG, 3.0, 25.0),
        ]))
        .await?;
        repo.store(&VecDeque::from([
            sample(LONG + 1000, 7.0, 0.0),
            sample(2 * LONG - 1000, 10.0, 0.0),
            sample(2 * LONG, 90.0, 90.0),
        ]))
        .await?;
        for (series, id, sum, peak, at) in [
            (Series::Memory, "memory", 32.0, 12.0, start),
            (Series::Memory, "swap", 32.0, 12.0, start),
            (Series::Bandwidth, "receive", 32.0, 12.0, start),
            (Series::Bandwidth, "transmit", 29.0, 25.0, start + LONG),
            (Series::DiskIo, "diskRead", 32.0, 12.0, start),
            (Series::DiskIo, "diskWrite", 29.0, 25.0, start + LONG),
            (Series::DockerMemory, "app", 32.0, 12.0, start),
            (Series::DockerNetwork, "app", 61.0, 28.0, start + LONG),
            (Series::DockerDiskIo, "app", 61.0, 28.0, start + LONG),
        ] {
            let buckets = repo
                .statistics(series, start, start + 2 * LONG, 2 * LONG, &BTreeMap::new())
                .await?;
            assert_eq!(buckets.len(), 1);
            let row = buckets[0].rows.iter().find(|row| row.id == id).unwrap();
            assert_eq!(
                (row.count, row.sum, row.peak, row.peak_at_millis),
                (4, sum, peak, at)
            );
        }
        Ok(())
    }
}

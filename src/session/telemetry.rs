use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex, atomic::AtomicBool},
};

use chrono_tz::Tz;
use nodeye_agent::protocol::{
    self as wire, AgentFrame, InventorySnapshot, MetricBatch, TelemetryGap, agent_frame::Payload,
};
use tokio::sync::{mpsc, watch};
use tonic::Status;
use uuid::Uuid;

use super::queue;

pub(crate) struct Telemetry {
    pub boot: String,
    pub inventory_changed: Arc<AtomicBool>,
    data: Mutex<Samples>,
    pub(super) updated: watch::Sender<u64>,
    pub(super) log_zone: Option<watch::Sender<Tz>>,
}

#[derive(Default)]
struct Samples {
    batches: VecDeque<MetricBatch>,
    inventory: Option<InventorySnapshot>,
    revision: u64,
}

impl Telemetry {
    pub fn new(log_zone: Option<watch::Sender<Tz>>) -> Self {
        Self {
            boot: Uuid::new_v4().to_string(),
            inventory_changed: Arc::default(),
            data: Mutex::new(Samples::default()),
            updated: watch::channel(0).0,
            log_zone,
        }
    }

    pub fn push(&self, batch: MetricBatch, inventory: Option<InventorySnapshot>) {
        let mut samples = self.data.lock().expect("metric buffer");
        if samples.batches.len() == 120 {
            samples.batches.pop_front();
        }
        let sequence = batch.sequence;
        samples.batches.push_back(batch);
        let changed = match (&samples.inventory, &inventory) {
            (Some(last), Some(current)) => {
                last.containers != current.containers
                    || last.docker_host != current.docker_host
                    || last.resources != current.resources
            }
            (None, None) => false,
            _ => true,
        };
        if changed {
            samples.inventory = inventory;
            samples.revision += 1;
        }
        self.updated.send_replace(sequence);
    }

    pub(super) fn history_tail(
        &self,
        request: &wire::ReadMetricHistory,
        history_start: i64,
    ) -> BTreeMap<i64, MetricBatch> {
        let step = i64::from(request.step_seconds) * 1_000;
        if step < 30_000 || request.start_millis <= 0 {
            return BTreeMap::new();
        }
        let data = self.data.lock().expect("metric buffer");
        let mut samples = BTreeMap::new();
        for batch in data.batches.iter().rev() {
            if let Some(time) = observed_millis(batch)
                && time >= history_start
                && (request.start_millis..request.end_millis).contains(&time)
            {
                samples
                    .entry(if request.statistics {
                        time
                    } else {
                        (time - request.start_millis) / step
                    })
                    .or_insert_with(|| batch.clone());
            }
        }
        samples
    }

    pub(super) fn send(
        &self,
        sender: &mpsc::Sender<AgentFrame>,
        sent: &mut u64,
        acked: u64,
        inventory: &mut u64,
    ) -> Result<(), Status> {
        let samples = self.data.lock().expect("metric buffer");
        if *inventory != samples.revision
            && let Some(value) = &samples.inventory
        {
            if sender.capacity() < 8 {
                return Ok(());
            }
            queue(sender, Payload::Inventory(value.clone()))?;
            *inventory = samples.revision;
        }
        if *sent >= acked.saturating_add(8) || sender.capacity() < 8 {
            return Ok(());
        }
        if let Some(batch) = samples.batches.front()
            && batch.sequence > sent.saturating_add(1)
        {
            queue(
                sender,
                Payload::TelemetryGap(TelemetryGap {
                    boot_id: self.boot.clone(),
                    first_unavailable_sequence: *sent + 1,
                    last_unavailable_sequence: batch.sequence - 1,
                }),
            )?;
            log::warn!(
                "Reported telemetry gap for boot {} (sequences {} through {})",
                self.boot,
                *sent + 1,
                batch.sequence - 1
            );
            *sent = batch.sequence - 1;
            return Ok(());
        }
        let begin = *sent;
        let end = acked.saturating_add(8);
        for batch in samples
            .batches
            .iter()
            .filter(|batch| batch.sequence > begin && batch.sequence <= end)
            .take(4)
        {
            queue(sender, Payload::Metrics(batch.clone()))?;
            *sent = batch.sequence;
        }
        Ok(())
    }
}

pub(super) fn observed_millis(batch: &MetricBatch) -> Option<i64> {
    let stamp = batch.observed_at?;
    stamp
        .seconds
        .checked_mul(1_000)?
        .checked_add(i64::from(stamp.nanos / 1_000_000))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_skips_pruned_samples_without_breaking_live_replay() {
        let telemetry = Telemetry::new(None);
        for sequence in 1..=2 {
            telemetry.push(
                MetricBatch {
                    sequence,
                    observed_at: Some(prost_types::Timestamp {
                        seconds: sequence as i64,
                        nanos: 0,
                    }),
                    ..Default::default()
                },
                None,
            );
        }
        let request = wire::ReadMetricHistory {
            start_millis: 1,
            end_millis: 30001,
            step_seconds: 30,
            statistics: true,
            ..Default::default()
        };
        let tail = telemetry.history_tail(&request, 2000);
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[&2000].sequence, 2);
        let (sender, mut receiver) = mpsc::channel(16);
        telemetry.send(&sender, &mut 0, 0, &mut 0).unwrap();
        assert!(matches!(
            receiver.try_recv().unwrap().payload,
            Some(Payload::Metrics(MetricBatch { sequence: 1, .. }))
        ));
    }

    #[test]
    fn replay_reports_evicted_samples_before_resuming_at_the_retained_sequence() {
        let telemetry = Telemetry::new(None);
        for sequence in 1..=123 {
            telemetry.push(
                MetricBatch {
                    sequence,
                    ..Default::default()
                },
                None,
            );
        }
        let (sender, mut receiver) = mpsc::channel(16);
        let mut sent = 0;
        let mut revision = 0;
        telemetry
            .send(&sender, &mut sent, 0, &mut revision)
            .unwrap();
        let Some(Payload::TelemetryGap(gap)) = receiver.try_recv().unwrap().payload else {
            panic!("expected a telemetry gap");
        };
        assert_eq!(
            (
                gap.first_unavailable_sequence,
                gap.last_unavailable_sequence
            ),
            (1, 3)
        );
        assert_eq!(gap.boot_id, telemetry.boot);
        assert_eq!(sent, 3);

        telemetry
            .send(&sender, &mut sent, 3, &mut revision)
            .unwrap();
        for sequence in 4..=7 {
            let Some(Payload::Metrics(batch)) = receiver.try_recv().unwrap().payload else {
                panic!("expected a metric batch");
            };
            assert_eq!(batch.sequence, sequence);
        }
        assert_eq!(sent, 7);
        assert!(receiver.try_recv().is_err());
    }
}

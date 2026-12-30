//! One recorder per connector, independent of WSS link lifetime. Only frames
//! already accepted by the board-to-Space parser can update its local replica.
use std::borrow::Cow;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::task::{JoinHandle, spawn_blocking};
use tokio::time::{self, Interval};

use super::storage::{self, Checkpoint, Initial, Writer};
use super::{
    Batch, DAY, MAX_FRAME_BYTES, MAX_SAFE, METER_WINDOW, MINUTE, Options, PREFIX, Replica, Row,
    Rows, Subscription, fingerprint, merge, trim, trim_future, valid_counts, validate_rows,
};
use crate::connect::ConnectConfig;
use crate::replica::ReplicaApply;
use crate::replica::meter::MeterHistory;
use crate::replication::{Clock, HelloBody, ReplicationBody, ReplicationFrame};
use crate::space::ShellyGridChannel;

const MAX_COUNTER_AGE: i64 = 30_000;

// Only homed can attest continuity across boot epochs. Older controllers
// announce a shared constant, which is safe only within the very same epoch.
fn durable_projection(board: &str) -> bool {
    board.strip_prefix("home-projection-v1-").is_some_and(|id| {
        id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

// Bind private checkpoints to the configured recipient and publication identity.
// The production WSS port and path are fixed by ConnectConfig::validate.
fn publisher(config: &ConnectConfig) -> [u8; 32] {
    fingerprint(
        b"home-history-publisher-v1",
        [
            config.endpoint.host_str().expect("validated WSS host"),
            &config.instance_id,
            &config.forwarded_user,
            &config.device_credential,
        ],
    )
}

// Local collection before the first compatible Space may include an owner
// seed. Once published, losing consent is never another first enrollment.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Audience {
    Unbound,
    Granted([u8; 32]),
    Withdrawn,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Counters {
    generation: String,
    at: i64,
    queries: u64,
    served: u64,
    blocked: u64,
}

impl Counters {
    pub fn valid(&self, now: i64) -> bool {
        self.generation.len() == 32
            && self
                .generation
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && (0.max(now - MAX_COUNTER_AGE)..=now.min(MAX_SAFE)).contains(&self.at)
            && self.served <= self.queries
            && self.blocked <= self.queries - self.served
    }

    fn delta(&self, old: &Self) -> Option<Row> {
        if self.generation != old.generation || !(1..=MAX_COUNTER_AGE).contains(&(self.at - old.at))
        {
            return None;
        }
        let row = [
            self.at / MINUTE * MINUTE,
            self.queries.checked_sub(old.queries)?.try_into().ok()?,
            self.served.checked_sub(old.served)?.try_into().ok()?,
            self.blocked.checked_sub(old.blocked)?.try_into().ok()?,
        ];
        valid_counts(row).then_some(row)
    }
}

#[derive(Clone, Default)]
struct Dns {
    baseline: Option<Counters>,
    rows: Rows,
}

impl Dns {
    // Attribute an interval only to its later sample. A gap, reset or process
    // generation change establishes a baseline, never a made-up zero.
    fn sample(&mut self, current: Counters, now: i64) -> Option<Row> {
        if !current.valid(now)
            || self.rows.back().is_some_and(|last| current.at < last[0])
            || self
                .baseline
                .as_ref()
                .is_some_and(|old| current.at <= old.at)
        {
            return None;
        }
        trim(&mut self.rows, now, DAY);
        let previous = self.baseline.replace(current)?;
        let row = self.baseline.as_ref()?.delta(&previous)?;
        if let Some(last) = self.rows.back_mut()
            && last[0] == row[0]
        {
            let sum = [row[0], row[1] + last[1], row[2] + last[2], row[3] + last[3]];
            if sum == *last || !valid_counts(sum) {
                return None;
            }
            *last = sum;
            Some(sum)
        } else {
            self.rows.push_back(row);
            Some(row)
        }
    }
}

struct Poll {
    path: PathBuf,
    source: [u8; 32],
    interval: Interval,
    read: Option<JoinHandle<Option<Counters>>>,
}

impl Poll {
    fn new(path: PathBuf) -> Self {
        let mut interval = time::interval(Duration::from_secs(5));
        interval.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        Self {
            source: Sha256::digest(path.as_os_str().as_encoded_bytes()).into(),
            path,
            interval,
            read: None,
        }
    }

    // Cancellation by an IPC frame leaves the single pending read in place.
    async fn next(&mut self) -> Option<Counters> {
        if self.read.is_none() {
            self.interval.tick().await;
            let path = self.path.clone();
            self.read = Some(spawn_blocking(move || storage::counters(&path)));
        }
        let result = self.read.as_mut()?.await;
        self.read = None;
        result.ok().flatten()
    }
}

pub(crate) struct Recorder {
    clock: Arc<dyn Clock>,
    publisher: [u8; 32],
    audience: Audience,
    grid: Option<ShellyGridChannel>,
    initial: Option<Initial>,
    writer: Writer,
    poll: Option<Poll>,
    dns: Dns,
    replica: Replica,
    hello: bool,
    negotiated: Options,
    replay_after: Option<i64>,
}

impl Recorder {
    pub async fn open(config: &ConnectConfig) -> Option<Self> {
        let dir = config.history_dir.clone()?;
        if !config.history_options().enabled() {
            return None;
        }
        let path = dir.clone();
        let dns = config.dns_counters.clone();
        let grid = config.shelly_grid_channel;
        let now = config.clock.now_ms() as i64;
        let Ok(Ok(Some(initial))) = time::timeout(
            Duration::from_secs(2),
            spawn_blocking(move || storage::load(&path, grid.is_some(), dns.as_deref(), now)),
        )
        .await
        else {
            tracing::warn!(
                "history recorder disabled; check private storage and checkpoint compatibility"
            );
            return None;
        };
        let writer = Writer::new(dir, initial.seed.as_ref().map(|seed| seed.targets.clone()));
        Some(Self {
            clock: config.clock.clone(),
            publisher: publisher(config),
            audience: initial
                .saved
                .as_ref()
                .map_or(Audience::Unbound, |s| s.audience),
            grid,
            initial: Some(initial),
            writer,
            poll: config.dns_counters.clone().map(Poll::new),
            dns: Dns::default(),
            replica: Replica::new(),
            hello: false,
            negotiated: Options::default(),
            replay_after: None,
        })
    }

    pub fn begin(&mut self, subscription: Option<Subscription>) {
        self.begin_passive();
        let audience = match subscription {
            Some(accepted) => {
                self.negotiated = accepted.options;
                Audience::Granted(accepted.audience)
            }
            None if self.audience == Audience::Unbound => return,
            None => Audience::Withdrawn,
        };
        if self.audience != Audience::Unbound && self.audience != audience {
            tracing::warn!("history authorization changed; starting a new window");
            // Withdraw the saved window even if this upgrade is interrupted
            // before a new hello or snapshot can replace the checkpoint.
            let saved = self
                .initial
                .as_mut()
                .and_then(|initial| initial.saved.take());
            self.replica.meter = None;
            self.dns = Dns::default();
            if let Some(mut old) = saved.or_else(|| self.checkpoint(None, Dns::default())) {
                old.audience = audience;
                old.meter = None;
                old.dns = Rows::new();
                old.baseline = None;
                self.writer.submit(old);
            }
        }
        self.audience = audience;
    }

    // A disconnected collector has no new information about viewer consent.
    pub fn begin_passive(&mut self) {
        self.replica.mark_disconnected();
        self.hello = false;
        self.negotiated = Options::default();
    }

    fn greet(&mut self, hello: &HelloBody) {
        self.hello = true;
        // Quarantine the live rows before Replica clears its old stream. Use
        // the same restore gate as a cold start, even across interrupted hellos.
        if self.initial.is_none()
            && (self.replica.instance_id() != Some(&hello.instance_id)
                || self.replica.epoch() != hello.epoch)
        {
            let meter = self.replica.meter.take();
            let dns = std::mem::take(&mut self.dns);
            self.initial = Some(Initial {
                saved: self.checkpoint(meter, dns),
                ..Initial::default()
            });
        }
        if let Some(initial) = &mut self.initial
            && let Some(saved) = &initial.saved
            && (saved.publisher != self.publisher
                || saved.board != hello.instance_id
                || (saved.epoch != hello.epoch && !durable_projection(&saved.board)))
        {
            tracing::warn!(
                "history publication or controller identity changed; starting a new window"
            );
            initial.saved = None;
        }
    }

    fn initialize(&mut self, initial: Initial, now: i64) {
        if let Some(saved) = initial.saved {
            if let Some(saved) = saved.meter {
                if let Some(meter) = &mut self.replica.meter
                    && meter.binding == saved.binding
                {
                    if saved.rows.back().is_some_and(|row| row[0] > now) {
                        // Don't insert a new, misdated snapshot into the old
                        // window. Normal collection resumes beyond its tail.
                        meter.rows = saved.rows;
                    } else {
                        merge(&mut meter.rows, saved.rows, false);
                    }
                } else {
                    tracing::warn!("meter binding changed; skipping saved Energy history");
                }
            }
            if let Some(poll) = &self.poll
                && saved.dns_source == Some(poll.source)
            {
                self.dns = Dns {
                    rows: saved.dns,
                    baseline: saved.baseline,
                };
            }
        }
        if let (Some(meter), Some(mut seed)) = (&mut self.replica.meter, initial.seed)
            && meter.binding.targets == seed.targets
            && validate_rows(&mut seed.rows, now, false).is_some()
        {
            merge(&mut meter.rows, seed.rows, false);
        }
        if let Some(counters) = initial.counters {
            self.dns.sample(counters, now);
        }
    }

    fn checkpoint(&self, meter: Option<MeterHistory>, dns: Dns) -> Option<Checkpoint> {
        Some(Checkpoint {
            publisher: self.publisher,
            audience: self.audience,
            board: self.replica.instance_id()?.to_owned(),
            epoch: self.replica.epoch().to_owned(),
            meter,
            dns_source: self.poll.as_ref().map(|poll| poll.source),
            dns: dns.rows,
            baseline: dns.baseline,
        })
    }

    fn save(&mut self, now: i64) {
        if let Some(meter) = &mut self.replica.meter {
            trim(&mut meter.rows, now, METER_WINDOW);
        }
        trim(&mut self.dns.rows, now, DAY);
        if let Some(state) = self.checkpoint(self.replica.meter.clone(), self.dns.clone()) {
            self.writer.submit(state);
        }
    }

    fn publish(&mut self, update: Option<Row>, now: i64) -> Option<Vec<u8>> {
        let mut meter = self
            .replica
            .meter
            .as_ref()
            .filter(|m| update.is_none() && self.negotiated.grid.is_some() && !m.rows.is_empty())
            .map(Cow::Borrowed);
        let mut dns = if self.negotiated.dns && !self.dns.rows.is_empty() {
            Some(match update {
                Some(row) => Cow::Owned(Rows::from([row])),
                None => Cow::Borrowed(&self.dns.rows),
            })
        } else {
            None
        };
        if update.is_none() {
            // A clock step must not delete confirmed history on the next save.
            // Only copy on this exceptional path; the private rows stay intact.
            self.replay_after = None;
            if let Some(series) = &mut meter
                && let Some(&[last, ..]) = series.rows.back()
                && last > now
            {
                self.replay_after = Some(last);
                trim_future(&mut series.to_mut().rows, now);
            }
            if let Some(series) = &mut dns
                && let Some(&[last, ..]) = series.back()
                && last > now
            {
                self.replay_after = self.replay_after.max(Some(last));
                trim_future(series.to_mut(), now);
            }
        }
        if meter.is_none() && dns.is_none() {
            return None;
        }
        let batch = Batch {
            board: Cow::Borrowed(self.replica.instance_id()?),
            epoch: Cow::Borrowed(self.replica.epoch()),
            revision: Cow::Borrowed(self.replica.revision()?.as_str()),
            meter,
            dns,
        };
        let mut bytes = PREFIX.to_vec();
        serde_json::to_writer(&mut bytes, &batch).ok()?;
        (bytes.len() <= MAX_FRAME_BYTES).then_some(bytes)
    }

    pub fn observe(&mut self, frame: &ReplicationFrame) -> Option<Vec<u8>> {
        if self.audience == Audience::Withdrawn {
            return None;
        }
        if let ReplicationBody::Hello(hello) = &frame.body {
            self.greet(hello);
        }
        let ready = self.replica.is_ready();
        if !self.hello
            || !matches!(
                self.replica.apply_board_frame(frame),
                Ok(ReplicaApply::Ack(_))
            )
            || !self.replica.is_ready()
        {
            return None;
        }
        let now = self.clock.now_ms() as i64;
        let snapshot = matches!(frame.body, ReplicationBody::SnapshotEnd(_));
        if snapshot && let Some(grid) = self.grid {
            self.replica
                .bind_meter(usize::from(grid == ShellyGridChannel::One));
        }
        let changed = self.replica.record_meter(now);
        if snapshot && let Some(initial) = self.initial.take() {
            self.initialize(initial, now);
        }
        if snapshot || changed || !ready {
            self.save(now);
        }
        if snapshot || !ready || self.replay_after.is_some_and(|at| at <= now) {
            self.publish(None, now)
        } else {
            None
        }
    }

    pub async fn next_dns(history: &mut Option<Self>) -> Option<Vec<u8>> {
        let Some(recorder) = history.as_mut().filter(|h| h.hello && h.replica.is_ready()) else {
            return std::future::pending().await;
        };
        let Some(poll) = &mut recorder.poll else {
            return std::future::pending().await;
        };
        let current = poll.next().await?;
        let now = recorder.clock.now_ms() as i64;
        let before = recorder.dns.baseline.as_ref().map(|s| s.at);
        let row = recorder.dns.sample(current, now);
        if before != recorder.dns.baseline.as_ref().map(|s| s.at) {
            recorder.save(now);
        }
        recorder.publish(Some(row?), now)
    }

    pub async fn finish(self) {
        let _ = time::timeout(Duration::from_secs(2), self.writer.finish()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counters(at: i64, generation: char, q: u64, s: u64, b: u64) -> Counters {
        Counters {
            at,
            generation: generation.to_string().repeat(32),
            queries: q,
            served: s,
            blocked: b,
        }
    }

    #[test]
    fn counts_require_successive_fresh_readings_in_one_generation() {
        let mut dns = Dns::default();
        let t = DAY;
        for sample in [
            counters(t + 1, 'a', 20, 10, 5),
            counters(t - MAX_COUNTER_AGE - 1, 'a', 20, 10, 5),
            counters(t, 'A', 20, 10, 5),
            counters(t, 'a', 20, 10, 11),
            counters(t, 'a', u64::MAX, u64::MAX, 1),
        ] {
            assert_eq!(dns.sample(sample, t), None);
        }
        assert!(dns.baseline.is_none());
        let mut sample = |offset, generation, q, s, b| {
            let at = t + offset;
            dns.sample(counters(at, generation, q, s, b), at)
        };
        assert_eq!(sample(0, 'a', 100, 70, 20), None);
        assert_eq!(sample(0, 'a', 140, 90, 30), None);
        assert_eq!(sample(-1, 'a', 130, 90, 30), None);
        assert_eq!(sample(1000, 'a', 104, 72, 21), Some([t, 4, 2, 1]));
        assert_eq!(sample(2000, 'b', 500, 230, 200), None);
        assert_eq!(sample(3000, 'b', 502, 231, 201), Some([t, 6, 3, 2]));
        assert_eq!(sample(4000, 'b', 10, 4, 4), None);
        assert_eq!(sample(5000, 'b', 12, 4, 6), Some([t, 8, 3, 4]));
        // Even valid totals can have an inconsistent cross-counter delta.
        assert_eq!(sample(6000, 'b', 13, 6, 6), None);
        assert_eq!(sample(2 * MINUTE, 'b', 88, 40, 20), None);
        assert_eq!(
            sample(2 * MINUTE + 1000, 'b', 88, 40, 20),
            Some([t + 2 * MINUTE, 0, 0, 0])
        );
        assert_eq!(sample(2 * MINUTE + 2000, 'b', u64::MAX, 40, 20), None);
        assert_eq!(
            dns.rows,
            Rows::from([[t, 8, 3, 4], [t + 2 * MINUTE, 0, 0, 0]])
        );
    }

    #[test]
    fn dns_retains_at_most_the_inclusive_utc_day_across_minute_edges() {
        let mut dns = Dns::default();
        for i in 0..=1442_i64 {
            let at = DAY + i * MINUTE;
            let _ = dns.sample(counters(at - 1000, 'a', 10, 4, 4), at);
            assert_eq!(
                dns.sample(counters(at, 'a', 11, 5, 4), at),
                Some([at, 1, 1, 0])
            );
        }
        assert_eq!(dns.rows.len(), 1441);
        assert_eq!(dns.rows.front(), Some(&[DAY + 2 * MINUTE, 1, 1, 0]));
    }
}

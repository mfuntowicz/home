//! Disposable, filtered, in-memory replica held by the Space deployment.
//!
//! The Space never persists this state and never stores credentials, raw network
//! identifiers, local admin records, or SQL from the board. Snapshots are assembled
//! off to the side and replace previous state atomically only after the terminal
//! marker arrives. Gaps and stale epochs stop writes and request a resync.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::ipc_client::{Area, Descriptor, Device, Observation, Revision};
use crate::replication::{
    AckBody, AuthorizeBody, DeltaBody, DeltaChange, HeartbeatBody, HelloBody, MAX_SNAPSHOT_ITEMS,
    MAX_SNAPSHOT_PARTS, ReplicationBody, ReplicationError, ReplicationFrame, ResyncBody,
    ResyncReason, SnapshotEndBody, SnapshotPartBody,
};

pub(crate) mod history;
mod meter;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplicaApply {
    None,
    Ack(AckBody),
    Resync(ResyncBody),
}

const MAX_REPLICA_TEXT: usize = 512;

/// Read-only projection returned to authenticated browsers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReplicaSnapshot {
    pub epoch: String,
    pub revision: Revision,
    pub areas: Vec<Area>,
    pub devices: Vec<Device>,
    pub descriptors: Vec<Descriptor>,
    pub observations: Vec<Observation>,
}

#[derive(Debug)]
struct PendingSnapshot {
    snapshot_id: String,
    epoch: String,
    revision: Revision,
    next_part: i64,
    parts_seen: usize,
    areas: Vec<Area>,
    devices: Vec<Device>,
    descriptors: Vec<Descriptor>,
    observations: Vec<Observation>,
}

/// In-memory replica of the board's filtered remote projection.
#[derive(Debug, Default)]
pub struct Replica {
    epoch: String,
    revision: Option<Revision>,
    instance_id: Option<String>,
    ready: bool,
    areas: BTreeMap<String, Area>,
    devices: BTreeMap<String, Device>,
    descriptors: BTreeMap<String, Descriptor>,
    observations: BTreeMap<String, Observation>,
    pending: Option<PendingSnapshot>,
    replay_through: Option<u64>,
    meter: Option<meter::MeterHistory>,
}

impl Replica {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn instance_id(&self) -> Option<&str> {
        self.instance_id.as_deref()
    }

    pub fn epoch(&self) -> &str {
        &self.epoch
    }

    pub fn revision(&self) -> Option<&Revision> {
        self.revision.as_ref()
    }

    pub fn is_ready(&self) -> bool {
        self.ready
    }

    pub fn snapshot(&self) -> Option<ReplicaSnapshot> {
        if !self.ready {
            return None;
        }
        Some(ReplicaSnapshot {
            epoch: self.epoch.clone(),
            revision: self.revision.clone()?,
            areas: self.areas.values().cloned().collect(),
            devices: self.devices.values().cloned().collect(),
            descriptors: self.descriptors.values().cloned().collect(),
            observations: self.observations.values().cloned().collect(),
        })
    }

    /// Returns the filtered form of one delta change for browser event projection.
    pub fn sanitize_delta_change(&self, change: &DeltaChange) -> Option<DeltaChange> {
        match change {
            DeltaChange::Observation(observation) => {
                if self.accepts_observation(observation) {
                    Some(DeltaChange::Observation(observation.clone()))
                } else {
                    None
                }
            }
            DeltaChange::Availability {
                device_id,
                available,
            } => self
                .devices
                .contains_key(device_id)
                .then(|| DeltaChange::Availability {
                    device_id: device_id.clone(),
                    available: *available,
                }),
        }
    }

    pub fn descriptor(&self, target: &str) -> Option<&Descriptor> {
        self.descriptors.get(target)
    }

    pub(crate) fn descriptors(&self) -> impl Iterator<Item = &Descriptor> {
        self.descriptors.values()
    }

    pub(crate) fn inventory_ids(&self) -> impl Iterator<Item = &str> {
        let devices = self
            .devices
            .values()
            .flat_map(|device| [&device.id, &device.instance_id]);
        self.areas
            .keys()
            .chain(devices)
            .chain(self.descriptors.keys())
            .chain(&self.instance_id)
            .map(String::as_str)
    }

    pub(crate) fn observation(&self, target: &str) -> Option<&Observation> {
        self.observations.get(target)
    }

    pub(crate) fn area(&self, id: &str) -> Option<&Area> {
        self.areas.get(id)
    }

    /// The binding already verified unique, read-only power and energy
    /// channels on the same meter. Keep the installation's chosen grid order.
    pub(crate) fn meter_power(&self) -> Option<[&Observation; 2]> {
        let meter = self.meter.as_ref()?;
        let power = |index: usize| {
            let register = self.descriptor(&meter.binding.targets[index])?;
            let device = self.device(&register.device_id)?;
            if !device.available {
                return None;
            }
            let field = self
                .descriptors()
                .find(|field| field.device_id == device.id && field.kind == "power_flow")?;
            self.observation(&field.target)
        };
        Some([power(0)?, power(1)?])
    }

    /// Sum only covered intervals, never a counter reset or a hole in the
    /// minute series. The duration is part of the result, not an assumed day.
    pub(crate) fn meter_totals(&self, now: i64) -> Option<(i64, [i64; 3], i64)> {
        let mut rows = self
            .meter
            .as_ref()?
            .rows
            .iter()
            .filter(|row| (now - history::DAY..=now).contains(&row[0]));
        let mut last = rows.next()?;
        let mut coverage = 0;
        let mut latest = 0;
        let mut totals = [0; 3];
        for row in rows {
            let interval = row[0] - last[0];
            if (1..=5 * history::MINUTE).contains(&interval) && (1..4).all(|i| row[i] >= last[i]) {
                coverage += interval;
                latest = row[0];
                for (i, total) in totals.iter_mut().enumerate() {
                    *total += row[i + 1] - last[i + 1];
                }
            }
            last = row;
        }
        (coverage > 0).then_some((coverage, totals, latest))
    }

    pub(crate) fn target_revision(&self, target: &str) -> Option<&Revision> {
        self.observations
            .get(target)
            .map(|observation| &observation.revision)
    }

    fn accepts_observation(&self, observation: &Observation) -> bool {
        self.descriptors
            .get(&observation.target)
            .is_some_and(|descriptor| descriptor.device_id == observation.device_id)
            && safe_observation(observation)
    }

    pub fn device(&self, id: &str) -> Option<&Device> {
        self.devices.get(id)
    }

    /// Marks the link offline and stops serving/accepting replica writes until a fresh
    /// snapshot is applied. The previous snapshot is retained only as a resync cursor.
    pub fn mark_disconnected(&mut self) {
        self.ready = false;
        self.pending = None;
        self.replay_through = None;
    }

    /// Builds a resync request carrying the last known epoch/revision cursor.
    pub fn resync_body(&self, reason: ResyncReason) -> ResyncBody {
        let cursor = if self.epoch.is_empty() {
            None
        } else {
            self.revision
                .as_ref()
                .map(|revision| (self.epoch.clone(), revision.clone()))
        };
        ResyncBody {
            reason,
            last_epoch: cursor.as_ref().map(|(epoch, _)| epoch.clone()),
            last_revision: cursor.map(|(_, revision)| revision),
        }
    }

    /// Applies one board-originated replication frame and reports what the Space should send.
    pub fn apply_board_frame(
        &mut self,
        frame: &ReplicationFrame,
    ) -> Result<ReplicaApply, ReplicationError> {
        frame.validate_direction(crate::replication::Direction::BoardToSpace)?;
        let outcome = match &frame.body {
            ReplicationBody::Hello(body) => {
                self.apply_hello(body);
                ReplicaApply::None
            }
            ReplicationBody::SnapshotPart(body) => self.apply_snapshot_part(body),
            ReplicationBody::SnapshotEnd(body) => self.apply_snapshot_end(body),
            ReplicationBody::Delta(body) => self.apply_delta(body),
            ReplicationBody::Heartbeat(body) => self.apply_heartbeat(body),
            ReplicationBody::Result(_) => ReplicaApply::None,
            ReplicationBody::Authorize(AuthorizeBody::Grant { .. })
            | ReplicationBody::Authorize(AuthorizeBody::Revoked { .. }) => ReplicaApply::None,
            _ => return Err(ReplicationError::InvalidDirection),
        };
        Ok(outcome)
    }

    fn apply_hello(&mut self, body: &HelloBody) {
        if self.epoch.is_empty() || self.epoch != body.epoch {
            self.clear_state();
            self.epoch = body.epoch.clone();
        }
        if self.instance_id.as_ref() != Some(&body.instance_id) {
            self.meter = None;
        }
        self.instance_id = Some(body.instance_id.clone());
        self.revision = Some(body.revision.clone());
        // A new connection always requires a fresh consistent snapshot before control.
        self.mark_disconnected();
    }

    fn clear_state(&mut self) {
        self.epoch.clear();
        self.revision = None;
        self.instance_id = None;
        self.ready = false;
        self.areas.clear();
        self.devices.clear();
        self.descriptors.clear();
        self.observations.clear();
        self.meter = None;
        self.pending = None;
        self.replay_through = None;
    }

    fn apply_snapshot_part(&mut self, body: &SnapshotPartBody) -> ReplicaApply {
        if !self.epoch.is_empty() && self.epoch != body.epoch {
            self.pending = None;
            self.ready = false;
            return self.resync(ResyncReason::StaleEpoch);
        }
        if self.epoch.is_empty() {
            self.epoch = body.epoch.clone();
        }
        if body.part < 1 || body.part > MAX_SNAPSHOT_PARTS as i64 {
            self.pending = None;
            self.ready = false;
            return self.resync(ResyncReason::Gap);
        }

        if self.pending.as_ref().is_some_and(|pending| {
            pending.snapshot_id != body.snapshot_id
                || pending.epoch != body.epoch
                || pending.revision != body.revision
        }) {
            self.pending = None;
        }
        if self.pending.is_none() {
            if body.part != 1 {
                self.ready = false;
                return self.resync(ResyncReason::Gap);
            }
            self.pending = Some(PendingSnapshot {
                snapshot_id: body.snapshot_id.clone(),
                epoch: body.epoch.clone(),
                revision: body.revision.clone(),
                next_part: 2,
                parts_seen: 1,
                areas: Vec::new(),
                devices: Vec::new(),
                descriptors: Vec::new(),
                observations: Vec::new(),
            });
            self.ready = false;
            self.replay_through = None;
        } else {
            let pending = self.pending.as_mut().expect("pending snapshot");
            if body.part != pending.next_part {
                self.pending = None;
                self.ready = false;
                return self.resync(ResyncReason::Gap);
            }
            pending.parts_seen += 1;
            pending.next_part += 1;
            if pending.parts_seen > MAX_SNAPSHOT_PARTS {
                self.pending = None;
                self.ready = false;
                return self.resync(ResyncReason::Gap);
            }
        }

        let pending = self.pending.as_mut().expect("pending snapshot");
        let total_before = pending.areas.len()
            + pending.devices.len()
            + pending.descriptors.len()
            + pending.observations.len();
        let incoming = body.areas.len()
            + body.devices.len()
            + body.descriptors.len()
            + body.observations.len();
        if total_before + incoming > MAX_SNAPSHOT_ITEMS {
            self.pending = None;
            self.ready = false;
            return self.resync(ResyncReason::Gap);
        }
        pending
            .areas
            .extend(body.areas.iter().filter_map(sanitize_area));
        pending
            .devices
            .extend(body.devices.iter().filter_map(sanitize_device));
        pending
            .descriptors
            .extend(body.descriptors.iter().filter_map(sanitize_descriptor));
        pending.observations.extend(
            body.observations
                .iter()
                .filter(|item| safe_observation(item))
                .cloned(),
        );
        ReplicaApply::None
    }

    fn apply_snapshot_end(&mut self, body: &SnapshotEndBody) -> ReplicaApply {
        let Some(pending) = self.pending.take() else {
            self.ready = false;
            return self.resync(ResyncReason::Gap);
        };
        if pending.snapshot_id != body.snapshot_id
            || pending.epoch != body.epoch
            || pending.revision != body.revision
            || body.parts != pending.parts_seen as i64
        {
            self.ready = false;
            return self.resync(ResyncReason::Gap);
        }

        let mut areas = BTreeMap::new();
        for area in pending.areas {
            areas.insert(area.id.clone(), area);
        }
        let orphaned: Vec<_> = areas
            .values()
            .filter(|area| {
                area.parent_id
                    .as_ref()
                    .is_some_and(|id| !areas.contains_key(id))
            })
            .map(|area| area.id.clone())
            .collect();
        for id in orphaned {
            areas.get_mut(&id).expect("retained area").parent_id = None;
        }
        let mut devices = BTreeMap::new();
        for mut device in pending.devices {
            device.area_id = device.area_id.filter(|id| areas.contains_key(id));
            devices.insert(device.id.clone(), device);
        }
        let mut descriptors = BTreeMap::new();
        for descriptor in pending.descriptors {
            if devices.contains_key(&descriptor.device_id) {
                descriptors.insert(descriptor.target.clone(), descriptor);
            }
        }
        let mut observations = BTreeMap::new();
        for observation in pending.observations {
            if descriptors
                .get(&observation.target)
                .is_some_and(|descriptor| descriptor.device_id == observation.device_id)
            {
                observations.insert(observation.target.clone(), observation);
            }
        }

        self.epoch = body.epoch.clone();
        self.revision = Some(body.revision.clone());
        self.areas = areas;
        self.devices = devices;
        self.descriptors = descriptors;
        self.observations = observations;
        self.ready = true;
        ReplicaApply::Ack(AckBody {
            epoch: body.epoch.clone(),
            revision: body.revision.clone(),
        })
    }

    fn apply_delta(&mut self, body: &DeltaBody) -> ReplicaApply {
        if !self.epoch.is_empty() && body.epoch != self.epoch {
            return self.resync(ResyncReason::StaleEpoch);
        }
        if !self.ready && self.replay_through.is_none() {
            return self.resync(if self.epoch.is_empty() {
                ResyncReason::Reconnect
            } else {
                ResyncReason::Gap
            });
        }
        let Some(current) = &self.revision else {
            return self.resync(ResyncReason::Gap);
        };
        let revision = body.revision.as_u64();
        let current = current.as_u64();
        if revision <= current {
            return ReplicaApply::None;
        }
        if revision != current + 1 {
            // Only a committed same-epoch snapshot can be repaired by ring
            // replay. Don't unlock control on the first missing delta alone.
            self.ready = false;
            self.replay_through = Some(self.replay_through.unwrap_or(0).max(revision));
            return ReplicaApply::Resync(self.resync_body(ResyncReason::Gap));
        }

        for change in &body.changes {
            match change {
                DeltaChange::Observation(observation) => {
                    if self.accepts_observation(observation) {
                        self.observations
                            .insert(observation.target.clone(), observation.clone());
                    }
                }
                DeltaChange::Availability {
                    device_id,
                    available,
                } => {
                    if let Some(device) = self.devices.get_mut(device_id) {
                        device.available = *available;
                    }
                }
            }
        }
        self.revision = Some(body.revision.clone());
        if self.replay_through == Some(revision) {
            self.replay_through = None;
            self.ready = true;
        }
        ReplicaApply::Ack(AckBody {
            epoch: body.epoch.clone(),
            revision: body.revision.clone(),
        })
    }

    fn apply_heartbeat(&mut self, body: &HeartbeatBody) -> ReplicaApply {
        if !self.epoch.is_empty() && body.epoch != self.epoch {
            return self.resync(ResyncReason::StaleEpoch);
        }
        ReplicaApply::None
    }

    fn resync(&mut self, reason: ResyncReason) -> ReplicaApply {
        // Stale epochs and incomplete snapshots have no safe replay base.
        self.mark_disconnected();
        ReplicaApply::Resync(ResyncBody {
            reason,
            last_epoch: None,
            last_revision: None,
        })
    }
}

fn sanitize_area(area: &Area) -> Option<Area> {
    if !safe_text(&area.id)
        || !safe_display_name(&area.name)
        || !area.parent_id.as_deref().is_none_or(safe_text)
    {
        return None;
    }
    Some(area.clone())
}

fn sanitize_device(device: &Device) -> Option<Device> {
    if !safe_text(&device.id)
        || !safe_text(&device.instance_id)
        || !safe_display_name(&device.name)
        || !device.area_id.as_deref().is_none_or(safe_text)
    {
        return None;
    }
    Some(device.clone())
}

fn sanitize_descriptor(descriptor: &Descriptor) -> Option<Descriptor> {
    if !safe_text(&descriptor.device_id)
        || !safe_text(&descriptor.target)
        || !safe_text(&descriptor.kind)
        || !safe_text(&descriptor.unit)
        || descriptor
            .enum_values
            .as_ref()
            .is_some_and(|values| values.iter().any(|value| !safe_text(value)))
    {
        return None;
    }
    Some(descriptor.clone())
}

fn safe_value(value: &crate::ipc_client::TypedValue) -> bool {
    match value {
        crate::ipc_client::TypedValue::Str(text) => safe_text(text),
        _ => true,
    }
}

fn safe_observation(observation: &Observation) -> bool {
    safe_text(&observation.device_id)
        && safe_text(&observation.target)
        && safe_value(&observation.value)
        && observation.desired.as_ref().is_none_or(safe_value)
        && observation
            .pending_command_id
            .as_deref()
            .is_none_or(safe_text)
}

/// Control-plane names are forbidden in structured fields, not in room labels.
pub fn safe_text(text: &str) -> bool {
    safe_replica_text(text, false)
}

fn safe_display_name(text: &str) -> bool {
    safe_replica_text(text, true)
}

fn safe_replica_text(text: &str, display_name: bool) -> bool {
    if text.is_empty() || text.len() > MAX_REPLICA_TEXT {
        return false;
    }
    if text.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains('@')
        || lower.contains("//")
        || lower.contains('\\')
        || lower.contains("bearer ")
        || lower.contains("-----begin ")
        || lower.contains("local.sock")
        || lower.contains("remote.sock")
    {
        return false;
    }
    if !display_name
        && lower.split('/').any(|field| {
            credential_field(field)
                || matches!(
                    field,
                    "sqlite" | "local_admin" | "local-admin" | "admin" | "setup" | "discovery"
                )
                || ["select ", "insert ", "update ", "delete ", "drop "]
                    .iter()
                    .any(|verb| field.starts_with(verb))
        })
    {
        return false;
    }
    // Detect actual key/value material, not substrings of ordinary words.
    for (index, _) in lower.match_indices(['=', ':']) {
        let key = lower[..index]
            .trim_end()
            .rsplit(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
            .next()
            .unwrap_or_default();
        if credential_field(key) {
            return false;
        }
    }
    !contains_network_identifier(&lower)
}

fn credential_field(key: &str) -> bool {
    matches!(
        key,
        "password"
            | "passwd"
            | "secret"
            | "credential"
            | "credentials"
            | "token"
            | "authorization"
            | "api_key"
            | "apikey"
            | "cookie"
            | "session"
            | "private_key"
    ) || key.ends_with("_token")
        || key.ends_with("_secret")
}

fn contains_network_identifier(text: &str) -> bool {
    if text.contains('.')
        && text
            .split(|c: char| !c.is_ascii_digit() && c != '.')
            .any(|token| {
                let mut octets = token.trim_matches('.').split('.');
                (0..4).all(|_| {
                    octets
                        .next()
                        .is_some_and(|n| n.len() <= 3 && n.parse::<u8>().is_ok())
                }) && octets.next().is_none()
            })
    {
        return true;
    }
    if text
        .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '.' | ':'))
        .any(|token| {
            let host = token.trim_end_matches('.');
            if host == "localhost" {
                return true;
            }
            if let Some((name, port)) = host.rsplit_once(':')
                && name.bytes().any(|b| b.is_ascii_alphabetic())
                && port.parse::<u16>().is_ok()
            {
                return true;
            }
            host.rsplit_once('.').is_some_and(|(name, suffix)| {
                !name.is_empty()
                    && suffix.len() >= 2
                    && suffix.bytes().all(|b| b.is_ascii_alphabetic())
            })
        })
    {
        return true;
    }
    if text.contains(':')
        && text
            .split(|c: char| !c.is_ascii_hexdigit() && c != ':')
            .any(|token| token.parse::<std::net::Ipv6Addr>().is_ok())
    {
        return true;
    }
    text.as_bytes().windows(17).any(|mac| {
        matches!(mac[2], b':' | b'-')
            && mac.iter().enumerate().all(|(index, &byte)| {
                if index % 3 == 2 {
                    byte == mac[2]
                } else {
                    byte.is_ascii_hexdigit()
                }
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_raw_identifiers_and_credentials() {
        assert!(safe_text("living-room-climate-mode"));
        assert!(safe_text("hue-bridge-1/bulb-3/main/brightness"));
        assert!(!safe_text("AA:BB:CC:DD:EE:FF"));
        assert!(!safe_text("192.168.1.10"));
        assert!(!safe_text("token=abc"));
        assert!(!safe_text("local-admin"));
        assert!(!safe_text("https://example.test"));
        assert!(!safe_text("credentials"));
    }
}

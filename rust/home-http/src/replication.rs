//! Shared strict replication frame model and validator (protocol/v1 replication schema).
//!
//! Every WebSocket message and replication exchange is one strict JSON envelope:
//! `{v, kind, request_id, body}`. Parsing reuses the IPC parser's duplicate-key and
//! integer-only guarantees, then enforces the per-kind schema, direction rules, and
//! the separate 8 KiB command / 256 KiB snapshot-and-general wire budgets.

use std::collections::HashSet;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};

use crate::ipc_client::{
    self, Area, Descriptor, Device, FrameError, Observation, Revision, StrictJson, TypedValue,
    COMMAND_STATUSES,
};

pub const MAX_FRAME_BYTES: usize = 262_144;
pub const MAX_COMMAND_FRAME_BYTES: usize = 8_192;
pub const MAX_ID_LEN: usize = 256;
pub const MAX_STRING_LEN: usize = 65_536;
pub const MAX_ASSERTION_LEN: usize = 16_384;
pub const MAX_SNAPSHOT_PARTS: usize = 64;
pub const MAX_SNAPSHOT_ITEMS: usize = 100_000;
pub const MAX_DELTA_CHANGES: usize = 4_096;
pub const MAX_SCOPE_ITEMS: usize = 256;
pub const MAX_ENUM_VALUES: usize = 128;

/// Header carrying the distinct application device credential. Never put secrets in URLs.
pub const DEVICE_CREDENTIAL_HEADER: &str = "x-home-device-credential";
/// Default HF platform-forwarded identity header verified by the Space machine endpoint.
pub const FORWARDED_IDENTITY_HEADER: &str = "x-forwarded-user";

pub const HEARTBEAT_INTERVAL_MS: u64 = 15_000;
pub const OFFLINE_AFTER_MS: u64 = 45_000;
pub const RECONNECT_MIN_MS: u64 = 1_000;
pub const RECONNECT_MAX_MS: u64 = 60_000;

/// Small injectable wall clock used by the replication endpoints and tests.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(0)
    }
}

#[derive(Debug)]
pub struct FixedClock {
    now_ms: AtomicU64,
}

impl FixedClock {
    pub fn new(now_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(now_ms),
        }
    }

    pub fn advance(&self, delta_ms: u64) {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }

    pub fn set(&self, now_ms: u64) {
        self.now_ms.store(now_ms, Ordering::SeqCst);
    }
}

impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplicationError {
    TooLarge(usize),
    CommandTooLarge(usize),
    DuplicateKey,
    NonIntegerNumber,
    TooDeep,
    InvalidUtf8,
    MalformedJson,
    Invalid(&'static str),
    InvalidDirection,
}

impl fmt::Display for ReplicationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge(len) => write!(f, "replication frame of {len} bytes exceeds 256 KiB"),
            Self::CommandTooLarge(len) => {
                write!(f, "replication command frame of {len} bytes exceeds 8 KiB")
            }
            Self::DuplicateKey => f.write_str("replication frame contains duplicate JSON keys"),
            Self::NonIntegerNumber => f.write_str("replication frame contains a non-integer number"),
            Self::TooDeep => f.write_str("replication frame JSON nesting exceeds the depth budget"),
            Self::InvalidUtf8 => f.write_str("replication frame is not valid UTF-8"),
            Self::MalformedJson => f.write_str("replication frame is not valid JSON"),
            Self::Invalid(reason) => write!(f, "invalid replication frame: {reason}"),
            Self::InvalidDirection => f.write_str("frame kind is invalid for this direction"),
        }
    }
}

impl std::error::Error for ReplicationError {}

impl From<FrameError> for ReplicationError {
    fn from(err: FrameError) -> Self {
        match err {
            FrameError::InvalidLength(_) => Self::TooLarge(0),
            FrameError::InvalidUtf8 => Self::InvalidUtf8,
            FrameError::MalformedJson => Self::MalformedJson,
            FrameError::DuplicateKey => Self::DuplicateKey,
            FrameError::NonIntegerNumber => Self::NonIntegerNumber,
            FrameError::TooDeep => Self::TooDeep,
            _ => Self::Invalid("invalid_frame"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    BoardToSpace,
    SpaceToBoard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplicationKind {
    Hello,
    SnapshotPart,
    SnapshotEnd,
    Delta,
    Ack,
    Resync,
    Authorize,
    Command,
    Result,
    Heartbeat,
}

impl ReplicationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hello => "hello",
            Self::SnapshotPart => "snapshot_part",
            Self::SnapshotEnd => "snapshot_end",
            Self::Delta => "delta",
            Self::Ack => "ack",
            Self::Resync => "resync",
            Self::Authorize => "authorize",
            Self::Command => "command",
            Self::Result => "result",
            Self::Heartbeat => "heartbeat",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "hello" => Self::Hello,
            "snapshot_part" => Self::SnapshotPart,
            "snapshot_end" => Self::SnapshotEnd,
            "delta" => Self::Delta,
            "ack" => Self::Ack,
            "resync" => Self::Resync,
            "authorize" => Self::Authorize,
            "command" => Self::Command,
            "result" => Self::Result,
            "heartbeat" => Self::Heartbeat,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HelloBody {
    pub instance_id: String,
    pub epoch: String,
    pub revision: Revision,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SnapshotPartBody {
    pub snapshot_id: String,
    pub part: i64,
    pub epoch: String,
    pub revision: Revision,
    pub areas: Vec<Area>,
    pub devices: Vec<Device>,
    pub descriptors: Vec<Descriptor>,
    pub observations: Vec<Observation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SnapshotEndBody {
    pub snapshot_id: String,
    pub epoch: String,
    pub revision: Revision,
    pub parts: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeltaChange {
    Observation(Observation),
    Availability { device_id: String, available: bool },
}

impl Serialize for DeltaChange {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Observation(observation) => {
                let change = ObservationChangeRef {
                    kind: "observation",
                    observation,
                };
                change.serialize(serializer)
            }
            Self::Availability {
                device_id,
                available,
            } => {
                let mut state = serializer.serialize_struct("DeltaChange", 3)?;
                state.serialize_field("type", "availability")?;
                state.serialize_field("device_id", device_id)?;
                state.serialize_field("available", available)?;
                state.end()
            }
        }
    }
}

#[derive(Serialize)]
struct ObservationChangeRef<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(flatten)]
    observation: &'a Observation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeltaBody {
    pub epoch: String,
    pub revision: Revision,
    pub changes: Vec<DeltaChange>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AckBody {
    pub epoch: String,
    pub revision: Revision,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResyncReason {
    Gap,
    StaleEpoch,
    Reconnect,
}

impl ResyncReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gap => "gap",
            Self::StaleEpoch => "stale_epoch",
            Self::Reconnect => "reconnect",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "gap" => Self::Gap,
            "stale_epoch" => Self::StaleEpoch,
            "reconnect" => Self::Reconnect,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResyncBody {
    pub reason: ResyncReason,
    pub last_epoch: Option<String>,
    pub last_revision: Option<Revision>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokedReason {
    Expired,
    Disconnected,
    PolicyChanged,
    Revoked,
    Restart,
}

impl RevokedReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Expired => "expired",
            Self::Disconnected => "disconnected",
            Self::PolicyChanged => "policy_changed",
            Self::Revoked => "revoked",
            Self::Restart => "restart",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "expired" => Self::Expired,
            "disconnected" => Self::Disconnected,
            "policy_changed" => Self::PolicyChanged,
            "revoked" => Self::Revoked,
            "restart" => Self::Restart,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum AuthorizeBody {
    Assertion {
        principal_id: String,
        credential_id: String,
        challenge_id: String,
        origin: String,
        rp_id: String,
        assertion: String,
    },
    Grant {
        grant_id: String,
        principal_id: String,
        policy_version: String,
        scope: Vec<String>,
        expires_utc_ms: i64,
        freshness_token: String,
        freshness_expires_utc_ms: i64,
    },
    Revoked {
        grant_id: String,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CommandBody {
    pub grant_id: String,
    pub freshness_token: String,
    pub command_id: String,
    pub target: String,
    pub value: TypedValue,
    pub expected_epoch: String,
    pub expected_revision: Revision,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResultBody {
    pub command_id: String,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HeartbeatBody {
    pub sent_utc_ms: i64,
    pub epoch: String,
    pub revision: Revision,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum ReplicationBody {
    Hello(HelloBody),
    SnapshotPart(SnapshotPartBody),
    SnapshotEnd(SnapshotEndBody),
    Delta(DeltaBody),
    Ack(AckBody),
    Resync(ResyncBody),
    Authorize(AuthorizeBody),
    Command(CommandBody),
    Result(ResultBody),
    Heartbeat(HeartbeatBody),
}

impl ReplicationBody {
    pub fn kind(&self) -> ReplicationKind {
        match self {
            Self::Hello(_) => ReplicationKind::Hello,
            Self::SnapshotPart(_) => ReplicationKind::SnapshotPart,
            Self::SnapshotEnd(_) => ReplicationKind::SnapshotEnd,
            Self::Delta(_) => ReplicationKind::Delta,
            Self::Ack(_) => ReplicationKind::Ack,
            Self::Resync(_) => ReplicationKind::Resync,
            Self::Authorize(_) => ReplicationKind::Authorize,
            Self::Command(_) => ReplicationKind::Command,
            Self::Result(_) => ReplicationKind::Result,
            Self::Heartbeat(_) => ReplicationKind::Heartbeat,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicationFrame {
    pub request_id: String,
    pub body: ReplicationBody,
}

impl ReplicationFrame {
    pub fn new(request_id: impl Into<String>, body: ReplicationBody) -> Self {
        Self {
            request_id: request_id.into(),
            body,
        }
    }

    pub fn kind(&self) -> ReplicationKind {
        self.body.kind()
    }

    pub fn validate_direction(&self, direction: Direction) -> Result<(), ReplicationError> {
        let allowed = match &self.body {
            ReplicationBody::Hello(_)
            | ReplicationBody::SnapshotPart(_)
            | ReplicationBody::SnapshotEnd(_)
            | ReplicationBody::Delta(_)
            | ReplicationBody::Result(_) => direction == Direction::BoardToSpace,
            ReplicationBody::Ack(_)
            | ReplicationBody::Resync(_)
            | ReplicationBody::Command(_) => direction == Direction::SpaceToBoard,
            ReplicationBody::Heartbeat(_) => true,
            ReplicationBody::Authorize(authorize) => match authorize {
                AuthorizeBody::Assertion { .. } => direction == Direction::SpaceToBoard,
                AuthorizeBody::Grant { .. } | AuthorizeBody::Revoked { .. } => {
                    direction == Direction::BoardToSpace
                }
            },
        };
        if allowed {
            Ok(())
        } else {
            Err(ReplicationError::InvalidDirection)
        }
    }
}

impl Serialize for ReplicationFrame {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("ReplicationFrame", 4)?;
        state.serialize_field("v", &1u8)?;
        state.serialize_field("kind", self.body.kind().as_str())?;
        state.serialize_field("request_id", &self.request_id)?;
        state.serialize_field("body", &self.body)?;
        state.end()
    }
}

/// Rejects oversized frames, and rejects oversized command frames before full JSON
/// allocation when the kind can be read from the raw envelope.
pub fn check_wire_budget(bytes: &[u8]) -> Result<(), ReplicationError> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(ReplicationError::TooLarge(bytes.len()));
    }
    if bytes.len() > MAX_COMMAND_FRAME_BYTES {
        if peek_top_level_kind(bytes).as_deref() == Some("command") {
            return Err(ReplicationError::CommandTooLarge(bytes.len()));
        }
    }
    Ok(())
}

/// Parses and strictly validates one replication frame in either direction.
pub fn parse_frame(bytes: &[u8]) -> Result<ReplicationFrame, ReplicationError> {
    check_wire_budget(bytes)?;
    if std::str::from_utf8(bytes).is_err() {
        return Err(ReplicationError::InvalidUtf8);
    }
    let value = ipc_client::parse_strict_json(bytes).map_err(map_frame_error)?;
    let frame = parse_frame_value(value)?;
    if frame.kind() == ReplicationKind::Command && bytes.len() > MAX_COMMAND_FRAME_BYTES {
        return Err(ReplicationError::CommandTooLarge(bytes.len()));
    }
    Ok(frame)
}

pub fn parse_frame_for_direction(
    bytes: &[u8],
    direction: Direction,
) -> Result<ReplicationFrame, ReplicationError> {
    let frame = parse_frame(bytes)?;
    frame.validate_direction(direction)?;
    Ok(frame)
}

fn map_frame_error(err: FrameError) -> ReplicationError {
    match err {
        FrameError::InvalidLength(_) => ReplicationError::TooLarge(0),
        FrameError::InvalidUtf8 => ReplicationError::InvalidUtf8,
        FrameError::MalformedJson => ReplicationError::MalformedJson,
        FrameError::DuplicateKey => ReplicationError::DuplicateKey,
        FrameError::NonIntegerNumber => ReplicationError::NonIntegerNumber,
        FrameError::TooDeep => ReplicationError::TooDeep,
        FrameError::CommandTooLarge(len) => ReplicationError::CommandTooLarge(len),
        _ => ReplicationError::Invalid("malformed_frame"),
    }
}

/// Serializes a frame, enforcing the wide and command byte budgets.
pub fn encode_frame(frame: &ReplicationFrame) -> Result<Vec<u8>, ReplicationError> {
    validate_frame_shape(frame)?;
    let bytes = serde_json::to_vec(frame).map_err(|_| ReplicationError::Invalid("serialize"))?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(ReplicationError::TooLarge(bytes.len()));
    }
    if frame.kind() == ReplicationKind::Command && bytes.len() > MAX_COMMAND_FRAME_BYTES {
        return Err(ReplicationError::CommandTooLarge(bytes.len()));
    }
    Ok(bytes)
}

/// Validates an already-constructed frame (size, ids, enums, revisions, value shapes).
pub fn validate_frame_shape(frame: &ReplicationFrame) -> Result<(), ReplicationError> {
    validate_id(&frame.request_id)?;
    match &frame.body {
        ReplicationBody::Hello(body) => {
            validate_id(&body.instance_id)?;
            validate_epoch(&body.epoch)?;
        }
        ReplicationBody::SnapshotPart(body) => {
            validate_id(&body.snapshot_id)?;
            if body.part < 1 {
                return Err(invalid("invalid_part"));
            }
            validate_epoch(&body.epoch)?;
            validate_snapshot_items(
                &body.areas,
                &body.devices,
                &body.descriptors,
                &body.observations,
            )?;
        }
        ReplicationBody::SnapshotEnd(body) => {
            validate_id(&body.snapshot_id)?;
            validate_epoch(&body.epoch)?;
            if body.parts < 1 {
                return Err(invalid("invalid_parts"));
            }
        }
        ReplicationBody::Delta(body) => {
            validate_epoch(&body.epoch)?;
            if body.changes.is_empty() || body.changes.len() > MAX_DELTA_CHANGES {
                return Err(invalid("invalid_changes"));
            }
            for change in &body.changes {
                validate_delta_change(change)?;
            }
        }
        ReplicationBody::Ack(body) => validate_epoch(&body.epoch)?,
        ReplicationBody::Resync(body) => {
            if let Some(epoch) = &body.last_epoch {
                validate_id(epoch)?;
            }
            if body.last_epoch.is_none() != body.last_revision.is_none() {
                return Err(invalid("incomplete_resync_cursor"));
            }
        }
        ReplicationBody::Authorize(authorize) => match authorize {
            AuthorizeBody::Assertion {
                principal_id,
                credential_id,
                challenge_id,
                origin,
                rp_id,
                assertion,
            } => {
                validate_id(principal_id)?;
                validate_id(credential_id)?;
                validate_hex32(challenge_id)?;
                validate_bounded_string(origin, 512)?;
                validate_bounded_string(rp_id, 255)?;
                validate_bounded_string(assertion, MAX_ASSERTION_LEN)?;
            }
            AuthorizeBody::Grant {
                grant_id,
                principal_id,
                policy_version,
                scope,
                expires_utc_ms,
                freshness_token,
                freshness_expires_utc_ms,
            } => {
                validate_hex32(grant_id)?;
                validate_id(principal_id)?;
                validate_id(policy_version)?;
                validate_unique_ids(scope, MAX_SCOPE_ITEMS)?;
                if *expires_utc_ms < 0 || *freshness_expires_utc_ms < 0 {
                    return Err(invalid("invalid_timestamp"));
                }
                validate_hex32(freshness_token)?;
            }
            AuthorizeBody::Revoked { grant_id, reason } => {
                validate_hex32(grant_id)?;
                if RevokedReason::parse(reason).is_none() {
                    return Err(invalid("invalid_revoked_reason"));
                }
            }
        },
        ReplicationBody::Command(body) => {
            validate_hex32(&body.grant_id)?;
            validate_hex32(&body.freshness_token)?;
            validate_id(&body.command_id)?;
            validate_id(&body.target)?;
            validate_value(&body.value)?;
            validate_epoch(&body.expected_epoch)?;
        }
        ReplicationBody::Result(body) => {
            validate_id(&body.command_id)?;
            if !COMMAND_STATUSES.contains(&body.status.as_str()) {
                return Err(invalid("invalid_result_status"));
            }
        }
        ReplicationBody::Heartbeat(body) => {
            if body.sent_utc_ms < 0 {
                return Err(invalid("invalid_timestamp"));
            }
            validate_epoch(&body.epoch)?;
        }
    }
    Ok(())
}

fn invalid(reason: &'static str) -> ReplicationError {
    ReplicationError::Invalid(reason)
}

fn validate_id(value: &str) -> Result<(), ReplicationError> {
    if value.is_empty() || value.len() > MAX_ID_LEN {
        return Err(invalid("invalid_id"));
    }
    if value.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(invalid("invalid_id"));
    }
    Ok(())
}

fn validate_hex32(value: &str) -> Result<(), ReplicationError> {
    if !ipc_client::valid_hex32(value) {
        return Err(invalid("invalid_hex32"));
    }
    Ok(())
}

fn validate_epoch(value: &str) -> Result<(), ReplicationError> {
    if value.is_empty() || value.len() > MAX_ID_LEN {
        return Err(invalid("invalid_epoch"));
    }
    if value.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(invalid("invalid_epoch"));
    }
    Ok(())
}

fn validate_bounded_string(value: &str, max: usize) -> Result<(), ReplicationError> {
    if value.is_empty() || value.len() > max || value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(invalid("invalid_string"));
    }
    Ok(())
}

fn validate_unique_ids(values: &[String], max: usize) -> Result<(), ReplicationError> {
    if values.is_empty() || values.len() > max {
        return Err(invalid("invalid_list"));
    }
    let mut seen = HashSet::with_capacity(values.len());
    for value in values {
        validate_id(value)?;
        if !seen.insert(value.as_str()) {
            return Err(invalid("duplicate_item"));
        }
    }
    Ok(())
}

fn validate_snapshot_items(
    areas: &[Area],
    devices: &[Device],
    descriptors: &[Descriptor],
    observations: &[Observation],
) -> Result<(), ReplicationError> {
    let total = areas.len() + devices.len() + descriptors.len() + observations.len();
    if total > MAX_SNAPSHOT_ITEMS {
        return Err(invalid("snapshot_too_large"));
    }
    for area in areas {
        validate_area(area)?;
    }
    for device in devices {
        validate_device(device)?;
    }
    for descriptor in descriptors {
        validate_descriptor(descriptor)?;
    }
    for observation in observations {
        validate_observation(observation)?;
    }
    Ok(())
}

fn validate_area(area: &Area) -> Result<(), ReplicationError> {
    validate_id(&area.id)?;
    validate_bounded_string(&area.name, MAX_STRING_LEN)?;
    if let Some(parent) = &area.parent_id {
        validate_id(parent)?;
    }
    Ok(())
}

fn validate_device(device: &Device) -> Result<(), ReplicationError> {
    validate_id(&device.id)?;
    validate_id(&device.instance_id)?;
    validate_bounded_string(&device.name, MAX_STRING_LEN)?;
    if let Some(area) = &device.area_id {
        validate_id(area)?;
    }
    Ok(())
}

const DESCRIPTOR_KINDS: &[&str] = &[
    "power",
    "brightness",
    "color_temperature",
    "rgb",
    "motion",
    "illuminance",
    "contact",
    "temperature",
    "humidity",
    "battery",
    "button",
    "climate_mode",
    "target_temperature",
    "fan_mode",
    "cover_position",
    "cover_action",
    "energy",
    "power_draw",
    "power_flow",
    "energy_returned",
    "machine_state",
    "remaining_time",
    "machine_action",
    "wrinkle_prevention",
    "sanitize",
    "machine_remote_control",
    "device_status",
    "wan_status",
    "client_count",
    "port_state",
    "link_speed",
    "recording_state",
    "event",
];

fn validate_descriptor(descriptor: &Descriptor) -> Result<(), ReplicationError> {
    validate_id(&descriptor.device_id)?;
    validate_id(&descriptor.target)?;
    if !DESCRIPTOR_KINDS.contains(&descriptor.kind.as_str()) {
        return Err(invalid("invalid_descriptor_kind"));
    }
    validate_bounded_string(&descriptor.unit, 64)?;
    if !matches!(descriptor.access.as_str(), "read" | "read_write" | "action") {
        return Err(invalid("invalid_access"));
    }
    if let Some(step) = descriptor.step {
        if !(1..=i64::MAX).contains(&step) {
            return Err(invalid("invalid_step"));
        }
    }
    if let Some(precision) = descriptor.precision {
        if !(0..=9).contains(&precision) {
            return Err(invalid("invalid_precision"));
        }
    }
    if let Some(values) = &descriptor.enum_values {
        if values.is_empty() || values.len() > MAX_ENUM_VALUES {
            return Err(invalid("invalid_enum_values"));
        }
        let mut seen = HashSet::new();
        for value in values {
            validate_bounded_string(value, MAX_ID_LEN)?;
            if !seen.insert(value.as_str()) {
                return Err(invalid("duplicate_enum_value"));
            }
        }
    }
    Ok(())
}

fn validate_observation(observation: &Observation) -> Result<(), ReplicationError> {
    validate_id(&observation.device_id)?;
    validate_id(&observation.target)?;
    validate_value(&observation.value)?;
    if !matches!(
        observation.quality.as_str(),
        "unknown" | "restored" | "confirmed" | "estimated" | "assumed" | "stale" | "unavailable"
    ) {
        return Err(invalid("invalid_quality"));
    }
    if observation.observed_utc_ms < 0 {
        return Err(invalid("invalid_timestamp"));
    }
    if let Some(desired) = &observation.desired {
        validate_value(desired)?;
    }
    if let Some(pending) = &observation.pending_command_id {
        validate_id(pending)?;
    }
    Ok(())
}

fn validate_value(value: &TypedValue) -> Result<(), ReplicationError> {
    match value {
        TypedValue::Bool(_) | TypedValue::Int(_) | TypedValue::Null => Ok(()),
        TypedValue::Str(text) => validate_bounded_string(text, MAX_STRING_LEN),
        TypedValue::Rgb(_) => Ok(()),
    }
}

fn validate_delta_change(change: &DeltaChange) -> Result<(), ReplicationError> {
    match change {
        DeltaChange::Observation(observation) => validate_observation(observation),
        DeltaChange::Availability {
            device_id,
            available: _,
        } => validate_id(device_id),
    }
}

fn peek_top_level_kind(bytes: &[u8]) -> Option<String> {
    let mut index = 0usize;
    skip_ws(bytes, &mut index);
    if bytes.get(index) != Some(&b'{') {
        return None;
    }
    index += 1;
    loop {
        skip_ws(bytes, &mut index);
        match bytes.get(index) {
            Some(b'}') | None => return None,
            Some(b',') => {
                index += 1;
                continue;
            }
            Some(b'"') => {}
            _ => return None,
        }
        let key_start = index;
        let key_end = scan_string(bytes, index)?;
        let raw_key = &bytes[key_start + 1..key_end];
        index = key_end + 1;
        skip_ws(bytes, &mut index);
        if bytes.get(index) != Some(&b':') {
            return None;
        }
        index += 1;
        skip_ws(bytes, &mut index);
        if raw_key == b"kind" {
            if bytes.get(index) != Some(&b'"') {
                return None;
            }
            let value_start = index;
            let value_end = scan_string(bytes, index)?;
            let raw_value = &bytes[value_start + 1..value_end];
            if raw_value.contains(&b'\\') {
                return None;
            }
            return std::str::from_utf8(raw_value).ok().map(str::to_string);
        }
        index = skip_value(bytes, index)?;
    }
}

fn skip_ws(bytes: &[u8], index: &mut usize) {
    while matches!(bytes.get(*index), Some(b' ' | b'\n' | b'\r' | b'\t')) {
        *index += 1;
    }
}

fn scan_string(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut index = start + 1;
    let mut escaped = false;
    while let Some(&byte) = bytes.get(index) {
        if escaped {
            escaped = false;
            index += 1;
            continue;
        }
        match byte {
            b'\\' => {
                escaped = true;
                index += 1;
            }
            b'"' => return Some(index),
            _ => index += 1,
        }
    }
    None
}

fn skip_value(bytes: &[u8], start: usize) -> Option<usize> {
    let mut index = start;
    match bytes.get(index)? {
        b'"' => scan_string(bytes, index).map(|end| end + 1),
        b'{' | b'[' => {
            let mut depth = 0usize;
            loop {
                match bytes.get(index)? {
                    b'"' => {
                        let end = scan_string(bytes, index)?;
                        index = end + 1;
                    }
                    b'{' | b'[' => {
                        depth += 1;
                        index += 1;
                    }
                    b'}' | b']' => {
                        depth = depth.checked_sub(1)?;
                        index += 1;
                        if depth == 0 {
                            return Some(index);
                        }
                    }
                    _ => index += 1,
                }
            }
        }
        _ => {
            while let Some(&byte) = bytes.get(index) {
                if matches!(byte, b',' | b'}' | b']' | b' ' | b'\n' | b'\r' | b'\t') {
                    break;
                }
                index += 1;
            }
            (index > start).then_some(index)
        }
    }
}

// ---------------------------------------------------------------------------
// Strict schema parsing
// ---------------------------------------------------------------------------

fn parse_object(value: StrictJson) -> Result<HashMap<String, StrictJson>, ReplicationError> {
    match value {
        StrictJson::Object(fields) => {
            let mut map = HashMap::with_capacity(fields.len());
            for (key, value) in fields {
                map.insert(key, value);
            }
            Ok(map)
        }
        _ => Err(invalid("expected_object")),
    }
}

use std::collections::HashMap;

fn ensure_allowed(
    map: &HashMap<String, StrictJson>,
    allowed: &[&str],
) -> Result<(), ReplicationError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(invalid("unknown_field"));
        }
    }
    Ok(())
}

fn take<T>(
    map: &mut HashMap<String, StrictJson>,
    key: &str,
    parse: impl FnOnce(StrictJson) -> Result<T, ReplicationError>,
) -> Result<T, ReplicationError> {
    let value = map.remove(key).ok_or_else(|| invalid("missing_field"))?;
    parse(value)
}

fn take_opt<T>(
    map: &mut HashMap<String, StrictJson>,
    key: &str,
    parse: impl FnOnce(StrictJson) -> Result<T, ReplicationError>,
) -> Result<Option<T>, ReplicationError> {
    match map.remove(key) {
        Some(value) => parse(value).map(Some),
        None => Ok(None),
    }
}

fn finish_map(map: HashMap<String, StrictJson>) -> Result<(), ReplicationError> {
    if map.is_empty() {
        Ok(())
    } else {
        Err(invalid("unknown_field"))
    }
}

fn parse_string(value: StrictJson) -> Result<String, ReplicationError> {
    match value {
        StrictJson::Str(text) => Ok(text),
        _ => Err(invalid("expected_string")),
    }
}

fn parse_id(value: StrictJson) -> Result<String, ReplicationError> {
    let text = parse_string(value)?;
    validate_id(&text)?;
    Ok(text)
}

fn parse_hex32(value: StrictJson) -> Result<String, ReplicationError> {
    let text = parse_string(value)?;
    validate_hex32(&text)?;
    Ok(text)
}

fn parse_epoch(value: StrictJson) -> Result<String, ReplicationError> {
    let text = parse_string(value)?;
    validate_epoch(&text)?;
    Ok(text)
}

fn parse_revision(value: StrictJson) -> Result<Revision, ReplicationError> {
    let text = parse_string(value)?;
    Revision::parse(&text).map_err(|_| invalid("invalid_revision"))
}

fn parse_timestamp(value: StrictJson) -> Result<i64, ReplicationError> {
    match value {
        StrictJson::Int(number) if number >= 0 => Ok(number),
        _ => Err(invalid("invalid_timestamp")),
    }
}

fn parse_bool(value: StrictJson) -> Result<bool, ReplicationError> {
    match value {
        StrictJson::Bool(flag) => Ok(flag),
        _ => Err(invalid("expected_bool")),
    }
}

fn parse_value(value: StrictJson) -> Result<TypedValue, ReplicationError> {
    let parsed = TypedValue::parse(value).map_err(|_| invalid("invalid_value"))?;
    validate_value(&parsed)?;
    Ok(parsed)
}

fn parse_array<T>(
    value: StrictJson,
    max: usize,
    mut parse: impl FnMut(StrictJson) -> Result<T, ReplicationError>,
) -> Result<Vec<T>, ReplicationError> {
    match value {
        StrictJson::Array(items) => {
            if items.len() > max {
                return Err(invalid("list_too_large"));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(parse(item)?);
            }
            Ok(out)
        }
        _ => Err(invalid("expected_array")),
    }
}

fn parse_frame_value(value: StrictJson) -> Result<ReplicationFrame, ReplicationError> {
    let mut map = parse_object(value)?;
    ensure_allowed(&map, &["v", "kind", "request_id", "body"])?;
    match take(&mut map, "v", |value| match value {
        StrictJson::Int(1) => Ok(()),
        _ => Err(invalid("v_not_1")),
    }) {
        Ok(()) => {}
        Err(err) => return Err(err),
    }
    let kind_text = take(&mut map, "kind", parse_string)?;
    let kind = ReplicationKind::parse(&kind_text).ok_or_else(|| invalid("unknown_kind"))?;
    let request_id = take(&mut map, "request_id", parse_id)?;
    let body = map.remove("body").ok_or_else(|| invalid("missing_field"))?;
    finish_map(map)?;
    let body = parse_body(kind, body)?;
    Ok(ReplicationFrame { request_id, body })
}

fn parse_body(kind: ReplicationKind, value: StrictJson) -> Result<ReplicationBody, ReplicationError> {
    let mut map = parse_object(value)?;
    let body = match kind {
        ReplicationKind::Hello => {
            ensure_allowed(&map, &["instance_id", "epoch", "revision"])?;
            ReplicationBody::Hello(HelloBody {
                instance_id: take(&mut map, "instance_id", parse_id)?,
                epoch: take(&mut map, "epoch", parse_epoch)?,
                revision: take(&mut map, "revision", parse_revision)?,
            })
        }
        ReplicationKind::SnapshotPart => {
            ensure_allowed(
                &map,
                &[
                    "snapshot_id",
                    "part",
                    "epoch",
                    "revision",
                    "areas",
                    "devices",
                    "descriptors",
                    "observations",
                ],
            )?;
            let snapshot_id = take(&mut map, "snapshot_id", parse_id)?;
            let part = take(&mut map, "part", |value| match value {
                StrictJson::Int(number) if number >= 1 => Ok(number),
                _ => Err(invalid("invalid_part")),
            })?;
            let epoch = take(&mut map, "epoch", parse_epoch)?;
            let revision = take(&mut map, "revision", parse_revision)?;
            let areas = take(&mut map, "areas", |value| {
                parse_array(value, MAX_SNAPSHOT_ITEMS, parse_area)
            })?;
            let devices = take(&mut map, "devices", |value| {
                parse_array(value, MAX_SNAPSHOT_ITEMS, parse_device)
            })?;
            let descriptors = take(&mut map, "descriptors", |value| {
                parse_array(value, MAX_SNAPSHOT_ITEMS, parse_descriptor)
            })?;
            let observations = take(&mut map, "observations", |value| {
                parse_array(value, MAX_SNAPSHOT_ITEMS, parse_observation)
            })?;
            validate_snapshot_items(&areas, &devices, &descriptors, &observations)?;
            ReplicationBody::SnapshotPart(SnapshotPartBody {
                snapshot_id,
                part,
                epoch,
                revision,
                areas,
                devices,
                descriptors,
                observations,
            })
        }
        ReplicationKind::SnapshotEnd => {
            ensure_allowed(
                &map,
                &["snapshot_id", "epoch", "revision", "parts"],
            )?;
            ReplicationBody::SnapshotEnd(SnapshotEndBody {
                snapshot_id: take(&mut map, "snapshot_id", parse_id)?,
                epoch: take(&mut map, "epoch", parse_epoch)?,
                revision: take(&mut map, "revision", parse_revision)?,
                parts: take(&mut map, "parts", |value| match value {
                    StrictJson::Int(number) if number >= 1 => Ok(number),
                    _ => Err(invalid("invalid_parts")),
                })?,
            })
        }
        ReplicationKind::Delta => {
            ensure_allowed(&map, &["epoch", "revision", "changes"])?;
            let epoch = take(&mut map, "epoch", parse_epoch)?;
            let revision = take(&mut map, "revision", parse_revision)?;
            let changes = take(&mut map, "changes", |value| {
                parse_array(value, MAX_DELTA_CHANGES, parse_delta_change)
            })?;
            if changes.is_empty() {
                return Err(invalid("invalid_changes"));
            }
            ReplicationBody::Delta(DeltaBody {
                epoch,
                revision,
                changes,
            })
        }
        ReplicationKind::Ack => {
            ensure_allowed(&map, &["epoch", "revision"])?;
            ReplicationBody::Ack(AckBody {
                epoch: take(&mut map, "epoch", parse_epoch)?,
                revision: take(&mut map, "revision", parse_revision)?,
            })
        }
        ReplicationKind::Resync => {
            ensure_allowed(&map, &["reason", "last_epoch", "last_revision"])?;
            let reason_text = take(&mut map, "reason", parse_string)?;
            let reason = ResyncReason::parse(&reason_text)
                .ok_or_else(|| invalid("invalid_resync_reason"))?;
            let last_epoch = take(&mut map, "last_epoch", |value| match value {
                StrictJson::Null => Ok(None),
                other => parse_id(other).map(Some),
            })?;
            let last_revision = take(&mut map, "last_revision", |value| match value {
                StrictJson::Null => Ok(None),
                other => parse_revision(other).map(Some),
            })?;
            if last_epoch.is_none() != last_revision.is_none() {
                return Err(invalid("incomplete_resync_cursor"));
            }
            ReplicationBody::Resync(ResyncBody {
                reason,
                last_epoch,
                last_revision,
            })
        }
        ReplicationKind::Authorize => ReplicationBody::Authorize(parse_authorize(&mut map)?),
        ReplicationKind::Command => {
            ensure_allowed(
                &map,
                &[
                    "grant_id",
                    "freshness_token",
                    "command_id",
                    "target",
                    "value",
                    "expected_epoch",
                    "expected_revision",
                ],
            )?;
            ReplicationBody::Command(CommandBody {
                grant_id: take(&mut map, "grant_id", parse_hex32)?,
                freshness_token: take(&mut map, "freshness_token", parse_hex32)?,
                command_id: take(&mut map, "command_id", parse_id)?,
                target: take(&mut map, "target", parse_id)?,
                value: take(&mut map, "value", parse_value)?,
                expected_epoch: take(&mut map, "expected_epoch", parse_epoch)?,
                expected_revision: take(&mut map, "expected_revision", parse_revision)?,
            })
        }
        ReplicationKind::Result => {
            ensure_allowed(&map, &["command_id", "status"])?;
            let command_id = take(&mut map, "command_id", parse_id)?;
            let status = take(&mut map, "status", parse_string)?;
            if !COMMAND_STATUSES.contains(&status.as_str()) {
                return Err(invalid("invalid_result_status"));
            }
            ReplicationBody::Result(ResultBody { command_id, status })
        }
        ReplicationKind::Heartbeat => {
            ensure_allowed(&map, &["sent_utc_ms", "epoch", "revision"])?;
            ReplicationBody::Heartbeat(HeartbeatBody {
                sent_utc_ms: take(&mut map, "sent_utc_ms", parse_timestamp)?,
                epoch: take(&mut map, "epoch", parse_epoch)?,
                revision: take(&mut map, "revision", parse_revision)?,
            })
        }
    };
    finish_map(map)?;
    Ok(body)
}

fn parse_authorize(
    map: &mut HashMap<String, StrictJson>,
) -> Result<AuthorizeBody, ReplicationError> {
    let phase = take(map, "phase", parse_string)?;
    match phase.as_str() {
        "assertion" => {
            ensure_allowed(
                map,
                &[
                    "principal_id",
                    "credential_id",
                    "challenge_id",
                    "origin",
                    "rp_id",
                    "assertion",
                ],
            )?;
            Ok(AuthorizeBody::Assertion {
                principal_id: take(map, "principal_id", parse_id)?,
                credential_id: take(map, "credential_id", parse_id)?,
                challenge_id: take(map, "challenge_id", parse_hex32)?,
                origin: take(map, "origin", |v| parse_bounded(v, 512))?,
                rp_id: take(map, "rp_id", |v| parse_bounded(v, 255))?,
                assertion: take(map, "assertion", |v| parse_bounded(v, MAX_ASSERTION_LEN))?,
            })
        }
        "grant" => {
            ensure_allowed(
                map,
                &[
                    "grant_id",
                    "principal_id",
                    "policy_version",
                    "scope",
                    "expires_utc_ms",
                    "freshness_token",
                    "freshness_expires_utc_ms",
                ],
            )?;
            let scope = take(map, "scope", |value| {
                parse_array(value, MAX_SCOPE_ITEMS, parse_id)
            })?;
            if scope.is_empty() {
                return Err(invalid("invalid_list"));
            }
            validate_unique_ids(&scope, MAX_SCOPE_ITEMS)?;
            Ok(AuthorizeBody::Grant {
                grant_id: take(map, "grant_id", parse_hex32)?,
                principal_id: take(map, "principal_id", parse_id)?,
                policy_version: take(map, "policy_version", parse_id)?,
                scope,
                expires_utc_ms: take(map, "expires_utc_ms", parse_timestamp)?,
                freshness_token: take(map, "freshness_token", parse_hex32)?,
                freshness_expires_utc_ms: take(map, "freshness_expires_utc_ms", parse_timestamp)?,
            })
        }
        "revoked" => {
            ensure_allowed(map, &["grant_id", "reason"])?;
            let grant_id = take(map, "grant_id", parse_hex32)?;
            let reason = take(map, "reason", parse_string)?;
            if RevokedReason::parse(&reason).is_none() {
                return Err(invalid("invalid_revoked_reason"));
            }
            Ok(AuthorizeBody::Revoked { grant_id, reason })
        }
        _ => Err(invalid("invalid_authorize_phase")),
    }
}

fn parse_bounded(value: StrictJson, max: usize) -> Result<String, ReplicationError> {
    let text = parse_string(value)?;
    validate_bounded_string(&text, max)?;
    Ok(text)
}

fn parse_area(value: StrictJson) -> Result<Area, ReplicationError> {
    let mut map = parse_object(value)?;
    ensure_allowed(&map, &["id", "name", "parent_id"])?;
    let area = Area {
        id: take(&mut map, "id", parse_id)?,
        name: take(&mut map, "name", |v| parse_bounded(v, MAX_STRING_LEN))?,
        parent_id: take_opt(&mut map, "parent_id", parse_id)?,
    };
    finish_map(map)?;
    validate_area(&area)?;
    Ok(area)
}

fn parse_device(value: StrictJson) -> Result<Device, ReplicationError> {
    let mut map = parse_object(value)?;
    ensure_allowed(&map, &["id", "instance_id", "name", "area_id", "available"])?;
    let device = Device {
        id: take(&mut map, "id", parse_id)?,
        instance_id: take(&mut map, "instance_id", parse_id)?,
        name: take(&mut map, "name", |v| parse_bounded(v, MAX_STRING_LEN))?,
        area_id: take_opt(&mut map, "area_id", parse_id)?,
        available: take(&mut map, "available", parse_bool)?,
    };
    finish_map(map)?;
    validate_device(&device)?;
    Ok(device)
}

fn parse_descriptor(value: StrictJson) -> Result<Descriptor, ReplicationError> {
    let mut map = parse_object(value)?;
    ensure_allowed(
        &map,
        &[
            "device_id",
            "target",
            "kind",
            "unit",
            "access",
            "min",
            "max",
            "step",
            "precision",
            "enum_values",
        ],
    )?;
    let parse_int = |value: StrictJson| match value {
        StrictJson::Int(number) => Ok(number),
        _ => Err(invalid("expected_int")),
    };
    let descriptor = Descriptor {
        device_id: take(&mut map, "device_id", parse_id)?,
        target: take(&mut map, "target", parse_id)?,
        kind: take(&mut map, "kind", parse_string)?,
        unit: take(&mut map, "unit", |v| parse_bounded(v, 64))?,
        access: take(&mut map, "access", parse_string)?,
        min: take_opt(&mut map, "min", parse_int)?,
        max: take_opt(&mut map, "max", parse_int)?,
        step: take_opt(&mut map, "step", parse_int)?,
        precision: take_opt(&mut map, "precision", parse_int)?,
        enum_values: take_opt(&mut map, "enum_values", |value| {
            let values = parse_array(value, MAX_ENUM_VALUES, |item| {
                parse_bounded(item, MAX_ID_LEN)
            })?;
            if values.is_empty() {
                return Err(invalid("invalid_enum_values"));
            }
            Ok(values)
        })?,
    };
    finish_map(map)?;
    validate_descriptor(&descriptor)?;
    Ok(descriptor)
}

fn parse_observation(value: StrictJson) -> Result<Observation, ReplicationError> {
    parse_observation_fields(parse_object(value)?)
}

fn parse_observation_fields(
    mut map: HashMap<String, StrictJson>,
) -> Result<Observation, ReplicationError> {
    ensure_allowed(
        &map,
        &[
            "device_id",
            "target",
            "value",
            "quality",
            "observed_utc_ms",
            "revision",
            "desired",
            "pending_command_id",
        ],
    )?;
    let observation = Observation {
        device_id: take(&mut map, "device_id", parse_id)?,
        target: take(&mut map, "target", parse_id)?,
        value: take(&mut map, "value", parse_value)?,
        quality: take(&mut map, "quality", parse_string)?,
        observed_utc_ms: take(&mut map, "observed_utc_ms", parse_timestamp)?,
        revision: take(&mut map, "revision", parse_revision)?,
        desired: take_opt(&mut map, "desired", parse_value)?,
        pending_command_id: take_opt(&mut map, "pending_command_id", parse_id)?,
    };
    finish_map(map)?;
    validate_observation(&observation)?;
    Ok(observation)
}

fn parse_delta_change(value: StrictJson) -> Result<DeltaChange, ReplicationError> {
    let mut map = parse_object(value)?;
    let kind = take(&mut map, "type", parse_string)?;
    match kind.as_str() {
        "observation" => parse_observation_fields(map).map(DeltaChange::Observation),
        "availability" => {
            ensure_allowed(&map, &["device_id", "available"])?;
            let change = DeltaChange::Availability {
                device_id: take(&mut map, "device_id", parse_id)?,
                available: take(&mut map, "available", parse_bool)?,
            };
            finish_map(map)?;
            Ok(change)
        }
        _ => Err(invalid("invalid_change_type")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revision_limits_match_schema() {
        assert!(parse_revision(StrictJson::Str("34".to_string())).is_ok());
        assert!(parse_revision(StrictJson::Str("9223372036854775807".to_string())).is_ok());
        assert!(parse_revision(StrictJson::Str("9223372036854775808".to_string())).is_err());
        assert!(parse_revision(StrictJson::Str("01".to_string())).is_err());
        assert!(parse_revision(StrictJson::Int(34)).is_err());
    }
}

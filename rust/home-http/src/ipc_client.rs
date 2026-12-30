use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::SerializeStruct as _;
use serde::{Serialize, Serializer};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::time::Instant;
use uuid::Uuid;

pub const MAX_FRAME_LEN: usize = 262_144;
pub const MAX_COMMAND_FRAME_LEN: usize = 8_192;
pub const MAX_JSON_DEPTH: usize = 16;
pub const MAX_SNAPSHOT_PARTS: u32 = 64;
pub const MAX_SNAPSHOT_ITEMS: usize = 100_000;
const MAX_HISTORY_ROWS: usize = 2_000;
pub(crate) const HISTORY_RESOLUTIONS: &[&str] = &["raw", "1m", "5m", "1h", "hourly", "daily"];
const EVENT_CHANNEL_CAPACITY: usize = 512;
const OUTBOUND_CHANNEL_CAPACITY: usize = 64;
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const SNAPSHOT_REFRESH: Duration = Duration::from_secs(1);
const DEFAULT_RECONNECT_MIN: Duration = Duration::from_millis(100);
const DEFAULT_RECONNECT_MAX: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    InvalidLength(usize),
    InvalidUtf8,
    MalformedJson,
    DuplicateKey,
    NonIntegerNumber,
    TooDeep,
    InvalidEnvelope(&'static str),
    CommandTooLarge(usize),
    SnapshotSequence,
    SnapshotTooLarge,
    IoClosed,
    Io(String),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength(len) => write!(f, "invalid frame length {len}"),
            Self::InvalidUtf8 => write!(f, "frame is not valid UTF-8"),
            Self::MalformedJson => write!(f, "frame is not valid JSON"),
            Self::DuplicateKey => write!(f, "frame contains duplicate JSON keys"),
            Self::NonIntegerNumber => write!(f, "frame contains a non-integer JSON number"),
            Self::TooDeep => write!(f, "frame JSON nesting exceeds the depth budget"),
            Self::InvalidEnvelope(reason) => write!(f, "invalid envelope: {reason}"),
            Self::CommandTooLarge(len) => write!(f, "command frame of {len} bytes exceeds limit"),
            Self::SnapshotSequence => write!(f, "snapshot parts are out of sequence"),
            Self::SnapshotTooLarge => write!(f, "snapshot assembly exceeded its budget"),
            Self::IoClosed => write!(f, "IPC stream closed"),
            Self::Io(reason) => write!(f, "IPC stream I/O error: {reason}"),
        }
    }
}

impl std::error::Error for FrameError {}

fn invalid(reason: &'static str) -> FrameError {
    FrameError::InvalidEnvelope(reason)
}

/// Strict JSON tree used at every protocol boundary.
///
/// The parser rejects duplicate object keys and every non-integer number at the
/// parser boundary, before schema validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrictJson {
    Null,
    Bool(bool),
    Int(i64),
    // Only fields explicitly declared u64 accept numbers outside i64.
    UInt(u64),
    Str(String),
    Array(Vec<StrictJson>),
    Object(Vec<(String, StrictJson)>),
}

impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictJsonVisitor)
    }
}

struct StrictJsonVisitor;

impl<'de> Visitor<'de> for StrictJsonVisitor {
    type Value = StrictJson;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a strict JSON value")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
        Ok(StrictJson::Bool(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
        Ok(StrictJson::Int(value))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
        Ok(match i64::try_from(value) {
            Ok(n) => StrictJson::Int(n),
            Err(_) => StrictJson::UInt(value),
        })
    }

    fn visit_f64<E: de::Error>(self, _value: f64) -> Result<Self::Value, E> {
        Err(E::custom("non_integer_number"))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(StrictJson::Str(value.to_string()))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
        Ok(StrictJson::Str(value))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(StrictJson::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(StrictJson::Null)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        StrictJson::deserialize(deserializer)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element::<StrictJson>()? {
            values.push(value);
        }
        Ok(StrictJson::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut fields = Vec::new();
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom("duplicate_json_key"));
            }
            let value = map.next_value::<StrictJson>()?;
            fields.push((key, value));
        }
        Ok(StrictJson::Object(fields))
    }
}

/// Checks UTF-8, the nesting budget and duplicate keys/number shapes, returning a
/// strict JSON tree.
pub fn parse_strict_json(bytes: &[u8]) -> Result<StrictJson, FrameError> {
    if std::str::from_utf8(bytes).is_err() {
        return Err(FrameError::InvalidUtf8);
    }
    check_nesting(bytes)?;
    serde_json::from_slice::<StrictJson>(bytes).map_err(|err| {
        let text = err.to_string();
        if text.contains("duplicate_json_key") {
            FrameError::DuplicateKey
        } else if text.contains("non_integer_number") {
            FrameError::NonIntegerNumber
        } else {
            FrameError::MalformedJson
        }
    })
}

fn check_nesting(bytes: &[u8]) -> Result<(), FrameError> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &byte in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
        } else {
            match byte {
                b'"' => in_string = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > MAX_JSON_DEPTH {
                        return Err(FrameError::TooDeep);
                    }
                }
                b'}' | b']' => {
                    depth = depth.saturating_sub(1);
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn parse_object(value: StrictJson) -> Result<HashMap<String, StrictJson>, FrameError> {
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

fn ensure_allowed(map: &HashMap<String, StrictJson>, allowed: &[&str]) -> Result<(), FrameError> {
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
    parse: impl FnOnce(StrictJson) -> Result<T, FrameError>,
) -> Result<T, FrameError> {
    let value = map.remove(key).ok_or_else(|| invalid("missing_field"))?;
    parse(value)
}

fn take_opt<T>(
    map: &mut HashMap<String, StrictJson>,
    key: &str,
    parse: impl FnOnce(StrictJson) -> Result<T, FrameError>,
) -> Result<Option<T>, FrameError> {
    match map.remove(key) {
        Some(value) => Ok(Some(parse(value)?)),
        None => Ok(None),
    }
}

fn finish_map(map: HashMap<String, StrictJson>) -> Result<(), FrameError> {
    if map.is_empty() {
        Ok(())
    } else {
        Err(invalid("unknown_field"))
    }
}

fn parse_bool(value: StrictJson) -> Result<bool, FrameError> {
    match value {
        StrictJson::Bool(value) => Ok(value),
        _ => Err(invalid("expected_boolean")),
    }
}

fn parse_int(value: StrictJson) -> Result<i64, FrameError> {
    match value {
        StrictJson::Int(value) => Ok(value),
        _ => Err(invalid("expected_integer")),
    }
}

fn parse_u64(value: StrictJson) -> Result<u64, FrameError> {
    match value {
        StrictJson::UInt(n) => Ok(n),
        StrictJson::Int(n) if n >= 0 => Ok(n as u64),
        _ => Err(invalid("expected_unsigned_integer")),
    }
}

fn parse_int_range(value: StrictJson, min: i64, max: i64) -> Result<i64, FrameError> {
    let value = parse_int(value)?;
    if value < min || value > max {
        return Err(invalid("integer_out_of_range"));
    }
    Ok(value)
}

fn parse_string(value: StrictJson) -> Result<String, FrameError> {
    match value {
        StrictJson::Str(value) => Ok(value),
        _ => Err(invalid("expected_string")),
    }
}

fn parse_non_empty_string(value: StrictJson) -> Result<String, FrameError> {
    let value = parse_string(value)?;
    if value.is_empty() {
        return Err(invalid("empty_string"));
    }
    Ok(value)
}

fn parse_revision_string(value: StrictJson) -> Result<Revision, FrameError> {
    let text = parse_string(value)?;
    Revision::parse(&text)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Revision(String);

impl Revision {
    pub fn parse(text: &str) -> Result<Self, FrameError> {
        if text.is_empty() || text.len() > 19 {
            return Err(invalid("invalid_revision"));
        }
        if text.len() > 1 && text.starts_with('0') {
            return Err(invalid("invalid_revision"));
        }
        if !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid("invalid_revision"));
        }
        let value: u64 = text.parse().map_err(|_| invalid("invalid_revision"))?;
        if value > i64::MAX as u64 {
            return Err(invalid("invalid_revision"));
        }
        Ok(Self(text.to_string()))
    }

    pub fn from_u64(value: u64) -> Option<Self> {
        if value > i64::MAX as u64 {
            return None;
        }
        Some(Self(value.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn as_u64(&self) -> u64 {
        self.0.parse().unwrap_or(0)
    }
}

impl fmt::Display for Revision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for Revision {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum TypedValue {
    Bool(bool),
    Int(i64),
    Str(String),
    Rgb([u8; 3]),
    Null,
}

impl TypedValue {
    pub fn parse(value: StrictJson) -> Result<Self, FrameError> {
        match value {
            StrictJson::Bool(value) => Ok(Self::Bool(value)),
            StrictJson::Int(value) => Ok(Self::Int(value)),
            StrictJson::UInt(_) => Err(invalid("integer_overflow")),
            StrictJson::Str(value) => {
                if value.is_empty() {
                    Err(invalid("empty_value_string"))
                } else {
                    Ok(Self::Str(value))
                }
            }
            StrictJson::Null => Ok(Self::Null),
            StrictJson::Array(items) => {
                if items.len() != 3 {
                    return Err(invalid("invalid_rgb"));
                }
                let mut rgb = [0u8; 3];
                for (slot, item) in rgb.iter_mut().zip(items) {
                    let parsed = parse_int_range(item, 0, 255)?;
                    *slot = parsed as u8;
                }
                Ok(Self::Rgb(rgb))
            }
            StrictJson::Object(_) => Err(invalid("invalid_value_type")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteTargetPolicy {
    pub target: String,
    pub allowed_values: Vec<TypedValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteStatusTarget {
    pub target: String,
    pub kind: String,
    pub allowed_values: Vec<TypedValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteStatusGrant {
    pub grant_id: String,
    pub target: String,
    pub expires_mono_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteStatus {
    pub enabled: bool,
    pub kill_switch: bool,
    pub policy_version: i64,
    pub connector_connected: bool,
    pub targets: Vec<RemoteStatusTarget>,
    pub grants: Vec<RemoteStatusGrant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteChallengeResponse {
    pub challenge_id: String,
    pub challenge_b64: String,
    pub origin: String,
    pub rp_id: String,
    pub expires_utc_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteVerifyResult {
    pub challenge_id: String,
    pub verified: bool,
    pub credential_id: String,
    pub origin: String,
    pub rp_id: String,
    pub user_verification: bool,
    pub fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteGrant {
    pub grant_id: String,
    pub expires_mono_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteBody {
    StatusRequest,
    SetTargetsRequest {
        enabled: bool,
        targets: Vec<RemoteTargetPolicy>,
    },
    ChallengeRequest {
        principal: String,
        credential_id: String,
        origin: String,
        rp_id: String,
        scope: Vec<String>,
    },
    VerifyResultRequest {
        challenge_id: String,
        verified: bool,
        credential_id: String,
        origin: String,
        rp_id: String,
        user_verification: bool,
        fingerprint: String,
    },
    RevokeRequest {
        grant_id: String,
    },
    KillSwitchRequest {
        engage: bool,
    },
    Status(RemoteStatus),
    Challenge(RemoteChallengeResponse),
    Grant(RemoteGrant),
    Ok(bool),
}

impl Serialize for RemoteBody {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let value = match self {
            Self::StatusRequest => serde_json::json!({ "action": "status" }),
            Self::SetTargetsRequest { enabled, targets } => serde_json::json!({
                "action": "set_targets",
                "enabled": enabled,
                "targets": targets,
            }),
            Self::ChallengeRequest {
                principal,
                credential_id,
                origin,
                rp_id,
                scope,
            } => serde_json::json!({
                "action": "challenge",
                "principal": principal,
                "credential_id": credential_id,
                "origin": origin,
                "rp_id": rp_id,
                "scope": scope,
            }),
            Self::VerifyResultRequest {
                challenge_id,
                verified,
                credential_id,
                origin,
                rp_id,
                user_verification,
                fingerprint,
            } => serde_json::json!({
                "action": "verify_result",
                "challenge_id": challenge_id,
                "verified": verified,
                "credential_id": credential_id,
                "origin": origin,
                "rp_id": rp_id,
                "user_verification": user_verification,
                "fingerprint": fingerprint,
            }),
            Self::RevokeRequest { grant_id } => serde_json::json!({
                "action": "revoke",
                "grant_id": grant_id,
            }),
            Self::KillSwitchRequest { engage } => serde_json::json!({
                "action": "kill_switch",
                "engage": engage,
            }),
            Self::Status(status) => {
                serde_json::to_value(status).map_err(serde::ser::Error::custom)?
            }
            Self::Challenge(challenge) => {
                serde_json::to_value(challenge).map_err(serde::ser::Error::custom)?
            }
            Self::Grant(grant) => serde_json::to_value(grant).map_err(serde::ser::Error::custom)?,
            Self::Ok(ok) => serde_json::json!({ "ok": ok }),
        };
        value.serialize(serializer)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeKind {
    Snapshot,
    Command,
    Commands,
    Rules,
    History,
    Instances,
    Result,
    Error,
    Discovery,
    Setup,
    Remote,
}

impl EnvelopeKind {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "snapshot" => Some(Self::Snapshot),
            "command" => Some(Self::Command),
            "commands" => Some(Self::Commands),
            "rules" => Some(Self::Rules),
            "history" => Some(Self::History),
            "instances" => Some(Self::Instances),
            "result" => Some(Self::Result),
            "error" => Some(Self::Error),
            "discovery" => Some(Self::Discovery),
            "setup" => Some(Self::Setup),
            "remote" => Some(Self::Remote),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Snapshot => "snapshot",
            Self::Command => "command",
            Self::Commands => "commands",
            Self::Rules => "rules",
            Self::History => "history",
            Self::Instances => "instances",
            Self::Result => "result",
            Self::Error => "error",
            Self::Discovery => "discovery",
            Self::Setup => "setup",
            Self::Remote => "remote",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub v: u8,
    pub kind: EnvelopeKind,
    pub request_id: String,
    pub traceparent: Option<String>,
    pub body: EnvelopeBody,
}

impl Envelope {
    pub fn new(kind: EnvelopeKind, request_id: String, body: EnvelopeBody) -> Self {
        Self {
            v: 1,
            kind,
            request_id,
            traceparent: None,
            body,
        }
    }
}

impl Serialize for Envelope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let fields = 4 + usize::from(self.traceparent.is_some());
        let mut state = serializer.serialize_struct("Envelope", fields)?;
        state.serialize_field("v", &self.v)?;
        state.serialize_field("kind", self.kind.as_str())?;
        state.serialize_field("request_id", &self.request_id)?;
        if let Some(traceparent) = &self.traceparent {
            validate_traceparent(traceparent).map_err(serde::ser::Error::custom)?;
            state.serialize_field("traceparent", traceparent)?;
        }
        state.serialize_field("body", &self.body)?;
        state.end()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum EnvelopeBody {
    Snapshot(SnapshotBody),
    Command(CommandBody),
    Commands(CommandsBody),
    Rules(RulesBody),
    History(HistoryBody),
    Instances(InstancesBody),
    Result(ResultBody),
    Error(ErrorBody),
    Discovery(DiscoveryBody),
    Setup(SetupBody),
    Remote(RemoteBody),
}

impl EnvelopeBody {
    pub fn kind(&self) -> EnvelopeKind {
        match self {
            Self::Snapshot(_) => EnvelopeKind::Snapshot,
            Self::Command(_) => EnvelopeKind::Command,
            Self::Commands(_) => EnvelopeKind::Commands,
            Self::Rules(_) => EnvelopeKind::Rules,
            Self::History(_) => EnvelopeKind::History,
            Self::Instances(_) => EnvelopeKind::Instances,
            Self::Result(_) => EnvelopeKind::Result,
            Self::Error(_) => EnvelopeKind::Error,
            Self::Discovery(_) => EnvelopeKind::Discovery,
            Self::Setup(_) => EnvelopeKind::Setup,
            Self::Remote(_) => EnvelopeKind::Remote,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Area {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Device {
    pub id: String,
    pub instance_id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub area_id: Option<String>,
    pub available: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Descriptor {
    pub target: String,
    pub device_id: String,
    pub kind: String,
    pub unit: String,
    pub access: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub precision: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enum_values: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Observation {
    pub target: String,
    pub device_id: String,
    pub value: TypedValue,
    pub quality: String,
    pub observed_utc_ms: i64,
    pub revision: Revision,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desired: Option<TypedValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_command_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SnapshotBody {
    pub snapshot_id: String,
    pub part: i64,
    #[serde(rename = "final")]
    pub final_: bool,
    pub epoch: String,
    pub revision: Revision,
    pub areas: Vec<Area>,
    pub devices: Vec<Device>,
    pub descriptors: Vec<Descriptor>,
    pub observations: Vec<Observation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Snapshot {
    pub epoch: String,
    pub revision: Revision,
    pub areas: Vec<Area>,
    pub devices: Vec<Device>,
    pub descriptors: Vec<Descriptor>,
    pub observations: Vec<Observation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CommandBody {
    pub command_id: String,
    pub target: String,
    pub value: TypedValue,
    pub expected_epoch: String,
    pub expected_revision: Revision,
}

/// Match homed's decodeCommandId: snapshots identify the same command by
/// compact hex even when the browser supplied a dashed UUID or an opaque ID.
pub fn board_command_id(text: &str) -> Uuid {
    if matches!(text.len(), 32 | 36)
        && let Ok(id) = Uuid::parse_str(text)
    {
        return id;
    }
    let digest = Sha256::new()
        .chain_update(b"home.command-id.v1\0")
        .chain_update(text.as_bytes())
        .finalize();
    Uuid::from_slice(&digest[..16]).expect("16-byte command ID")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResultBody {
    pub command_id: String,
    pub status: String,
}

pub const COMMAND_STATUSES: &[&str] = &[
    "accepted",
    "submitted",
    "confirmed",
    "assumed",
    "unknown",
    "failed",
    "rejected",
    "expired",
    "conflict",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Trigger {
    Becomes {
        cap: String,
        becomes: TypedValue,
    },
    BecomesFor {
        cap: String,
        becomes: TypedValue,
        for_s: i64,
    },
    Equals {
        cap: String,
        equals: TypedValue,
    },
    EqualsFor {
        cap: String,
        equals: TypedValue,
        for_s: i64,
    },
    Schedule {
        schedule: RuleSchedule,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Condition {
    Window { window: TimeWindow },
    Equals { cap: String, equals: TypedValue },
    LessThan { cap: String, lt: TypedValue },
    LessOrEqual { cap: String, lte: TypedValue },
    GreaterThan { cap: String, gt: TypedValue },
    GreaterOrEqual { cap: String, gte: TypedValue },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleSchedule {
    pub time: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TimeWindow {
    pub start: String,
    pub end: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum RuleAction {
    Set { cap: String, set: TypedValue },
    Scene { scene: String },
    Timer { timer: RuleTimer },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleTimer {
    pub name: String,
    pub after_s: i64,
    pub then: Vec<RuleAction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleRelease {
    pub when: Trigger,
    pub then: Vec<RuleAction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Rule {
    pub v: u8,
    pub id: String,
    pub when: Trigger,
    #[serde(rename = "if", skip_serializing_if = "Option::is_none")]
    pub conditions: Option<Vec<Condition>>,
    pub then: Vec<RuleAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release: Option<RuleRelease>,
}

const MAX_RULE_ID_LEN: usize = 64;
const MAX_RULE_VALUE_STRING_LEN: usize = 64;
const MAX_RULE_CONDITIONS: usize = 64;
const MAX_RULE_ACTIONS: usize = 64;
const MAX_RULE_FOR_S: i64 = 604_800;
const RULE_TIMEZONE: &str = "Europe/Paris";
const WEEKDAYS: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
    pub retryable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum CommandsBody {
    #[serde(rename = "status")]
    StatusRequest {
        command_id: String,
    },
    Status(ResultBody),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RulesPage {
    pub rules: Vec<Rule>,
    pub revisions: BTreeMap<String, Revision>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleUpdate {
    pub rule: Rule,
    pub revision: Revision,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum RulesBody {
    #[serde(rename = "list")]
    ListRequest,
    List(RulesPage),
    Put {
        expected_revision: Revision,
        rule: Box<Rule>,
    },
    #[serde(rename = "put")]
    PutResult(Box<RuleUpdate>),
    Delete {
        rule_id: String,
        expected_revision: Revision,
    },
    #[serde(rename = "delete")]
    Deleted {
        rule_id: String,
        deleted: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HistoryRow {
    pub value: TypedValue,
    pub quality: String,
    pub ts_utc_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum HistoryBody {
    Query {
        target: String,
        start_utc_ms: u64,
        end_utc_ms: u64,
        resolution: String,
        cursor: Option<String>,
        limit: u32,
    },
    Rows {
        rows: Vec<HistoryRow>,
        next_cursor: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Instance {
    pub id: String,
    pub integration: String,
    pub name: String,
    pub area_id: Option<String>,
    pub enabled: bool,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstancePatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub area_id: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_reauthentication: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum InstancesBody {
    #[serde(rename = "list")]
    ListRequest,
    List {
        instances: Vec<Instance>,
    },
    Patch {
        instance_id: String,
        patch: InstancePatch,
    },
    Patched {
        instance: Instance,
    },
    RenameDevice {
        device_id: String,
        expected_epoch: String,
        expected_name: String,
        name: String,
    },
    RenamedDevice {
        device_id: String,
        name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Candidate {
    pub id: String,
    pub integration: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integrations: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub driver_selection_required: Option<bool>,
    pub transport: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    pub service_type: String,
    pub instance_name: String,
    pub addresses: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<std::collections::BTreeMap<String, String>>,
    pub expires_mono_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocatorConfirmation {
    pub key: String,
    pub interface: String,
    pub address: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PendingLocator {
    #[serde(flatten)]
    pub locator: LocatorConfirmation,
    pub integration: String,
    pub identity: String,
    pub instance_id: String,
    pub service_type: String,
    pub expires_mono_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DiscoveryDiagnostics {
    #[serde(skip_serializing_if = "Option::is_none")]
    ble: Option<BleStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    history: Option<HistoryStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct BleStatus {
    enabled: bool,
    scanning: bool,
    active_scan_used: bool,
    selected_adapters: u64,
    reason: String,
    adapters: Vec<BleAdapter>,
    stats: BTreeMap<String, u64>,
    enrollments: Vec<BleEnrollment>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct BleAdapter {
    adapter_id: String,
    state: String,
    reason: String,
    #[serde(flatten)]
    details: Option<BleAdapterDetails>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct BleAdapterDetails {
    powered: bool,
    blocked: bool,
    active_scan_used: bool,
    scan_started_by_us: bool,
    last_retry_mono_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct BleEnrollment {
    integration: String,
    external_device: String,
    endpoint: String,
    state: String,
    reason: String,
    subscriptions: u64,
    verified: bool,
    rotation_pending: bool,
    writes_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct HistoryStatus {
    enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(flatten)]
    counters: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum DiscoveryBody {
    Scan {
        #[serde(skip_serializing_if = "Option::is_none")]
        integrations: Option<Vec<String>>,
    },
    ScanStarted {
        scan_id: String,
        #[serde(flatten)]
        diagnostics: DiscoveryDiagnostics,
    },
    Candidates {
        candidates: Vec<Candidate>,
        #[serde(flatten)]
        diagnostics: DiscoveryDiagnostics,
    },
    SetIgnore {
        candidate_id: String,
        ignored: bool,
    },
    IgnoreResult {
        candidate_id: String,
        ignored: bool,
    },
    #[serde(rename = "ignored")]
    IgnoredRequest,
    Ignored {
        candidates: Vec<Candidate>,
    },
    #[serde(rename = "pending_locators")]
    PendingLocatorsRequest,
    PendingLocators {
        locators: Vec<PendingLocator>,
    },
    ConfirmLocator(LocatorConfirmation),
    LocatorConfirmed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum FieldValue {
    Str(String),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SetupInput {
    Confirmation {
        confirmed: bool,
    },
    Fields {
        values: std::collections::BTreeMap<String, FieldValue>,
    },
    Retry,
    Cancel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SetupOption {
    pub value: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SetupField {
    pub name: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub options: Option<Vec<SetupOption>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SelectionOption {
    pub id: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SetupStep {
    Information {
        step_token: String,
        text: String,
    },
    PhysicalButton {
        step_token: String,
        text: String,
    },
    TypedForm {
        step_token: String,
        fields: Vec<SetupField>,
    },
    Selection {
        step_token: String,
        options: Vec<SelectionOption>,
    },
    Completion {
        step_token: String,
        instance_id: String,
    },
    RecoverableFailure {
        step_token: String,
        message: String,
        retryable: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum SetupBody {
    Start {
        integration: String,
        candidate_id: String,
    },
    Advance {
        setup_id: String,
        step_token: String,
        input: SetupInput,
    },
    Cancel {
        setup_id: String,
    },
    Step {
        setup_id: String,
        step: SetupStep,
    },
}

fn parse_trigger_value(value: StrictJson) -> Result<TypedValue, FrameError> {
    TypedValue::parse(value)
}

fn parse_value_array(value: StrictJson) -> Result<Vec<StrictJson>, FrameError> {
    match value {
        StrictJson::Array(items) => Ok(items),
        _ => Err(invalid("expected_array")),
    }
}

fn parse_string_array(
    value: StrictJson,
    min_items: usize,
    max_items: usize,
) -> Result<Vec<String>, FrameError> {
    let items = parse_value_array(value)?;
    if items.len() < min_items || items.len() > max_items {
        return Err(invalid("array_size_out_of_range"));
    }
    let out = items
        .into_iter()
        .map(parse_non_empty_string)
        .collect::<Result<Vec<_>, _>>()?;
    let mut seen = HashSet::with_capacity(out.len());
    if out.iter().any(|text| !seen.insert(text.as_str())) {
        return Err(invalid("duplicate_array_item"));
    }
    Ok(out)
}

fn parse_area(value: StrictJson) -> Result<Area, FrameError> {
    let mut map = parse_object(value)?;
    ensure_allowed(&map, &["id", "name", "parent_id"])?;
    let area = Area {
        id: take(&mut map, "id", parse_non_empty_string)?,
        name: take(&mut map, "name", parse_non_empty_string)?,
        parent_id: take_opt(&mut map, "parent_id", parse_non_empty_string)?,
    };
    finish_map(map)?;
    Ok(area)
}

fn parse_device(value: StrictJson) -> Result<Device, FrameError> {
    let mut map = parse_object(value)?;
    ensure_allowed(&map, &["id", "instance_id", "name", "area_id", "available"])?;
    let device = Device {
        id: take(&mut map, "id", parse_non_empty_string)?,
        instance_id: take(&mut map, "instance_id", parse_non_empty_string)?,
        name: take(&mut map, "name", parse_non_empty_string)?,
        area_id: take_opt(&mut map, "area_id", parse_non_empty_string)?,
        available: take(&mut map, "available", parse_bool)?,
    };
    finish_map(map)?;
    Ok(device)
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

const ACCESS_VALUES: &[&str] = &["read", "read_write", "action"];
const QUALITY_VALUES: &[&str] = &[
    "unknown",
    "restored",
    "confirmed",
    "estimated",
    "assumed",
    "stale",
    "unavailable",
];

fn parse_enum_string(value: StrictJson, allowed: &[&str]) -> Result<String, FrameError> {
    let text = parse_non_empty_string(value)?;
    if !allowed.contains(&text.as_str()) {
        return Err(invalid("unknown_enum_value"));
    }
    Ok(text)
}

fn parse_descriptor(value: StrictJson) -> Result<Descriptor, FrameError> {
    let mut map = parse_object(value)?;
    ensure_allowed(
        &map,
        &[
            "target",
            "device_id",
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
    let descriptor = Descriptor {
        target: take(&mut map, "target", parse_non_empty_string)?,
        device_id: take(&mut map, "device_id", parse_non_empty_string)?,
        kind: take(&mut map, "kind", |v| parse_enum_string(v, DESCRIPTOR_KINDS))?,
        unit: take(&mut map, "unit", parse_non_empty_string)?,
        access: take(&mut map, "access", |v| parse_enum_string(v, ACCESS_VALUES))?,
        min: take_opt(&mut map, "min", |v| parse_int_range(v, i64::MIN, i64::MAX))?,
        max: take_opt(&mut map, "max", |v| parse_int_range(v, i64::MIN, i64::MAX))?,
        step: take_opt(&mut map, "step", |v| parse_int_range(v, 1, i64::MAX))?,
        precision: take_opt(&mut map, "precision", |v| parse_int_range(v, 0, 9))?,
        enum_values: take_opt(&mut map, "enum_values", |v| {
            parse_string_array(v, 1, usize::MAX)
        })?,
    };
    finish_map(map)?;
    Ok(descriptor)
}

fn parse_observation(value: StrictJson) -> Result<Observation, FrameError> {
    let mut map = parse_object(value)?;
    ensure_allowed(
        &map,
        &[
            "target",
            "device_id",
            "value",
            "quality",
            "observed_utc_ms",
            "revision",
            "desired",
            "pending_command_id",
        ],
    )?;
    let observation = Observation {
        target: take(&mut map, "target", parse_non_empty_string)?,
        device_id: take(&mut map, "device_id", parse_non_empty_string)?,
        value: take(&mut map, "value", parse_trigger_value)?,
        quality: take(&mut map, "quality", |v| {
            parse_enum_string(v, QUALITY_VALUES)
        })?,
        observed_utc_ms: take(&mut map, "observed_utc_ms", |v| {
            parse_int_range(v, 0, i64::MAX)
        })?,
        revision: take(&mut map, "revision", parse_revision_string)?,
        desired: take_opt(&mut map, "desired", parse_trigger_value)?,
        pending_command_id: take_opt(&mut map, "pending_command_id", parse_non_empty_string)?,
    };
    finish_map(map)?;
    Ok(observation)
}

fn parse_id_array(value: StrictJson) -> Result<Vec<String>, FrameError> {
    let items = parse_value_array(value)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(parse_non_empty_string(item)?);
    }
    Ok(out)
}

fn parse_candidate(value: StrictJson) -> Result<Candidate, FrameError> {
    let mut map = parse_object(value)?;
    let integration = take(&mut map, "integration", parse_integration)?;
    let transport = take(&mut map, "transport", |v| {
        parse_enum_string(v, &["mdns", "ssdp", "ble", "vendor", "manual"])
    })?;
    let integrations = take_opt(&mut map, "integrations", |v| parse_integrations(v, 2, 8))?;
    let driver_selection_required = take_opt(&mut map, "driver_selection_required", parse_bool)?;
    match (&integrations, driver_selection_required) {
        (None, None) => {}
        (Some(ids), Some(true)) if transport == "ble" && ids[0] == integration => {}
        _ => return Err(invalid("invalid_driver_selection")),
    }
    let attributes = take_opt(&mut map, "attributes", |v| {
        let attrs = parse_object(v)?;
        let mut out = std::collections::BTreeMap::new();
        for (key, value) in attrs {
            out.insert(key, parse_string(value)?);
        }
        Ok(out)
    })?;
    let candidate = Candidate {
        id: take(&mut map, "id", parse_non_empty_string)?,
        integration,
        integrations,
        driver_selection_required,
        transport,
        interface: take_opt(&mut map, "interface", parse_non_empty_string)?,
        service_type: take(&mut map, "service_type", parse_non_empty_string)?,
        instance_name: take(&mut map, "instance_name", parse_non_empty_string)?,
        addresses: take(&mut map, "addresses", parse_id_array)?,
        port: take_opt(&mut map, "port", |v| parse_int_range(v, 1, 65535))?,
        attributes,
        expires_mono_ms: take(&mut map, "expires_mono_ms", |v| {
            parse_int_range(v, 0, i64::MAX)
        })?,
    };
    finish_map(map)?;
    Ok(candidate)
}

fn parse_integration(value: StrictJson) -> Result<String, FrameError> {
    let id = parse_non_empty_string(value)?;
    if !valid_integration_id(&id) {
        return Err(invalid("invalid_integration"));
    }
    Ok(id)
}

fn parse_integrations(
    value: StrictJson,
    min: usize,
    max: usize,
) -> Result<Vec<String>, FrameError> {
    let ids = parse_string_array(value, min, max)?;
    if !ids.iter().all(|id| valid_integration_id(id)) {
        return Err(invalid("invalid_integration"));
    }
    Ok(ids)
}

pub fn valid_integration_id(text: &str) -> bool {
    let mut bytes = text.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

fn parse_setup_input(value: StrictJson) -> Result<SetupInput, FrameError> {
    let mut map = parse_object(value)?;
    let kind = take(&mut map, "type", parse_non_empty_string)?;
    match kind.as_str() {
        "confirmation" => {
            ensure_allowed(&map, &["confirmed"])?;
            let input = SetupInput::Confirmation {
                confirmed: take(&mut map, "confirmed", parse_bool)?,
            };
            finish_map(map)?;
            Ok(input)
        }
        "fields" => {
            ensure_allowed(&map, &["values"])?;
            let raw = take(&mut map, "values", parse_object)?;
            if raw.len() > 64 {
                return Err(invalid("too_many_fields"));
            }
            let mut values = std::collections::BTreeMap::new();
            for (key, value) in raw {
                let parsed = match value {
                    StrictJson::Str(text) => FieldValue::Str(text),
                    StrictJson::Bool(flag) => FieldValue::Bool(flag),
                    _ => return Err(invalid("invalid_field_value")),
                };
                values.insert(key, parsed);
            }
            finish_map(map)?;
            Ok(SetupInput::Fields { values })
        }
        "retry" => {
            finish_map(map)?;
            Ok(SetupInput::Retry)
        }
        "cancel" => {
            finish_map(map)?;
            Ok(SetupInput::Cancel)
        }
        _ => Err(invalid("unknown_setup_input_type")),
    }
}

fn parse_setup_options(value: StrictJson) -> Result<Vec<SetupOption>, FrameError> {
    let options = parse_vec(value, |item| {
        let mut map = parse_object(item)?;
        let option = SetupOption {
            value: take(&mut map, "value", parse_non_empty_string)?,
            label: take(&mut map, "label", parse_non_empty_string)?,
        };
        finish_map(map)?;
        Ok(option)
    })?;
    if options.is_empty() {
        return Err(invalid("array_size_out_of_range"));
    }
    let mut seen = HashSet::with_capacity(options.len());
    if options
        .iter()
        .any(|option| !seen.insert(option.value.as_str()))
    {
        return Err(invalid("duplicate_array_item"));
    }
    Ok(options)
}

fn parse_setup_field(value: StrictJson) -> Result<SetupField, FrameError> {
    let mut map = parse_object(value)?;
    ensure_allowed(&map, &["name", "kind", "required", "label", "options"])?;
    let field = SetupField {
        name: take(&mut map, "name", parse_non_empty_string)?,
        kind: take(&mut map, "kind", |v| {
            parse_enum_string(v, &["text", "secret", "pin", "boolean", "enum", "host"])
        })?,
        required: take_opt(&mut map, "required", parse_bool)?,
        label: take_opt(&mut map, "label", parse_non_empty_string)?,
        options: take_opt(&mut map, "options", parse_setup_options)?,
    };
    finish_map(map)?;
    Ok(field)
}

fn parse_selection_option(value: StrictJson) -> Result<SelectionOption, FrameError> {
    let mut map = parse_object(value)?;
    ensure_allowed(&map, &["id", "label"])?;
    let option = SelectionOption {
        id: take(&mut map, "id", parse_non_empty_string)?,
        label: take(&mut map, "label", parse_non_empty_string)?,
    };
    finish_map(map)?;
    Ok(option)
}

fn parse_setup_step(value: StrictJson) -> Result<SetupStep, FrameError> {
    let mut map = parse_object(value)?;
    let kind = take(&mut map, "type", parse_non_empty_string)?;
    let step = match kind.as_str() {
        "information" => {
            ensure_allowed(&map, &["step_token", "text"])?;
            SetupStep::Information {
                step_token: take(&mut map, "step_token", parse_non_empty_string)?,
                text: take(&mut map, "text", parse_non_empty_string)?,
            }
        }
        "physical_button" => {
            ensure_allowed(&map, &["step_token", "text"])?;
            SetupStep::PhysicalButton {
                step_token: take(&mut map, "step_token", parse_non_empty_string)?,
                text: take(&mut map, "text", parse_non_empty_string)?,
            }
        }
        "typed_form" => {
            ensure_allowed(&map, &["step_token", "fields"])?;
            let raw = take(&mut map, "fields", parse_value_array)?;
            if raw.is_empty() || raw.len() > 64 {
                return Err(invalid("array_size_out_of_range"));
            }
            let mut fields = Vec::with_capacity(raw.len());
            for item in raw {
                fields.push(parse_setup_field(item)?);
            }
            SetupStep::TypedForm {
                step_token: take(&mut map, "step_token", parse_non_empty_string)?,
                fields,
            }
        }
        "selection" => {
            ensure_allowed(&map, &["step_token", "options"])?;
            let raw = take(&mut map, "options", parse_value_array)?;
            if raw.is_empty() || raw.len() > 64 {
                return Err(invalid("array_size_out_of_range"));
            }
            let mut options = Vec::with_capacity(raw.len());
            for item in raw {
                options.push(parse_selection_option(item)?);
            }
            SetupStep::Selection {
                step_token: take(&mut map, "step_token", parse_non_empty_string)?,
                options,
            }
        }
        "completion" => {
            ensure_allowed(&map, &["step_token", "instance_id"])?;
            SetupStep::Completion {
                step_token: take(&mut map, "step_token", parse_non_empty_string)?,
                instance_id: take(&mut map, "instance_id", parse_non_empty_string)?,
            }
        }
        "recoverable_failure" => {
            ensure_allowed(&map, &["step_token", "message", "retryable"])?;
            SetupStep::RecoverableFailure {
                step_token: take(&mut map, "step_token", parse_non_empty_string)?,
                message: take(&mut map, "message", parse_non_empty_string)?,
                retryable: take(&mut map, "retryable", parse_bool)?,
            }
        }
        _ => return Err(invalid("unknown_setup_step_type")),
    };
    finish_map(map)?;
    Ok(step)
}

fn parse_vec<T>(
    value: StrictJson,
    parse_item: fn(StrictJson) -> Result<T, FrameError>,
) -> Result<Vec<T>, FrameError> {
    parse_value_array(value)?
        .into_iter()
        .map(parse_item)
        .collect()
}

fn parse_snapshot_body(value: StrictJson) -> Result<SnapshotBody, FrameError> {
    let mut map = parse_object(value)?;
    ensure_allowed(
        &map,
        &[
            "snapshot_id",
            "part",
            "final",
            "epoch",
            "revision",
            "areas",
            "devices",
            "descriptors",
            "observations",
        ],
    )?;
    let body = SnapshotBody {
        snapshot_id: take(&mut map, "snapshot_id", parse_non_empty_string)?,
        part: take(&mut map, "part", |v| parse_int_range(v, 1, i64::MAX))?,
        final_: take(&mut map, "final", parse_bool)?,
        epoch: take(&mut map, "epoch", parse_non_empty_string)?,
        revision: take(&mut map, "revision", parse_revision_string)?,
        areas: take(&mut map, "areas", |v| parse_vec(v, parse_area))?,
        devices: take(&mut map, "devices", |v| parse_vec(v, parse_device))?,
        descriptors: take(&mut map, "descriptors", |v| parse_vec(v, parse_descriptor))?,
        observations: take(&mut map, "observations", |v| {
            parse_vec(v, parse_observation)
        })?,
    };
    finish_map(map)?;
    Ok(body)
}

fn parse_command_body(value: StrictJson) -> Result<CommandBody, FrameError> {
    let mut map = parse_object(value)?;
    ensure_allowed(
        &map,
        &[
            "command_id",
            "target",
            "value",
            "expected_epoch",
            "expected_revision",
        ],
    )?;
    let body = CommandBody {
        command_id: take(&mut map, "command_id", parse_non_empty_string)?,
        target: take(&mut map, "target", parse_non_empty_string)?,
        value: take(&mut map, "value", parse_trigger_value)?,
        expected_epoch: take(&mut map, "expected_epoch", parse_non_empty_string)?,
        expected_revision: take(&mut map, "expected_revision", parse_revision_string)?,
    };
    finish_map(map)?;
    Ok(body)
}

fn parse_result_body(value: StrictJson) -> Result<ResultBody, FrameError> {
    let mut map = parse_object(value)?;
    ensure_allowed(&map, &["command_id", "status"])?;
    let body = ResultBody {
        command_id: take(&mut map, "command_id", parse_non_empty_string)?,
        status: take(&mut map, "status", |v| {
            parse_enum_string(v, COMMAND_STATUSES)
        })?,
    };
    finish_map(map)?;
    Ok(body)
}

fn parse_error_body(value: StrictJson) -> Result<ErrorBody, FrameError> {
    let mut map = parse_object(value)?;
    ensure_allowed(&map, &["code", "message", "retryable"])?;
    let body = ErrorBody {
        code: take(&mut map, "code", parse_non_empty_string)?,
        message: take(&mut map, "message", parse_non_empty_string)?,
        retryable: take(&mut map, "retryable", parse_bool)?,
    };
    finish_map(map)?;
    Ok(body)
}

fn parse_commands_body(value: StrictJson) -> Result<CommandsBody, FrameError> {
    let mut map = parse_object(value)?;
    take(&mut map, "action", |v| parse_enum_string(v, &["status"]))?;
    let command_id = take(&mut map, "command_id", parse_hex32)?;
    let status = take_opt(&mut map, "status", |v| {
        parse_enum_string(v, COMMAND_STATUSES)
    })?;
    finish_map(map)?;
    Ok(match status {
        Some(status) => CommandsBody::Status(ResultBody { command_id, status }),
        None => CommandsBody::StatusRequest { command_id },
    })
}

pub(crate) fn valid_rule_id(id: &str) -> bool {
    id.len() <= MAX_RULE_ID_LEN
        && id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn parse_rule_id(value: StrictJson) -> Result<String, FrameError> {
    let id = parse_string(value)?;
    if !valid_rule_id(&id) {
        return Err(invalid("invalid_rule_id"));
    }
    Ok(id)
}

fn parse_rule_payload(value: StrictJson) -> Result<TypedValue, FrameError> {
    let payload = TypedValue::parse(value)?;
    if let TypedValue::Str(text) = &payload
        && text.chars().count() > MAX_RULE_VALUE_STRING_LEN
    {
        return Err(invalid("rule_value_too_long"));
    }
    Ok(payload)
}

fn parse_rule_time(value: StrictJson) -> Result<String, FrameError> {
    let text = parse_string(value)?;
    let bytes = text.as_bytes();
    if bytes.len() != 5
        || !matches!(bytes[0], b'0'..=b'2')
        || !bytes[1].is_ascii_digit()
        || bytes[2] != b':'
        || !matches!(bytes[3], b'0'..=b'5')
        || !bytes[4].is_ascii_digit()
        || (bytes[0] == b'2' && bytes[1] >= b'4')
    {
        return Err(invalid("invalid_rule_time"));
    }
    Ok(text)
}

fn parse_rule_days(value: StrictJson) -> Result<Vec<String>, FrameError> {
    let days = parse_string_array(value, 1, WEEKDAYS.len())?;
    if !days.iter().all(|day| WEEKDAYS.contains(&day.as_str())) {
        return Err(invalid("invalid_rule_day"));
    }
    Ok(days)
}

fn parse_rule_timezone(value: StrictJson) -> Result<String, FrameError> {
    parse_enum_string(value, &[RULE_TIMEZONE])
}

fn parse_rule_seconds(value: StrictJson) -> Result<i64, FrameError> {
    parse_int_range(value, 1, MAX_RULE_FOR_S)
}

fn parse_rule_trigger(value: StrictJson, allow_schedule: bool) -> Result<Trigger, FrameError> {
    let mut map = parse_object(value)?;
    if allow_schedule && let Some(value) = map.remove("schedule") {
        finish_map(map)?;
        let mut fields = parse_object(value)?;
        let schedule = RuleSchedule {
            time: take(&mut fields, "time", parse_rule_time)?,
            days: take_opt(&mut fields, "days", parse_rule_days)?,
            timezone: take_opt(&mut fields, "timezone", parse_rule_timezone)?,
        };
        finish_map(fields)?;
        return Ok(Trigger::Schedule { schedule });
    }
    let cap = take(&mut map, "cap", parse_rule_id)?;
    let for_s = take_opt(&mut map, "for_s", parse_rule_seconds)?;
    let trigger = if let Some(becomes) = take_opt(&mut map, "becomes", parse_rule_payload)? {
        match for_s {
            Some(for_s) => Trigger::BecomesFor {
                cap,
                becomes,
                for_s,
            },
            None => Trigger::Becomes { cap, becomes },
        }
    } else {
        let equals = take(&mut map, "equals", parse_rule_payload)?;
        match for_s {
            Some(for_s) => Trigger::EqualsFor { cap, equals, for_s },
            None => Trigger::Equals { cap, equals },
        }
    };
    finish_map(map)?;
    Ok(trigger)
}

fn parse_rule_condition(value: StrictJson) -> Result<Condition, FrameError> {
    let mut map = parse_object(value)?;
    if let Some(value) = map.remove("window") {
        finish_map(map)?;
        let mut fields = parse_object(value)?;
        let window = TimeWindow {
            start: take(&mut fields, "start", parse_rule_time)?,
            end: take(&mut fields, "end", parse_rule_time)?,
            days: take_opt(&mut fields, "days", parse_rule_days)?,
            timezone: take_opt(&mut fields, "timezone", parse_rule_timezone)?,
        };
        finish_map(fields)?;
        if window.start == window.end {
            return Err(invalid("empty_rule_window"));
        }
        return Ok(Condition::Window { window });
    }
    let cap = take(&mut map, "cap", parse_rule_id)?;
    if map.len() != 1 {
        return Err(invalid("invalid_comparison"));
    }
    let (op, value) = map.into_iter().next().expect("one comparison");
    let threshold = parse_rule_payload(value)?;
    Ok(match op.as_str() {
        "equals" => Condition::Equals {
            cap,
            equals: threshold,
        },
        "lt" => Condition::LessThan { cap, lt: threshold },
        "lte" => Condition::LessOrEqual {
            cap,
            lte: threshold,
        },
        "gt" => Condition::GreaterThan { cap, gt: threshold },
        "gte" => Condition::GreaterOrEqual {
            cap,
            gte: threshold,
        },
        _ => return Err(invalid("invalid_comparison")),
    })
}

fn parse_rule_actions(value: StrictJson, allow_timer: bool) -> Result<Vec<RuleAction>, FrameError> {
    let items = parse_value_array(value)?;
    if !(1..=MAX_RULE_ACTIONS).contains(&items.len()) {
        return Err(invalid("invalid_rule_action_count"));
    }
    items
        .into_iter()
        .map(|value| {
            let mut map = parse_object(value)?;
            let action = if let Some(scene) = take_opt(&mut map, "scene", parse_rule_id)? {
                RuleAction::Scene { scene }
            } else if allow_timer
                && let Some(mut fields) = take_opt(&mut map, "timer", parse_object)?
            {
                let timer = RuleTimer {
                    name: take(&mut fields, "name", parse_rule_id)?,
                    after_s: take(&mut fields, "after_s", parse_rule_seconds)?,
                    then: take(&mut fields, "then", |v| parse_rule_actions(v, false))?,
                };
                finish_map(fields)?;
                RuleAction::Timer { timer }
            } else {
                RuleAction::Set {
                    cap: take(&mut map, "cap", parse_rule_id)?,
                    set: take(&mut map, "set", parse_rule_payload)?,
                }
            };
            finish_map(map)?;
            Ok(action)
        })
        .collect()
}

pub(crate) fn parse_rule_value(value: StrictJson) -> Result<Rule, FrameError> {
    let mut map = parse_object(value)?;
    let rule = Rule {
        v: take(&mut map, "v", |v| parse_int_range(v, 1, 1))? as u8,
        id: take(&mut map, "id", parse_rule_id)?,
        when: take(&mut map, "when", |v| parse_rule_trigger(v, true))?,
        conditions: take_opt(&mut map, "if", |value| {
            let items = parse_value_array(value)?;
            if !(1..=MAX_RULE_CONDITIONS).contains(&items.len()) {
                return Err(invalid("invalid_rule_condition_count"));
            }
            items.into_iter().map(parse_rule_condition).collect()
        })?,
        then: take(&mut map, "then", |v| parse_rule_actions(v, true))?,
        release: take_opt(&mut map, "release", |value| {
            let mut fields = parse_object(value)?;
            let release = RuleRelease {
                when: take(&mut fields, "when", |v| parse_rule_trigger(v, false))?,
                then: take(&mut fields, "then", |v| parse_rule_actions(v, false))?,
            };
            finish_map(fields)?;
            Ok(release)
        })?,
    };
    finish_map(map)?;
    Ok(rule)
}

fn parse_revisions(value: StrictJson) -> Result<BTreeMap<String, Revision>, FrameError> {
    let StrictJson::Object(entries) = value else {
        return Err(invalid("expected_object"));
    };
    entries
        .into_iter()
        .map(|(id, revision)| {
            if !valid_rule_id(&id) {
                return Err(invalid("invalid_rule_id"));
            }
            Ok((id, parse_revision_string(revision)?))
        })
        .collect()
}

fn parse_rules_body(value: StrictJson) -> Result<RulesBody, FrameError> {
    let mut map = parse_object(value)?;
    let action = take(&mut map, "action", parse_string)?;
    let body = match action.as_str() {
        "list" if map.is_empty() => RulesBody::ListRequest,
        "list" => RulesBody::List(RulesPage {
            rules: take(&mut map, "rules", |v| parse_vec(v, parse_rule_value))?,
            revisions: take(&mut map, "revisions", parse_revisions)?,
        }),
        "put" if map.contains_key("expected_revision") => RulesBody::Put {
            expected_revision: take(&mut map, "expected_revision", parse_revision_string)?,
            rule: Box::new(take(&mut map, "rule", parse_rule_value)?),
        },
        "put" => RulesBody::PutResult(Box::new(RuleUpdate {
            rule: take(&mut map, "rule", parse_rule_value)?,
            revision: take(&mut map, "revision", parse_revision_string)?,
        })),
        "delete" if map.contains_key("expected_revision") => RulesBody::Delete {
            rule_id: take(&mut map, "rule_id", parse_rule_id)?,
            expected_revision: take(&mut map, "expected_revision", parse_revision_string)?,
        },
        "delete" => {
            let rule_id = take(&mut map, "rule_id", parse_rule_id)?;
            if !take(&mut map, "deleted", parse_bool)? {
                return Err(invalid("invalid_delete_ack"));
            }
            RulesBody::Deleted {
                rule_id,
                deleted: true,
            }
        }
        _ => return Err(invalid("unknown_rules_action")),
    };
    finish_map(map)?;
    Ok(body)
}

fn parse_cursor(value: StrictJson) -> Result<Option<String>, FrameError> {
    match value {
        StrictJson::Null => Ok(None),
        other => parse_non_empty_string(other).map(Some),
    }
}

fn parse_history_row(value: StrictJson) -> Result<HistoryRow, FrameError> {
    let mut map = parse_object(value)?;
    let row = HistoryRow {
        value: take(&mut map, "value", TypedValue::parse)?,
        quality: take(&mut map, "quality", |v| {
            parse_enum_string(v, QUALITY_VALUES)
        })?,
        ts_utc_ms: take(&mut map, "ts_utc_ms", parse_u64)?,
    };
    finish_map(map)?;
    Ok(row)
}

fn parse_history_body(value: StrictJson) -> Result<HistoryBody, FrameError> {
    let mut map = parse_object(value)?;
    let action = take(&mut map, "action", parse_string)?;
    let body = match action.as_str() {
        "query" => HistoryBody::Query {
            target: take(&mut map, "target", parse_hex32)?,
            start_utc_ms: take(&mut map, "start_utc_ms", parse_u64)?,
            end_utc_ms: take(&mut map, "end_utc_ms", parse_u64)?,
            resolution: take(&mut map, "resolution", |v| {
                parse_enum_string(v, HISTORY_RESOLUTIONS)
            })?,
            cursor: take(&mut map, "cursor", parse_cursor)?,
            limit: take(&mut map, "limit", |v| {
                parse_int_range(v, 1, MAX_HISTORY_ROWS as i64)
            })? as u32,
        },
        "rows" => {
            let items = take(&mut map, "rows", parse_value_array)?;
            if items.len() > MAX_HISTORY_ROWS {
                return Err(invalid("too_many_history_rows"));
            }
            HistoryBody::Rows {
                rows: items
                    .into_iter()
                    .map(parse_history_row)
                    .collect::<Result<_, _>>()?,
                next_cursor: take(&mut map, "next_cursor", parse_cursor)?,
            }
        }
        _ => return Err(invalid("unknown_history_action")),
    };
    finish_map(map)?;
    Ok(body)
}

impl InstancePatch {
    pub(crate) fn parse(
        value: StrictJson,
        parse_id: fn(StrictJson) -> Result<String, FrameError>,
    ) -> Result<Self, FrameError> {
        let mut map = parse_object(value)?;
        if map.is_empty() {
            return Err(invalid("empty_instance_patch"));
        }
        let patch = Self {
            area_id: take_opt(&mut map, "area_id", |v| match v {
                StrictJson::Null => Ok(None),
                other => parse_id(other).map(Some),
            })?,
            enabled: take_opt(&mut map, "enabled", parse_bool)?,
            request_reauthentication: take_opt(&mut map, "request_reauthentication", parse_bool)?,
        };
        finish_map(map)?;
        Ok(patch)
    }
}

fn parse_instance(value: StrictJson) -> Result<Instance, FrameError> {
    let mut map = parse_object(value)?;
    let instance = Instance {
        id: take(&mut map, "id", parse_hex32)?,
        integration: take(&mut map, "integration", parse_integration)?,
        name: take(&mut map, "name", parse_non_empty_string)?,
        area_id: take(&mut map, "area_id", |v| match v {
            StrictJson::Null => Ok(None),
            other => parse_hex32(other).map(Some),
        })?,
        enabled: take(&mut map, "enabled", parse_bool)?,
        status: take(&mut map, "status", |v| {
            parse_enum_string(v, &["connected", "disconnected", "reauth_required"])
        })?,
    };
    finish_map(map)?;
    Ok(instance)
}

fn parse_device_alias(value: StrictJson) -> Result<String, FrameError> {
    let name = parse_non_empty_string(value)?;
    if name.starts_with(' ')
        || name.ends_with(' ')
        || name.chars().enumerate().any(|(i, ch)| {
            i >= 64
                || ch.is_control()
                || matches!(
                    ch,
                    '\u{061c}'
                        | '\u{200e}'
                        | '\u{200f}'
                        | '\u{2028}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                )
        })
    {
        return Err(invalid("invalid_device_alias"));
    }
    Ok(name)
}

fn parse_instances_body(value: StrictJson) -> Result<InstancesBody, FrameError> {
    let mut map = parse_object(value)?;
    let action = take(&mut map, "action", parse_string)?;
    let body = match action.as_str() {
        "list" if map.is_empty() => InstancesBody::ListRequest,
        "list" => InstancesBody::List {
            instances: take(&mut map, "instances", |v| parse_vec(v, parse_instance))?,
        },
        "patch" => InstancesBody::Patch {
            instance_id: take(&mut map, "instance_id", parse_hex32)?,
            patch: take(&mut map, "patch", |v| InstancePatch::parse(v, parse_hex32))?,
        },
        "patched" => InstancesBody::Patched {
            instance: take(&mut map, "instance", parse_instance)?,
        },
        "rename_device" => InstancesBody::RenameDevice {
            device_id: take(&mut map, "device_id", parse_hex32)?,
            expected_epoch: take(&mut map, "expected_epoch", parse_non_empty_string)?,
            expected_name: take(&mut map, "expected_name", parse_non_empty_string)?,
            name: take(&mut map, "name", parse_device_alias)?,
        },
        "renamed_device" => InstancesBody::RenamedDevice {
            device_id: take(&mut map, "device_id", parse_hex32)?,
            name: take(&mut map, "name", parse_device_alias)?,
        },
        _ => return Err(invalid("unknown_instances_action")),
    };
    finish_map(map)?;
    Ok(body)
}

impl LocatorConfirmation {
    pub fn parse(value: StrictJson) -> Result<Self, FrameError> {
        let mut map = parse_object(value)?;
        let locator = Self::take_from(&mut map)?;
        finish_map(map)?;
        Ok(locator)
    }

    fn take_from(map: &mut HashMap<String, StrictJson>) -> Result<Self, FrameError> {
        let key = take(map, "key", parse_non_empty_string)?;
        if key.len() > 1024 || !key.len().is_multiple_of(2) || !lower_hex(&key) {
            return Err(invalid("invalid_locator_key"));
        }
        Ok(Self {
            key,
            interface: take(map, "interface", parse_non_empty_string)?,
            address: take(map, "address", parse_non_empty_string)?,
            port: take(map, "port", |v| parse_int_range(v, 1, 65535))? as u16,
        })
    }
}

fn parse_pending_locator(value: StrictJson) -> Result<PendingLocator, FrameError> {
    let mut map = parse_object(value)?;
    let locator = PendingLocator {
        locator: LocatorConfirmation::take_from(&mut map)?,
        integration: take(&mut map, "integration", parse_integration)?,
        identity: take(&mut map, "identity", parse_non_empty_string)?,
        instance_id: take(&mut map, "instance_id", parse_hex32)?,
        service_type: take(&mut map, "service_type", parse_non_empty_string)?,
        expires_mono_ms: take(&mut map, "expires_mono_ms", parse_u64)?,
    };
    finish_map(map)?;
    Ok(locator)
}

const BLE_COUNTERS: &[&str] = &[
    "bus_connects",
    "bus_disconnects",
    "bluez_restarts",
    "adapter_start_denied",
    "adapter_start_failures",
    "enrollments",
    "enroll_rejections",
    "pair_attempts",
    "pair_failures",
    "connect_attempts",
    "connect_failures",
    "disconnects",
    "gatt_reads",
    "gatt_read_failures",
    "gatt_subscribes",
    "gatt_unsubscribes",
    "gatt_writes",
    "gatt_unauthorized_writes",
    "security_rejections",
    "stale_notifications_dropped",
    "duplicate_reports",
    "freshness_events",
    "malformed_reports",
    "reports_emitted",
    "reports_matched",
    "reports_unmatched",
    "callback_drops",
    "callback_errors",
    "tracked_devices",
    "tracked_enrollments",
    "pump_count",
    "stale_events",
];
const HISTORY_COUNTERS: &[&str] = &[
    "raw_rows",
    "hourly_summaries",
    "daily_summaries",
    "semantic_events",
    "commands",
    "dirty_buckets",
    "purge_runs",
    "summary_rebuilds",
    "last_build_utc_ms",
    "last_purge_utc_ms",
];

fn parse_counters(
    map: HashMap<String, StrictJson>,
    names: &[&str],
) -> Result<BTreeMap<String, u64>, FrameError> {
    if map.len() != names.len() {
        return Err(invalid("invalid_counter_set"));
    }
    ensure_allowed(&map, names)?;
    map.into_iter()
        .map(|(k, v)| Ok((k, parse_u64(v)?)))
        .collect()
}

fn parse_ble_reason(value: StrictJson) -> Result<String, FrameError> {
    parse_enum_string(
        value,
        &[
            "none",
            "no_adapter_selected",
            "adapter_absent",
            "adapter_blocked",
            "adapter_powered_off",
            "unauthorized",
            "bluez_unavailable",
            "bus_disconnected",
            "passive_scan_unsupported",
            "discovery_failed",
        ],
    )
}

fn parse_ble_adapter(value: StrictJson) -> Result<BleAdapter, FrameError> {
    let mut map = parse_object(value)?;
    let adapter_id = take(&mut map, "adapter_id", parse_non_empty_string)?;
    let state = take(&mut map, "state", |v| {
        parse_enum_string(
            v,
            &[
                "absent",
                "blocked",
                "unauthorized",
                "powered_off",
                "disabled",
                "ready",
                "scanning",
            ],
        )
    })?;
    let reason = take(&mut map, "reason", parse_ble_reason)?;
    let details = if map.is_empty() && state == "absent" && reason == "adapter_absent" {
        None
    } else {
        Some(BleAdapterDetails {
            powered: take(&mut map, "powered", parse_bool)?,
            blocked: take(&mut map, "blocked", parse_bool)?,
            active_scan_used: take(&mut map, "active_scan_used", parse_bool)?,
            scan_started_by_us: take(&mut map, "scan_started_by_us", parse_bool)?,
            last_retry_mono_ms: take(&mut map, "last_retry_mono_ms", parse_u64)?,
        })
    };
    finish_map(map)?;
    Ok(BleAdapter {
        adapter_id,
        state,
        reason,
        details,
    })
}

fn parse_ble_enrollment(value: StrictJson) -> Result<BleEnrollment, FrameError> {
    let mut map = parse_object(value)?;
    let enrollment = BleEnrollment {
        integration: take(&mut map, "integration", parse_integration)?,
        external_device: take(&mut map, "external_device", parse_non_empty_string)?,
        endpoint: take(&mut map, "endpoint", parse_non_empty_string)?,
        state: take(&mut map, "state", |v| {
            parse_enum_string(
                v,
                &[
                    "disconnected",
                    "connecting",
                    "connected",
                    "backoff",
                    "stale",
                    "failed",
                ],
            )
        })?,
        reason: take(&mut map, "reason", |v| {
            parse_enum_string(
                v,
                &[
                    "none",
                    "owner_disconnect",
                    "connect_failed",
                    "service_lost",
                    "bluez_restart",
                    "bus_disconnected",
                    "adapter_disabled",
                    "security_rejected",
                    "revoked",
                    "rotation_required",
                    "device_removed",
                    "call_failed",
                ],
            )
        })?,
        subscriptions: take(&mut map, "subscriptions", parse_u64)?,
        verified: take(&mut map, "verified", parse_bool)?,
        rotation_pending: take(&mut map, "rotation_pending", parse_bool)?,
        writes_enabled: take(&mut map, "writes_enabled", parse_bool)?,
    };
    finish_map(map)?;
    Ok(enrollment)
}

fn parse_ble_status(value: StrictJson) -> Result<BleStatus, FrameError> {
    let mut map = parse_object(value)?;
    let enabled = take(&mut map, "enabled", parse_bool)?;
    let scanning = take(&mut map, "scanning", parse_bool)?;
    let active_scan_used = take(&mut map, "active_scan_used", parse_bool)?;
    let selected_adapters = take(&mut map, "selected_adapters", parse_u64)?;
    let reason = take(&mut map, "reason", parse_ble_reason)?;
    let adapters = take(&mut map, "adapters", |v| parse_vec(v, parse_ble_adapter))?;
    let enrollments = take(&mut map, "enrollments", |v| {
        parse_vec(v, parse_ble_enrollment)
    })?;
    let stats = take(&mut map, "stats", parse_object)?;
    finish_map(map)?;
    let stats = if stats.is_empty()
        && !enabled
        && !scanning
        && !active_scan_used
        && selected_adapters == 0
        && adapters.is_empty()
        && reason == "bluez_unavailable"
    {
        BTreeMap::new()
    } else {
        parse_counters(stats, BLE_COUNTERS)?
    };
    Ok(BleStatus {
        enabled,
        scanning,
        active_scan_used,
        selected_adapters,
        reason,
        adapters,
        stats,
        enrollments,
    })
}

fn parse_history_status(value: StrictJson) -> Result<HistoryStatus, FrameError> {
    let mut map = parse_object(value)?;
    let enabled = take(&mut map, "enabled", parse_bool)?;
    let error = if enabled {
        take_opt(&mut map, "error", |v| {
            parse_enum_string(v, &["unavailable"])
        })?
    } else {
        None
    };
    let counters = parse_counters(
        map,
        if enabled && error.is_none() {
            HISTORY_COUNTERS
        } else {
            &[]
        },
    )?;
    Ok(HistoryStatus {
        enabled,
        error,
        counters,
    })
}

fn take_diagnostics(
    map: &mut HashMap<String, StrictJson>,
) -> Result<DiscoveryDiagnostics, FrameError> {
    Ok(DiscoveryDiagnostics {
        ble: take_opt(map, "ble", parse_ble_status)?,
        history: take_opt(map, "history", parse_history_status)?,
    })
}

fn parse_discovery_body(value: StrictJson) -> Result<DiscoveryBody, FrameError> {
    let mut map = parse_object(value)?;
    let action = take(&mut map, "action", parse_non_empty_string)?;
    let body = match action.as_str() {
        "scan" => DiscoveryBody::Scan {
            integrations: take_opt(&mut map, "integrations", |v| {
                parse_integrations(v, 1, usize::MAX)
            })?,
        },
        "scan_started" => DiscoveryBody::ScanStarted {
            scan_id: take(&mut map, "scan_id", parse_non_empty_string)?,
            diagnostics: take_diagnostics(&mut map)?,
        },
        "candidates" => DiscoveryBody::Candidates {
            candidates: take(&mut map, "candidates", |v| parse_vec(v, parse_candidate))?,
            diagnostics: take_diagnostics(&mut map)?,
        },
        "set_ignore" => DiscoveryBody::SetIgnore {
            candidate_id: take(&mut map, "candidate_id", parse_non_empty_string)?,
            ignored: take(&mut map, "ignored", parse_bool)?,
        },
        "ignore_result" => DiscoveryBody::IgnoreResult {
            candidate_id: take(&mut map, "candidate_id", parse_non_empty_string)?,
            ignored: take(&mut map, "ignored", parse_bool)?,
        },
        "ignored" if map.is_empty() => DiscoveryBody::IgnoredRequest,
        "ignored" => DiscoveryBody::Ignored {
            candidates: take(&mut map, "candidates", |v| parse_vec(v, parse_candidate))?,
        },
        "pending_locators" if map.is_empty() => DiscoveryBody::PendingLocatorsRequest,
        "pending_locators" => DiscoveryBody::PendingLocators {
            locators: take(&mut map, "locators", |v| {
                parse_vec(v, parse_pending_locator)
            })?,
        },
        "confirm_locator" => {
            DiscoveryBody::ConfirmLocator(LocatorConfirmation::take_from(&mut map)?)
        }
        "locator_confirmed" => DiscoveryBody::LocatorConfirmed,
        _ => return Err(invalid("unknown_discovery_action")),
    };
    finish_map(map)?;
    Ok(body)
}

fn parse_setup_body(value: StrictJson) -> Result<SetupBody, FrameError> {
    let mut map = parse_object(value)?;
    let action = take(&mut map, "action", parse_non_empty_string)?;
    let body = match action.as_str() {
        "start" => {
            ensure_allowed(&map, &["integration", "candidate_id"])?;
            let integration = take(&mut map, "integration", parse_non_empty_string)?;
            if !valid_integration_id(&integration) {
                return Err(invalid("invalid_integration"));
            }
            SetupBody::Start {
                integration,
                candidate_id: take(&mut map, "candidate_id", parse_non_empty_string)?,
            }
        }
        "advance" => {
            ensure_allowed(&map, &["setup_id", "step_token", "input"])?;
            SetupBody::Advance {
                setup_id: take(&mut map, "setup_id", parse_non_empty_string)?,
                step_token: take(&mut map, "step_token", parse_non_empty_string)?,
                input: take(&mut map, "input", parse_setup_input)?,
            }
        }
        "cancel" => {
            ensure_allowed(&map, &["setup_id"])?;
            SetupBody::Cancel {
                setup_id: take(&mut map, "setup_id", parse_non_empty_string)?,
            }
        }
        "step" => {
            ensure_allowed(&map, &["setup_id", "step"])?;
            SetupBody::Step {
                setup_id: take(&mut map, "setup_id", parse_non_empty_string)?,
                step: take(&mut map, "step", parse_setup_step)?,
            }
        }
        _ => return Err(invalid("unknown_setup_action")),
    };
    finish_map(map)?;
    Ok(body)
}

fn parse_remote_allowed_values(value: StrictJson) -> Result<Vec<TypedValue>, FrameError> {
    let items = parse_value_array(value)?;
    if items.is_empty() {
        return Err(invalid("empty_allowed_values"));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let parsed = TypedValue::parse(item)?;
        if matches!(parsed, TypedValue::Null) {
            return Err(invalid("null_allowed_value"));
        }
        out.push(parsed);
    }
    Ok(out)
}

fn parse_remote_target_policy(value: StrictJson) -> Result<RemoteTargetPolicy, FrameError> {
    let mut map = parse_object(value)?;
    ensure_allowed(&map, &["target", "allowed_values"])?;
    let target = take(&mut map, "target", parse_non_empty_string)?;
    let allowed_values = take(&mut map, "allowed_values", parse_remote_allowed_values)?;
    finish_map(map)?;
    Ok(RemoteTargetPolicy {
        target,
        allowed_values,
    })
}

fn parse_remote_status_target(value: StrictJson) -> Result<RemoteStatusTarget, FrameError> {
    let mut map = parse_object(value)?;
    ensure_allowed(&map, &["target", "kind", "allowed_values"])?;
    let target = take(&mut map, "target", parse_non_empty_string)?;
    let kind = take(&mut map, "kind", |v| parse_enum_string(v, DESCRIPTOR_KINDS))?;
    let allowed_values = take(&mut map, "allowed_values", parse_remote_allowed_values)?;
    finish_map(map)?;
    Ok(RemoteStatusTarget {
        target,
        kind,
        allowed_values,
    })
}

fn parse_remote_status_grant(value: StrictJson) -> Result<RemoteStatusGrant, FrameError> {
    let mut map = parse_object(value)?;
    ensure_allowed(&map, &["grant_id", "target", "expires_mono_ms"])?;
    let grant = RemoteStatusGrant {
        grant_id: take(&mut map, "grant_id", parse_hex32)?,
        target: take(&mut map, "target", parse_non_empty_string)?,
        expires_mono_ms: take(&mut map, "expires_mono_ms", |v| {
            parse_int_range(v, 0, i64::MAX)
        })? as u64,
    };
    finish_map(map)?;
    Ok(grant)
}

fn parse_remote_status_body(map: HashMap<String, StrictJson>) -> Result<RemoteBody, FrameError> {
    let mut map = map;
    ensure_allowed(
        &map,
        &[
            "enabled",
            "kill_switch",
            "policy_version",
            "connector_connected",
            "targets",
            "grants",
        ],
    )?;
    let status = RemoteStatus {
        enabled: take(&mut map, "enabled", parse_bool)?,
        kill_switch: take(&mut map, "kill_switch", parse_bool)?,
        policy_version: take(&mut map, "policy_version", |v| {
            parse_int_range(v, 0, i64::MAX)
        })?,
        connector_connected: take(&mut map, "connector_connected", parse_bool)?,
        targets: take(&mut map, "targets", |v| {
            parse_value_array(v)?
                .into_iter()
                .map(parse_remote_status_target)
                .collect()
        })?,
        grants: take(&mut map, "grants", |v| {
            parse_value_array(v)?
                .into_iter()
                .map(parse_remote_status_grant)
                .collect()
        })?,
    };
    finish_map(map)?;
    Ok(RemoteBody::Status(status))
}

fn parse_remote_challenge_response(
    map: HashMap<String, StrictJson>,
) -> Result<RemoteBody, FrameError> {
    let mut map = map;
    ensure_allowed(
        &map,
        &[
            "challenge_id",
            "challenge_b64",
            "origin",
            "rp_id",
            "expires_utc_ms",
        ],
    )?;
    let challenge = RemoteChallengeResponse {
        challenge_id: take(&mut map, "challenge_id", parse_hex32)?,
        challenge_b64: take(&mut map, "challenge_b64", parse_remote_challenge_b64)?,
        origin: take(&mut map, "origin", parse_non_empty_string)?,
        rp_id: take(&mut map, "rp_id", parse_non_empty_string)?,
        expires_utc_ms: take(&mut map, "expires_utc_ms", |v| {
            parse_int_range(v, 0, i64::MAX)
        })? as u64,
    };
    finish_map(map)?;
    Ok(RemoteBody::Challenge(challenge))
}

fn parse_remote_grant_response(map: HashMap<String, StrictJson>) -> Result<RemoteBody, FrameError> {
    let mut map = map;
    ensure_allowed(&map, &["grant_id", "expires_mono_ms"])?;
    let grant = RemoteGrant {
        grant_id: take(&mut map, "grant_id", parse_hex32)?,
        expires_mono_ms: take(&mut map, "expires_mono_ms", |v| {
            parse_int_range(v, 0, i64::MAX)
        })? as u64,
    };
    finish_map(map)?;
    Ok(RemoteBody::Grant(grant))
}

fn parse_remote_ok_response(map: HashMap<String, StrictJson>) -> Result<RemoteBody, FrameError> {
    let mut map = map;
    ensure_allowed(&map, &["ok"])?;
    let ok = take(&mut map, "ok", parse_bool)?;
    finish_map(map)?;
    if !ok {
        return Err(invalid("remote_not_ok"));
    }
    Ok(RemoteBody::Ok(true))
}

fn parse_remote_fingerprint(value: StrictJson) -> Result<String, FrameError> {
    let text = parse_non_empty_string(value)?;
    let bytes = text.as_bytes();
    if bytes.len() != 64
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(invalid("invalid_fingerprint"));
    }
    Ok(text)
}

fn lower_hex(text: &str) -> bool {
    text.bytes()
        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

pub(crate) fn valid_hex32(text: &str) -> bool {
    text.len() == 32 && lower_hex(text)
}

pub(crate) fn parse_hex32(value: StrictJson) -> Result<String, FrameError> {
    let text = parse_string(value)?;
    if !valid_hex32(&text) {
        return Err(invalid("invalid_hex32"));
    }
    Ok(text)
}

fn parse_remote_challenge_b64(value: StrictJson) -> Result<String, FrameError> {
    let text = parse_non_empty_string(value)?;
    let bytes = text.as_bytes();
    if bytes.len() != 44 || bytes[43] != b'=' {
        return Err(invalid("invalid_challenge_b64"));
    }
    if !bytes[..43]
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
    {
        return Err(invalid("invalid_challenge_b64"));
    }
    Ok(text)
}

fn parse_remote_body(value: StrictJson) -> Result<RemoteBody, FrameError> {
    let mut map = parse_object(value)?;
    let Some(action) = take_opt(&mut map, "action", parse_string)? else {
        if map.contains_key("enabled") {
            return parse_remote_status_body(map);
        }
        if map.contains_key("challenge_id") {
            return parse_remote_challenge_response(map);
        }
        if map.contains_key("grant_id") {
            return parse_remote_grant_response(map);
        }
        if map.contains_key("ok") {
            return parse_remote_ok_response(map);
        }
        return Err(invalid("unknown_remote_body"));
    };
    let body = match action.as_str() {
        "status" => {
            ensure_allowed(&map, &[])?;
            RemoteBody::StatusRequest
        }
        "set_targets" => {
            let enabled = take(&mut map, "enabled", parse_bool)?;
            let targets = take(&mut map, "targets", |v| {
                let items = parse_value_array(v)?;
                if items.len() > 256 {
                    return Err(invalid("too_many_targets"));
                }
                items.into_iter().map(parse_remote_target_policy).collect()
            })?;
            finish_map(map)?;
            RemoteBody::SetTargetsRequest { enabled, targets }
        }
        "challenge" => {
            let principal = take(&mut map, "principal", parse_non_empty_string)?;
            let credential_id = take(&mut map, "credential_id", parse_non_empty_string)?;
            let origin = take(&mut map, "origin", parse_non_empty_string)?;
            let rp_id = take(&mut map, "rp_id", parse_non_empty_string)?;
            let scope = take(&mut map, "scope", |v| {
                let items = parse_value_array(v)?;
                if items.is_empty() {
                    return Err(invalid("empty_scope"));
                }
                let mut out = Vec::with_capacity(items.len());
                let mut seen = HashSet::new();
                for item in items {
                    let text = parse_non_empty_string(item)?;
                    if !seen.insert(text.clone()) {
                        return Err(invalid("duplicate_scope_item"));
                    }
                    out.push(text);
                }
                Ok(out)
            })?;
            finish_map(map)?;
            RemoteBody::ChallengeRequest {
                principal,
                credential_id,
                origin,
                rp_id,
                scope,
            }
        }
        "verify_result" => {
            let challenge_id = take(&mut map, "challenge_id", parse_hex32)?;
            let verified = take(&mut map, "verified", parse_bool)?;
            let credential_id = take(&mut map, "credential_id", parse_non_empty_string)?;
            let origin = take(&mut map, "origin", parse_non_empty_string)?;
            let rp_id = take(&mut map, "rp_id", parse_non_empty_string)?;
            let user_verification = take(&mut map, "user_verification", parse_bool)?;
            let fingerprint = take(&mut map, "fingerprint", parse_remote_fingerprint)?;
            finish_map(map)?;
            RemoteBody::VerifyResultRequest {
                challenge_id,
                verified,
                credential_id,
                origin,
                rp_id,
                user_verification,
                fingerprint,
            }
        }
        "revoke" => {
            let grant_id = take(&mut map, "grant_id", parse_hex32)?;
            finish_map(map)?;
            RemoteBody::RevokeRequest { grant_id }
        }
        "kill_switch" => {
            let engage = take(&mut map, "engage", parse_bool)?;
            finish_map(map)?;
            RemoteBody::KillSwitchRequest { engage }
        }
        _ => return Err(invalid("unknown_remote_action")),
    };
    Ok(body)
}

fn validate_traceparent(text: &str) -> Result<(), FrameError> {
    let bytes = text.as_bytes();
    let hex = |field: &[u8]| field.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let nonzero_id = |id: &[u8]| hex(id) && id.iter().any(|&b| b != b'0');
    if bytes.len() != 55
        || !bytes.starts_with(b"00-")
        || bytes[35] != b'-'
        || bytes[52] != b'-'
        || !nonzero_id(&bytes[3..35])
        || !nonzero_id(&bytes[36..52])
        || !hex(&bytes[53..])
    {
        return Err(invalid("invalid_traceparent"));
    }
    Ok(())
}

pub fn parse_envelope(value: StrictJson) -> Result<Envelope, FrameError> {
    let mut map = parse_object(value)?;
    ensure_allowed(&map, &["v", "kind", "request_id", "traceparent", "body"])?;
    let v = take(&mut map, "v", parse_int)?;
    if v != 1 {
        return Err(invalid("v_not_1"));
    }
    let kind_text = take(&mut map, "kind", parse_non_empty_string)?;
    let kind = EnvelopeKind::parse(&kind_text).ok_or_else(|| invalid("unknown_kind"))?;
    let request_id = take(&mut map, "request_id", parse_non_empty_string)?;
    let traceparent = take_opt(&mut map, "traceparent", parse_string)?;
    if let Some(text) = &traceparent {
        validate_traceparent(text)?;
    }
    let body_value = map.remove("body").ok_or_else(|| invalid("missing_field"))?;
    let body = match kind {
        EnvelopeKind::Snapshot => EnvelopeBody::Snapshot(parse_snapshot_body(body_value)?),
        EnvelopeKind::Command => EnvelopeBody::Command(parse_command_body(body_value)?),
        EnvelopeKind::Commands => EnvelopeBody::Commands(parse_commands_body(body_value)?),
        EnvelopeKind::Rules => EnvelopeBody::Rules(parse_rules_body(body_value)?),
        EnvelopeKind::History => EnvelopeBody::History(parse_history_body(body_value)?),
        EnvelopeKind::Instances => EnvelopeBody::Instances(parse_instances_body(body_value)?),
        EnvelopeKind::Result => EnvelopeBody::Result(parse_result_body(body_value)?),
        EnvelopeKind::Error => EnvelopeBody::Error(parse_error_body(body_value)?),
        EnvelopeKind::Discovery => EnvelopeBody::Discovery(parse_discovery_body(body_value)?),
        EnvelopeKind::Setup => EnvelopeBody::Setup(parse_setup_body(body_value)?),
        EnvelopeKind::Remote => EnvelopeBody::Remote(parse_remote_body(body_value)?),
    };
    finish_map(map)?;
    Ok(Envelope {
        v: 1,
        kind,
        request_id,
        traceparent,
        body,
    })
}

/// Validates a frame length prefix before allocating the payload buffer.
pub fn check_frame_length(len: usize) -> Result<(), FrameError> {
    if len == 0 || len > MAX_FRAME_LEN {
        return Err(FrameError::InvalidLength(len));
    }
    Ok(())
}

/// Parses one strict frame payload. The caller must have validated the length
/// prefix with [`check_frame_length`] before allocating the buffer.
pub fn parse_frame(payload: &[u8]) -> Result<Envelope, FrameError> {
    check_frame_length(payload.len())?;
    let value = parse_strict_json(payload)?;
    let envelope = parse_envelope(value)?;
    if envelope.kind == EnvelopeKind::Command && payload.len() > MAX_COMMAND_FRAME_LEN {
        return Err(FrameError::CommandTooLarge(payload.len()));
    }
    Ok(envelope)
}

/// Serializes one envelope with its 4-byte big-endian length prefix and enforces
/// the snapshot/general and command frame budgets.
pub fn encode_frame(envelope: &Envelope) -> Result<Vec<u8>, FrameError> {
    let payload = serde_json::to_vec(envelope).map_err(|_| invalid("serialize"))?;
    check_frame_length(payload.len())?;
    if envelope.kind == EnvelopeKind::Command && payload.len() > MAX_COMMAND_FRAME_LEN {
        return Err(FrameError::CommandTooLarge(payload.len()));
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, FrameError> {
    let mut header = [0u8; 4];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(FrameError::IoClosed);
        }
        Err(err) => return Err(FrameError::Io(err.kind().to_string())),
    }
    let len = u32::from_be_bytes(header) as usize;
    check_frame_length(len)?;
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|err| FrameError::Io(err.kind().to_string()))?;
    Ok(payload)
}

#[derive(Debug)]
struct PartialSnapshot {
    snapshot_id: String,
    next_part: i64,
    epoch: String,
    revision: Revision,
    areas: Vec<Area>,
    devices: Vec<Device>,
    descriptors: Vec<Descriptor>,
    observations: Vec<Observation>,
    parts_seen: u32,
    items_seen: usize,
}

#[derive(Debug, Default)]
pub struct SnapshotAssembler {
    partial: Option<PartialSnapshot>,
}

impl SnapshotAssembler {
    pub fn clear(&mut self) {
        self.partial = None;
    }

    /// Adds one numbered snapshot part. Returns the committed snapshot only when
    /// the terminal marker arrives for a complete sequence.
    pub fn push(&mut self, body: SnapshotBody) -> Result<Option<Snapshot>, FrameError> {
        if let Some(partial) = &self.partial {
            if body.snapshot_id != partial.snapshot_id
                || body.part != partial.next_part
                || body.epoch != partial.epoch
                || body.revision != partial.revision
            {
                self.clear();
                return Err(FrameError::SnapshotSequence);
            }
        } else if body.part != 1 {
            self.clear();
            return Err(FrameError::SnapshotSequence);
        }

        let is_first = self.partial.is_none();
        if is_first {
            if body.final_ {
                return Ok(Some(Snapshot {
                    epoch: body.epoch,
                    revision: body.revision,
                    areas: body.areas,
                    devices: body.devices,
                    descriptors: body.descriptors,
                    observations: body.observations,
                }));
            }
            let items_seen = body.areas.len()
                + body.devices.len()
                + body.descriptors.len()
                + body.observations.len();
            if items_seen > MAX_SNAPSHOT_ITEMS {
                return Err(FrameError::SnapshotTooLarge);
            }
            self.partial = Some(PartialSnapshot {
                snapshot_id: body.snapshot_id,
                next_part: 2,
                epoch: body.epoch,
                revision: body.revision,
                areas: body.areas,
                devices: body.devices,
                descriptors: body.descriptors,
                observations: body.observations,
                parts_seen: 1,
                items_seen,
            });
            return Ok(None);
        }

        let partial = self.partial.as_mut().expect("checked in progress");
        partial.parts_seen += 1;
        if partial.parts_seen > MAX_SNAPSHOT_PARTS {
            self.clear();
            return Err(FrameError::SnapshotTooLarge);
        }
        partial.items_seen += body.areas.len()
            + body.devices.len()
            + body.descriptors.len()
            + body.observations.len();
        if partial.items_seen > MAX_SNAPSHOT_ITEMS {
            self.clear();
            return Err(FrameError::SnapshotTooLarge);
        }
        partial.areas.extend(body.areas);
        partial.devices.extend(body.devices);
        partial.descriptors.extend(body.descriptors);
        partial.observations.extend(body.observations);
        if body.final_ {
            let completed = self.partial.take().expect("checked in progress");
            Ok(Some(Snapshot {
                epoch: completed.epoch,
                revision: completed.revision,
                areas: completed.areas,
                devices: completed.devices,
                descriptors: completed.descriptors,
                observations: completed.observations,
            }))
        } else {
            partial.next_part += 1;
            Ok(None)
        }
    }
}

// These IDs are scoped to one local IPC connection. They are not capability
// revisions: even a desired/pending-only update can advance the cursor.
#[derive(Clone, Copy)]
enum SnapshotReply {
    Legacy,
    Full(u64),
    Same(u64),
    Delta { base: u64, next: u64 },
}

impl SnapshotReply {
    fn parse(id: &str) -> Result<Self, FrameError> {
        fn cursor(text: &str) -> Result<u64, FrameError> {
            if text.starts_with('0') || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(FrameError::SnapshotSequence);
            }
            text.parse().map_err(|_| FrameError::SnapshotSequence)
        }

        match id.split_once(':') {
            Some(("full", next)) => Ok(Self::Full(cursor(next)?)),
            Some(("same", base)) => Ok(Self::Same(cursor(base)?)),
            Some(("delta", pair)) => {
                let (base, next) = pair.split_once(':').ok_or(FrameError::SnapshotSequence)?;
                let (base, next) = (cursor(base)?, cursor(next)?);
                if next <= base {
                    return Err(FrameError::SnapshotSequence);
                }
                Ok(Self::Delta { base, next })
            }
            _ => Ok(Self::Legacy),
        }
    }
}

fn validate_poll_snapshot(snapshot: &Snapshot) -> Result<(), FrameError> {
    let mut areas = HashSet::with_capacity(snapshot.areas.len());
    for area in &snapshot.areas {
        if !areas.insert(area.id.as_str()) {
            return Err(FrameError::SnapshotSequence);
        }
    }
    for area in &snapshot.areas {
        if let Some(parent) = &area.parent_id
            && (parent == &area.id || !areas.contains(parent.as_str()))
        {
            return Err(FrameError::SnapshotSequence);
        }
    }
    let mut devices = HashSet::with_capacity(snapshot.devices.len());
    for device in &snapshot.devices {
        if !devices.insert(device.id.as_str())
            || device
                .area_id
                .as_ref()
                .is_some_and(|id| !areas.contains(id.as_str()))
        {
            return Err(FrameError::SnapshotSequence);
        }
    }
    let mut owners = HashMap::with_capacity(snapshot.descriptors.len());
    for descriptor in &snapshot.descriptors {
        if !devices.contains(descriptor.device_id.as_str())
            || owners
                .insert(descriptor.target.as_str(), descriptor.device_id.as_str())
                .is_some()
        {
            return Err(FrameError::SnapshotSequence);
        }
    }
    let mut targets = HashSet::with_capacity(snapshot.observations.len());
    let revision = snapshot.revision.as_u64();
    for row in &snapshot.observations {
        if !targets.insert(row.target.as_str())
            || !devices.contains(row.device_id.as_str())
            || (!owners.is_empty()
                && owners.get(row.target.as_str()).copied() != Some(row.device_id.as_str()))
            || row.revision.as_u64() > revision
        {
            return Err(FrameError::SnapshotSequence);
        }
    }
    Ok(())
}

fn merge_observations(current: &mut Arc<Snapshot>, delta: Snapshot) -> Result<(), FrameError> {
    if delta.observations.is_empty() {
        return Err(FrameError::SnapshotSequence);
    }
    // Index just the changes. Validate the entire batch before making the
    // published Arc writable, retaining both target order and prior readers.
    let mut changes = HashMap::with_capacity(delta.observations.len());
    let revision = delta.revision.as_u64();
    for (index, row) in delta.observations.iter().enumerate() {
        if changes.insert(row.target.as_str(), index).is_some() || row.revision.as_u64() > revision
        {
            return Err(FrameError::SnapshotSequence);
        }
    }
    let mut slots = vec![None; changes.len()];
    for (slot, old) in current.observations.iter().enumerate() {
        if let Some(index) = changes.remove(old.target.as_str()) {
            let row = &delta.observations[index];
            if row.device_id != old.device_id || row.revision.as_u64() < old.revision.as_u64() {
                return Err(FrameError::SnapshotSequence);
            }
            slots[index] = Some(slot);
        }
    }
    if !changes.is_empty() {
        // A capability may have a descriptor before its first report.
        let total = current.areas.len()
            + current.devices.len()
            + current.descriptors.len()
            + current.observations.len()
            + changes.len();
        if total > MAX_SNAPSHOT_ITEMS {
            return Err(FrameError::SnapshotTooLarge);
        }
        for descriptor in &current.descriptors {
            if let Some(index) = changes.remove(descriptor.target.as_str())
                && delta.observations[index].device_id != descriptor.device_id
            {
                return Err(FrameError::SnapshotSequence);
            }
        }
        if !changes.is_empty() {
            return Err(FrameError::SnapshotSequence);
        }
    }

    let snapshot = Arc::make_mut(current);
    snapshot.revision = delta.revision;
    for (row, slot) in delta.observations.into_iter().zip(slots) {
        if let Some(slot) = slot {
            snapshot.observations[slot] = row;
        } else {
            snapshot.observations.push(row);
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub enum BoardEvent {
    Snapshot(Arc<Snapshot>),
    Result(ResultBody),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcCallError {
    NotConnected,
    SentUncertain,
    Remote {
        code: String,
        message: String,
        retryable: bool,
    },
    Protocol(&'static str),
}

impl fmt::Display for IpcCallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotConnected => f.write_str("board IPC is disconnected"),
            Self::SentUncertain => f.write_str("board IPC response was uncertain"),
            Self::Remote { code, .. } => write!(f, "board IPC returned error {code}"),
            Self::Protocol(reason) => write!(f, "board IPC protocol error: {reason}"),
        }
    }
}

impl std::error::Error for IpcCallError {}

#[derive(Debug, Clone)]
pub struct IpcConfig {
    pub socket_path: PathBuf,
    pub request_timeout: Duration,
    pub reconnect_min: Duration,
    pub reconnect_max: Duration,
}

impl IpcConfig {
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            reconnect_min: DEFAULT_RECONNECT_MIN,
            reconnect_max: DEFAULT_RECONNECT_MAX,
        }
    }
}

struct PendingEntry {
    expected: EnvelopeKind,
    command_id: Option<Uuid>,
    tx: oneshot::Sender<Result<Envelope, IpcCallError>>,
}

// The HTTP request can be cancelled while waiting for queue space or a reply.
// In either case no receiver remains for this correlation ID.
struct PendingRequest<'a> {
    shared: &'a Shared,
    request_id: Option<&'a str>,
}

impl Drop for PendingRequest<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.request_id {
            self.shared.pending.lock().expect("pending lock").remove(id);
        }
    }
}

struct ConnectionHandle {
    out_tx: mpsc::Sender<Outbound>,
    snapshot_request: Option<(String, Instant)>,
    snapshot_cursor: u64,
}

impl ConnectionHandle {
    fn awaiting_snapshot(&self, request_id: &str) -> bool {
        self.snapshot_request
            .as_ref()
            .is_some_and(|(id, _)| id == request_id)
    }

    fn enqueue_snapshot(&mut self, shared: &Shared) -> Result<(), FrameError> {
        // A refresh must never block a command or accumulate behind a slow writer.
        let Ok(slot) = self.out_tx.try_reserve() else {
            return Ok(());
        };
        let request_id = shared.request_id();
        let epoch = if self.snapshot_cursor == 0 {
            "local".into()
        } else {
            let snapshot = shared.snapshot.lock().expect("snapshot lock");
            snapshot
                .as_ref()
                .expect("committed poll cursor")
                .epoch
                .clone()
        };
        let body = SnapshotBody {
            snapshot_id: format!("poll:{}", self.snapshot_cursor),
            part: 1,
            final_: true,
            epoch,
            revision: Revision::from_u64(0).expect("canonical zero revision"),
            areas: Vec::new(),
            devices: Vec::new(),
            descriptors: Vec::new(),
            observations: Vec::new(),
        };
        let request = Envelope::new(
            EnvelopeKind::Snapshot,
            request_id,
            EnvelopeBody::Snapshot(body),
        );
        let bytes = encode_frame(&request)?;
        self.snapshot_request = Some((request.request_id, Instant::now()));
        slot.send(Outbound { bytes });
        Ok(())
    }
}

struct Outbound {
    bytes: Vec<u8>,
}

struct Shared {
    config: IpcConfig,
    conn: Mutex<Option<ConnectionHandle>>,
    pending: Mutex<HashMap<String, PendingEntry>>,
    snapshot: Mutex<Option<Arc<Snapshot>>>,
    next_request: AtomicU64,
    events_tx: OnceLock<mpsc::Sender<BoardEvent>>,
    shutdown: Notify,
}

impl Shared {
    fn request_id(&self) -> String {
        let sequence = self.next_request.fetch_add(1, Ordering::Relaxed) + 1;
        format!("req-http-{sequence}")
    }

    fn snapshot_reply(
        &self,
        request_id: &str,
        body: &SnapshotBody,
    ) -> Result<SnapshotReply, FrameError> {
        let reply = SnapshotReply::parse(&body.snapshot_id)?;
        if matches!(reply, SnapshotReply::Legacy) {
            return Ok(reply);
        }
        // Check every part, not just the terminal frame. A legacy push can
        // invalidate the cursor while a correlated request is outstanding.
        let cursor = {
            let guard = self.conn.lock().expect("connection lock");
            let conn = guard.as_ref().expect("active IPC reader");
            if !conn.awaiting_snapshot(request_id) {
                return Err(FrameError::SnapshotSequence);
            }
            conn.snapshot_cursor
        };
        if let SnapshotReply::Same(base) | SnapshotReply::Delta { base, .. } = reply {
            if base != cursor
                || !body.areas.is_empty()
                || !body.devices.is_empty()
                || !body.descriptors.is_empty()
            {
                return Err(FrameError::SnapshotSequence);
            }
            let snapshot = self.snapshot.lock().expect("snapshot lock");
            let current = snapshot.as_ref().ok_or(FrameError::SnapshotSequence)?;
            if body.epoch != current.epoch || body.revision.as_u64() < current.revision.as_u64() {
                return Err(FrameError::SnapshotSequence);
            }
            if matches!(reply, SnapshotReply::Same(_))
                && (!body.final_
                    || !body.observations.is_empty()
                    || body.revision != current.revision)
            {
                return Err(FrameError::SnapshotSequence);
            }
        }
        Ok(reply)
    }

    fn finish_snapshot(&self, request_id: &str, reply: Option<SnapshotReply>) -> bool {
        let mut guard = self.conn.lock().expect("connection lock");
        let conn = guard.as_mut().expect("active IPC reader");
        let matched = conn.awaiting_snapshot(request_id);
        if matched {
            conn.snapshot_request = None;
        } else if reply.is_none() {
            return false; // An error for an unrelated request.
        }
        conn.snapshot_cursor = match reply {
            Some(
                SnapshotReply::Full(next)
                | SnapshotReply::Same(next)
                | SnapshotReply::Delta { next, .. },
            ) => next,
            Some(SnapshotReply::Legacy) | None => 0,
        };
        matched
    }

    fn commit_snapshot(
        &self,
        reply: SnapshotReply,
        snapshot: Snapshot,
    ) -> Result<Option<Arc<Snapshot>>, FrameError> {
        if matches!(reply, SnapshotReply::Full(_)) {
            validate_poll_snapshot(&snapshot)?;
        }
        let mut current = self.snapshot.lock().expect("snapshot lock");
        match reply {
            SnapshotReply::Same(_) => return Ok(None),
            SnapshotReply::Delta { .. } => {
                let base = current.as_mut().ok_or(FrameError::SnapshotSequence)?;
                merge_observations(base, snapshot)?;
            }
            SnapshotReply::Legacy | SnapshotReply::Full(_) => *current = Some(Arc::new(snapshot)),
        }
        // subscribe() seeds a newly attached pump under this same lock.
        Ok(self.events_tx.get().and_then(|_| current.clone()))
    }

    async fn publish(&self, event: BoardEvent) {
        if let Some(tx) = self.events_tx.get() {
            let _ = tx.send(event).await;
        }
    }
}

#[derive(Clone)]
pub struct IpcClient {
    shared: Arc<Shared>,
}

impl IpcClient {
    pub fn start(config: IpcConfig) -> Self {
        let shared = Arc::new(Shared {
            config,
            conn: Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
            snapshot: Mutex::new(None),
            next_request: AtomicU64::new(0),
            events_tx: OnceLock::new(),
            shutdown: Notify::new(),
        });
        let supervisor = shared.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = supervisor.shutdown.notified() => {}
                _ = supervisor_loop(&supervisor) => {}
            }
            disconnect(&supervisor);
        });
        Self { shared }
    }

    pub fn snapshot(&self) -> Option<Arc<Snapshot>> {
        self.shared.snapshot.lock().expect("snapshot lock").clone()
    }

    pub fn is_connected(&self) -> bool {
        self.shared.conn.lock().expect("connection lock").is_some()
    }

    /// Attach the single local projection. Unlike the downstream SSE broadcast,
    /// this bounded queue cannot overwrite a command result when the pump lags.
    pub fn subscribe(&self) -> mpsc::Receiver<BoardEvent> {
        let (tx, rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
        let snapshot = self.shared.snapshot.lock().expect("snapshot lock");
        if let Some(snapshot) = snapshot.as_ref() {
            tx.try_send(BoardEvent::Snapshot(snapshot.clone()))
                .expect("empty event queue");
        }
        self.shared.events_tx.set(tx).expect("one local event pump");
        rx
    }

    pub fn shutdown(&self) {
        self.shared.shutdown.notify_one();
    }

    /// Sends one request envelope and waits for the correlated response frame.
    pub async fn request(&self, body: EnvelopeBody) -> Result<Envelope, IpcCallError> {
        let kind = body.kind();
        let out_tx = self
            .shared
            .conn
            .lock()
            .expect("connection lock")
            .as_ref()
            .map(|conn| conn.out_tx.clone())
            .ok_or(IpcCallError::NotConnected)?;

        let response_kind = match kind {
            EnvelopeKind::Command => EnvelopeKind::Result,
            other => other,
        };
        let request_id = self.shared.request_id();
        let envelope = Envelope::new(kind, request_id.clone(), body);
        let bytes = encode_frame(&envelope).map_err(|_| IpcCallError::Protocol("frame_invalid"))?;
        let command_id = match &envelope.body {
            EnvelopeBody::Command(command) => Some(board_command_id(&command.command_id)),
            _ => None,
        };

        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.shared.pending.lock().expect("pending lock");
            pending.insert(
                request_id.clone(),
                PendingEntry {
                    expected: response_kind,
                    command_id,
                    tx,
                },
            );
        }

        let mut registration = PendingRequest {
            shared: &self.shared,
            request_id: Some(&request_id),
        };
        if out_tx.send(Outbound { bytes }).await.is_err() {
            return Err(IpcCallError::NotConnected);
        }

        let reply = tokio::time::timeout(self.shared.config.request_timeout, rx)
            .await
            .map_err(|_| IpcCallError::SentUncertain)?;
        // The reply path has already removed the entry.
        registration.request_id = None;
        match reply {
            Ok(Ok(envelope)) => {
                if envelope.kind == EnvelopeKind::Error {
                    if let EnvelopeBody::Error(body) = envelope.body {
                        return Err(IpcCallError::Remote {
                            code: body.code,
                            message: body.message,
                            retryable: body.retryable,
                        });
                    }
                    return Err(IpcCallError::Protocol("error_body_mismatch"));
                }
                if envelope.kind != response_kind {
                    return Err(IpcCallError::Protocol("unexpected_response_kind"));
                }
                Ok(envelope)
            }
            Ok(Err(err)) => Err(err),
            Err(_) => Err(IpcCallError::SentUncertain),
        }
    }

    pub async fn command_status(&self, id: Uuid) -> Result<ResultBody, IpcCallError> {
        let query = CommandsBody::StatusRequest {
            command_id: id.simple().to_string(),
        };
        match self.request(EnvelopeBody::Commands(query)).await?.body {
            EnvelopeBody::Commands(CommandsBody::Status(result))
                if board_command_id(&result.command_id) == id =>
            {
                Ok(result)
            }
            _ => Err(IpcCallError::Protocol("unexpected_command_status")),
        }
    }

    pub async fn list_rules(&self) -> Result<RulesPage, IpcCallError> {
        match self
            .request(EnvelopeBody::Rules(RulesBody::ListRequest))
            .await?
            .body
        {
            EnvelopeBody::Rules(RulesBody::List(page)) => Ok(page),
            _ => Err(IpcCallError::Protocol("unexpected_rules_list")),
        }
    }

    pub async fn put_rule(
        &self,
        id: &str,
        rule: Rule,
        expected_revision: Revision,
    ) -> Result<Box<RuleUpdate>, IpcCallError> {
        let put = RulesBody::Put {
            expected_revision,
            rule: Box::new(rule),
        };
        match self.request(EnvelopeBody::Rules(put)).await?.body {
            EnvelopeBody::Rules(RulesBody::PutResult(update)) if update.rule.id == id => Ok(update),
            _ => Err(IpcCallError::Protocol("unexpected_rule_update")),
        }
    }

    pub async fn delete_rule(
        &self,
        id: &str,
        expected_revision: Revision,
    ) -> Result<(), IpcCallError> {
        let delete = RulesBody::Delete {
            rule_id: id.to_owned(),
            expected_revision,
        };
        match self.request(EnvelopeBody::Rules(delete)).await?.body {
            EnvelopeBody::Rules(RulesBody::Deleted {
                rule_id,
                deleted: true,
            }) if rule_id == id => Ok(()),
            _ => Err(IpcCallError::Protocol("unexpected_rule_delete")),
        }
    }

    pub async fn query_history(
        &self,
        target: &str,
        start_utc_ms: u64,
        end_utc_ms: u64,
        resolution: &str,
        cursor: Option<String>,
    ) -> Result<(Vec<HistoryRow>, Option<String>), IpcCallError> {
        let query = HistoryBody::Query {
            target: target.to_owned(),
            start_utc_ms,
            end_utc_ms,
            resolution: resolution.to_owned(),
            cursor,
            limit: MAX_HISTORY_ROWS as u32,
        };
        match self.request(EnvelopeBody::History(query)).await?.body {
            EnvelopeBody::History(HistoryBody::Rows { rows, next_cursor }) => {
                Ok((rows, next_cursor))
            }
            _ => Err(IpcCallError::Protocol("unexpected_history_rows")),
        }
    }

    pub async fn list_instances(&self) -> Result<Vec<Instance>, IpcCallError> {
        match self
            .request(EnvelopeBody::Instances(InstancesBody::ListRequest))
            .await?
            .body
        {
            EnvelopeBody::Instances(InstancesBody::List { instances }) => Ok(instances),
            _ => Err(IpcCallError::Protocol("unexpected_instance_list")),
        }
    }

    pub async fn patch_instance(
        &self,
        id: &str,
        patch: InstancePatch,
    ) -> Result<Instance, IpcCallError> {
        let patch = InstancesBody::Patch {
            instance_id: id.to_owned(),
            patch,
        };
        match self.request(EnvelopeBody::Instances(patch)).await?.body {
            EnvelopeBody::Instances(InstancesBody::Patched { instance }) if instance.id == id => {
                Ok(instance)
            }
            _ => Err(IpcCallError::Protocol("unexpected_instance_patch")),
        }
    }

    pub async fn candidates(&self) -> Result<Vec<Candidate>, IpcCallError> {
        let query = DiscoveryBody::Candidates {
            candidates: Vec::new(),
            diagnostics: Default::default(),
        };
        match self.request(EnvelopeBody::Discovery(query)).await?.body {
            EnvelopeBody::Discovery(DiscoveryBody::Candidates { candidates, .. }) => Ok(candidates),
            _ => Err(IpcCallError::Protocol("unexpected_candidates")),
        }
    }

    pub async fn ignored(&self) -> Result<Vec<Candidate>, IpcCallError> {
        match self
            .request(EnvelopeBody::Discovery(DiscoveryBody::IgnoredRequest))
            .await?
            .body
        {
            EnvelopeBody::Discovery(DiscoveryBody::Ignored { candidates }) => Ok(candidates),
            _ => Err(IpcCallError::Protocol("unexpected_ignored_candidates")),
        }
    }

    pub async fn set_ignore(&self, id: &str, ignored: bool) -> Result<(), IpcCallError> {
        let change = DiscoveryBody::SetIgnore {
            candidate_id: id.to_owned(),
            ignored,
        };
        match self.request(EnvelopeBody::Discovery(change)).await?.body {
            EnvelopeBody::Discovery(DiscoveryBody::IgnoreResult {
                candidate_id,
                ignored: flag,
            }) if candidate_id == id && flag == ignored => Ok(()),
            _ => Err(IpcCallError::Protocol("unexpected_ignore_result")),
        }
    }

    pub async fn pending_locators(&self) -> Result<Vec<PendingLocator>, IpcCallError> {
        match self
            .request(EnvelopeBody::Discovery(
                DiscoveryBody::PendingLocatorsRequest,
            ))
            .await?
            .body
        {
            EnvelopeBody::Discovery(DiscoveryBody::PendingLocators { locators }) => Ok(locators),
            _ => Err(IpcCallError::Protocol("unexpected_pending_locators")),
        }
    }

    pub async fn confirm_locator(&self, locator: LocatorConfirmation) -> Result<(), IpcCallError> {
        let confirm = DiscoveryBody::ConfirmLocator(locator);
        match self.request(EnvelopeBody::Discovery(confirm)).await?.body {
            EnvelopeBody::Discovery(DiscoveryBody::LocatorConfirmed) => Ok(()),
            _ => Err(IpcCallError::Protocol("unexpected_locator_confirmation")),
        }
    }

    pub async fn remote_status(&self) -> Result<RemoteStatus, IpcCallError> {
        let envelope = self
            .request(EnvelopeBody::Remote(RemoteBody::StatusRequest))
            .await?;
        match envelope.body {
            EnvelopeBody::Remote(RemoteBody::Status(status)) => Ok(status),
            _ => Err(IpcCallError::Protocol("unexpected_remote_status")),
        }
    }

    pub async fn remote_set_targets(
        &self,
        enabled: bool,
        targets: Vec<RemoteTargetPolicy>,
    ) -> Result<(), IpcCallError> {
        let envelope = self
            .request(EnvelopeBody::Remote(RemoteBody::SetTargetsRequest {
                enabled,
                targets,
            }))
            .await?;
        match envelope.body {
            EnvelopeBody::Remote(RemoteBody::Ok(true)) => Ok(()),
            _ => Err(IpcCallError::Protocol("unexpected_remote_ok")),
        }
    }

    pub async fn remote_challenge(
        &self,
        principal: String,
        credential_id: String,
        origin: String,
        rp_id: String,
        scope: Vec<String>,
    ) -> Result<RemoteChallengeResponse, IpcCallError> {
        let envelope = self
            .request(EnvelopeBody::Remote(RemoteBody::ChallengeRequest {
                principal,
                credential_id,
                origin,
                rp_id,
                scope,
            }))
            .await?;
        match envelope.body {
            EnvelopeBody::Remote(RemoteBody::Challenge(challenge)) => Ok(challenge),
            _ => Err(IpcCallError::Protocol("unexpected_remote_challenge")),
        }
    }

    pub async fn remote_verify_result(
        &self,
        result: RemoteVerifyResult,
    ) -> Result<RemoteGrant, IpcCallError> {
        let envelope = self
            .request(EnvelopeBody::Remote(RemoteBody::VerifyResultRequest {
                challenge_id: result.challenge_id,
                verified: result.verified,
                credential_id: result.credential_id,
                origin: result.origin,
                rp_id: result.rp_id,
                user_verification: result.user_verification,
                fingerprint: result.fingerprint,
            }))
            .await?;
        match envelope.body {
            EnvelopeBody::Remote(RemoteBody::Grant(grant)) => Ok(grant),
            _ => Err(IpcCallError::Protocol("unexpected_remote_grant")),
        }
    }

    pub async fn remote_revoke(&self, grant_id: String) -> Result<(), IpcCallError> {
        let envelope = self
            .request(EnvelopeBody::Remote(RemoteBody::RevokeRequest { grant_id }))
            .await?;
        match envelope.body {
            EnvelopeBody::Remote(RemoteBody::Ok(true)) => Ok(()),
            _ => Err(IpcCallError::Protocol("unexpected_remote_ok")),
        }
    }

    pub async fn remote_kill_switch(&self, engage: bool) -> Result<(), IpcCallError> {
        let envelope = self
            .request(EnvelopeBody::Remote(RemoteBody::KillSwitchRequest {
                engage,
            }))
            .await?;
        match envelope.body {
            EnvelopeBody::Remote(RemoteBody::Ok(true)) => Ok(()),
            _ => Err(IpcCallError::Protocol("unexpected_remote_ok")),
        }
    }
}

async fn supervisor_loop(shared: &Shared) {
    let min = shared.config.reconnect_min;
    let max = shared.config.reconnect_max.max(min);
    let mut backoff = min;
    loop {
        match UnixStream::connect(&shared.config.socket_path).await {
            Ok(stream) => {
                let connected_at = Instant::now();
                let (read_half, write_half) = stream.into_split();
                let (out_tx, mut out_rx) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);
                let mut conn = ConnectionHandle {
                    out_tx,
                    snapshot_request: None,
                    snapshot_cursor: 0,
                };
                conn.enqueue_snapshot(shared)
                    .expect("bounded initial snapshot request");
                *shared.conn.lock().expect("connection lock") = Some(conn);

                // Drop all three futures together. No partial read, assembler
                // state, or outstanding poll can survive into the next socket.
                tokio::select! {
                    _ = reader_loop(read_half, shared) => {}
                    _ = writer_loop(write_half, &mut out_rx) => {}
                    _ = refresh_snapshots(shared) => {}
                }
                drop(out_rx);
                disconnect(shared);

                if connected_at.elapsed() < Duration::from_secs(2) {
                    backoff = (backoff * 2).min(max);
                } else {
                    backoff = min;
                }
            }
            Err(err) => {
                tracing::debug!(error = %err, "local IPC connect failed");
                backoff = (backoff * 2).min(max);
            }
        }
        tokio::time::sleep(backoff).await;
    }
}

async fn refresh_snapshots(shared: &Shared) {
    loop {
        tokio::time::sleep(SNAPSHOT_REFRESH).await;
        let mut guard = shared.conn.lock().expect("connection lock");
        let conn = guard.as_mut().expect("active IPC connection");
        if let Some((_, sent)) = &conn.snapshot_request {
            // A missing final part must not suppress all subsequent refreshes.
            // Reconnect rather than mixing a late reply with the next assembly.
            if sent.elapsed() >= DEFAULT_REQUEST_TIMEOUT {
                tracing::debug!("local IPC snapshot timed out");
                return;
            }
        } else if conn.enqueue_snapshot(shared).is_err() {
            return;
        }
    }
}

fn disconnect(shared: &Shared) {
    shared.conn.lock().expect("connection lock").take();
    let mut pending = shared.pending.lock().expect("pending lock");
    for (_, entry) in pending.drain() {
        let _ = entry.tx.send(Err(IpcCallError::SentUncertain));
    }
}

async fn writer_loop(mut write_half: OwnedWriteHalf, out_rx: &mut mpsc::Receiver<Outbound>) {
    while let Some(out) = out_rx.recv().await {
        if write_half.write_all(&out.bytes).await.is_err() {
            return;
        }
    }
}

async fn reader_loop(mut read_half: OwnedReadHalf, shared: &Shared) -> Result<(), FrameError> {
    let mut assembler = SnapshotAssembler::default();
    loop {
        let payload = read_frame(&mut read_half).await?;
        let envelope = parse_frame(&payload)?;
        handle_envelope(shared, &mut assembler, envelope).await?;
    }
}

fn take_pending(shared: &Shared, envelope: &Envelope) -> Option<PendingEntry> {
    let mut pending = shared.pending.lock().expect("pending lock");
    let entry = pending.get(&envelope.request_id)?;
    if envelope.kind != EnvelopeKind::Error && envelope.kind != entry.expected {
        return None;
    }
    if let EnvelopeBody::Result(result) = &envelope.body
        && entry.command_id != Some(board_command_id(&result.command_id))
    {
        return None;
    }
    pending.remove(&envelope.request_id)
}

async fn handle_envelope(
    shared: &Shared,
    assembler: &mut SnapshotAssembler,
    envelope: Envelope,
) -> Result<(), FrameError> {
    match envelope.kind {
        EnvelopeKind::Snapshot => {
            let EnvelopeBody::Snapshot(body) = envelope.body else {
                return Err(invalid("body_kind_mismatch"));
            };
            let reply = shared.snapshot_reply(&envelope.request_id, &body)?;
            if let Some(snapshot) = assembler.push(body)? {
                let event = shared.commit_snapshot(reply, snapshot)?;
                shared.finish_snapshot(&envelope.request_id, Some(reply));
                if let Some(snapshot) = event {
                    shared.publish(BoardEvent::Snapshot(snapshot)).await;
                }
            }
        }
        EnvelopeKind::Result => {
            // Only a matching request and command ID can satisfy a waiter.
            // Follow-up results still go to the projection after that waiter is gone.
            if let Some(entry) = take_pending(shared, &envelope) {
                let _ = entry.tx.send(Ok(envelope.clone()));
            }
            let EnvelopeBody::Result(body) = envelope.body else {
                return Err(invalid("body_kind_mismatch"));
            };
            shared.publish(BoardEvent::Result(body)).await;
        }
        EnvelopeKind::Error if shared.finish_snapshot(&envelope.request_id, None) => {
            assembler.clear()
        }
        EnvelopeKind::Error
        | EnvelopeKind::Commands
        | EnvelopeKind::Rules
        | EnvelopeKind::History
        | EnvelopeKind::Instances
        | EnvelopeKind::Discovery
        | EnvelopeKind::Setup
        | EnvelopeKind::Remote => {
            if let Some(entry) = take_pending(shared, &envelope) {
                let _ = entry.tx.send(Ok(envelope));
            } else if let EnvelopeBody::Error(body) = &envelope.body {
                tracing::debug!(code = %body.code, "uncorrelated IPC error");
            }
        }
        EnvelopeKind::Command => {
            return Err(invalid("unexpected_command_frame"));
        }
    }
    Ok(())
}

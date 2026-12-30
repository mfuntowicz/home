use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::{Body, Bytes, HttpBody as _};
use axum::extract::{Path, RawQuery, Request, State};
use axum::http::header::{
    CONTENT_LENGTH, CONTENT_TYPE, COOKIE, HOST, ORIGIN, SET_COOKIE, TRANSFER_ENCODING,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Extension, Json, Router};
use futures_util::stream::{self, StreamExt as _};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::{Semaphore, broadcast};
use tower_http::services::ServeDir;
use uuid::Uuid;
use webauthn_rs::prelude::{PublicKeyCredential, RegisterPublicKeyCredential};

use crate::auth::{
    AuthError, AuthService, AuthenticatedSession, CSRF_HEADER_NAME, Clock, OWNER_PRINCIPAL,
    RemoteChallenge, SESSION_COOKIE_NAME, SessionInfo,
};
use crate::ipc_client::{
    self, Candidate, CommandBody, Descriptor, Device, DiscoveryBody, EnvelopeBody, FieldValue,
    FrameError, HistoryRow, InstancePatch, IpcCallError, IpcClient, Observation, ResultBody,
    Revision, Rule, SetupBody, SetupInput, SetupStep, Snapshot, StrictJson, TypedValue,
    board_command_id, parse_hex32, parse_rule_value,
};
use crate::static_csp;

pub const LOCAL_FEATURES: &[&str] = &["local_ui", "owner_setup", "rules", "history"];

const SSE_RING_CAPACITY: usize = 256;
const SSE_CHANNEL_CAPACITY: usize = 256;
const MAX_COMMAND_RECORDS: usize = 4096;
const MAX_PENDING_COMMANDS: usize = 64;
// Match the board's command deadline. A lost result cannot hold a target forever.
const COMMAND_PENDING_MS: u64 = 30_000;
const COMMAND_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(250);
const MAX_ID_LEN: usize = 256;
const AUTH_RATE_LIMIT: usize = 5;
const AUTH_RATE_WINDOW_MS: u64 = 60_000;
const COMMAND_IDENTITY_LIMIT: usize = 60;
const COMMAND_IDENTITY_WINDOW_MS: u64 = 60_000;
const COMMAND_TARGET_LIMIT: usize = 10;
const COMMAND_TARGET_WINDOW_MS: u64 = 60_000;
const HVAC_TARGET_LIMIT: usize = 4;
const HVAC_TARGET_WINDOW_MS: u64 = 60_000;
const COMMAND_MIN_INTERVAL_MS: u64 = 250;
const HVAC_MIN_INTERVAL_MS: u64 = 5_000;
const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 10_000;
const DEFAULT_MAX_SSE_CONNECTIONS: usize = 64;
const DEFAULT_MAX_INFLIGHT_REQUESTS: usize = 128;
const DEFAULT_MAX_COMMAND_BODY_BYTES: usize = 8 * 1024;
const DEFAULT_MAX_GENERAL_BODY_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_AUTH_BODY_BYTES: usize = 16 * 1024;
const REMOTE_STATUS_LIMIT: usize = 60;
const REMOTE_MUTATION_LIMIT: usize = 20;
const REMOTE_RATE_WINDOW_MS: u64 = 60_000;

static REQUEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn next_request_id() -> String {
    format!("req-{}", REQUEST_COUNTER.fetch_add(1, Ordering::SeqCst) + 1)
}

#[derive(Debug, Clone)]
pub struct ApiConfig {
    pub static_dir: PathBuf,
    pub allowed_hosts: Vec<String>,
    pub allowed_origins: Vec<String>,
    pub machine_token: Option<String>,
    pub request_timeout: std::time::Duration,
    pub max_sse_connections: usize,
    pub max_inflight_requests: usize,
    pub max_command_body_bytes: usize,
    pub max_general_body_bytes: usize,
    pub max_auth_body_bytes: usize,
}

impl ApiConfig {
    pub fn new(static_dir: PathBuf) -> Self {
        Self {
            static_dir,
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
            machine_token: None,
            request_timeout: std::time::Duration::from_millis(DEFAULT_REQUEST_TIMEOUT_MS),
            max_sse_connections: DEFAULT_MAX_SSE_CONNECTIONS,
            max_inflight_requests: DEFAULT_MAX_INFLIGHT_REQUESTS,
            max_command_body_bytes: DEFAULT_MAX_COMMAND_BODY_BYTES,
            max_general_body_bytes: DEFAULT_MAX_GENERAL_BODY_BYTES,
            max_auth_body_bytes: DEFAULT_MAX_AUTH_BODY_BYTES,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub retryable: bool,
    retry_after_secs: Option<u64>,
}

impl ApiError {
    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_request", message, false)
    }

    pub fn unauthenticated(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthenticated", message, false)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", message, false)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "conflict", message, false)
    }

    pub fn invalid_value(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_value",
            message,
            false,
        )
    }

    pub fn rate_limited(message: impl Into<String>) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", message, true)
    }

    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            message,
            true,
        )
    }

    fn new(
        status: StatusCode,
        code: &'static str,
        message: impl Into<String>,
        retryable: bool,
    ) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            retryable,
            retry_after_secs: None,
        }
    }

    fn with_retry_after(mut self, retry_after_secs: u64) -> Self {
        self.retry_after_secs = Some(retry_after_secs.max(1));
        self
    }

    fn from_ipc(err: IpcCallError) -> Self {
        match err {
            IpcCallError::NotConnected => Self::unavailable("The board is disconnected or busy."),
            IpcCallError::SentUncertain => Self::unavailable("The board is disconnected or busy."),
            IpcCallError::Protocol(_) => Self::unavailable("The board is disconnected or busy."),
            IpcCallError::Remote { code, .. } => Self::from_remote_code(&code),
        }
    }

    fn from_remote_code(code: &str) -> Self {
        match code {
            "invalid_request" | "bad_request" => {
                Self::invalid_request("Request validation failed.")
            }
            "unauthenticated" => Self::unauthenticated("Authentication is required."),
            "forbidden" | "denied" | "rejected" => {
                Self::forbidden("The principal is not allowed to perform this operation.")
            }
            "conflict" | "stale_revision" | "stale_epoch" | "reused_id" | "expired" => {
                Self::conflict("The target revision or command ID conflicts.")
            }
            "invalid_value" => Self::invalid_value("The capability value is invalid."),
            "rate_limited" => Self::rate_limited("Too many requests."),
            _ => Self::unavailable("The board is disconnected or busy."),
        }
    }
}

#[derive(Serialize)]
struct ErrorBodyResponse {
    code: &'static str,
    request_id: String,
    message: String,
    retryable: bool,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = ErrorBodyResponse {
            code: self.code,
            request_id: next_request_id(),
            message: self.message,
            retryable: self.retryable,
        };
        let mut response = (self.status, Json(body)).into_response();
        let headers = response.headers_mut();
        headers.insert(
            HeaderName::from_static("cache-control"),
            HeaderValue::from_static("no-store"),
        );
        if let Some(seconds) = self.retry_after_secs {
            headers.insert(
                HeaderName::from_static("retry-after"),
                HeaderValue::from(seconds),
            );
        }
        response
    }
}

fn json_response<T: Serialize>(status: StatusCode, body: &T) -> Response {
    let mut response = (status, Json(body)).into_response();
    response.headers_mut().insert(
        HeaderName::from_static("cache-control"),
        HeaderValue::from_static("no-store"),
    );
    response
}

fn with_set_cookie(response: Response, cookie: String) -> Response {
    let Ok(value) = HeaderValue::from_str(&cookie) else {
        return response;
    };
    let mut response = response;
    response.headers_mut().append(SET_COOKIE, value);
    response
}

fn protocol_error() -> ApiError {
    ApiError::unavailable("The board is disconnected or busy.")
}

fn validation_error() -> ApiError {
    ApiError::invalid_request("Request validation failed.")
}

fn validate_id(id: &str) -> Result<(), ApiError> {
    if id.is_empty() || id.len() > MAX_ID_LEN || id.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
    {
        return Err(validation_error());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Strict request validation (shared with protocol fixture tests)
// ---------------------------------------------------------------------------

fn bad_request_json() -> FrameError {
    FrameError::InvalidEnvelope("invalid_request")
}

fn parse_json_object(value: StrictJson) -> Result<HashMap<String, StrictJson>, FrameError> {
    match value {
        StrictJson::Object(fields) => {
            let mut map = HashMap::with_capacity(fields.len());
            for (key, value) in fields {
                map.insert(key, value);
            }
            Ok(map)
        }
        _ => Err(bad_request_json()),
    }
}

fn ensure_only_fields(
    map: &HashMap<String, StrictJson>,
    allowed: &[&str],
) -> Result<(), FrameError> {
    for key in map.keys() {
        if !allowed.iter().any(|allowed| allowed == key) {
            return Err(bad_request_json());
        }
    }
    Ok(())
}

fn take_field<T>(
    map: &mut HashMap<String, StrictJson>,
    key: &str,
    parse: impl FnOnce(StrictJson) -> Result<T, FrameError>,
) -> Result<T, FrameError> {
    let value = map.remove(key).ok_or_else(bad_request_json)?;
    parse(value)
}

fn finish_fields(map: HashMap<String, StrictJson>) -> Result<(), FrameError> {
    if map.is_empty() {
        Ok(())
    } else {
        Err(bad_request_json())
    }
}

fn parse_json_bool(value: StrictJson) -> Result<bool, FrameError> {
    match value {
        StrictJson::Bool(value) => Ok(value),
        _ => Err(bad_request_json()),
    }
}

fn parse_json_int(value: StrictJson) -> Result<i64, FrameError> {
    match value {
        StrictJson::Int(value) => Ok(value),
        _ => Err(bad_request_json()),
    }
}

fn parse_json_string(value: StrictJson) -> Result<String, FrameError> {
    match value {
        StrictJson::Str(value) => Ok(value),
        _ => Err(bad_request_json()),
    }
}

fn parse_json_id(value: StrictJson) -> Result<String, FrameError> {
    let value = parse_json_string(value)?;
    if value.is_empty() || value.len() > MAX_ID_LEN {
        return Err(bad_request_json());
    }
    if value.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(bad_request_json());
    }
    Ok(value)
}

fn parse_json_revision(value: StrictJson) -> Result<Revision, FrameError> {
    let text = parse_json_string(value)?;
    Revision::parse(&text).map_err(|_| bad_request_json())
}

fn parse_json_value(value: StrictJson) -> Result<TypedValue, FrameError> {
    TypedValue::parse(value).map_err(|_| bad_request_json())
}

fn parse_json_array(value: StrictJson) -> Result<Vec<StrictJson>, FrameError> {
    match value {
        StrictJson::Array(items) => Ok(items),
        _ => Err(bad_request_json()),
    }
}

pub fn strict_to_serde_json(value: StrictJson) -> Value {
    match value {
        StrictJson::Null => Value::Null,
        StrictJson::Bool(value) => Value::Bool(value),
        StrictJson::Int(value) => Value::Number(value.into()),
        StrictJson::UInt(value) => Value::Number(value.into()),
        StrictJson::Str(value) => Value::String(value),
        StrictJson::Array(items) => {
            Value::Array(items.into_iter().map(strict_to_serde_json).collect())
        }
        StrictJson::Object(fields) => {
            let mut object = serde_json::Map::new();
            for (key, value) in fields {
                object.insert(key, strict_to_serde_json(value));
            }
            Value::Object(object)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandRequest {
    pub command_id: String,
    pub target: String,
    pub value: TypedValue,
    pub expected_epoch: String,
    pub expected_revision: Revision,
}

fn parse_command_request_value(value: StrictJson) -> Result<CommandRequest, FrameError> {
    let mut map = parse_json_object(value)?;
    ensure_only_fields(
        &map,
        &[
            "v",
            "command_id",
            "target",
            "value",
            "expected_epoch",
            "expected_revision",
        ],
    )?;
    let version = take_field(&mut map, "v", parse_json_int)?;
    if version != 1 {
        return Err(bad_request_json());
    }
    let request = CommandRequest {
        command_id: take_field(&mut map, "command_id", parse_json_id)?,
        target: take_field(&mut map, "target", parse_json_id)?,
        value: take_field(&mut map, "value", parse_json_value)?,
        expected_epoch: take_field(&mut map, "expected_epoch", parse_json_id)?,
        expected_revision: take_field(&mut map, "expected_revision", parse_json_revision)?,
    };
    finish_fields(map)?;
    Ok(request)
}

pub fn parse_command_request_json(bytes: &[u8]) -> Result<CommandRequest, FrameError> {
    let value = ipc_client::parse_strict_json(bytes)?;
    parse_command_request_value(value)
}

pub fn parse_scan_request_json(bytes: &[u8]) -> Result<(), FrameError> {
    let value = ipc_client::parse_strict_json(bytes)?;
    let map = parse_json_object(value)?;
    ensure_only_fields(&map, &[])?;
    finish_fields(map)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupStartRequest {
    pub integration: String,
    pub candidate_id: String,
}

pub fn parse_setup_request_json(bytes: &[u8]) -> Result<SetupStartRequest, FrameError> {
    let value = ipc_client::parse_strict_json(bytes)?;
    let mut map = parse_json_object(value)?;
    ensure_only_fields(&map, &["integration", "candidate_id"])?;
    let integration = take_field(&mut map, "integration", parse_json_string)?;
    if !ipc_client::valid_integration_id(&integration) {
        return Err(bad_request_json());
    }
    let request = SetupStartRequest {
        integration,
        candidate_id: take_field(&mut map, "candidate_id", parse_json_id)?,
    };
    finish_fields(map)?;
    Ok(request)
}

fn parse_setup_input_value(value: StrictJson) -> Result<SetupInput, FrameError> {
    let mut map = parse_json_object(value)?;
    let kind = take_field(&mut map, "type", parse_json_string)?;
    let input = match kind.as_str() {
        "confirmation" => {
            ensure_only_fields(&map, &["confirmed"])?;
            let input = SetupInput::Confirmation {
                confirmed: take_field(&mut map, "confirmed", parse_json_bool)?,
            };
            finish_fields(map)?;
            input
        }
        "fields" => {
            ensure_only_fields(&map, &["values"])?;
            let raw = take_field(&mut map, "values", parse_json_object)?;
            if raw.len() > 64 {
                return Err(bad_request_json());
            }
            let mut values = BTreeMap::new();
            for (key, value) in raw {
                if key.is_empty() || key.len() > MAX_ID_LEN {
                    return Err(bad_request_json());
                }
                let parsed = match value {
                    StrictJson::Str(text) => {
                        if text.len() > 4096 {
                            return Err(bad_request_json());
                        }
                        FieldValue::Str(text)
                    }
                    StrictJson::Bool(flag) => FieldValue::Bool(flag),
                    _ => return Err(bad_request_json()),
                };
                values.insert(key, parsed);
            }
            finish_fields(map)?;
            SetupInput::Fields { values }
        }
        "retry" => {
            finish_fields(map)?;
            SetupInput::Retry
        }
        "cancel" => {
            finish_fields(map)?;
            SetupInput::Cancel
        }
        _ => return Err(bad_request_json()),
    };
    Ok(input)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupStepRequest {
    pub step_token: String,
    pub input: SetupInput,
}

pub fn parse_setup_step_request_json(bytes: &[u8]) -> Result<SetupStepRequest, FrameError> {
    let value = ipc_client::parse_strict_json(bytes)?;
    let mut map = parse_json_object(value)?;
    ensure_only_fields(&map, &["step_token", "input"])?;
    let request = SetupStepRequest {
        step_token: take_field(&mut map, "step_token", parse_json_id)?,
        input: take_field(&mut map, "input", parse_setup_input_value)?,
    };
    finish_fields(map)?;
    Ok(request)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IgnoreRequest {
    pub ignored: bool,
}

pub fn parse_ignore_request_json(bytes: &[u8]) -> Result<IgnoreRequest, FrameError> {
    let value = ipc_client::parse_strict_json(bytes)?;
    let mut map = parse_json_object(value)?;
    ensure_only_fields(&map, &["ignored"])?;
    let request = IgnoreRequest {
        ignored: take_field(&mut map, "ignored", parse_json_bool)?,
    };
    finish_fields(map)?;
    Ok(request)
}

pub fn parse_instance_patch_request_json(bytes: &[u8]) -> Result<InstancePatch, FrameError> {
    let value = ipc_client::parse_strict_json(bytes)?;
    InstancePatch::parse(value, parse_json_id)
}

pub fn parse_rule_json(bytes: &[u8]) -> Result<Rule, FrameError> {
    let value = ipc_client::parse_strict_json(bytes)?;
    parse_rule_value(value)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulePutRequest {
    pub expected_revision: Revision,
    pub rule: Rule,
}

pub fn parse_rule_put_request_json(bytes: &[u8]) -> Result<RulePutRequest, FrameError> {
    let value = ipc_client::parse_strict_json(bytes)?;
    let mut map = parse_json_object(value)?;
    ensure_only_fields(&map, &["expected_revision", "rule"])?;
    let request = RulePutRequest {
        expected_revision: take_field(&mut map, "expected_revision", parse_json_revision)?,
        rule: take_field(&mut map, "rule", parse_rule_value)?,
    };
    finish_fields(map)?;
    Ok(request)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleDeleteRequest {
    pub expected_revision: Revision,
}

pub fn parse_rule_delete_request_json(bytes: &[u8]) -> Result<RuleDeleteRequest, FrameError> {
    let value = ipc_client::parse_strict_json(bytes)?;
    let mut map = parse_json_object(value)?;
    ensure_only_fields(&map, &["expected_revision"])?;
    let request = RuleDeleteRequest {
        expected_revision: take_field(&mut map, "expected_revision", parse_json_revision)?,
    };
    finish_fields(map)?;
    Ok(request)
}

// ---------------------------------------------------------------------------
// History query
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryQuery {
    pub capability: String,
    pub start_utc_ms: i64,
    pub end_utc_ms: i64,
    pub resolution: String,
    pub cursor: Option<String>,
}

fn percent_decode_strict(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err(());
                }
                let high = hex_value(bytes[index + 1]).ok_or(())?;
                let low = hex_value(bytes[index + 2]).ok_or(())?;
                out.push((high << 4) | low);
                index += 3;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn parse_timestamp_param(text: &str) -> Result<i64, ()> {
    if text.is_empty()
        || text.len() > 19
        || !text.bytes().all(|byte| byte.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err(());
    }
    let value: u64 = text.parse().map_err(|_| ())?;
    if value > i64::MAX as u64 {
        return Err(());
    }
    Ok(value as i64)
}

pub fn parse_history_query(query: Option<&str>) -> Result<HistoryQuery, FrameError> {
    let raw = query.unwrap_or("");
    let mut fields: HashMap<String, String> = HashMap::new();
    if !raw.is_empty() {
        for pair in raw.split('&') {
            if pair.is_empty() {
                return Err(bad_request_json());
            }
            let (key, value) = pair.split_once('=').ok_or_else(bad_request_json)?;
            let key = percent_decode_strict(key).map_err(|_| bad_request_json())?;
            let value = percent_decode_strict(value).map_err(|_| bad_request_json())?;
            if !matches!(
                key.as_str(),
                "capability" | "start_utc_ms" | "end_utc_ms" | "resolution" | "cursor"
            ) {
                return Err(bad_request_json());
            }
            if fields.insert(key, value).is_some() {
                return Err(bad_request_json());
            }
        }
    }
    let capability = fields.remove("capability").ok_or_else(bad_request_json)?;
    if capability.is_empty()
        || capability.len() > MAX_ID_LEN
        || capability.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
    {
        return Err(bad_request_json());
    }
    let start_raw = fields.remove("start_utc_ms").ok_or_else(bad_request_json)?;
    let end_raw = fields.remove("end_utc_ms").ok_or_else(bad_request_json)?;
    let start_utc_ms = parse_timestamp_param(&start_raw).map_err(|_| bad_request_json())?;
    let end_utc_ms = parse_timestamp_param(&end_raw).map_err(|_| bad_request_json())?;
    if start_utc_ms > end_utc_ms {
        return Err(bad_request_json());
    }
    let resolution = fields.remove("resolution").ok_or_else(bad_request_json)?;
    if !ipc_client::HISTORY_RESOLUTIONS.contains(&resolution.as_str()) {
        return Err(bad_request_json());
    }
    let cursor = match fields.remove("cursor") {
        Some(raw) => {
            if raw.is_empty()
                || raw.len() > MAX_ID_LEN
                || raw.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
            {
                return Err(bad_request_json());
            }
            Some(raw)
        }
        None => None,
    };
    if !fields.is_empty() {
        return Err(bad_request_json());
    }
    Ok(HistoryQuery {
        capability,
        start_utc_ms,
        end_utc_ms,
        resolution,
        cursor,
    })
}

// ---------------------------------------------------------------------------
// State stores
// ---------------------------------------------------------------------------

struct RateLimits {
    windows: HashMap<String, VecDeque<u64>>,
}

impl RateLimits {
    fn new() -> Self {
        Self {
            windows: HashMap::new(),
        }
    }

    fn check_window(
        &mut self,
        key: &str,
        now: u64,
        limit: usize,
        window_ms: u64,
    ) -> Result<(), u64> {
        let window = self.windows.entry(key.to_string()).or_default();
        while let Some(&stamp) = window.front() {
            if now.saturating_sub(stamp) >= window_ms {
                window.pop_front();
            } else {
                break;
            }
        }
        if window.len() >= limit {
            let oldest = window.front().copied().unwrap_or(now);
            let retry_ms = window_ms.saturating_sub(now.saturating_sub(oldest)).max(1);
            return Err(retry_ms);
        }
        window.push_back(now);
        Ok(())
    }

    fn check_and_record(
        &mut self,
        key: &str,
        now: u64,
        limit: usize,
        window_ms: u64,
    ) -> Result<(), u64> {
        self.check_window(key, now, limit, window_ms)
    }

    fn clear(&mut self, key: &str) {
        self.windows.remove(key);
    }
}

#[derive(Debug, Clone)]
struct CommandRecord {
    principal: String,
    command_id: String,
    fingerprint: String,
    target: String,
    expected_epoch: String,
    expected_revision: Revision,
    status: String,
    stored_error: Option<ApiError>,
    in_flight: bool,
    pending_until_ms: Option<u64>,
}

enum BeginOutcome {
    Proceed,
    StoredOk { command_id: String, status: String },
    Error(ApiError),
    Conflict,
    Busy,
    RateLimited(u64),
}

struct CommandState {
    records: HashMap<Uuid, CommandRecord>,
    order: VecDeque<Uuid>,
    pending: HashMap<String, Uuid>,
    reported_pending: HashMap<String, Uuid>,
    reported_until_ms: u64,
    identity_history: HashMap<String, VecDeque<u64>>,
    target_history: HashMap<String, VecDeque<u64>>,
}

// Dropping the HTTP future after dispatch is also an uncertain delivery.
struct CommandAttempt<'a> {
    commands: &'a Mutex<CommandState>,
    command_id: Option<&'a str>,
}

impl Drop for CommandAttempt<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.command_id {
            self.commands
                .lock()
                .expect("commands lock")
                .mark_unknown(id);
        }
    }
}

impl CommandState {
    fn new() -> Self {
        Self {
            records: HashMap::new(),
            order: VecDeque::new(),
            pending: HashMap::new(),
            reported_pending: HashMap::new(),
            reported_until_ms: 0,
            identity_history: HashMap::new(),
            target_history: HashMap::new(),
        }
    }

    fn fingerprint(request: &CommandRequest) -> String {
        serde_json::to_string(&(
            &request.target,
            &request.value,
            &request.expected_epoch,
            request.expected_revision.as_str(),
        ))
        .unwrap_or_default()
    }

    fn check_history(
        history: &mut HashMap<String, VecDeque<u64>>,
        key: &str,
        now: u64,
        limit: usize,
        window_ms: u64,
    ) -> Result<(), u64> {
        let window = history.entry(key.to_string()).or_default();
        while let Some(&stamp) = window.front() {
            if now.saturating_sub(stamp) >= window_ms {
                window.pop_front();
            } else {
                break;
            }
        }
        if window.len() >= limit {
            let oldest = window.front().copied().unwrap_or(now);
            return Err(window_ms.saturating_sub(now.saturating_sub(oldest)).max(1));
        }
        Ok(())
    }

    fn expire_pending(&mut self, now: u64, mut publish: impl FnMut(&CommandRecord)) {
        if now >= self.reported_until_ms {
            self.reported_pending.clear();
        }
        self.pending.retain(|target, id| {
            let record = self.records.get_mut(id).expect("pending command record");
            if record.in_flight || record.pending_until_ms.is_some_and(|until| now < until) {
                return true;
            }
            record.status = "unknown".into();
            record.pending_until_ms = None;
            if self.reported_pending.get(target) == Some(&*id) {
                self.reported_pending.remove(target);
            }
            publish(record);
            false
        });
    }

    fn reconcile_snapshot(&mut self, snapshot: &Snapshot, now: u64) {
        // A reconnect may reveal a write whose IPC acknowledgement was lost.
        // A missing pending ID does not settle a submitted command. Only a
        // result or the command deadline can settle our own reservation.
        self.reported_pending.clear();
        self.reported_until_ms = now.saturating_add(COMMAND_PENDING_MS);
        for observation in &snapshot.observations {
            if let Some(id) = &observation.pending_command_id {
                let id = board_command_id(id);
                if self.reported_pending.len() < MAX_PENDING_COMMANDS
                    && self.records.get(&id).is_none_or(|record| {
                        record.pending_until_ms.is_some_and(|until| now < until)
                    })
                {
                    self.reported_pending.insert(observation.target.clone(), id);
                }
            }
        }
    }

    fn begin(
        &mut self,
        principal: &str,
        request: &CommandRequest,
        snapshot: Option<&Snapshot>,
        now: u64,
    ) -> BeginOutcome {
        let fingerprint = Self::fingerprint(request);
        let id = board_command_id(&request.command_id);
        if let Some(record) = self.records.get(&id) {
            if record.principal != principal || record.fingerprint != fingerprint {
                return BeginOutcome::Conflict;
            }
            if record.in_flight {
                return BeginOutcome::Busy;
            }
            if let Some(error) = &record.stored_error {
                return BeginOutcome::Error(error.clone());
            }
            return BeginOutcome::StoredOk {
                command_id: record.command_id.clone(),
                status: record.status.clone(),
            };
        }
        // A retry reads an existing outcome, not the current descriptor.
        // Validate only a new ID, before reserving its target or rate budget.
        let descriptor = snapshot.and_then(|snapshot| {
            snapshot
                .descriptors
                .iter()
                .find(|item| item.target == request.target)
        });
        if let Some(descriptor) = descriptor
            && let Err(error) = validate_command_value(&request.value, descriptor)
        {
            return BeginOutcome::Error(error);
        }
        if self.pending.contains_key(&request.target)
            || self.reported_pending.contains_key(&request.target)
        {
            return BeginOutcome::RateLimited(1_000);
        }
        if self.pending.len() >= MAX_PENDING_COMMANDS
            || self.reported_pending.len() >= MAX_PENDING_COMMANDS
        {
            return BeginOutcome::Busy;
        }
        let (target_limit, target_window, min_interval) =
            if is_hvac_target(&request.target, descriptor) {
                (
                    HVAC_TARGET_LIMIT,
                    HVAC_TARGET_WINDOW_MS,
                    HVAC_MIN_INTERVAL_MS,
                )
            } else {
                (
                    COMMAND_TARGET_LIMIT,
                    COMMAND_TARGET_WINDOW_MS,
                    COMMAND_MIN_INTERVAL_MS,
                )
            };
        if let Err(retry) = Self::check_history(
            &mut self.identity_history,
            principal,
            now,
            COMMAND_IDENTITY_LIMIT,
            COMMAND_IDENTITY_WINDOW_MS,
        ) {
            return BeginOutcome::RateLimited(retry);
        }
        // Target IDs can churn independently of the bounded idempotency cache.
        self.target_history.retain(|_, window| {
            window.back().is_some_and(|stamp| {
                now.saturating_sub(*stamp) < COMMAND_TARGET_WINDOW_MS.max(HVAC_TARGET_WINDOW_MS)
            })
        });
        if let Err(retry) = Self::check_history(
            &mut self.target_history,
            &request.target,
            now,
            target_limit,
            target_window,
        ) {
            return BeginOutcome::RateLimited(retry);
        }
        if let Some(&last) = self.target_history[&request.target].back()
            && now < last.saturating_add(min_interval)
        {
            return BeginOutcome::RateLimited(last.saturating_add(min_interval) - now);
        }
        if let Some(window) = self.identity_history.get_mut(principal) {
            window.push_back(now);
        }
        if let Some(window) = self.target_history.get_mut(&request.target) {
            window.push_back(now);
        }
        self.pending.insert(request.target.clone(), id);
        self.records.insert(
            id,
            CommandRecord {
                principal: principal.to_string(),
                command_id: request.command_id.clone(),
                fingerprint,
                target: request.target.clone(),
                expected_epoch: request.expected_epoch.clone(),
                expected_revision: request.expected_revision.clone(),
                status: "unknown".to_string(),
                stored_error: None,
                in_flight: true,
                pending_until_ms: Some(now.saturating_add(COMMAND_PENDING_MS)),
            },
        );
        self.order.push_back(id);
        self.evict();
        BeginOutcome::Proceed
    }

    fn evict(&mut self) {
        if self.records.len() <= MAX_COMMAND_RECORDS {
            return;
        }
        // At most MAX_PENDING_COMMANDS records are pinned, so there is always
        // an evictable entry. Do not rotate live IDs out of their original order.
        let index = self
            .order
            .iter()
            .position(|id| {
                let record = &self.records[id];
                !record.in_flight && self.pending.get(&record.target) != Some(id)
            })
            .expect("pending limit below record limit");
        let id = self.order.remove(index).expect("record index");
        self.records.remove(&id);
    }

    fn finish_status(&mut self, command_id: &str, status: &str) -> Option<&CommandRecord> {
        let id = board_command_id(command_id);
        let record = self.records.get_mut(&id)?;
        let owns_target = self.pending.get(&record.target) == Some(&id);
        let terminal = !matches!(status, "accepted" | "submitted");
        if terminal {
            record.pending_until_ms = None;
            if self.reported_pending.get(&record.target) == Some(&id) {
                self.reported_pending.remove(&record.target);
            }
        }
        // The correlated response and event pump can race. Publish a transition
        // once, ignore stale acknowledgements, and allow late evidence after
        // uncertain delivery without releasing another command's reservation.
        if !record.in_flight
            && (record.status == status
                || !matches!(record.status.as_str(), "accepted" | "submitted" | "unknown"))
        {
            return None;
        }
        if !terminal && (!owns_target || (record.status == "submitted" && status == "accepted")) {
            return None;
        }
        record.in_flight = false;
        record.status = status.to_string();
        record.stored_error = command_error_exit_value(status);
        if terminal && owns_target {
            self.pending.remove(&record.target);
        }
        Some(record)
    }

    fn finish_error(&mut self, command_id: &str, error: ApiError) {
        let id = board_command_id(command_id);
        if let Some(record) = self.records.get_mut(&id) {
            record.in_flight = false;
            record.pending_until_ms = None;
            record.status = status_for_error(&error).to_string();
            record.stored_error = Some(error);
            if self.pending.get(&record.target) == Some(&id) {
                self.pending.remove(&record.target);
            }
            if self.reported_pending.get(&record.target) == Some(&id) {
                self.reported_pending.remove(&record.target);
            }
        }
    }

    fn mark_unknown(&mut self, command_id: &str) {
        if let Some(record) = self.records.get_mut(&board_command_id(command_id))
            && record.in_flight
        {
            // Keep the ID and fingerprint for retry, not an indefinite local
            // reservation. An explicit board-reported pending ID still wins.
            record.in_flight = false;
            self.pending.remove(&record.target);
        }
    }

    fn cancel(&mut self, command_id: &str) {
        let id = board_command_id(command_id);
        if let Some(record) = self.records.remove(&id)
            && self.pending.get(&record.target) == Some(&id)
        {
            self.pending.remove(&record.target);
        }
        self.order.retain(|entry| *entry != id);
    }

    fn lookup_scoped(&self, command_id: &str, principal: &str) -> Option<&CommandRecord> {
        self.records
            .get(&board_command_id(command_id))
            .filter(|record| record.principal == principal)
    }
}

#[cfg(test)]
#[test]
fn uncertain_command_churn_evicts_old_ids_without_losing_live_reservations() {
    let mut state = CommandState::new();
    let mut request = CommandRequest {
        command_id: "live".into(),
        target: "live-target".into(),
        value: TypedValue::Bool(true),
        expected_epoch: "epoch".into(),
        expected_revision: Revision::from_u64(1).unwrap(),
    };
    assert!(matches!(
        state.begin("owner", &request, None, 0),
        BeginOutcome::Proceed
    ));
    for i in 0..MAX_COMMAND_RECORDS {
        let now = (i as u64 + 1) * COMMAND_IDENTITY_WINDOW_MS;
        request.command_id = format!("cmd-{i}");
        request.target = format!("target-{i}");
        assert!(matches!(
            state.begin("owner", &request, None, now),
            BeginOutcome::Proceed
        ));
        state.mark_unknown(&request.command_id);
    }
    let now = MAX_COMMAND_RECORDS as u64 * COMMAND_IDENTITY_WINDOW_MS;
    assert!(state.lookup_scoped("cmd-0", "owner").is_none());
    assert!(matches!(
        state.begin("owner", &request, None, now),
        BeginOutcome::StoredOk { status, .. } if status == "unknown"
    ));
    request.target = "live-target".into();
    request.command_id = "also-live".into();
    assert!(matches!(
        state.begin("owner", &request, None, now),
        BeginOutcome::RateLimited(_)
    ));
}

fn status_for_error(error: &ApiError) -> &'static str {
    match error.status {
        StatusCode::CONFLICT => "conflict",
        StatusCode::FORBIDDEN => "rejected",
        StatusCode::UNPROCESSABLE_ENTITY => "rejected",
        StatusCode::BAD_REQUEST => "rejected",
        StatusCode::SERVICE_UNAVAILABLE => "failed",
        StatusCode::TOO_MANY_REQUESTS => "failed",
        _ => "failed",
    }
}

#[derive(Serialize, Clone, Debug)]
struct InstanceView {
    id: String,
    integration: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    area_id: Option<String>,
    enabled: bool,
    status: String,
}

impl From<ipc_client::Instance> for InstanceView {
    fn from(instance: ipc_client::Instance) -> Self {
        let ipc_client::Instance {
            id,
            integration,
            name,
            area_id,
            enabled,
            status,
        } = instance;
        Self {
            id,
            integration,
            name,
            area_id,
            enabled,
            status,
        }
    }
}

// ---------------------------------------------------------------------------
// SSE event hub
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct SseEvent {
    id_number: u64,
    kind: &'static str,
    data: Value,
}

struct EventHubInner {
    next_id: u64,
    ring: VecDeque<SseEvent>,
    tx: broadcast::Sender<SseEvent>,
}

struct EventHub {
    inner: Mutex<EventHubInner>,
}

struct EventSubscription {
    replay: Vec<SseEvent>,
    rx: broadcast::Receiver<SseEvent>,
    last_sent: u64,
}

impl EventHub {
    fn new() -> Self {
        let (tx, _) = broadcast::channel(SSE_CHANNEL_CAPACITY);
        Self {
            inner: Mutex::new(EventHubInner {
                next_id: 0,
                ring: VecDeque::new(),
                tx,
            }),
        }
    }

    fn push(&self, kind: &'static str, build: impl FnOnce(&str) -> Value) -> SseEvent {
        let mut inner = self.inner.lock().expect("event hub lock");
        inner.next_id += 1;
        let id_number = inner.next_id;
        let event_id = format!("evt-{id_number}");
        let data = build(&event_id);
        let event = SseEvent {
            id_number,
            kind,
            data,
        };
        if inner.ring.len() >= SSE_RING_CAPACITY {
            inner.ring.pop_front();
        }
        inner.ring.push_back(event.clone());
        let _ = inner.tx.send(event.clone());
        event
    }

    fn push_delta(&self, epoch: &str, revision: &Revision, changes: Vec<Value>) {
        if changes.is_empty() {
            return;
        }
        self.push("delta", |event_id| {
            build_delta_data(event_id, epoch, revision, changes)
        });
    }

    fn push_availability(
        &self,
        epoch: &str,
        revision: &Revision,
        device_id: &str,
        available: bool,
    ) {
        self.push("availability", |event_id| {
            json!({
                "type": "availability",
                "event_id": event_id,
                "epoch": epoch,
                "revision": revision.as_str(),
                "device_id": device_id,
                "available": available,
            })
        });
    }

    fn push_command_result(
        &self,
        epoch: &str,
        revision: &Revision,
        command_id: &str,
        status: &str,
    ) {
        self.push("command_result", |event_id| {
            json!({
                "type": "command_result",
                "event_id": event_id,
                "epoch": epoch,
                "revision": revision.as_str(),
                "command_id": command_id,
                "status": status,
            })
        });
    }

    fn subscribe<F>(&self, last_event_id: Option<&str>, fallback_builder: F) -> EventSubscription
    where
        F: FnOnce(&str) -> Option<Value>,
    {
        let inner = self.inner.lock().expect("event hub lock");
        let rx = inner.tx.subscribe();
        let mut replay = Vec::new();
        if let Some(raw) = last_event_id {
            let cursor = parse_event_id(raw).and_then(|id| {
                inner
                    .next_id
                    .checked_sub(id)
                    .filter(|count| *count <= inner.ring.len() as u64)
            });
            if let Some(count) = cursor {
                replay.extend(
                    inner
                        .ring
                        .iter()
                        .skip(inner.ring.len() - count as usize)
                        .cloned(),
                );
            } else if inner.next_id != 0 {
                // This is a private checkpoint through the current high-water
                // mark. Consuming a new ID here would leave a hole for every
                // other subscriber and make this cursor impossible to resume.
                let event_id = format!("evt-{}", inner.next_id);
                if let Some(data) = fallback_builder(&event_id) {
                    replay.push(SseEvent {
                        id_number: inner.next_id,
                        kind: "delta",
                        data,
                    });
                }
            }
        }
        EventSubscription {
            replay,
            rx,
            last_sent: inner.next_id,
        }
    }
}

fn parse_event_id(raw: &str) -> Option<u64> {
    let digits = raw.strip_prefix("evt-")?;
    if digits.is_empty()
        || digits.len() > 19
        || (digits.len() > 1 && digits.starts_with('0'))
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let value: u64 = digits.parse().ok()?;
    if value == 0 || value > i64::MAX as u64 {
        return None;
    }
    Some(value)
}

fn build_delta_data(
    event_id: &str,
    epoch: &str,
    revision: &Revision,
    changes: Vec<Value>,
) -> Value {
    json!({
        "type": "delta",
        "event_id": event_id,
        "epoch": epoch,
        "revision": revision.as_str(),
        "changes": changes,
    })
}

fn observation_change_json(observation: &Observation) -> Value {
    let mut value = serde_json::to_value(observation).unwrap_or_else(|_| json!({}));
    if let Value::Object(map) = &mut value {
        map.insert("type".to_string(), Value::String("observation".to_string()));
    }
    value
}

fn availability_change_json(device_id: &str, available: bool) -> Value {
    json!({
        "type": "availability",
        "device_id": device_id,
        "available": available,
    })
}

fn full_state_changes(snapshot: &Snapshot) -> Vec<Value> {
    let mut changes = Vec::new();
    for observation in &snapshot.observations {
        changes.push(observation_change_json(observation));
    }
    for device in &snapshot.devices {
        changes.push(availability_change_json(&device.id, device.available));
    }
    changes
}

fn sse_event_to_axum(event: SseEvent) -> Event {
    let data = serde_json::to_string(&event.data).unwrap_or_else(|_| "{}".to_string());
    Event::default()
        .event(event.kind)
        .id(format!("evt-{}", event.id_number))
        .data(data)
}

// ---------------------------------------------------------------------------
// App state and event pump
// ---------------------------------------------------------------------------

pub struct AppState {
    pub ipc: IpcClient,
    pub auth: Arc<AuthService>,
    pub config: ApiConfig,
    clock: Arc<dyn Clock>,
    events: EventHub,
    commands: Mutex<CommandState>,
    rate: Mutex<RateLimits>,
    sse_slots: Arc<Semaphore>,
    request_slots: Arc<Semaphore>,
    last_snapshot: Mutex<Option<Arc<Snapshot>>>,
}

impl AppState {
    pub fn new(ipc: IpcClient, auth: Arc<AuthService>, mut config: ApiConfig) -> Arc<Self> {
        config.allowed_hosts = config
            .allowed_hosts
            .iter()
            .map(|host| host.trim().to_ascii_lowercase())
            .filter(|host| !host.is_empty())
            .collect();
        config.allowed_origins = config
            .allowed_origins
            .iter()
            .map(|origin| origin.trim().trim_end_matches('/').to_ascii_lowercase())
            .filter(|origin| !origin.is_empty())
            .collect();
        let clock = auth.clock();
        let max_sse_connections = config.max_sse_connections.max(1);
        let max_inflight_requests = config.max_inflight_requests.max(1);
        let state = Arc::new(Self {
            ipc,
            auth,
            config,
            clock,
            events: EventHub::new(),
            commands: Mutex::new(CommandState::new()),
            rate: Mutex::new(RateLimits::new()),
            sse_slots: Arc::new(Semaphore::new(max_sse_connections)),
            request_slots: Arc::new(Semaphore::new(max_inflight_requests)),
            last_snapshot: Mutex::new(None),
        });
        spawn_event_pump(&state);
        state
    }

    fn handle_board_event(&self, event: ipc_client::BoardEvent) {
        match event {
            ipc_client::BoardEvent::Snapshot(snapshot) => self.handle_snapshot_event(snapshot),
            ipc_client::BoardEvent::Result(result) => {
                self.handle_result_event(&result);
            }
        }
    }

    fn handle_snapshot_event(&self, snapshot: Arc<Snapshot>) {
        let now = self.clock.now_ms();
        self.commands_at(now).reconcile_snapshot(&snapshot, now);
        let mut guard = self.last_snapshot.lock().expect("snapshot projection lock");
        if guard.as_deref() == Some(snapshot.as_ref()) {
            return;
        }
        let previous = guard.as_deref().filter(|prev| prev.epoch == snapshot.epoch);
        let mut changes = Vec::new();
        let observations = previous.map_or(&[][..], |prev| prev.observations.as_slice());
        if observations != snapshot.observations.as_slice() {
            let mut by_target = HashMap::with_capacity(observations.len());
            for item in observations {
                by_target.entry(item.target.as_str()).or_insert(item);
            }
            for observation in &snapshot.observations {
                if by_target.get(observation.target.as_str()).copied() != Some(observation) {
                    changes.push(observation_change_json(observation));
                }
            }
        }

        let devices = previous.map_or(&[][..], |prev| prev.devices.as_slice());
        let mut availability_events = Vec::new();
        if devices != snapshot.devices.as_slice() {
            let mut by_id = HashMap::with_capacity(devices.len());
            for device in devices {
                by_id
                    .entry(device.id.as_str())
                    .or_insert((device.available, false));
            }
            for device in &snapshot.devices {
                if let Some((available, seen)) = by_id.get_mut(device.id.as_str()) {
                    *seen = true;
                    if *available == device.available {
                        continue;
                    }
                }
                availability_events.push((device.id.as_str(), device.available));
            }
            // Emit removals in the old inventory's order, not hash order.
            for device in devices {
                let (_, seen) = by_id[device.id.as_str()];
                if !seen {
                    availability_events.push((device.id.as_str(), false));
                }
            }
            changes.extend(
                availability_events
                    .iter()
                    .map(|&(id, available)| availability_change_json(id, available)),
            );
        }
        self.events
            .push_delta(&snapshot.epoch, &snapshot.revision, changes);
        for (device_id, available) in availability_events {
            self.events.push_availability(
                &snapshot.epoch,
                &snapshot.revision,
                device_id,
                available,
            );
        }
        *guard = Some(snapshot);
    }

    // Both the timer and synchronous HTTP reads/reservations observe the same
    // deadline. Publish under the command lock so no transition can overtake it.
    fn commands_at(&self, now: u64) -> std::sync::MutexGuard<'_, CommandState> {
        let mut commands = self.commands.lock().expect("commands lock");
        commands.expire_pending(now, |record| self.publish_result(record));
        commands
    }

    fn handle_result_event(&self, result: &ResultBody) {
        let mut commands = self.commands_at(self.clock.now_ms());
        let Some(record) = commands.finish_status(&result.command_id, &result.status) else {
            return;
        };
        self.publish_result(record);
    }

    fn publish_result(&self, record: &CommandRecord) {
        let snapshot = self.last_snapshot.lock().expect("snapshot projection lock");
        let (epoch, revision) = match snapshot.as_ref() {
            Some(snapshot) => (&snapshot.epoch, &snapshot.revision),
            None => (&record.expected_epoch, &record.expected_revision),
        };
        self.events
            .push_command_result(epoch, revision, &record.command_id, &record.status);
    }

    /// Total events published since startup, including those evicted from the replay ring.
    pub fn event_count(&self) -> u64 {
        self.events.inner.lock().expect("event hub lock").next_id
    }

    fn check_auth_rate(&self, bucket: &str) -> Result<(), ApiError> {
        let now = self.clock.now_ms();
        self.rate
            .lock()
            .expect("rate lock")
            .check_and_record(bucket, now, AUTH_RATE_LIMIT, AUTH_RATE_WINDOW_MS)
            .map_err(|retry_ms| {
                ApiError::rate_limited("Too many requests.")
                    .with_retry_after(retry_ms.div_ceil(1000))
            })
    }

    fn clear_auth_rate(&self, bucket: &str) {
        self.rate.lock().expect("rate lock").clear(bucket);
    }

    fn check_remote_rate(
        &self,
        bucket: &str,
        principal: &str,
        limit: usize,
        window_ms: u64,
    ) -> Result<(), ApiError> {
        let key = format!("remote:{bucket}:{principal}");
        let now = self.clock.now_ms();
        self.rate
            .lock()
            .expect("rate lock")
            .check_and_record(&key, now, limit, window_ms)
            .map_err(|retry_ms| {
                ApiError::rate_limited("Too many requests.")
                    .with_retry_after(retry_ms.div_ceil(1000))
            })
    }

    fn clear_remote_rate(&self, bucket: &str, principal: &str) {
        let key = format!("remote:{bucket}:{principal}");
        self.rate.lock().expect("rate lock").clear(&key);
    }
}

fn spawn_event_pump(state: &Arc<AppState>) {
    let weak = Arc::downgrade(state);
    let mut rx = state.ipc.subscribe();
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(COMMAND_POLL_INTERVAL);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut polls = stream::FuturesUnordered::new();
        let mut polling = HashSet::new();
        loop {
            tokio::select! {
                event = rx.recv() => {
                    let (Some(state), Some(event)) = (weak.upgrade(), event) else { break };
                    state.handle_board_event(event);
                }
                _ = timer.tick() => {
                    let Some(state) = weak.upgrade() else { break };
                    let commands = state.commands_at(state.clock.now_ms());
                    if commands.pending.is_empty() || !state.ipc.is_connected() {
                        continue;
                    }
                    // A stalled lookup cannot stall expiry or unsolicited results.
                    // Never queue a second query for the same board command.
                    for &id in commands.pending.values() {
                        if polling.len() >= MAX_PENDING_COMMANDS {
                            break;
                        }
                        let record = &commands.records[&id];
                        if record.in_flight || !polling.insert(id) {
                            continue;
                        }
                        let ipc = state.ipc.clone();
                        polls.push(async move { (id, ipc.command_status(id).await) });
                    }
                }
                Some((id, outcome)) = polls.next(), if !polls.is_empty() => {
                    polling.remove(&id);
                    let Some(state) = weak.upgrade() else { break };
                    // A query failure is not a command outcome. Reconcile on the
                    // next tick (including after reconnect), never redispatch.
                    if let Ok(result) = outcome {
                        state.handle_result_event(&result);
                    }
                }
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------

fn apply_security_headers(path: &str, mut response: Response, html_csp: &HeaderValue) -> Response {
    let html_response = static_csp::is_html(
        response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
    ) || (response.status() == StatusCode::NOT_MODIFIED
        && static_csp::is_html_path(path));
    let headers = response.headers_mut();
    let csp = if html_response {
        html_csp.clone()
    } else {
        HeaderValue::from_static(static_csp::STRICT)
    };
    headers.insert(HeaderName::from_static("content-security-policy"), csp);
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    headers.insert(
        HeaderName::from_static("strict-transport-security"),
        HeaderValue::from_static("max-age=63072000"),
    );
    if path.starts_with("/v1/") || path == "/healthz" {
        headers.insert(
            HeaderName::from_static("cache-control"),
            HeaderValue::from_static("no-store"),
        );
    } else if !headers.contains_key("cache-control") {
        headers.insert(
            HeaderName::from_static("cache-control"),
            HeaderValue::from_static("no-cache"),
        );
    }
    response
}

fn validate_host_origin(state: &AppState, req: &Request) -> Result<(), ApiError> {
    let headers = req.headers();
    let host_values: Vec<&HeaderValue> = headers.get_all(HOST).iter().collect();
    if host_values.len() != 1 {
        return Err(ApiError::invalid_request("Host validation failed."));
    }
    let host = host_values[0]
        .to_str()
        .map_err(|_| ApiError::invalid_request("Host validation failed."))?;
    if host.is_empty()
        || host.len() > 255
        || host
            .bytes()
            .any(|byte| byte <= 0x20 || matches!(byte, b'/' | b'@' | b'\\'))
    {
        return Err(ApiError::invalid_request("Host validation failed."));
    }
    let host_lower = host.to_ascii_lowercase();
    if !state
        .config
        .allowed_hosts
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&host_lower))
    {
        return Err(ApiError::invalid_request("Host validation failed."));
    }

    let origin_values: Vec<&HeaderValue> = headers.get_all(ORIGIN).iter().collect();
    if origin_values.len() > 1 {
        return Err(ApiError::forbidden("Origin validation failed."));
    }
    let mut origin_present = false;
    if let Some(value) = origin_values.first() {
        origin_present = true;
        let origin = value
            .to_str()
            .map_err(|_| ApiError::forbidden("Origin validation failed."))?;
        if origin.is_empty() || origin.len() > 512 {
            return Err(ApiError::forbidden("Origin validation failed."));
        }
        let normalized = origin.to_ascii_lowercase();
        if !state
            .config
            .allowed_origins
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&normalized))
        {
            return Err(ApiError::forbidden("Origin validation failed."));
        }
    }
    if let Some(value) = headers.get(HeaderName::from_static("sec-fetch-site")) {
        let site = value
            .to_str()
            .map_err(|_| ApiError::forbidden("Origin validation failed."))?;
        if !matches!(site, "same-origin" | "none") {
            return Err(ApiError::forbidden("Origin validation failed."));
        }
    }
    let method = req.method();
    let path = req.uri().path();
    if matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) && path.starts_with("/v1/")
        && !path.starts_with("/v1/machine")
        && !origin_present
    {
        return Err(ApiError::forbidden("Origin validation failed."));
    }
    Ok(())
}

fn validate_body_framing(state: &AppState, req: &Request) -> Result<(), ApiError> {
    let path = req.uri().path();
    if !path.starts_with("/v1/") {
        return Ok(());
    }
    let headers = req.headers();
    let lengths: Vec<&HeaderValue> = headers.get_all(CONTENT_LENGTH).iter().collect();
    if lengths.len() > 1 {
        return Err(validation_error());
    }
    if let Some(value) = lengths.first() {
        let text = value.to_str().map_err(|_| validation_error())?;
        let length: u64 = text.parse().map_err(|_| validation_error())?;
        if length > state.config.max_general_body_bytes as u64 {
            return Err(ApiError::invalid_request(
                "Request body exceeds the payload budget.",
            ));
        }
        if req.method() == Method::GET && length > 0 {
            return Err(validation_error());
        }
    }
    if req.method() == Method::GET {
        if headers.contains_key(TRANSFER_ENCODING) {
            return Err(validation_error());
        }
        if req
            .body()
            .size_hint()
            .upper()
            .map(|upper| upper > 0)
            .unwrap_or(false)
        {
            return Err(validation_error());
        }
    }
    Ok(())
}

async fn security_gate(
    State((state, html_csp)): State<(Arc<AppState>, HeaderValue)>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    if let Err(error) = validate_host_origin(&state, &req) {
        return apply_security_headers(&path, error.into_response(), &html_csp);
    }
    if let Err(error) = validate_body_framing(&state, &req) {
        return apply_security_headers(&path, error.into_response(), &html_csp);
    }
    let Ok(_request_permit) = state.request_slots.clone().try_acquire_owned() else {
        return apply_security_headers(
            &path,
            ApiError::unavailable("The board is disconnected or busy.").into_response(),
            &html_csp,
        );
    };
    let is_sse = req.method() == Method::GET && path == "/v1/events";
    let response = if is_sse {
        next.run(req).await
    } else {
        match tokio::time::timeout(state.config.request_timeout, next.run(req)).await {
            Ok(response) => response,
            Err(_) => ApiError::unavailable("Request timed out.").into_response(),
        }
    };
    apply_security_headers(&path, response, &html_csp)
}

fn extract_session_token(headers: &HeaderMap) -> Result<Option<String>, ApiError> {
    let mut token: Option<String> = None;
    for value in headers.get_all(COOKIE).iter() {
        let text = value.to_str().map_err(|_| validation_error())?;
        for segment in text.split(';') {
            let segment = segment.trim();
            if segment.is_empty() {
                continue;
            }
            let Some((name, value)) = segment.split_once('=') else {
                continue;
            };
            if name.trim() == SESSION_COOKIE_NAME {
                if token.is_some() {
                    return Err(validation_error());
                }
                let value = value.trim();
                if value.is_empty()
                    || value.len() > 128
                    || value.len() < 16
                    || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
                {
                    // Treat a malformed cookie as an invalid credential, not an input error.
                    return Ok(None);
                }
                token = Some(value.to_string());
            }
        }
    }
    Ok(token)
}

fn authenticate_headers(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AuthenticatedSession, ApiError> {
    let token = extract_session_token(headers)?
        .ok_or_else(|| ApiError::unauthenticated("Authentication is required."))?;
    state
        .auth
        .authenticate_session(&token)
        .ok_or_else(|| ApiError::unauthenticated("Authentication is required."))
}

fn require_csrf(headers: &HeaderMap, session: &AuthenticatedSession) -> Result<(), ApiError> {
    let values: Vec<&HeaderValue> = headers
        .get_all(HeaderName::from_static(CSRF_HEADER_NAME))
        .iter()
        .collect();
    if values.len() != 1 {
        return Err(ApiError::forbidden("CSRF validation failed."));
    }
    let provided = values[0]
        .to_str()
        .map_err(|_| ApiError::forbidden("CSRF validation failed."))?;
    if !AuthService::verify_csrf(session, provided) {
        return Err(ApiError::forbidden("CSRF validation failed."));
    }
    Ok(())
}

async fn browser_auth(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let session = match authenticate_headers(&state, req.headers()) {
        Ok(session) => session,
        Err(error) => return error.into_response(),
    };
    if matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) && let Err(error) = require_csrf(req.headers(), &session)
    {
        return error.into_response();
    }
    req.extensions_mut().insert(session);
    next.run(req).await
}

async fn machine_auth(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    if req.headers().contains_key(ORIGIN)
        || req
            .headers()
            .contains_key(HeaderName::from_static("sec-fetch-site"))
    {
        return ApiError::forbidden("Machine routes do not accept browser requests.")
            .into_response();
    }
    let expected = state.config.machine_token.as_deref();
    let authorization = req
        .headers()
        .get_all(axum::http::header::AUTHORIZATION)
        .iter()
        .collect::<Vec<_>>();
    if authorization.len() != 1 {
        return ApiError::unauthenticated("Authentication is required.").into_response();
    }
    let value = match authorization[0].to_str() {
        Ok(value) => value,
        Err(_) => return ApiError::unauthenticated("Authentication is required.").into_response(),
    };
    let Some(token) = value.strip_prefix("Bearer ") else {
        return ApiError::unauthenticated("Authentication is required.").into_response();
    };
    let Some(expected) = expected else {
        return ApiError::unauthenticated("Authentication is required.").into_response();
    };
    if !crate::auth::constant_time_eq(token.as_bytes(), expected.as_bytes()) {
        return ApiError::unauthenticated("Authentication is required.").into_response();
    }
    next.run(req).await
}

// ---------------------------------------------------------------------------
// Body parsing helper
// ---------------------------------------------------------------------------

async fn read_json_body(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
) -> Result<StrictJson, ApiError> {
    let content_types: Vec<&HeaderValue> = headers.get_all(CONTENT_TYPE).iter().collect();
    if content_types.len() != 1 {
        return Err(validation_error());
    }
    let content_type = content_types[0].to_str().map_err(|_| validation_error())?;
    let mut parts = content_type.split(';');
    let essence = parts.next().unwrap_or("").trim();
    if !essence.eq_ignore_ascii_case("application/json") {
        return Err(validation_error());
    }
    for parameter in parts {
        let parameter = parameter.trim();
        if !parameter.is_empty() && !parameter.eq_ignore_ascii_case("charset=utf-8") {
            return Err(validation_error());
        }
    }
    let lengths: Vec<&HeaderValue> = headers.get_all(CONTENT_LENGTH).iter().collect();
    if lengths.len() > 1 {
        return Err(validation_error());
    }
    if let Some(value) = lengths.first() {
        let text = value.to_str().map_err(|_| validation_error())?;
        let length: u64 = text.parse().map_err(|_| validation_error())?;
        if length > limit as u64 {
            return Err(ApiError::invalid_request(
                "Request body exceeds the payload budget.",
            ));
        }
    }
    let bytes: Bytes = axum::body::to_bytes(body, limit)
        .await
        .map_err(|_| ApiError::invalid_request("Request body exceeds the payload budget."))?;
    if bytes.is_empty() {
        return Err(ApiError::invalid_request("Request body is required."));
    }
    ipc_client::parse_strict_json(&bytes).map_err(|_| validation_error())
}

// ---------------------------------------------------------------------------
// Browser API handlers
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct SessionResponse {
    features: &'static [&'static str],
}

async fn get_session() -> Result<Response, ApiError> {
    Ok(json_response(
        StatusCode::OK,
        &SessionResponse {
            features: LOCAL_FEATURES,
        },
    ))
}

#[derive(Serialize)]
struct SnapshotResponse<'a> {
    epoch: &'a str,
    revision: &'a Revision,
    areas: &'a [crate::ipc_client::Area],
    devices: &'a [Device],
    descriptors: &'a [Descriptor],
    observations: &'a [Observation],
}

async fn get_snapshot(State(state): State<Arc<AppState>>) -> Result<Response, ApiError> {
    let snapshot = state
        .ipc
        .snapshot()
        .ok_or_else(|| ApiError::unavailable("The board is disconnected or busy."))?;
    let response = SnapshotResponse {
        epoch: &snapshot.epoch,
        revision: &snapshot.revision,
        areas: &snapshot.areas,
        devices: &snapshot.devices,
        descriptors: &snapshot.descriptors,
        observations: &snapshot.observations,
    };
    Ok(json_response(StatusCode::OK, &response))
}

fn parse_last_event_id(headers: &HeaderMap) -> Result<Option<String>, ApiError> {
    let values: Vec<&HeaderValue> = headers
        .get_all(HeaderName::from_static("last-event-id"))
        .iter()
        .collect();
    if values.len() > 1 {
        return Err(validation_error());
    }
    let Some(value) = values.first() else {
        return Ok(None);
    };
    let text = value.to_str().map_err(|_| validation_error())?;
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    if text.len() > 128 || !text.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(validation_error());
    }
    Ok(Some(text.to_string()))
}

async fn get_events(
    State(state): State<Arc<AppState>>,
    Extension(_session): Extension<AuthenticatedSession>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let last_event_id = parse_last_event_id(&headers)?;
    let permit = state
        .sse_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::unavailable("Too many event streams."))?;
    let fallback_state = state.clone();
    let subscription = state
        .events
        .subscribe(last_event_id.as_deref(), move |event_id| {
            let snapshot = fallback_state.ipc.snapshot()?;
            let changes = full_state_changes(&snapshot);
            if changes.is_empty() {
                None
            } else {
                Some(build_delta_data(
                    event_id,
                    &snapshot.epoch,
                    &snapshot.revision,
                    changes,
                ))
            }
        });
    let replay = subscription.replay;
    let last_sent = subscription.last_sent;
    let replay_stream = stream::iter(
        replay
            .into_iter()
            .map(|event| Ok::<Event, Infallible>(sse_event_to_axum(event))),
    );
    let live_stream = stream::unfold(
        (subscription.rx, last_sent, permit),
        |(mut rx, mut last_sent, permit)| async move {
            loop {
                match rx.recv().await {
                    Ok(event) => {
                        if event.id_number <= last_sent {
                            continue;
                        }
                        last_sent = event.id_number;
                        let sse = sse_event_to_axum(event);
                        return Some((Ok::<Event, Infallible>(sse), (rx, last_sent, permit)));
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => return None,
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        },
    );
    let combined = replay_stream.chain(live_stream);
    let response = Sse::new(combined)
        .keep_alive(
            KeepAlive::new()
                .interval(std::time::Duration::from_secs(15))
                .text("keep-alive"),
        )
        .into_response();
    Ok(response)
}

#[derive(Serialize)]
struct CommandResponse<'a> {
    command_id: &'a str,
    status: &'a str,
}

fn command_error_exit_value(status: &str) -> Option<ApiError> {
    match status {
        "failed" => Some(ApiError::unavailable("The board is disconnected or busy.")),
        "rejected" => Some(ApiError::forbidden(
            "The principal is not allowed to perform this operation.",
        )),
        "expired" | "conflict" => Some(ApiError::conflict(
            "The target revision or command ID conflicts.",
        )),
        _ => None,
    }
}

fn command_accepted_response(command_id: &str, status: &str) -> Response {
    json_response(
        StatusCode::ACCEPTED,
        &CommandResponse { command_id, status },
    )
}

fn is_hvac_target(target: &str, descriptor: Option<&Descriptor>) -> bool {
    if descriptor.is_some_and(|descriptor| {
        matches!(
            descriptor.kind.as_str(),
            "climate_mode" | "target_temperature" | "fan_mode"
        )
    }) {
        return true;
    }
    let lower = target.to_ascii_lowercase();
    lower.contains("climate")
        || lower.contains("hvac")
        || lower.contains("target_temperature")
        || lower.contains("fan_mode")
}

const MACHINE_ACTION_VALUES: &[&str] = &["start", "pause", "stop"];

fn validate_command_value(value: &TypedValue, descriptor: &Descriptor) -> Result<(), ApiError> {
    if descriptor.access == "read"
        || matches!(
            descriptor.kind.as_str(),
            "remaining_time"
                | "machine_state"
                | "machine_remote_control"
                | "device_status"
                | "wan_status"
                | "client_count"
                | "port_state"
                | "link_speed"
                | "recording_state"
                | "event"
        )
    {
        return Err(ApiError::forbidden(
            "The principal is not allowed to perform this operation.",
        ));
    }
    let unit = descriptor.unit.as_str();
    let valid = match unit {
        "boolean" | "symbol"
            if descriptor.access == "action" && matches!(value, TypedValue::Null) =>
        {
            true
        }
        "boolean" => matches!(value, TypedValue::Bool(_)),
        "percent" | "tenths_c" | "mired" | "lux" | "Wh" | "seconds" | "count" | "Mbps" => {
            match value {
                TypedValue::Int(number) => {
                    let min_ok = descriptor.min.map(|min| *number >= min).unwrap_or(true);
                    let max_ok = descriptor.max.map(|max| *number <= max).unwrap_or(true);
                    min_ok && max_ok
                }
                _ => false,
            }
        }
        "rgb" => matches!(value, TypedValue::Rgb(_)),
        "symbol" => match value {
            TypedValue::Str(symbol) => descriptor
                .enum_values
                .as_ref()
                .map(|values| values.contains(symbol))
                .unwrap_or(!symbol.is_empty()),
            _ => false,
        },
        _ => false,
    };
    let kind_valid = match descriptor.kind.as_str() {
        "machine_action" => match value {
            TypedValue::Str(symbol) => {
                MACHINE_ACTION_VALUES.contains(&symbol.as_str())
                    && descriptor
                        .enum_values
                        .as_ref()
                        .is_none_or(|values| values.contains(symbol))
            }
            _ => false,
        },
        "wrinkle_prevention" | "sanitize" => matches!(value, TypedValue::Bool(_)),
        _ => true,
    };
    if valid && kind_valid {
        Ok(())
    } else {
        Err(ApiError::invalid_value("The capability value is invalid."))
    }
}

async fn post_command(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<AuthenticatedSession>,
    req: Request,
) -> Result<Response, ApiError> {
    let (parts, body) = req.into_parts();
    let value = read_json_body(&parts.headers, body, state.config.max_command_body_bytes).await?;
    let request = parse_command_request_value(value).map_err(|_| validation_error())?;
    let snapshot = state.ipc.snapshot();
    let now = state.clock.now_ms();
    let outcome =
        state
            .commands_at(now)
            .begin(&session.principal, &request, snapshot.as_deref(), now);
    match outcome {
        BeginOutcome::Conflict => {
            return Err(ApiError::conflict(
                "The target revision or command ID conflicts.",
            ));
        }
        BeginOutcome::Busy => {
            return Err(ApiError::unavailable("The board is disconnected or busy."));
        }
        BeginOutcome::RateLimited(retry_ms) => {
            return Err(ApiError::rate_limited("Too many requests.")
                .with_retry_after(retry_ms.div_ceil(1000)));
        }
        BeginOutcome::StoredOk { command_id, status } => {
            return Ok(command_accepted_response(&command_id, &status));
        }
        BeginOutcome::Error(error) => return Err(error),
        BeginOutcome::Proceed => {}
    }

    let ipc_body = EnvelopeBody::Command(CommandBody {
        command_id: request.command_id.clone(),
        target: request.target,
        value: request.value,
        expected_epoch: request.expected_epoch,
        expected_revision: request.expected_revision,
    });
    let mut attempt = CommandAttempt {
        commands: &state.commands,
        command_id: Some(&request.command_id),
    };
    let reply = state.ipc.request(ipc_body).await;
    attempt.command_id = None;
    match reply {
        Ok(envelope) => {
            let EnvelopeBody::Result(result) = envelope.body else {
                state
                    .commands
                    .lock()
                    .expect("commands lock")
                    .mark_unknown(&request.command_id);
                return Ok(command_accepted_response(&request.command_id, "unknown"));
            };
            state.handle_result_event(&result);
            if let Some(error) = command_error_exit_value(&result.status) {
                return Err(error);
            }
            Ok(command_accepted_response(
                &request.command_id,
                &result.status,
            ))
        }
        Err(IpcCallError::NotConnected) => {
            state
                .commands
                .lock()
                .expect("commands lock")
                .cancel(&request.command_id);
            Err(ApiError::unavailable("The board is disconnected or busy."))
        }
        Err(IpcCallError::SentUncertain) | Err(IpcCallError::Protocol(_)) => {
            state
                .commands
                .lock()
                .expect("commands lock")
                .mark_unknown(&request.command_id);
            Ok(command_accepted_response(&request.command_id, "unknown"))
        }
        Err(IpcCallError::Remote { code, .. }) => {
            let error = ApiError::from_remote_code(&code);
            state
                .commands
                .lock()
                .expect("commands lock")
                .finish_error(&request.command_id, error.clone());
            Err(error)
        }
    }
}

async fn get_command(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    validate_id(&id)?;
    let commands = state.commands_at(state.clock.now_ms());
    let record = commands
        .lookup_scoped(&id, &session.principal)
        .ok_or_else(|| {
            ApiError::forbidden("The principal is not allowed to perform this operation.")
        })?;
    Ok(json_response(
        StatusCode::OK,
        &CommandResponse {
            command_id: &record.command_id,
            status: &record.status,
        },
    ))
}

#[derive(Serialize)]
pub(crate) struct HistoryResponse<Row = HistoryRow> {
    pub(crate) capability: String,
    pub(crate) resolution: String,
    pub(crate) cursor: Option<String>,
    pub(crate) rows: Vec<Row>,
}

async fn get_history(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<AuthenticatedSession>,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    if session.principal != OWNER_PRINCIPAL {
        return Err(ApiError::forbidden(
            "The principal is not allowed to perform this operation.",
        ));
    }
    let query = parse_history_query(query.as_deref()).map_err(|_| validation_error())?;
    if !ipc_client::valid_hex32(&query.capability) {
        return Err(validation_error());
    }
    let (rows, cursor) = state
        .ipc
        .query_history(
            &query.capability,
            query.start_utc_ms as u64,
            query.end_utc_ms as u64,
            &query.resolution,
            query.cursor,
        )
        .await
        .map_err(ApiError::from_ipc)?;
    let response = HistoryResponse {
        capability: query.capability,
        resolution: query.resolution,
        cursor,
        rows,
    };
    Ok(json_response(StatusCode::OK, &response))
}

async fn get_discovery(State(state): State<Arc<AppState>>) -> Result<Response, ApiError> {
    let (candidates, ignored, pending_locators) = tokio::try_join!(
        state.ipc.candidates(),
        state.ipc.ignored(),
        state.ipc.pending_locators(),
    )
    .map_err(ApiError::from_ipc)?;
    Ok(json_response(
        StatusCode::OK,
        &DiscoveryResponse {
            candidates,
            ignored,
            pending_locators,
        },
    ))
}

#[derive(Serialize)]
struct DiscoveryResponse {
    candidates: Vec<Candidate>,
    ignored: Vec<Candidate>,
    pending_locators: Vec<ipc_client::PendingLocator>,
}

async fn post_discovery_scan(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Result<Response, ApiError> {
    let (parts, body) = req.into_parts();
    let value = read_json_body(&parts.headers, body, state.config.max_general_body_bytes).await?;
    let map = parse_json_object(value).map_err(|_| validation_error())?;
    ensure_only_fields(&map, &[]).map_err(|_| validation_error())?;
    finish_fields(map).map_err(|_| validation_error())?;
    let response = state
        .ipc
        .request(EnvelopeBody::Discovery(DiscoveryBody::Scan {
            integrations: None,
        }))
        .await
        .map_err(ApiError::from_ipc)?;
    let scan_id = match response.body {
        EnvelopeBody::Discovery(DiscoveryBody::ScanStarted { scan_id, .. }) => scan_id,
        _ => return Err(protocol_error()),
    };
    Ok(json_response(
        StatusCode::ACCEPTED,
        &ScanResponse { scan_id },
    ))
}

#[derive(Serialize)]
struct ScanResponse {
    scan_id: String,
}

async fn post_discovery_ignore(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    req: Request,
) -> Result<Response, ApiError> {
    validate_id(&id)?;
    let (parts, body) = req.into_parts();
    let value = read_json_body(&parts.headers, body, state.config.max_general_body_bytes).await?;
    let mut map = parse_json_object(value).map_err(|_| validation_error())?;
    ensure_only_fields(&map, &["ignored"]).map_err(|_| validation_error())?;
    let ignored =
        take_field(&mut map, "ignored", parse_json_bool).map_err(|_| validation_error())?;
    finish_fields(map).map_err(|_| validation_error())?;
    state
        .ipc
        .set_ignore(&id, ignored)
        .await
        .map_err(ApiError::from_ipc)?;
    Ok(json_response(
        StatusCode::OK,
        &IgnoreResponse {
            candidate_id: &id,
            ignored,
        },
    ))
}

#[derive(Serialize)]
struct IgnoreResponse<'a> {
    candidate_id: &'a str,
    ignored: bool,
}

async fn post_confirm_locator(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<AuthenticatedSession>,
    req: Request,
) -> Result<Response, ApiError> {
    if session.principal != OWNER_PRINCIPAL {
        return Err(ApiError::forbidden(
            "The principal is not allowed to perform this operation.",
        ));
    }
    let (parts, body) = req.into_parts();
    let value = read_json_body(&parts.headers, body, state.config.max_general_body_bytes).await?;
    let locator = ipc_client::LocatorConfirmation::parse(value).map_err(|_| validation_error())?;
    state
        .ipc
        .confirm_locator(locator)
        .await
        .map_err(ApiError::from_ipc)?;
    Ok(json_response(StatusCode::OK, &json!({ "confirmed": true })))
}

#[derive(Serialize)]
struct SetupResponse {
    setup_id: String,
    step: SetupStep,
}

#[derive(Serialize)]
struct SetupCancelResponse {
    setup_id: String,
    cancelled: bool,
}

async fn post_setup(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Result<Response, ApiError> {
    let (parts, body) = req.into_parts();
    let value = read_json_body(&parts.headers, body, state.config.max_general_body_bytes).await?;
    let mut map = parse_json_object(value).map_err(|_| validation_error())?;
    ensure_only_fields(&map, &["integration", "candidate_id"]).map_err(|_| validation_error())?;
    let integration =
        take_field(&mut map, "integration", parse_json_string).map_err(|_| validation_error())?;
    if !ipc_client::valid_integration_id(&integration) {
        return Err(validation_error());
    }
    let candidate_id =
        take_field(&mut map, "candidate_id", parse_json_id).map_err(|_| validation_error())?;
    finish_fields(map).map_err(|_| validation_error())?;
    let response = state
        .ipc
        .request(EnvelopeBody::Setup(SetupBody::Start {
            integration,
            candidate_id,
        }))
        .await
        .map_err(ApiError::from_ipc)?;
    let (setup_id, step) = match response.body {
        EnvelopeBody::Setup(SetupBody::Step { setup_id, step }) => (setup_id, step),
        _ => return Err(protocol_error()),
    };
    Ok(json_response(
        StatusCode::OK,
        &SetupResponse { setup_id, step },
    ))
}

async fn post_setup_step(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    req: Request,
) -> Result<Response, ApiError> {
    validate_id(&id)?;
    let (parts, body) = req.into_parts();
    let value = read_json_body(&parts.headers, body, state.config.max_general_body_bytes).await?;
    let mut map = parse_json_object(value).map_err(|_| validation_error())?;
    ensure_only_fields(&map, &["step_token", "input"]).map_err(|_| validation_error())?;
    let step_token =
        take_field(&mut map, "step_token", parse_json_id).map_err(|_| validation_error())?;
    let input =
        take_field(&mut map, "input", parse_setup_input_value).map_err(|_| validation_error())?;
    finish_fields(map).map_err(|_| validation_error())?;
    let response = state
        .ipc
        .request(EnvelopeBody::Setup(SetupBody::Advance {
            setup_id: id.clone(),
            step_token,
            input,
        }))
        .await
        .map_err(|error| match error {
            IpcCallError::Remote { code, .. } if code == "conflict" => ApiError::conflict(
                "This setup step expired or is no longer current. Cancel and restart setup. For a discovered device, scan again first.",
            ),
            other => ApiError::from_ipc(other),
        })?;
    let (setup_id, step) = match response.body {
        EnvelopeBody::Setup(SetupBody::Step { setup_id, step }) => (setup_id, step),
        _ => return Err(protocol_error()),
    };
    if setup_id != id {
        return Err(protocol_error());
    }
    Ok(json_response(
        StatusCode::OK,
        &SetupResponse { setup_id, step },
    ))
}

async fn delete_setup(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    validate_id(&id)?;
    let response = state
        .ipc
        .request(EnvelopeBody::Setup(SetupBody::Cancel {
            setup_id: id.clone(),
        }))
        .await
        .map_err(ApiError::from_ipc)?;
    match response.body {
        EnvelopeBody::Setup(SetupBody::Cancel { setup_id }) if setup_id == id => {}
        EnvelopeBody::Setup(SetupBody::Step { setup_id, .. }) if setup_id == id => {}
        _ => return Err(protocol_error()),
    }
    Ok(json_response(
        StatusCode::OK,
        &SetupCancelResponse {
            setup_id: id,
            cancelled: true,
        },
    ))
}

#[derive(Serialize)]
struct InstancesResponse {
    instances: Vec<InstanceView>,
}

async fn get_instances(State(state): State<Arc<AppState>>) -> Result<Response, ApiError> {
    let instances = state
        .ipc
        .list_instances()
        .await
        .map_err(ApiError::from_ipc)?
        .into_iter()
        .map(InstanceView::from)
        .collect();
    Ok(json_response(
        StatusCode::OK,
        &InstancesResponse { instances },
    ))
}

#[derive(Serialize)]
struct InstancePatchResponse {
    instance: InstanceView,
}

async fn patch_instance(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    req: Request,
) -> Result<Response, ApiError> {
    if !ipc_client::valid_hex32(&id) {
        return Err(validation_error());
    }
    let (parts, body) = req.into_parts();
    let value = read_json_body(&parts.headers, body, state.config.max_general_body_bytes).await?;
    let patch = InstancePatch::parse(value, parse_hex32).map_err(|_| validation_error())?;
    let instance = state
        .ipc
        .patch_instance(&id, patch)
        .await
        .map_err(ApiError::from_ipc)?
        .into();
    Ok(json_response(
        StatusCode::OK,
        &InstancePatchResponse { instance },
    ))
}

async fn get_rules(State(state): State<Arc<AppState>>) -> Result<Response, ApiError> {
    let page = state.ipc.list_rules().await.map_err(ApiError::from_ipc)?;
    Ok(json_response(StatusCode::OK, &page))
}

async fn put_rule(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    req: Request,
) -> Result<Response, ApiError> {
    let (parts, body) = req.into_parts();
    let value = read_json_body(&parts.headers, body, state.config.max_general_body_bytes).await?;
    let mut map = parse_json_object(value).map_err(|_| validation_error())?;
    ensure_only_fields(&map, &["expected_revision", "rule"]).map_err(|_| validation_error())?;
    let expected_revision = take_field(&mut map, "expected_revision", parse_json_revision)
        .map_err(|_| validation_error())?;
    let rule = take_field(&mut map, "rule", parse_rule_value).map_err(|_| validation_error())?;
    finish_fields(map).map_err(|_| validation_error())?;
    if rule.id != id {
        return Err(validation_error());
    }
    let updated = state
        .ipc
        .put_rule(&id, rule, expected_revision)
        .await
        .map_err(ApiError::from_ipc)?;
    Ok(json_response(StatusCode::OK, &updated))
}

#[derive(Serialize)]
struct RuleDeleteResponse {
    id: String,
    deleted: bool,
}

async fn delete_rule(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    req: Request,
) -> Result<Response, ApiError> {
    if !ipc_client::valid_rule_id(&id) {
        return Err(validation_error());
    }
    let (parts, body) = req.into_parts();
    let value = read_json_body(&parts.headers, body, state.config.max_general_body_bytes).await?;
    let mut map = parse_json_object(value).map_err(|_| validation_error())?;
    ensure_only_fields(&map, &["expected_revision"]).map_err(|_| validation_error())?;
    let expected_revision = take_field(&mut map, "expected_revision", parse_json_revision)
        .map_err(|_| validation_error())?;
    finish_fields(map).map_err(|_| validation_error())?;
    state
        .ipc
        .delete_rule(&id, expected_revision)
        .await
        .map_err(ApiError::from_ipc)?;
    Ok(json_response(
        StatusCode::OK,
        &RuleDeleteResponse { id, deleted: true },
    ))
}

// ---------------------------------------------------------------------------
// Authentication handlers
// ---------------------------------------------------------------------------

async fn auth_session_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let token = extract_session_token(&headers)?;
    let session = token
        .as_deref()
        .and_then(|token| state.auth.authenticate_session(token));
    let response = match session {
        Some(session) => AuthStatusResponse {
            authenticated: true,
            enrolled: state.auth.is_enrolled(),
            principal: Some(session.principal),
            csrf_token: Some(session.csrf_token),
        },
        None => AuthStatusResponse {
            authenticated: false,
            enrolled: state.auth.is_enrolled(),
            principal: None,
            csrf_token: None,
        },
    };
    Ok(json_response(StatusCode::OK, &response))
}

#[derive(Serialize)]
struct AuthStatusResponse {
    authenticated: bool,
    enrolled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    principal: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    csrf_token: Option<String>,
}

#[derive(Serialize)]
struct AuthSessionResponse {
    authenticated: bool,
    principal: String,
    csrf_token: String,
}

fn auth_error_to_api(error: AuthError) -> ApiError {
    match error {
        AuthError::InvalidCode | AuthError::CodeExpired => {
            ApiError::unauthenticated("The enrollment code is invalid or expired.")
        }
        AuthError::VerificationFailed => ApiError::unauthenticated("Authentication failed."),
        AuthError::RegistrationInvalid => {
            ApiError::invalid_request("The credential response was rejected.")
        }
        AuthError::AlreadyEnrolled => ApiError::conflict("An owner passkey is already enrolled."),
        AuthError::NotEnrolled => ApiError::conflict("No owner passkey is enrolled."),
        AuthError::CeremonyInvalid | AuthError::CeremonyExpired => {
            ApiError::invalid_request("The authentication ceremony is invalid or expired.")
        }
        AuthError::TooManyCeremonies => {
            ApiError::rate_limited("Too many pending authentication ceremonies.")
        }
        AuthError::RemoteNotConfigured | AuthError::RemoteCredentialMissing => {
            ApiError::conflict("Remote control is not configured.")
        }
        AuthError::RemotePrincipalMismatch => {
            ApiError::forbidden("The principal is not allowed to perform this operation.")
        }
        AuthError::RemoteChallengeInvalid | AuthError::RemoteChallengeExpired => {
            ApiError::invalid_request("The remote challenge is invalid or expired.")
        }
        AuthError::RemoteTooManyChallenges => {
            ApiError::rate_limited("Too many pending remote challenges.")
        }
        AuthError::RemoteVerificationFailed => {
            ApiError::unauthenticated("Remote verification failed.")
        }
        AuthError::Entropy | AuthError::StateStore(_) | AuthError::Configuration(_) => {
            ApiError::unavailable("Authentication state is unavailable.")
        }
    }
}

fn session_info_response(state: &AppState, info: SessionInfo) -> Response {
    let cookie = AuthService::session_cookie(&info.token, state.auth.session_max_age_secs());
    let body = AuthSessionResponse {
        authenticated: true,
        principal: info.principal,
        csrf_token: info.csrf_token,
    };
    with_set_cookie(json_response(StatusCode::OK, &body), cookie)
}

fn parse_code_body(value: StrictJson) -> Result<String, ApiError> {
    let mut map = parse_json_object(value).map_err(|_| validation_error())?;
    ensure_only_fields(&map, &["code"]).map_err(|_| validation_error())?;
    let code = take_field(&mut map, "code", parse_json_string).map_err(|_| validation_error())?;
    finish_fields(map).map_err(|_| validation_error())?;
    if code.is_empty() || code.len() > 256 {
        return Err(validation_error());
    }
    Ok(code)
}

fn parse_credential_body(
    value: StrictJson,
    id_field: &str,
) -> Result<(String, serde_json::Value), ApiError> {
    let mut map = parse_json_object(value).map_err(|_| validation_error())?;
    ensure_only_fields(&map, &[id_field, "credential"]).map_err(|_| validation_error())?;
    let id = take_field(&mut map, id_field, parse_json_id).map_err(|_| validation_error())?;
    let credential = take_field(&mut map, "credential", |value| {
        Ok(strict_to_serde_json(value))
    })
    .map_err(|_| validation_error())?;
    finish_fields(map).map_err(|_| validation_error())?;
    Ok((id, credential))
}

async fn post_enroll_start(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Result<Response, ApiError> {
    state.check_auth_rate("auth-enroll")?;
    let (parts, body) = req.into_parts();
    let value = read_json_body(&parts.headers, body, state.config.max_auth_body_bytes).await?;
    let code = parse_code_body(value)?;
    let ceremony = state
        .auth
        .start_enrollment(&code)
        .map_err(auth_error_to_api)?;
    Ok(json_response(StatusCode::OK, &ceremony))
}

async fn post_enroll_finish(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Result<Response, ApiError> {
    state.check_auth_rate("auth-enroll")?;
    let (parts, body) = req.into_parts();
    let value = read_json_body(&parts.headers, body, state.config.max_auth_body_bytes).await?;
    let (ceremony_id, credential_value) = parse_credential_body(value, "ceremony_id")?;
    let credential: RegisterPublicKeyCredential = serde_json::from_value(credential_value)
        .map_err(|_| ApiError::invalid_request("The credential response was rejected."))?;
    let info = state
        .auth
        .finish_enrollment(&ceremony_id, credential)
        .map_err(auth_error_to_api)?;
    state.clear_auth_rate("auth-enroll");
    Ok(session_info_response(&state, info))
}

async fn post_login_start(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Result<Response, ApiError> {
    state.check_auth_rate("auth-login")?;
    let (parts, body) = req.into_parts();
    let value = read_json_body(&parts.headers, body, state.config.max_auth_body_bytes).await?;
    let map = parse_json_object(value).map_err(|_| validation_error())?;
    ensure_only_fields(&map, &[]).map_err(|_| validation_error())?;
    finish_fields(map).map_err(|_| validation_error())?;
    let start = state.auth.start_login().map_err(auth_error_to_api)?;
    Ok(json_response(StatusCode::OK, &start))
}

async fn post_login_finish(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Result<Response, ApiError> {
    state.check_auth_rate("auth-login")?;
    let (parts, body) = req.into_parts();
    let value = read_json_body(&parts.headers, body, state.config.max_auth_body_bytes).await?;
    let (login_id, credential_value) = parse_credential_body(value, "login_id")?;
    let credential: PublicKeyCredential = serde_json::from_value(credential_value)
        .map_err(|_| ApiError::invalid_request("The credential response was rejected."))?;
    let info = state
        .auth
        .finish_login(&login_id, credential)
        .map_err(auth_error_to_api)?;
    state.clear_auth_rate("auth-login");
    Ok(session_info_response(&state, info))
}

async fn post_recovery_start(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Result<Response, ApiError> {
    state.check_auth_rate("auth-enroll")?;
    let (parts, body) = req.into_parts();
    let value = read_json_body(&parts.headers, body, state.config.max_auth_body_bytes).await?;
    let code = parse_code_body(value)?;
    let ceremony = state
        .auth
        .start_recovery(&code)
        .map_err(auth_error_to_api)?;
    Ok(json_response(StatusCode::OK, &ceremony))
}

async fn post_recovery_finish(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Result<Response, ApiError> {
    state.check_auth_rate("auth-enroll")?;
    let (parts, body) = req.into_parts();
    let value = read_json_body(&parts.headers, body, state.config.max_auth_body_bytes).await?;
    let (ceremony_id, credential_value) = parse_credential_body(value, "ceremony_id")?;
    let credential: RegisterPublicKeyCredential = serde_json::from_value(credential_value)
        .map_err(|_| ApiError::invalid_request("The credential response was rejected."))?;
    let info = state
        .auth
        .finish_recovery(&ceremony_id, credential)
        .map_err(auth_error_to_api)?;
    state.clear_auth_rate("auth-enroll");
    Ok(session_info_response(&state, info))
}

#[derive(Serialize)]
struct LogoutResponse {
    authenticated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    revoked: Option<usize>,
}

async fn post_logout(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Result<Response, ApiError> {
    let headers = req.headers().clone();
    let session = authenticate_headers(&state, &headers)?;
    require_csrf(&headers, &session)?;
    state.auth.revoke_session(&session.token);
    let response = json_response(
        StatusCode::OK,
        &LogoutResponse {
            authenticated: false,
            revoked: None,
        },
    );
    Ok(with_set_cookie(
        response,
        AuthService::clear_session_cookie(),
    ))
}

async fn post_revoke_sessions(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Result<Response, ApiError> {
    let headers = req.headers().clone();
    session_required_and_csrf(&state, &headers)?;
    let revoked = state.auth.revoke_all_sessions();
    let response = json_response(
        StatusCode::OK,
        &LogoutResponse {
            authenticated: false,
            revoked: Some(revoked),
        },
    );
    Ok(with_set_cookie(
        response,
        AuthService::clear_session_cookie(),
    ))
}

fn session_required_and_csrf(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AuthenticatedSession, ApiError> {
    let session = authenticate_headers(state, headers)?;
    require_csrf(headers, &session)?;
    Ok(session)
}

// ---------------------------------------------------------------------------
// Local remote-control administration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct RemotePolicyRequest {
    enabled: bool,
    targets: Vec<ipc_client::RemoteTargetPolicy>,
}

fn parse_remote_target_policy(
    value: StrictJson,
) -> Result<ipc_client::RemoteTargetPolicy, FrameError> {
    let mut map = parse_json_object(value)?;
    ensure_only_fields(&map, &["target", "allowed_values"])?;
    let target = take_field(&mut map, "target", parse_json_id)?;
    let allowed_values = take_field(&mut map, "allowed_values", |value| {
        parse_json_array(value)?
            .into_iter()
            .map(parse_json_value)
            .collect::<Result<Vec<_>, _>>()
    })?;
    finish_fields(map)?;
    Ok(ipc_client::RemoteTargetPolicy {
        target,
        allowed_values,
    })
}

fn parse_remote_policy_request(value: StrictJson) -> Result<RemotePolicyRequest, FrameError> {
    let mut map = parse_json_object(value)?;
    ensure_only_fields(&map, &["enabled", "targets"])?;
    let enabled = take_field(&mut map, "enabled", parse_json_bool)?;
    let targets = take_field(&mut map, "targets", |value| {
        parse_json_array(value)?
            .into_iter()
            .map(parse_remote_target_policy)
            .collect()
    })?;
    finish_fields(map)?;
    Ok(RemotePolicyRequest { enabled, targets })
}

fn parse_remote_origin(value: StrictJson) -> Result<String, FrameError> {
    let text = parse_json_string(value)?;
    if text.is_empty() || text.len() > 512 || text.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(bad_request_json());
    }
    Ok(text)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RemoteEnrollStartRequest {
    credential_id: String,
    origin: String,
    rp_id: String,
}

fn parse_remote_enroll_start_request(
    value: StrictJson,
) -> Result<RemoteEnrollStartRequest, FrameError> {
    let mut map = parse_json_object(value)?;
    ensure_only_fields(&map, &["credential_id", "origin", "rp_id"])?;
    let request = RemoteEnrollStartRequest {
        credential_id: take_field(&mut map, "credential_id", parse_json_id)?,
        origin: take_field(&mut map, "origin", parse_remote_origin)?,
        rp_id: take_field(&mut map, "rp_id", parse_json_id)?,
    };
    finish_fields(map)?;
    Ok(request)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RemoteEnrollFinishRequest {
    challenge_id: String,
    credential_id: String,
    response: serde_json::Value,
}

fn parse_remote_enroll_finish_request(
    value: StrictJson,
) -> Result<RemoteEnrollFinishRequest, FrameError> {
    let mut map = parse_json_object(value)?;
    ensure_only_fields(&map, &["challenge_id", "credential_id", "response"])?;
    let request = RemoteEnrollFinishRequest {
        challenge_id: take_field(&mut map, "challenge_id", parse_hex32)?,
        credential_id: take_field(&mut map, "credential_id", parse_json_id)?,
        response: take_field(&mut map, "response", |value| {
            Ok(strict_to_serde_json(value))
        })?,
    };
    finish_fields(map)?;
    Ok(request)
}

fn parse_remote_revoke_request(value: StrictJson) -> Result<String, FrameError> {
    let mut map = parse_json_object(value)?;
    ensure_only_fields(&map, &["grant_id"])?;
    let grant_id = take_field(&mut map, "grant_id", parse_hex32)?;
    finish_fields(map)?;
    Ok(grant_id)
}

fn parse_remote_kill_switch_request(value: StrictJson) -> Result<bool, FrameError> {
    let mut map = parse_json_object(value)?;
    ensure_only_fields(&map, &["engage"])?;
    let engage = take_field(&mut map, "engage", parse_json_bool)?;
    finish_fields(map)?;
    Ok(engage)
}

const REMOTE_FORBIDDEN_TARGET_TOKENS: &[&str] = &[
    "admin",
    "safety_override",
    "safety-override",
    "lock",
    "alarm",
    "pairing",
    "shell",
    "firmware",
    "raw_packet",
    "raw-packet",
    "raw_packets",
    "raw-packets",
    "secret_export",
    "secret-export",
    "model_install",
    "model-install",
    "credential",
    "credentials",
];

const REMOTE_WRITABLE_KINDS: &[&str] = &[
    "power",
    "brightness",
    "color_temperature",
    "rgb",
    "climate_mode",
    "target_temperature",
];

const REMOTE_CLIMATE_MODES: &[&str] = &["heat", "off"];

fn remote_denied() -> ApiError {
    ApiError::forbidden("The target is not approved for remote control.")
}

fn remote_invalid_value() -> ApiError {
    ApiError::invalid_value("The capability value is invalid.")
}

fn validate_remote_allowed_values(
    values: &[TypedValue],
    descriptor: &Descriptor,
) -> Result<(), ApiError> {
    if values.is_empty() {
        return Err(remote_invalid_value());
    }
    match descriptor.kind.as_str() {
        "power" => {
            if values
                .iter()
                .all(|value| matches!(value, TypedValue::Bool(_)))
            {
                Ok(())
            } else {
                Err(remote_invalid_value())
            }
        }
        "brightness" | "color_temperature" | "target_temperature" => {
            if values.len() != 2 {
                return Err(remote_invalid_value());
            }
            let (TypedValue::Int(min), TypedValue::Int(max)) = (&values[0], &values[1]) else {
                return Err(remote_invalid_value());
            };
            let Some(min_bound) = descriptor.min else {
                return Err(remote_invalid_value());
            };
            let Some(max_bound) = descriptor.max else {
                return Err(remote_invalid_value());
            };
            if *min > *max || *min < min_bound || *max > max_bound {
                return Err(remote_invalid_value());
            }
            Ok(())
        }
        "rgb" => {
            if values
                .iter()
                .all(|value| matches!(value, TypedValue::Rgb(_)))
            {
                Ok(())
            } else {
                Err(remote_invalid_value())
            }
        }
        "climate_mode" => {
            if values.iter().all(|value| match value {
                TypedValue::Str(symbol) => REMOTE_CLIMATE_MODES.contains(&symbol.as_str()),
                _ => false,
            }) {
                Ok(())
            } else {
                Err(remote_invalid_value())
            }
        }
        _ => Err(remote_denied()),
    }
}

fn validate_remote_policy(
    request: &RemotePolicyRequest,
    snapshot: &ipc_client::Snapshot,
) -> Result<(), ApiError> {
    if request.enabled && request.targets.is_empty() {
        return Err(ApiError::invalid_request(
            "At least one target is required when remote control is enabled.",
        ));
    }
    let mut seen = HashSet::new();
    for target in &request.targets {
        if !seen.insert(target.target.as_str()) {
            return Err(ApiError::invalid_request("Duplicate remote target."));
        }
        let lower = target.target.to_ascii_lowercase();
        if REMOTE_FORBIDDEN_TARGET_TOKENS
            .iter()
            .any(|token| lower.contains(token))
        {
            return Err(remote_denied());
        }
        let Some(descriptor) = snapshot
            .descriptors
            .iter()
            .find(|descriptor| descriptor.target == target.target)
        else {
            return Err(remote_denied());
        };
        if descriptor.access == "read" || !REMOTE_WRITABLE_KINDS.contains(&descriptor.kind.as_str())
        {
            return Err(remote_denied());
        }
        validate_remote_allowed_values(&target.allowed_values, descriptor)?;
    }
    Ok(())
}

async fn get_remote(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<AuthenticatedSession>,
) -> Result<Response, ApiError> {
    state.check_remote_rate(
        "status",
        &session.principal,
        REMOTE_STATUS_LIMIT,
        REMOTE_RATE_WINDOW_MS,
    )?;
    let status = state
        .ipc
        .remote_status()
        .await
        .map_err(ApiError::from_ipc)?;
    Ok(json_response(StatusCode::OK, &status))
}

async fn put_remote_policy(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<AuthenticatedSession>,
    req: Request,
) -> Result<Response, ApiError> {
    state.check_remote_rate(
        "policy",
        &session.principal,
        REMOTE_MUTATION_LIMIT,
        REMOTE_RATE_WINDOW_MS,
    )?;
    let (parts, body) = req.into_parts();
    let value = read_json_body(&parts.headers, body, state.config.max_general_body_bytes).await?;
    let request = parse_remote_policy_request(value).map_err(|_| validation_error())?;
    let Some(snapshot) = state.ipc.snapshot() else {
        return Err(protocol_error());
    };
    validate_remote_policy(&request, &snapshot)?;
    state
        .ipc
        .remote_set_targets(request.enabled, request.targets)
        .await
        .map_err(ApiError::from_ipc)?;
    state.auth.remote_clear_challenges();
    Ok(json_response(StatusCode::OK, &json!({ "ok": true })))
}

async fn post_remote_enroll_start(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<AuthenticatedSession>,
    req: Request,
) -> Result<Response, ApiError> {
    state.check_remote_rate(
        "enroll",
        &session.principal,
        AUTH_RATE_LIMIT,
        AUTH_RATE_WINDOW_MS,
    )?;
    let (parts, body) = req.into_parts();
    let value = read_json_body(&parts.headers, body, state.config.max_auth_body_bytes).await?;
    let request = parse_remote_enroll_start_request(value).map_err(|_| validation_error())?;
    if !state.auth.remote_configured() {
        return Err(ApiError::conflict("Remote control is not configured."));
    }
    let Some((expected_origin, expected_rp_id)) = state.auth.remote_expected() else {
        return Err(ApiError::conflict("Remote control is not configured."));
    };
    if request.origin != expected_origin || request.rp_id != expected_rp_id {
        return Err(ApiError::forbidden(
            "The origin or RP ID does not match the configured remote relying party.",
        ));
    }
    let Some(credential) = state.auth.remote_credential_info() else {
        return Err(ApiError::conflict("No remote credential is enrolled."));
    };
    if request.credential_id != credential.credential_id {
        return Err(ApiError::forbidden(
            "The remote credential is not enrolled.",
        ));
    }
    let status = state
        .ipc
        .remote_status()
        .await
        .map_err(ApiError::from_ipc)?;
    if !status.enabled || status.kill_switch {
        return Err(ApiError::forbidden("Remote control is disabled."));
    }
    if status.targets.is_empty() {
        return Err(ApiError::invalid_request(
            "No remote targets are approved for enrollment.",
        ));
    }
    let scope: Vec<String> = status
        .targets
        .into_iter()
        .map(|target| target.target)
        .collect();
    let challenge = state
        .ipc
        .remote_challenge(
            session.principal.clone(),
            request.credential_id,
            request.origin,
            request.rp_id,
            scope,
        )
        .await
        .map_err(ApiError::from_ipc)?;
    state
        .auth
        .remote_prepare_challenge(RemoteChallenge {
            principal: &session.principal,
            credential_id: &credential.credential_id,
            origin: &challenge.origin,
            rp_id: &challenge.rp_id,
            challenge_id: &challenge.challenge_id,
            challenge_b64: &challenge.challenge_b64,
            expires_utc_ms: challenge.expires_utc_ms,
        })
        .map_err(auth_error_to_api)?;
    Ok(json_response(StatusCode::OK, &challenge))
}

async fn post_remote_enroll_finish(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<AuthenticatedSession>,
    req: Request,
) -> Result<Response, ApiError> {
    state.check_remote_rate(
        "enroll-finish",
        &session.principal,
        AUTH_RATE_LIMIT,
        AUTH_RATE_WINDOW_MS,
    )?;
    let (parts, body) = req.into_parts();
    let value = read_json_body(&parts.headers, body, state.config.max_auth_body_bytes).await?;
    let request = parse_remote_enroll_finish_request(value).map_err(|_| validation_error())?;
    let credential: PublicKeyCredential = serde_json::from_value(request.response)
        .map_err(|_| ApiError::invalid_request("The credential response was rejected."))?;
    let verified = state
        .auth
        .remote_verify_assertion(
            &session.principal,
            &request.challenge_id,
            &request.credential_id,
            &credential,
        )
        .map_err(auth_error_to_api)?;
    let grant = state
        .ipc
        .remote_verify_result(ipc_client::RemoteVerifyResult {
            challenge_id: request.challenge_id,
            verified: verified.verified,
            credential_id: verified.credential_id,
            origin: verified.origin,
            rp_id: verified.rp_id,
            user_verification: verified.user_verification,
            fingerprint: verified.fingerprint,
        })
        .await
        .map_err(ApiError::from_ipc)?;
    state.clear_remote_rate("enroll-finish", &session.principal);
    Ok(json_response(StatusCode::OK, &grant))
}

async fn post_remote_revoke(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<AuthenticatedSession>,
    req: Request,
) -> Result<Response, ApiError> {
    state.check_remote_rate(
        "revoke",
        &session.principal,
        REMOTE_MUTATION_LIMIT,
        REMOTE_RATE_WINDOW_MS,
    )?;
    let (parts, body) = req.into_parts();
    let value = read_json_body(&parts.headers, body, state.config.max_general_body_bytes).await?;
    let grant_id = parse_remote_revoke_request(value).map_err(|_| validation_error())?;
    state
        .ipc
        .remote_revoke(grant_id)
        .await
        .map_err(ApiError::from_ipc)?;
    state.auth.remote_clear_challenges();
    Ok(json_response(StatusCode::OK, &json!({ "ok": true })))
}

async fn post_remote_kill_switch(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<AuthenticatedSession>,
    req: Request,
) -> Result<Response, ApiError> {
    state.check_remote_rate(
        "kill-switch",
        &session.principal,
        REMOTE_MUTATION_LIMIT,
        REMOTE_RATE_WINDOW_MS,
    )?;
    let (parts, body) = req.into_parts();
    let value = read_json_body(&parts.headers, body, state.config.max_general_body_bytes).await?;
    let engage = parse_remote_kill_switch_request(value).map_err(|_| validation_error())?;
    state
        .ipc
        .remote_kill_switch(engage)
        .await
        .map_err(ApiError::from_ipc)?;
    state.auth.remote_clear_challenges();
    Ok(json_response(StatusCode::OK, &json!({ "ok": true })))
}

// ---------------------------------------------------------------------------
// Machine and liveness handlers
// ---------------------------------------------------------------------------

async fn get_machine_ping() -> Result<Response, ApiError> {
    Ok(json_response(StatusCode::OK, &json!({ "status": "ok" })))
}

async fn liveness() -> Result<Response, ApiError> {
    Ok(json_response(StatusCode::OK, &json!({ "status": "ok" })))
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// Builds the local-mode router.
///
/// Browser API routes require a server-side session cookie and CSRF tokens for state
/// changes; auth routes are browser-only with strict Host/Origin checks; machine routes
/// require a bearer credential independently of cookies. Administrative routes are only
/// mounted by this local router (the remote Space projection must omit them), and remote
/// control remains disabled by default because no remote command route exists here.
pub fn build_router(state: Arc<AppState>) -> Router {
    let html_csp = HeaderValue::from_str(&static_csp::load(&state.config.static_dir))
        .expect("static CSP consists of validated ASCII sources");
    let browser_api = Router::new()
        .route("/v1/session", get(get_session))
        .route("/v1/snapshot", get(get_snapshot))
        .route("/v1/events", get(get_events))
        .route("/v1/commands", post(post_command))
        .route("/v1/commands/{id}", get(get_command))
        .route("/v1/history", get(get_history))
        .route("/v1/discovery", get(get_discovery))
        .route("/v1/discovery/scans", post(post_discovery_scan))
        .route("/v1/discovery/{id}/ignore", post(post_discovery_ignore))
        .route("/v1/discovery/locators/confirm", post(post_confirm_locator))
        .route("/v1/setup", post(post_setup))
        .route("/v1/setup/{id}/steps", post(post_setup_step))
        .route("/v1/setup/{id}", delete(delete_setup))
        .route("/v1/instances", get(get_instances))
        .route("/v1/instances/{id}", patch(patch_instance))
        .route("/v1/rules", get(get_rules))
        .route("/v1/rules/{id}", put(put_rule).delete(delete_rule))
        .route("/v1/remote", get(get_remote))
        .route("/v1/remote/policy", put(put_remote_policy))
        .route("/v1/remote/enroll/start", post(post_remote_enroll_start))
        .route("/v1/remote/enroll/finish", post(post_remote_enroll_finish))
        .route("/v1/remote/revoke", post(post_remote_revoke))
        .route("/v1/remote/kill-switch", post(post_remote_kill_switch))
        .route_layer(middleware::from_fn_with_state(state.clone(), browser_auth));

    let auth_routes = Router::new()
        .route("/v1/auth/session", get(auth_session_status))
        .route("/v1/auth/enroll/start", post(post_enroll_start))
        .route("/v1/auth/enroll/finish", post(post_enroll_finish))
        .route("/v1/auth/login/start", post(post_login_start))
        .route("/v1/auth/login/finish", post(post_login_finish))
        .route("/v1/auth/recovery/start", post(post_recovery_start))
        .route("/v1/auth/recovery/finish", post(post_recovery_finish))
        .route("/v1/auth/logout", post(post_logout))
        .route("/v1/auth/revoke-sessions", post(post_revoke_sessions));

    let machine_routes = Router::new()
        .route("/v1/machine/ping", get(get_machine_ping))
        .route_layer(middleware::from_fn_with_state(state.clone(), machine_auth));

    Router::new()
        .route("/healthz", get(liveness))
        .merge(browser_api)
        .merge(auth_routes)
        .merge(machine_routes)
        .fallback_service(ServeDir::new(state.config.static_dir.clone()))
        .layer(middleware::from_fn_with_state(
            (state.clone(), html_csp),
            security_gate,
        ))
        .with_state(state)
}

//! Private Space deployment mode.
//!
//! Serves the same static Svelte build at its own top-level origin, authenticates
//! browser users through HF OIDC (authorization code + PKCE S256 + state + nonce),
//! keeps a disposable filtered in-memory replica, and accepts the board's outbound
//! authenticated WSS connection at `/v1/connect`. Local admin routes are never
//! mounted. Commands are relayed only while an authenticated board WSS connection
//! is live; nothing is queued while offline.

use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Path, RawQuery, Request, State};
use axum::http::header::{
    ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, HOST, LOCATION,
    ORIGIN, SET_COOKIE, TRANSFER_ENCODING,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use futures_util::stream::{self, StreamExt as _};
use futures_util::{Sink, SinkExt as _};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, broadcast, mpsc, oneshot, watch};
use tokio_rustls::server::TlsAcceptor;
use tower_http::services::ServeDir;

use crate::ipc_client::{self, Descriptor, Revision, StrictJson, TypedValue};
use crate::mode::TlsListener;
use crate::oidc::{
    AllowedIdentity, HttpsClient, OidcConfig, OidcError, OidcProvider, PendingLogin,
    VerifiedIdentity,
};
use crate::replica::history;
use crate::replica::{Replica, ReplicaApply, ReplicaSnapshot};
use crate::replication::{
    AuthorizeBody, Clock, CommandBody, DEVICE_CREDENTIAL_HEADER, DeltaChange, Direction,
    FORWARDED_IDENTITY_HEADER, HEARTBEAT_INTERVAL_MS, HeartbeatBody, MAX_FRAME_BYTES,
    OFFLINE_AFTER_MS, ReplicationBody, ReplicationFrame, ResultBody, ResyncBody, ResyncReason,
    encode_frame, parse_frame_for_direction,
};
use crate::static_csp;
use crate::tls;
use crate::weather::{HEADER, Weather};

mod janitor;

pub const SPACE_SESSION_COOKIE_NAME: &str = "__Host-home_space_session";
const LOGIN_COOKIE_NAME: &str = "__Host-home_space_login";
pub const SPACE_CSRF_COOKIE_NAME: &str = "home_space_csrf";
pub const SPACE_CSRF_HEADER_NAME: &str = "x-csrf-token";
pub const SPACE_FEATURES: &[&str] = &["remote_control"];
pub const SPACE_VIEW_FEATURES: &[&str] = &["remote_view"];
static REQUEST_COUNTER: AtomicU64 = AtomicU64::new(0);
const DEFAULT_SESSION_TTL_MS: u64 = 12 * 60 * 60 * 1000;
const DEFAULT_SESSION_IDLE_MS: u64 = 30 * 60 * 1000;
const DEFAULT_LOGIN_TTL_MS: u64 = 10 * 60 * 1000;
const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 10_000;
const DEFAULT_MAX_REQUESTS: usize = 128;
const DEFAULT_MAX_SSE: usize = 32;
const DEFAULT_MAX_SESSIONS: usize = 64;
const DEFAULT_MAX_PENDING_LOGINS: usize = 64;
const DEFAULT_MAX_COMMAND_BODY_BYTES: usize = 8 * 1024;
const DEFAULT_MAX_GENERAL_BODY_BYTES: usize = 64 * 1024;
const PENDING_COMMAND_TTL_MS: u64 = 10_000;
const COMMAND_RESULT_TTL_MS: u64 = 24 * 60 * 60 * 1000;
const DEFAULT_MAX_COMMAND_RESULTS: usize = 4096;
const MAX_FRESHNESS_MS: i64 = 10_000;
const HVAC_MIN_INTERVAL_MS: u64 = 5_000;
const GENERAL_MIN_INTERVAL_MS: u64 = 250;
const IDENTITY_COMMAND_LIMIT: usize = 60;
const IDENTITY_COMMAND_WINDOW_MS: u64 = 60_000;
const AUTH_LOGIN_LIMIT: usize = 20;
const AUTH_LOGIN_WINDOW_MS: u64 = 60_000;
const MAX_BODY_LIMIT: usize = 64 * 1024;
const MAX_ASSERTION_GRANTS: usize = 64;
const METER_HISTORY_HEADER: &str = "x-home-meter-history";

#[derive(Debug)]
pub enum SpaceError {
    Config(&'static str),
    Tls(tls::TlsError),
    Io(std::io::Error),
    Oidc(OidcError),
    MissingEnv(&'static str),
    ReadFile(&'static str),
    InvalidListen(String),
}

impl fmt::Display for SpaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(reason) => write!(f, "space configuration error: {reason}"),
            Self::Tls(err) => write!(f, "{err}"),
            Self::Io(err) => write!(f, "space I/O error: {err}"),
            Self::Oidc(err) => write!(f, "{err}"),
            Self::MissingEnv(name) => write!(f, "missing environment variable {name}"),
            Self::ReadFile(name) => write!(f, "failed to read {name}"),
            Self::InvalidListen(value) => write!(f, "invalid Space listen address '{value}'"),
        }
    }
}

impl std::error::Error for SpaceError {}

impl From<std::io::Error> for SpaceError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<tls::TlsError> for SpaceError {
    fn from(err: tls::TlsError) -> Self {
        Self::Tls(err)
    }
}

impl From<OidcError> for SpaceError {
    fn from(err: OidcError) -> Self {
        Self::Oidc(err)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteTargetPolicy {
    pub allowed_values: Option<Vec<TypedValue>>,
    pub min: Option<i64>,
    pub max: Option<i64>,
}

impl RemoteTargetPolicy {
    pub fn exact(values: Vec<TypedValue>) -> Self {
        Self {
            allowed_values: Some(values),
            min: None,
            max: None,
        }
    }

    pub fn bounds(min: i64, max: i64) -> Self {
        Self {
            allowed_values: None,
            min: Some(min),
            max: Some(max),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellyGridChannel {
    Zero,
    One,
}

impl ShellyGridChannel {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Zero => "0",
            Self::One => "1",
        }
    }
}

#[derive(Clone)]
pub struct SpaceConfig {
    pub static_dir: PathBuf,
    pub allowed_hosts: Vec<String>,
    pub allowed_origins: Vec<String>,
    pub device_credential: String,
    pub behind_ingress: bool,
    pub remote_control_enabled: bool,
    pub shelly_grid_channel: Option<ShellyGridChannel>,
    pub meter_history: bool,
    pub dns_history: bool,
    pub remote_targets: HashMap<String, RemoteTargetPolicy>,
    pub session_ttl_ms: u64,
    pub session_idle_ms: u64,
    pub login_ttl_ms: u64,
    pub request_timeout_ms: u64,
    pub heartbeat_interval_ms: u64,
    pub offline_after_ms: u64,
    pub max_sessions: usize,
    pub max_pending_logins: usize,
    pub max_command_results: usize,
    pub max_sse_connections: usize,
    pub max_requests: usize,
    pub max_command_body_bytes: usize,
    pub max_general_body_bytes: usize,
    pub forwarded_identity_header: String,
    pub require_forwarded_identity: bool,
}

impl SpaceConfig {
    fn history_options(&self) -> history::Options {
        history::Options {
            grid: self.shelly_grid_channel.filter(|_| self.meter_history),
            dns: self.dns_history,
        }
    }

    pub fn new(static_dir: impl Into<PathBuf>) -> Self {
        Self {
            static_dir: static_dir.into(),
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
            device_credential: String::new(),
            behind_ingress: false,
            remote_control_enabled: false,
            remote_targets: HashMap::new(),
            shelly_grid_channel: None,
            meter_history: false,
            dns_history: false,
            session_ttl_ms: DEFAULT_SESSION_TTL_MS,
            session_idle_ms: DEFAULT_SESSION_IDLE_MS,
            login_ttl_ms: DEFAULT_LOGIN_TTL_MS,
            request_timeout_ms: DEFAULT_REQUEST_TIMEOUT_MS,
            heartbeat_interval_ms: HEARTBEAT_INTERVAL_MS,
            offline_after_ms: OFFLINE_AFTER_MS,
            max_sessions: DEFAULT_MAX_SESSIONS,
            max_pending_logins: DEFAULT_MAX_PENDING_LOGINS,
            max_sse_connections: DEFAULT_MAX_SSE,
            max_command_results: DEFAULT_MAX_COMMAND_RESULTS,
            max_requests: DEFAULT_MAX_REQUESTS,
            max_command_body_bytes: DEFAULT_MAX_COMMAND_BODY_BYTES,
            max_general_body_bytes: DEFAULT_MAX_GENERAL_BODY_BYTES,
            forwarded_identity_header: FORWARDED_IDENTITY_HEADER.to_string(),
            require_forwarded_identity: true,
        }
    }

    pub fn allow_host(mut self, host: impl Into<String>) -> Self {
        self.allowed_hosts.push(host.into());
        self
    }

    pub fn allow_origin(mut self, origin: impl Into<String>) -> Self {
        self.allowed_origins.push(origin.into());
        self
    }

    pub fn remote_target(mut self, target: impl Into<String>, policy: RemoteTargetPolicy) -> Self {
        self.remote_targets.insert(target.into(), policy);
        self
    }
}

impl fmt::Debug for SpaceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpaceConfig")
            .field("static_dir", &self.static_dir)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("allowed_origins", &self.allowed_origins)
            .field("device_credential", &"[redacted]")
            .field("behind_ingress", &self.behind_ingress)
            .field("remote_control_enabled", &self.remote_control_enabled)
            .field("remote_targets", &self.remote_targets.len())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HfIdentity {
    pub forwarded_user: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HfAuthError {
    InvalidToken,
    MissingForwardedIdentity,
    NotPrivateSpace,
    Unavailable,
}

impl fmt::Display for HfAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidToken => f.write_str("invalid HF token"),
            Self::MissingForwardedIdentity => f.write_str("missing forwarded HF identity"),
            Self::NotPrivateSpace => f.write_str("Space is not a verified private Space"),
            Self::Unavailable => f.write_str("HF token verification unavailable"),
        }
    }
}

impl std::error::Error for HfAuthError {}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Pluggable verifier for the dedicated HF Space-access token. Production uses
/// [`HfSpaceVerifier`] to check the private Space API; tests provide a deterministic fake.
pub trait HfTokenVerifier: Send + Sync {
    fn verify<'a>(
        &'a self,
        token: &'a str,
        headers: &'a HeaderMap,
    ) -> BoxFuture<'a, Result<HfIdentity, HfAuthError>>;
}

/// Verifies that the presented token can read the configured private Space and that the
/// platform forwarded an authenticated identity header. Both conditions fail closed.
pub struct HfSpaceVerifier {
    http: Arc<HttpsClient>,
    api_base: String,
    owner: String,
    space: String,
    forwarded_header: String,
}

impl fmt::Debug for HfSpaceVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HfSpaceVerifier")
            .field("api_base", &self.api_base)
            .field("owner", &self.owner)
            .field("space", &self.space)
            .field("forwarded_header", &self.forwarded_header)
            .finish()
    }
}

impl HfSpaceVerifier {
    pub fn new(
        http: Arc<HttpsClient>,
        api_base: impl Into<String>,
        owner: impl Into<String>,
        space: impl Into<String>,
        forwarded_header: impl Into<String>,
    ) -> Result<Self, SpaceError> {
        let api_base = api_base.into();
        let parsed = url::Url::parse(&api_base)
            .map_err(|_| SpaceError::Config("invalid HF API base URL"))?;
        if parsed.scheme() != "https" {
            return Err(SpaceError::Config("HF API base must use https"));
        }
        let owner = owner.into();
        let space = space.into();
        if owner.is_empty()
            || space.is_empty()
            || owner.contains('/')
            || space.contains('/')
            || owner.bytes().any(|b| b <= 0x20)
            || space.bytes().any(|b| b <= 0x20)
        {
            return Err(SpaceError::Config("invalid HF Space owner/name"));
        }
        Ok(Self {
            http,
            api_base,
            owner,
            space,
            forwarded_header: forwarded_header.into(),
        })
    }

    fn forwarded_identity(&self, headers: &HeaderMap) -> Result<String, HfAuthError> {
        let values: Vec<&HeaderValue> = headers
            .get_all(
                HeaderName::from_bytes(self.forwarded_header.as_bytes())
                    .map_err(|_| HfAuthError::Unavailable)?,
            )
            .iter()
            .collect();
        if values.len() != 1 {
            return Err(HfAuthError::MissingForwardedIdentity);
        }
        let text = values[0]
            .to_str()
            .map_err(|_| HfAuthError::MissingForwardedIdentity)?;
        if text.is_empty() || text.len() > 256 || text.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(HfAuthError::MissingForwardedIdentity);
        }
        Ok(text.to_string())
    }
}

impl HfTokenVerifier for HfSpaceVerifier {
    fn verify<'a>(
        &'a self,
        token: &'a str,
        headers: &'a HeaderMap,
    ) -> BoxFuture<'a, Result<HfIdentity, HfAuthError>> {
        Box::pin(async move {
            let forwarded_user = self.forwarded_identity(headers)?;
            if token.is_empty()
                || token.len() > 8192
                || token.bytes().any(|b| b <= 0x20 || b >= 0x7f)
            {
                return Err(HfAuthError::InvalidToken);
            }
            let url = format!(
                "{}/api/spaces/{}/{}",
                self.api_base.trim_end_matches('/'),
                self.owner,
                self.space
            );
            let request = axum::http::Request::builder()
                .method(Method::GET)
                .uri(url)
                .header(ACCEPT, "application/json")
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .body(Vec::new())
                .map_err(|_| HfAuthError::Unavailable)?;
            let response = self
                .http
                .send(request)
                .await
                .map_err(|_| HfAuthError::Unavailable)?;
            if response.status() != StatusCode::OK {
                return Err(HfAuthError::InvalidToken);
            }
            let body: Value =
                serde_json::from_slice(response.body()).map_err(|_| HfAuthError::Unavailable)?;
            let is_private = body
                .get("private")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !is_private {
                return Err(HfAuthError::NotPrivateSpace);
            }
            Ok(HfIdentity { forwarded_user })
        })
    }
}

/// Deterministic verifier for offline tests and local integration.
pub struct StaticHfVerifier {
    tokens: HashSet<String>,
}

impl StaticHfVerifier {
    pub fn new(tokens: impl IntoIterator<Item = String>) -> Self {
        Self {
            tokens: tokens.into_iter().collect(),
        }
    }
}

impl HfTokenVerifier for StaticHfVerifier {
    fn verify<'a>(
        &'a self,
        token: &'a str,
        headers: &'a HeaderMap,
    ) -> BoxFuture<'a, Result<HfIdentity, HfAuthError>> {
        Box::pin(async move {
            if !self.tokens.contains(token) {
                return Err(HfAuthError::InvalidToken);
            }
            let values: Vec<&HeaderValue> = headers
                .get_all(HeaderName::from_static(FORWARDED_IDENTITY_HEADER))
                .iter()
                .collect();
            if values.len() != 1 {
                return Err(HfAuthError::MissingForwardedIdentity);
            }
            let forwarded = values[0]
                .to_str()
                .map_err(|_| HfAuthError::MissingForwardedIdentity)?
                .to_string();
            if forwarded.is_empty() {
                return Err(HfAuthError::MissingForwardedIdentity);
            }
            Ok(HfIdentity {
                forwarded_user: forwarded,
            })
        })
    }
}

#[derive(Debug, Clone)]
struct SpaceSession {
    token: String,
    csrf_token: String,
    identity: VerifiedIdentity,
    expires_at_ms: u64,
    last_seen_ms: u64,
}

impl SpaceSession {
    fn is_current(&self, now: u64, idle_ms: u64) -> bool {
        now < self.expires_at_ms && now.saturating_sub(self.last_seen_ms) < idle_ms
    }
}

struct PendingLoginEntry {
    pending: PendingLogin,
    binding_hash: [u8; 32],
    expires_at_ms: u64,
}

struct BoardLink {
    id: u64,
    tx: mpsc::Sender<ReplicationFrame>,
    shutdown: Option<oneshot::Sender<()>>,
    progress: ReplicationProgress,
    weather: Option<Weather>,
    history: history::Remote,
    janitor: Option<janitor::Link>,
}

impl BoardLink {
    fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

// Report transport milestones on a fixed cadence, never individual home events.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct ReplicationProgress {
    snapshot: bool,
    delta: bool,
    heartbeat: bool,
    meter_window: bool,
    history_restored: bool,
    dns_ready: bool,
    weather: bool,
}

#[derive(Debug, Clone)]
struct ActiveGrant {
    grant_id: String,
    principal_id: String,
    scope: Vec<String>,
    expires_utc_ms: i64,
}

struct Freshness {
    token: String,
    expires_utc_ms: i64,
    received_at: tokio::time::Instant,
    received_ms: u64,
}

impl Freshness {
    fn board_now_ms(&self, now_ms: u64) -> Option<i64> {
        // The board stamps a generation at issue + 10s. Compare grant deadlines
        // in that clock domain, never against Space UTC. A local clock rollback
        // cannot extend the monotonic receipt window.
        let age = self
            .received_at
            .elapsed()
            .max(Duration::from_millis(now_ms.checked_sub(self.received_ms)?));
        if age >= Duration::from_millis(MAX_FRESHNESS_MS as u64)
            || self.expires_utc_ms < MAX_FRESHNESS_MS
        {
            return None;
        }
        Some(self.expires_utc_ms - MAX_FRESHNESS_MS + age.as_millis() as i64)
    }
}

#[derive(Debug, Clone)]
struct PendingTarget {
    command_id: String,
    sent_at_ms: u64,
}

#[derive(Debug, Clone)]
struct CommandRecord {
    principal_id: String,
    fingerprint: String,
    status: String,
    expires_at_ms: u64,
}

impl CommandRecord {
    fn mark_unknown(&mut self, command_id: &str, replica: &Replica, events: &EventHub) {
        self.status.clear();
        self.status.push_str("unknown");
        let revision = replica
            .revision()
            .expect("pending command has a replica cursor");
        events.push_command_result(replica.epoch(), revision, command_id, &self.status);
    }
}

#[derive(Default)]
struct RateLimits {
    identity: HashMap<String, VecDeque<u64>>,
    target: HashMap<String, VecDeque<u64>>,
    auth_starts: VecDeque<u64>,
    janitor: janitor::Rate,
}

impl RateLimits {
    fn allow_identity(&mut self, principal: &str, now: u64) -> bool {
        let window = self.identity.entry(principal.to_string()).or_default();
        while window
            .front()
            .map(|ts| now.saturating_sub(*ts) >= IDENTITY_COMMAND_WINDOW_MS)
            .unwrap_or(false)
        {
            window.pop_front();
        }
        if window.len() >= IDENTITY_COMMAND_LIMIT {
            return false;
        }
        window.push_back(now);
        true
    }

    fn allow_target(&mut self, target: &str, hvac: bool, now: u64) -> bool {
        let min_interval = if hvac {
            HVAC_MIN_INTERVAL_MS
        } else {
            GENERAL_MIN_INTERVAL_MS
        };
        let window = self.target.entry(target.to_string()).or_default();
        if window
            .back()
            .is_some_and(|last| now.saturating_sub(*last) < min_interval)
        {
            return false;
        }
        window.push_back(now);
        if window.len() > 16 {
            window.pop_front();
        }
        true
    }

    fn allow_auth_start(&mut self, now: u64) -> bool {
        while self
            .auth_starts
            .front()
            .map(|ts| now.saturating_sub(*ts) >= AUTH_LOGIN_WINDOW_MS)
            .unwrap_or(false)
        {
            self.auth_starts.pop_front();
        }
        if self.auth_starts.len() >= AUTH_LOGIN_LIMIT {
            return false;
        }
        self.auth_starts.push_back(now);
        true
    }
}

#[derive(Debug, Clone)]
struct SseEvent {
    id_number: u64,
    kind: &'static str,
    data: Value,
}

struct EventHubInner {
    next_id: u64,
    last_resync_id: u64,
    ring: VecDeque<SseEvent>,
    tx: broadcast::Sender<SseEvent>,
}

struct EventHub {
    inner: Mutex<EventHubInner>,
    // Signal only: the data belongs to the authenticated link, never the replay ring.
    weather_changed: watch::Sender<()>,
}

impl EventHub {
    fn new() -> Self {
        let (tx, _) = broadcast::channel(256);
        Self {
            inner: Mutex::new(EventHubInner {
                next_id: 0,
                last_resync_id: 0,
                ring: VecDeque::new(),
                tx,
            }),
            weather_changed: watch::Sender::new(()),
        }
    }

    fn publish_weather(
        &self,
        board: &Mutex<Option<BoardLink>>,
        connection_id: u64,
        bytes: &[u8],
        now_ms: u64,
    ) {
        let Some(weather) = Weather::decode(bytes, now_ms) else {
            return;
        };
        let mut board = board.lock().expect("board lock");
        let Some(link) = board.as_mut().filter(|link| link.id == connection_id) else {
            return;
        };
        if let Some(current) = &mut link.weather
            && weather.updated_utc_ms <= current.updated_utc_ms
        {
            // An empty update can clear days only once the current forecast expires.
            let previous = current.updated_utc_ms;
            current.expire(now_ms);
            if current.updated_utc_ms == previous {
                return;
            }
        } else {
            link.progress.weather |= !weather.days.is_empty();
            link.weather = Some(weather);
        }
        self.weather_changed.send_replace(());
    }

    fn push(&self, kind: &'static str, build: impl FnOnce(&str) -> Value) {
        let mut inner = self.inner.lock().expect("event hub lock");
        inner.next_id += 1;
        if kind == "resync" {
            inner.last_resync_id = inner.next_id;
        }
        let event_id = format!("evt-{}", inner.next_id);
        let data = build(&event_id);
        let event = SseEvent {
            id_number: inner.next_id,
            kind,
            data,
        };
        if inner.ring.len() >= 256 {
            inner.ring.pop_front();
        }
        inner.ring.push_back(event.clone());
        let _ = inner.tx.send(event);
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

    fn push_delta(&self, epoch: &str, revision: &Revision, changes: Vec<DeltaChange>) {
        if !changes.is_empty() {
            self.push("delta", |event_id| {
                delta_data(event_id, epoch, revision, &changes)
            });
        }
    }

    fn push_resync(&self, epoch: &str, revision: &Revision) {
        self.push("resync", |event_id| resync_data(event_id, epoch, revision));
    }

    fn invalidate(&self, replica: &Replica) {
        if let Some(revision) = replica.revision() {
            self.push_resync(replica.epoch(), revision);
        }
    }

    fn subscribe(
        &self,
        last_event_id: Option<&str>,
        replica: &Mutex<Replica>,
    ) -> Option<(Vec<SseEvent>, broadcast::Receiver<SseEvent>)> {
        // Publishers lock the replica before the hub. Take the same locks in
        // the same order so a checkpoint and its high-water ID are atomic.
        let replica = last_event_id.map(|_| replica.lock().expect("replica lock"));
        let inner = self.inner.lock().expect("event hub lock");
        let rx = inner.tx.subscribe();
        let Some(raw) = last_event_id else {
            return Some((Vec::new(), rx));
        };
        let cursor = parse_event_id(raw);
        let count = cursor.and_then(|id| inner.next_id.checked_sub(id));
        if let Some(count) = count.filter(|&n| n == 0 || n < inner.ring.len() as u64) {
            let start = inner.ring.len() - count as usize;
            return Some((inner.ring.range(start..).cloned().collect(), rx));
        }

        // No partial replay (including future live deltas) can bridge a gap
        // without a complete, filtered baseline.
        let replica = replica?;
        if !replica.is_ready() {
            return None;
        }
        // A private checkpoint must not consume an ID in other live streams.
        let id_number = inner.next_id;
        let missed_inventory = cursor.is_some_and(|id| id < inner.last_resync_id);
        drop(inner);
        if missed_inventory {
            let data = resync_data(
                &format!("evt-{id_number}"),
                replica.epoch(),
                replica.revision()?,
            );
            return Some((
                vec![SseEvent {
                    id_number,
                    kind: "resync",
                    data,
                }],
                rx,
            ));
        }
        let snapshot = replica.snapshot()?;
        if snapshot.observations.is_empty() && snapshot.devices.is_empty() {
            return None;
        }
        let changes: Vec<_> = snapshot
            .observations
            .into_iter()
            .map(DeltaChange::Observation)
            .chain(
                snapshot
                    .devices
                    .into_iter()
                    .map(|device| DeltaChange::Availability {
                        device_id: device.id,
                        available: device.available,
                    }),
            )
            .collect();
        let data = delta_data(
            &format!("evt-{id_number}"),
            &snapshot.epoch,
            &snapshot.revision,
            &changes,
        );
        Some((
            vec![SseEvent {
                id_number,
                kind: "delta",
                data,
            }],
            rx,
        ))
    }
}

fn resync_data(event_id: &str, epoch: &str, revision: &Revision) -> Value {
    json!({
        "type": "resync",
        "event_id": event_id,
        "epoch": epoch,
        "revision": revision.as_str(),
    })
}

fn delta_data(event_id: &str, epoch: &str, revision: &Revision, changes: &[DeltaChange]) -> Value {
    json!({
        "type": "delta",
        "event_id": event_id,
        "epoch": epoch,
        "revision": revision.as_str(),
        "changes": changes,
    })
}

fn parse_event_id(text: &str) -> Option<u64> {
    let raw = text.strip_prefix("evt-")?;
    if raw.is_empty()
        || raw.len() > 19
        || raw.starts_with('0')
        || !raw.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    raw.parse().ok().filter(|&id| id <= i64::MAX as u64)
}

struct SpaceInner {
    config: SpaceConfig,
    oidc: Arc<OidcProvider>,
    history_audience: HeaderValue,
    hf_verifier: Arc<dyn HfTokenVerifier>,
    clock: Arc<dyn Clock>,
    replica: Mutex<Replica>,
    sessions: Mutex<HashMap<String, SpaceSession>>,
    pending_logins: Mutex<HashMap<String, PendingLoginEntry>>,
    board: Mutex<Option<BoardLink>>,
    control: Mutex<ControlState>,
    events: EventHub,
    sse_slots: Arc<Semaphore>,
    request_slots: Arc<Semaphore>,
    device_credential: Mutex<String>,
    device_revoked: AtomicBool,
    remote_control_enabled: AtomicBool,
    remote_targets: Mutex<HashMap<String, RemoteTargetPolicy>>,
    next_connection: AtomicU64,
    next_frame: AtomicU64,
}

struct ControlState {
    grants: Vec<ActiveGrant>,
    freshness: Option<Freshness>,
    pending_targets: HashMap<String, PendingTarget>,
    command_results: HashMap<String, CommandRecord>,
    next_result_expiry_ms: u64,
    rate: RateLimits,
}

impl ControlState {
    fn new() -> Self {
        Self {
            grants: Vec::new(),
            freshness: None,
            pending_targets: HashMap::new(),
            command_results: HashMap::new(),
            next_result_expiry_ms: u64::MAX,
            rate: RateLimits::default(),
        }
    }

    fn command_authority(
        &self,
        principal_id: &str,
        target: &str,
        grant_id: Option<&str>,
        now_ms: u64,
    ) -> Option<(&ActiveGrant, &Freshness)> {
        // Retain even an expired generation as a replay watermark until the
        // connection resets. Only a strictly newer token can restore control.
        let freshness = self.freshness.as_ref()?;
        let board_now = freshness.board_now_ms(now_ms)?;
        let grant = self
            .grants
            .iter()
            .filter(|grant| {
                grant.expires_utc_ms > board_now
                    && grant.principal_id == principal_id
                    && grant_id.is_none_or(|id| grant.grant_id == id)
                    && grant.scope.iter().any(|item| item == target)
            })
            .max_by_key(|grant| grant.expires_utc_ms)?;
        Some((grant, freshness))
    }

    fn reset_connection(&mut self, replica: &Replica, events: &EventHub) {
        self.grants.clear();
        self.freshness = None;
        for (_, pending) in self.pending_targets.drain() {
            if let Some(record) = self.command_results.get_mut(&pending.command_id) {
                record.mark_unknown(&pending.command_id, replica, events);
            }
        }
    }

    fn expire_commands(&mut self, now_ms: u64, replica: &Replica, events: &EventHub) {
        self.pending_targets.retain(|_, pending| {
            if now_ms.saturating_sub(pending.sent_at_ms) < PENDING_COMMAND_TTL_MS {
                return true;
            }
            if let Some(record) = self.command_results.get_mut(&pending.command_id) {
                record.mark_unknown(&pending.command_id, replica, events);
            }
            false
        });
        // Avoid scanning a day's worth of records on every status poll.
        if now_ms >= self.next_result_expiry_ms {
            let mut next = u64::MAX;
            self.command_results.retain(|_, record| {
                if record.expires_at_ms <= now_ms {
                    return false;
                }
                next = next.min(record.expires_at_ms);
                true
            });
            self.next_result_expiry_ms = next;
        }
    }
}

#[derive(Clone)]
pub struct SpaceState {
    inner: Arc<SpaceInner>,
}

impl SpaceState {
    pub fn new(
        mut config: SpaceConfig,
        oidc: Arc<OidcProvider>,
        hf_verifier: Arc<dyn HfTokenVerifier>,
        clock: Arc<dyn Clock>,
    ) -> Self {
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
        let device_credential = config.device_credential.clone();
        let remote_control_enabled = config.remote_control_enabled;
        let remote_targets = config.remote_targets.clone();
        let max_sse = config.max_sse_connections.max(1);
        let max_requests = config.max_requests.max(1);
        Self {
            inner: Arc::new(SpaceInner {
                history_audience: config.history_options().audience_header(oidc.config()),
                config,
                oidc,
                hf_verifier,
                clock,
                replica: Mutex::new(Replica::new()),
                sessions: Mutex::new(HashMap::new()),
                pending_logins: Mutex::new(HashMap::new()),
                board: Mutex::new(None),
                control: Mutex::new(ControlState::new()),
                events: EventHub::new(),
                sse_slots: Arc::new(Semaphore::new(max_sse)),
                request_slots: Arc::new(Semaphore::new(max_requests)),
                device_credential: Mutex::new(device_credential),
                device_revoked: AtomicBool::new(false),
                remote_control_enabled: AtomicBool::new(remote_control_enabled),
                remote_targets: Mutex::new(remote_targets),
                next_connection: AtomicU64::new(0),
                next_frame: AtomicU64::new(0),
            }),
        }
    }

    pub fn config(&self) -> &SpaceConfig {
        &self.inner.config
    }

    pub fn replica_snapshot(&self) -> Option<ReplicaSnapshot> {
        self.inner.replica.lock().expect("replica lock").snapshot()
    }

    pub fn board_connected(&self) -> bool {
        self.inner.board.lock().expect("board lock").is_some()
    }

    pub fn set_remote_control_enabled(&self, enabled: bool) {
        let mut board = self.inner.board.lock().expect("board lock");
        if !enabled && let Some(link) = board.as_mut().and_then(|link| link.janitor.as_mut()) {
            link.invalidate();
        }
        self.inner
            .remote_control_enabled
            .store(enabled, Ordering::SeqCst);
    }

    pub fn set_remote_targets(&self, targets: HashMap<String, RemoteTargetPolicy>) {
        let mut board = self.inner.board.lock().expect("board lock");
        if let Some(link) = board.as_mut().and_then(|link| link.janitor.as_mut()) {
            link.invalidate();
        }
        *self.inner.remote_targets.lock().expect("targets lock") = targets;
    }

    /// Revokes the active device credential and any live board access immediately.
    pub fn revoke_device_credential(&self) {
        self.inner.device_revoked.store(true, Ordering::SeqCst);
        self.inner.close_active_board();
    }

    /// Rotates the device credential and invalidates the previous connection.
    pub fn rotate_device_credential(&self, credential: String) {
        *self
            .inner
            .device_credential
            .lock()
            .expect("credential lock") = credential;
        self.inner.device_revoked.store(false, Ordering::SeqCst);
        self.inner.close_active_board();
    }

    fn next_frame_id(&self, prefix: &str) -> String {
        let seq = self.inner.next_frame.fetch_add(1, Ordering::SeqCst) + 1;
        format!("{prefix}-{seq}")
    }

    fn random_hex(bytes: usize) -> Result<String, SpaceApiError> {
        let mut buffer = vec![0u8; bytes];
        getrandom::fill(&mut buffer)
            .map_err(|_| SpaceApiError::unavailable("Entropy unavailable."))?;
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes * 2);
        for byte in buffer {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
        Ok(out)
    }

    fn issue_session(&self, identity: VerifiedIdentity) -> Result<SpaceSession, SpaceApiError> {
        let now = self.inner.clock.now_ms();
        let token = Self::random_hex(32)?;
        let csrf_token = Self::random_hex(24)?;
        let session = SpaceSession {
            token: token.clone(),
            csrf_token,
            identity,
            expires_at_ms: now.saturating_add(self.inner.config.session_ttl_ms),
            last_seen_ms: now,
        };
        let mut sessions = self.inner.sessions.lock().expect("sessions lock");
        prune_sessions(&mut sessions, now, self.inner.config.session_idle_ms);
        while sessions.len() >= self.inner.config.max_sessions.max(1) {
            let Some(oldest) = sessions
                .iter()
                .min_by_key(|(_, session)| session.last_seen_ms)
                .map(|(token, _)| token.clone())
            else {
                break;
            };
            sessions.remove(&oldest);
        }
        sessions.insert(token, session.clone());
        Ok(session)
    }

    fn authenticate_browser(&self, headers: &HeaderMap) -> Result<SpaceSession, SpaceApiError> {
        let token = extract_cookie(headers, SPACE_SESSION_COOKIE_NAME)
            .ok_or_else(|| SpaceApiError::unauthenticated("Authentication is required."))?;
        let now = self.inner.clock.now_ms();
        let mut sessions = self.inner.sessions.lock().expect("sessions lock");
        let Some(session) = sessions.get(&token).cloned() else {
            return Err(SpaceApiError::unauthenticated(
                "Authentication is required.",
            ));
        };
        if !session.is_current(now, self.inner.config.session_idle_ms) {
            sessions.remove(&token);
            return Err(SpaceApiError::unauthenticated(
                "Authentication is required.",
            ));
        }
        if let Some(existing) = sessions.get_mut(&token) {
            existing.last_seen_ms = now;
        }
        Ok(session)
    }

    fn require_csrf(headers: &HeaderMap, session: &SpaceSession) -> Result<(), SpaceApiError> {
        let values: Vec<&HeaderValue> = headers
            .get_all(HeaderName::from_static(SPACE_CSRF_HEADER_NAME))
            .iter()
            .collect();
        if values.len() != 1 {
            return Err(SpaceApiError::forbidden("CSRF validation failed."));
        }
        let provided = values[0]
            .to_str()
            .map_err(|_| SpaceApiError::forbidden("CSRF validation failed."))?;
        if !secrets_equal(provided, &session.csrf_token) {
            return Err(SpaceApiError::forbidden("CSRF validation failed."));
        }
        Ok(())
    }

    fn verify_device_credential(&self, presented: &str) -> bool {
        if self.inner.device_revoked.load(Ordering::SeqCst) {
            return false;
        }
        let current = self
            .inner
            .device_credential
            .lock()
            .expect("credential lock");
        !current.is_empty() && secrets_equal(presented, &current)
    }

    async fn authenticate_machine(&self, headers: &HeaderMap) -> Result<HfIdentity, SpaceApiError> {
        if headers.contains_key(ORIGIN)
            || headers.contains_key(HeaderName::from_static("sec-fetch-site"))
        {
            return Err(SpaceApiError::forbidden(
                "Machine routes do not accept browser requests.",
            ));
        }
        let device_values: Vec<&HeaderValue> = headers
            .get_all(HeaderName::from_static(DEVICE_CREDENTIAL_HEADER))
            .iter()
            .collect();
        if device_values.len() != 1 {
            return Err(SpaceApiError::unauthenticated(
                "Authentication is required.",
            ));
        }
        let presented = device_values[0]
            .to_str()
            .map_err(|_| SpaceApiError::unauthenticated("Authentication is required."))?;
        if !self.verify_device_credential(presented) {
            return Err(SpaceApiError::unauthenticated(
                "Authentication is required.",
            ));
        }
        let auth_values: Vec<&HeaderValue> = headers.get_all(AUTHORIZATION).iter().collect();
        if auth_values.len() != 1 {
            return Err(SpaceApiError::unauthenticated(
                "Authentication is required.",
            ));
        }
        let auth = auth_values[0]
            .to_str()
            .map_err(|_| SpaceApiError::unauthenticated("Authentication is required."))?;
        let Some(token) = auth.strip_prefix("Bearer ") else {
            return Err(SpaceApiError::unauthenticated(
                "Authentication is required.",
            ));
        };
        if token.is_empty() || token.len() > 8192 || token.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            return Err(SpaceApiError::unauthenticated(
                "Authentication is required.",
            ));
        }
        if self.inner.config.require_forwarded_identity {
            let header_name =
                HeaderName::from_bytes(self.inner.config.forwarded_identity_header.as_bytes())
                    .map_err(|_| SpaceApiError::unauthenticated("Authentication is required."))?;
            let forwarded: Vec<&HeaderValue> = headers.get_all(header_name).iter().collect();
            if forwarded.len() != 1
                || forwarded[0]
                    .to_str()
                    .map(|value| value.is_empty())
                    .unwrap_or(true)
            {
                return Err(SpaceApiError::unauthenticated(
                    "Authentication is required.",
                ));
            }
        }
        match self.inner.hf_verifier.verify(token, headers).await {
            Ok(identity) => Ok(identity),
            Err(HfAuthError::NotPrivateSpace) => Err(SpaceApiError::forbidden(
                "The private Space upgrade could not be verified.",
            )),
            Err(_) => Err(SpaceApiError::unauthenticated(
                "Authentication is required.",
            )),
        }
    }

    fn is_active_board(&self, id: u64) -> bool {
        self.inner
            .board
            .lock()
            .expect("board lock")
            .as_ref()
            .map(|link| link.id == id)
            .unwrap_or(false)
    }

    fn disconnect_board(&self, id: u64) {
        let mut board = self.inner.board.lock().expect("board lock");
        if board.as_ref().is_some_and(|link| link.id == id) {
            self.inner.reset_board(&mut board);
        }
    }

    fn make_resync_frame(&self, full_inventory: bool) -> ReplicationFrame {
        let reason = ResyncReason::Reconnect;
        // A restarted collector needs the filtered descriptors even when
        // this Space happens to retain a valid delta-replay cursor.
        let body = if full_inventory {
            ResyncBody {
                reason,
                last_epoch: None,
                last_revision: None,
            }
        } else {
            self.inner
                .replica
                .lock()
                .expect("replica lock")
                .resync_body(reason)
        };
        ReplicationFrame::new(self.next_frame_id("resync"), ReplicationBody::Resync(body))
    }

    fn make_heartbeat_frame(&self) -> ReplicationFrame {
        let (epoch, revision) = {
            let replica = self.inner.replica.lock().expect("replica lock");
            let epoch = if replica.epoch().is_empty() {
                "pending".to_string()
            } else {
                replica.epoch().to_string()
            };
            let revision = replica
                .revision()
                .cloned()
                .unwrap_or_else(|| Revision::parse("0").expect("canonical zero"));
            (epoch, revision)
        };
        ReplicationFrame::new(
            self.next_frame_id("heartbeat"),
            ReplicationBody::Heartbeat(HeartbeatBody {
                sent_utc_ms: self.inner.clock.now_ms().min(i64::MAX as u64) as i64,
                epoch,
                revision,
            }),
        )
    }

    fn handle_board_result(&self, body: ResultBody) {
        let replica = self.inner.replica.lock().expect("replica lock");
        let mut control = self.inner.control.lock().expect("control lock");
        control.expire_commands(self.inner.clock.now_ms(), &replica, &self.inner.events);
        let Some(record) = control.command_results.get_mut(&body.command_id) else {
            return;
        };
        let terminal = !matches!(body.status.as_str(), "accepted" | "submitted");
        // Late evidence may resolve uncertainty, but an intermediate reply must
        // never reopen an expired or completed command.
        if !matches!(record.status.as_str(), "accepted" | "submitted")
            && !(record.status == "unknown" && terminal)
        {
            return;
        }
        record.status = body.status.clone();
        if terminal {
            control
                .pending_targets
                .retain(|_, pending| pending.command_id != body.command_id);
        }
        if let Some(revision) = replica.revision() {
            self.inner.events.push_command_result(
                replica.epoch(),
                revision,
                &body.command_id,
                &body.status,
            );
        }
    }

    fn handle_board_grant(&self, grant: ActiveGrant, mut freshness: Freshness) {
        let mut control = self.inner.control.lock().expect("control lock");
        if let Some(current) = &control.freshness {
            if secrets_equal(&freshness.token, &current.token) {
                // Multiple grants may share one generation, but neither a
                // duplicate nor a late grant can renew its original deadline.
                if freshness.expires_utc_ms != current.expires_utc_ms {
                    return;
                }
                freshness.received_at = current.received_at;
                freshness.received_ms = current.received_ms;
            } else if freshness.expires_utc_ms <= current.expires_utc_ms {
                return;
            }
        }
        let Some(board_now) = freshness.board_now_ms(self.inner.clock.now_ms()) else {
            return;
        };
        if grant.expires_utc_ms <= board_now {
            return;
        }
        // Do not change either the connection token or the live grant until
        // the entire replacement has passed validation.
        control
            .grants
            .retain(|old| old.expires_utc_ms > board_now && old.grant_id != grant.grant_id);
        if control.grants.len() >= MAX_ASSERTION_GRANTS {
            control.grants.remove(0);
        }
        control.grants.push(grant);
        control.freshness = Some(freshness);
    }

    fn handle_board_revoke(&self, grant_id: &str) {
        let mut control = self.inner.control.lock().expect("control lock");
        control.grants.retain(|grant| grant.grant_id != grant_id);
    }

    fn restore_history(&self, connection_id: u64, bytes: &[u8]) {
        // Decode and validate outside the locks, then fence authorization and
        // application with the same link -> replica -> event hub ordering as live frames.
        let now = self.inner.clock.now_ms() as i64;
        let Some(batch) = history::Batch::decode(bytes, now) else {
            return;
        };
        let mut board = self.inner.board.lock().expect("board lock");
        let Some(link) = board.as_mut().filter(|link| link.id == connection_id) else {
            return;
        };
        let mut replica = self.inner.replica.lock().expect("replica lock");
        if link.history.restore(&mut replica, batch, now) {
            link.progress.history_restored = true;
            link.progress.meter_window |= replica.meter_window_ready();
            // A browser could already have fetched the snapshot between its
            // terminal marker and this backfill. Normal DNS ticks need no SSE.
            self.inner.events.invalidate(&replica);
        }
        link.progress.dns_ready |= link.history.dns_ready();
    }

    fn handle_board_frame(
        &self,
        connection_id: u64,
        frame: ReplicationFrame,
        received_at: tokio::time::Instant,
    ) -> Result<Option<ReplicationFrame>, ()> {
        // Keep replacement serialized with applying the old connection's
        // final frame, especially when it carries a grant or a command result.
        let mut board = self.inner.board.lock().expect("board lock");
        let link = board
            .as_mut()
            .filter(|link| link.id == connection_id)
            .ok_or(())?;
        match frame.body {
            ReplicationBody::Result(body) => {
                self.handle_board_result(body);
                Ok(None)
            }
            ReplicationBody::Authorize(AuthorizeBody::Grant {
                grant_id,
                principal_id,
                policy_version: _,
                scope,
                expires_utc_ms,
                freshness_token,
                freshness_expires_utc_ms,
            }) => {
                self.handle_board_grant(
                    ActiveGrant {
                        grant_id,
                        principal_id,
                        scope,
                        expires_utc_ms,
                    },
                    Freshness {
                        token: freshness_token,
                        expires_utc_ms: freshness_expires_utc_ms,
                        received_at,
                        received_ms: self.inner.clock.now_ms(),
                    },
                );
                Ok(None)
            }
            ReplicationBody::Authorize(AuthorizeBody::Revoked { grant_id, .. }) => {
                if let Some(janitor) = &mut link.janitor {
                    janitor.revoke(&grant_id);
                }
                self.handle_board_revoke(&grant_id);
                Ok(None)
            }
            ReplicationBody::Authorize(AuthorizeBody::Assertion { .. }) => Err(()),
            _ => {
                let mut replica = self.inner.replica.lock().expect("replica lock");
                if let ReplicationBody::Hello(hello) = &frame.body {
                    let same_epoch = replica.epoch() == hello.epoch;
                    let same_scope =
                        same_epoch && replica.instance_id() == Some(&hello.instance_id);
                    link.history.greet(same_scope);
                    if !replica.epoch().is_empty() && !same_epoch {
                        // Report uncertainty against the last valid cursor before
                        // the new epoch clears the replica and its authority.
                        self.inner
                            .control
                            .lock()
                            .expect("control lock")
                            .reset_connection(&replica, &self.inner.events);
                    }
                }
                let was_ready = replica.is_ready();
                let apply = replica.apply_board_frame(&frame).map_err(|_| ())?;
                if was_ready
                    && matches!(apply, ReplicaApply::Ack(_))
                    && let Some(janitor) = &mut link.janitor
                {
                    janitor.observe(&replica, self.inner.clock.now_ms());
                }
                if was_ready && !replica.is_ready() {
                    if let Some(janitor) = &mut link.janitor {
                        janitor.invalidate();
                    }
                    // A healthy browser connection can outlive a board gap,
                    // scope change or incomplete inventory replacement.
                    self.inner.events.invalidate(&replica);
                }
                match apply {
                    ReplicaApply::Ack(ack) => {
                        if let Some(grid) = self.inner.config.history_options().grid
                            && link.history.hello
                            && replica.is_ready()
                        {
                            if matches!(frame.body, ReplicationBody::SnapshotEnd(_)) {
                                replica.bind_meter(usize::from(grid == ShellyGridChannel::One));
                            }
                            replica.record_meter(self.inner.clock.now_ms() as i64);
                            link.progress.meter_window |= replica.meter_window_ready();
                        }
                        match &frame.body {
                            ReplicationBody::SnapshotEnd(_) => {
                                link.progress.snapshot = true;
                                self.inner.events.push_resync(&ack.epoch, &ack.revision);
                            }
                            ReplicationBody::Delta(_) if !was_ready => {
                                // Never project a partial replay. The consumer
                                // refetches only once the gap has been bridged.
                                if replica.is_ready() {
                                    self.inner.events.push_resync(&ack.epoch, &ack.revision);
                                }
                            }
                            ReplicationBody::Delta(delta) => {
                                let changes: Vec<_> = delta
                                    .changes
                                    .iter()
                                    .filter_map(|change| replica.sanitize_delta_change(change))
                                    .collect();
                                link.progress.delta |= !changes.is_empty();
                                self.inner
                                    .events
                                    .push_delta(&ack.epoch, &ack.revision, changes);
                            }
                            _ => {}
                        }
                        Ok(Some(ReplicationFrame::new(
                            self.next_frame_id("ack"),
                            ReplicationBody::Ack(ack),
                        )))
                    }
                    ReplicaApply::Resync(body) => Ok(Some(ReplicationFrame::new(
                        self.next_frame_id("resync"),
                        ReplicationBody::Resync(body),
                    ))),
                    ReplicaApply::None => {
                        if matches!(frame.body, ReplicationBody::Heartbeat(_)) && replica.is_ready()
                        {
                            link.progress.heartbeat = true;
                        }
                        Ok(None)
                    }
                }
            }
        }
    }

    fn submit_command(
        &self,
        session: &SpaceSession,
        submission: Submission,
    ) -> Result<CommandResponse, SpaceApiError> {
        let mut board_guard = self.inner.board.lock().expect("board lock");
        let replica = self.inner.replica.lock().expect("replica lock");
        // Consume a review on this exact link. Keep logout, replacement,
        // policy changes and grant rotation serialized through try_send.
        let _sessions;
        let (request, reviewed_grant) = match submission {
            Submission::Direct(request) => (request, None),
            Submission::Reviewed(id) => {
                _sessions = janitor::session_fence(&self.inner, &session.token)?;
                let link = board_guard
                    .as_mut()
                    .and_then(|link| link.janitor.as_mut())
                    .ok_or_else(janitor::stale_review)?;
                let (request, grant) =
                    link.consume(&session.token, &id, &replica, self.inner.clock.now_ms())?;
                (request, Some(grant))
            }
        };
        let fingerprint = serde_json::to_string(&(
            &request.target,
            &request.value,
            &request.expected_epoch,
            &request.expected_revision,
        ))
        .map_err(|_| SpaceApiError::internal())?;

        let mut control = self.inner.control.lock().expect("control lock");
        let now_ms = self.inner.clock.now_ms();
        control.expire_commands(now_ms, &replica, &self.inner.events);
        // A retry only reads the authenticated principal's outcome. It must
        // remain possible even after disconnect, revocation or a new epoch.
        if let Some(existing) = control.command_results.get(&request.command_id) {
            if reviewed_grant.is_none()
                && existing.principal_id == session.identity.principal_id
                && existing.fingerprint == fingerprint
            {
                return Ok(CommandResponse {
                    command_id: request.command_id,
                    status: existing.status.clone(),
                });
            }
            return Err(SpaceApiError::conflict(
                "The target revision or command ID conflicts.",
            ));
        }
        let Some(link) = board_guard.as_ref() else {
            return Err(SpaceApiError::unavailable(
                "The board is disconnected or busy.",
            ));
        };
        if !replica.is_ready() {
            return Err(SpaceApiError::unavailable(
                "The board is disconnected or busy.",
            ));
        }
        if !self.inner.remote_control_enabled.load(Ordering::SeqCst) {
            return Err(SpaceApiError::forbidden(
                "Remote control is disabled by the local owner.",
            ));
        }
        let Some(descriptor) = replica.descriptor(&request.target) else {
            return Err(SpaceApiError::forbidden(
                "The principal is not allowed to perform this operation.",
            ));
        };
        if replica.epoch() != request.expected_epoch
            || replica.target_revision(&request.target) != Some(&request.expected_revision)
        {
            return Err(SpaceApiError::conflict(
                "The target revision or command ID conflicts.",
            ));
        }
        let targets = self.inner.remote_targets.lock().expect("targets lock");
        let Some(policy) = targets.get(&request.target) else {
            return Err(SpaceApiError::forbidden(
                "The principal is not allowed to perform this operation.",
            ));
        };
        validate_remote_value(&request.value, descriptor, policy)?;
        let hvac = is_hvac_target(&request.target, descriptor);
        drop(targets);
        drop(replica);

        let Some((grant, freshness)) = control.command_authority(
            &session.identity.principal_id,
            &request.target,
            reviewed_grant.as_deref(),
            now_ms,
        ) else {
            return Err(SpaceApiError::forbidden(
                "The principal is not allowed to perform this operation.",
            ));
        };
        if control.command_results.len() >= self.inner.config.max_command_results
            || control.pending_targets.contains_key(&request.target)
        {
            return Err(SpaceApiError::rate_limited("Too many requests."));
        }
        let grant_id = grant.grant_id.clone();
        let freshness_token = freshness.token.clone();
        if !control
            .rate
            .allow_identity(&session.identity.principal_id, now_ms)
            || !control.rate.allow_target(&request.target, hvac, now_ms)
        {
            return Err(SpaceApiError::rate_limited("Too many requests."));
        }
        let frame = ReplicationFrame::new(
            self.next_frame_id("command"),
            ReplicationBody::Command(CommandBody {
                grant_id,
                freshness_token,
                command_id: request.command_id.clone(),
                target: request.target.clone(),
                value: request.value,
                expected_epoch: request.expected_epoch,
                expected_revision: request.expected_revision,
            }),
        );
        encode_frame(&frame)
            .map_err(|_| SpaceApiError::invalid_request("Request validation failed."))?;
        if link.tx.try_send(frame).is_err() {
            return Err(SpaceApiError::unavailable(
                "The board is disconnected or busy.",
            ));
        }
        control.pending_targets.insert(
            request.target,
            PendingTarget {
                command_id: request.command_id.clone(),
                sent_at_ms: now_ms,
            },
        );
        let expires_at_ms = now_ms.saturating_add(COMMAND_RESULT_TTL_MS);
        control.next_result_expiry_ms = control.next_result_expiry_ms.min(expires_at_ms);
        control.command_results.insert(
            request.command_id.clone(),
            CommandRecord {
                principal_id: session.identity.principal_id.clone(),
                fingerprint,
                status: "submitted".to_string(),
                expires_at_ms,
            },
        );
        Ok(CommandResponse {
            command_id: request.command_id,
            status: "submitted".to_string(),
        })
    }
}

impl SpaceInner {
    fn close_active_board(&self) {
        let mut board = self.board.lock().expect("board lock");
        self.reset_board(&mut board);
        // A new publication credential must not inherit the previous meter,
        // even if its first hello repeats the same epoch and register IDs.
        *self.replica.lock().expect("replica lock") = Replica::new();
    }

    fn reset_board(&self, board: &mut Option<BoardLink>) {
        let had_weather = board.as_ref().is_some_and(|link| link.weather.is_some());
        if let Some(link) = board.take() {
            link.shutdown();
        }
        let mut replica = self.replica.lock().expect("replica lock");
        self.control
            .lock()
            .expect("control lock")
            .reset_connection(&replica, &self.events);
        if replica.is_ready() {
            self.events.invalidate(&replica);
        }
        replica.mark_disconnected();
        if had_weather {
            self.events.weather_changed.send_replace(());
        }
    }

    fn expire_commands(&self) -> Option<tokio::time::Instant> {
        let replica = self.replica.lock().expect("replica lock");
        let mut control = self.control.lock().expect("control lock");
        let now = self.clock.now_ms();
        control.expire_commands(now, &replica, &self.events);
        let first = control
            .pending_targets
            .values()
            .map(|pending| pending.sent_at_ms)
            .min()?;
        let remaining = PENDING_COMMAND_TTL_MS.saturating_sub(now.saturating_sub(first));
        Some(tokio::time::Instant::now() + Duration::from_millis(remaining))
    }
}

fn secrets_equal(left: &str, right: &str) -> bool {
    left.as_bytes().ct_eq(right.as_bytes()).into()
}

fn prune_sessions(sessions: &mut HashMap<String, SpaceSession>, now: u64, idle_ms: u64) {
    sessions.retain(|_, session| session.is_current(now, idle_ms));
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut token = None;
    for value in headers.get_all(COOKIE).iter() {
        let text = value.to_str().ok()?;
        for segment in text.split(';') {
            let segment = segment.trim();
            let Some((key, value)) = segment.split_once('=') else {
                continue;
            };
            if key.trim() == name {
                if token.is_some() {
                    return None;
                }
                let value = value.trim();
                if value.is_empty()
                    || value.len() > 128
                    || !value.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return None;
                }
                token = Some(value.to_string());
            }
        }
    }
    token
}

fn http_only_cookie(name: &str, token: &str, max_age_secs: u64) -> String {
    format!("{name}={token}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}")
}

fn csrf_cookie(token: &str, max_age_secs: u64) -> String {
    format!(
        "{SPACE_CSRF_COOKIE_NAME}={token}; Path=/; Secure; SameSite=Lax; Max-Age={max_age_secs}"
    )
}

fn is_hvac_target(target: &str, descriptor: &Descriptor) -> bool {
    matches!(
        descriptor.kind.as_str(),
        "climate_mode" | "target_temperature" | "fan_mode"
    ) || target.to_ascii_lowercase().contains("climate")
}

fn validate_descriptor_value(value: &TypedValue, descriptor: &Descriptor) -> bool {
    if descriptor.access == "read"
        || matches!(
            descriptor.kind.as_str(),
            "device_status"
                | "wan_status"
                | "client_count"
                | "port_state"
                | "link_speed"
                | "recording_state"
                | "event"
        )
    {
        return false;
    }
    match descriptor.unit.as_str() {
        "boolean" | "symbol"
            if descriptor.access == "action" && matches!(value, TypedValue::Null) =>
        {
            true
        }
        "boolean" => matches!(value, TypedValue::Bool(_)),
        "percent" | "tenths_c" | "mired" | "lux" | "Wh" | "seconds" | "count" | "Mbps" => {
            match value {
                TypedValue::Int(number) => {
                    descriptor.min.map(|min| *number >= min).unwrap_or(true)
                        && descriptor.max.map(|max| *number <= max).unwrap_or(true)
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
                .unwrap_or(false),
            _ => false,
        },
        _ => false,
    }
}

fn validate_remote_value(
    value: &TypedValue,
    descriptor: &Descriptor,
    policy: &RemoteTargetPolicy,
) -> Result<(), SpaceApiError> {
    const REMOTE_WRITABLE_KINDS: &[&str] = &[
        "power",
        "brightness",
        "color_temperature",
        "rgb",
        "climate_mode",
        "target_temperature",
        "fan_mode",
    ];
    if !REMOTE_WRITABLE_KINDS.contains(&descriptor.kind.as_str()) {
        return Err(SpaceApiError::forbidden(
            "The target is not approved for remote control.",
        ));
    }
    if !validate_descriptor_value(value, descriptor)
        || policy
            .allowed_values
            .as_ref()
            .is_some_and(|allowed| !allowed.contains(value))
    {
        return Err(SpaceApiError::invalid_value(
            "The capability value is invalid.",
        ));
    }
    if descriptor.kind == "target_temperature" && (policy.min.is_none() || policy.max.is_none()) {
        return Err(SpaceApiError::forbidden(
            "The target is not approved for remote control.",
        ));
    }
    if let TypedValue::Int(number) = value {
        if policy.min.is_some_and(|min| *number < min)
            || policy.max.is_some_and(|max| *number > max)
        {
            return Err(SpaceApiError::invalid_value(
                "The capability value is invalid.",
            ));
        }
        if descriptor.kind == "target_temperature"
            && descriptor
                .min
                .zip(descriptor.max)
                .is_some_and(|(min, max)| !(min..=max).contains(number))
        {
            return Err(SpaceApiError::invalid_value(
                "The capability value is invalid.",
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Browser API handlers
// ---------------------------------------------------------------------------

async fn liveness() -> Response {
    json_response(StatusCode::OK, &json!({ "status": "ok" }))
}

async fn not_found() -> Response {
    SpaceApiError::new(StatusCode::NOT_FOUND, "not_found", "Not found.", false).into_response()
}

async fn get_login(State(state): State<SpaceState>) -> Response {
    let now = state.inner.clock.now_ms();
    {
        let mut rate = state.inner.control.lock().expect("control lock");
        if !rate.rate.allow_auth_start(now) {
            return SpaceApiError::rate_limited("Too many requests.").into_response();
        }
    }
    let (redirect, pending) = match state.inner.oidc.start_login(now) {
        Ok(pair) => pair,
        Err(err) => return map_oidc_error(err).into_response(),
    };
    let state_key = redirect.state;
    let binding = match SpaceState::random_hex(32) {
        Ok(token) => token,
        Err(error) => return error.into_response(),
    };
    {
        let mut logins = state.inner.pending_logins.lock().expect("logins lock");
        logins.retain(|_, entry| entry.expires_at_ms > now);
        if logins.len() >= state.inner.config.max_pending_logins.max(1) {
            return SpaceApiError::unavailable("Too many pending authentication flows.")
                .into_response();
        }
        logins.insert(
            state_key,
            PendingLoginEntry {
                pending,
                binding_hash: Sha256::digest(binding.as_bytes()).into(),
                expires_at_ms: now.saturating_add(state.inner.config.login_ttl_ms),
            },
        );
    }
    let mut response = Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(LOCATION, redirect.redirect_url)
        .header(
            SET_COOKIE,
            http_only_cookie(
                LOGIN_COOKIE_NAME,
                &binding,
                (state.inner.config.login_ttl_ms / 1000).max(1),
            ),
        )
        .body(Body::empty())
        .unwrap_or_else(|_| SpaceApiError::internal().into_response());
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn get_callback(
    State(state): State<SpaceState>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let mut response = complete_login(&state, &headers, query.as_deref()).await;
    response.headers_mut().append(
        SET_COOKIE,
        HeaderValue::from_str(&http_only_cookie(LOGIN_COOKIE_NAME, "", 0))
            .expect("static login cookie"),
    );
    response
}

async fn complete_login(state: &SpaceState, headers: &HeaderMap, query: Option<&str>) -> Response {
    let params = match parse_query(query) {
        Ok(params) => params,
        Err(error) => return error.into_response(),
    };
    if params.contains_key("error") {
        return SpaceApiError::unauthenticated("Authentication failed.").into_response();
    }
    let Some(state_param) = params.get("state") else {
        return SpaceApiError::invalid_request("Request validation failed.").into_response();
    };
    let Some(code) = params.get("code") else {
        return SpaceApiError::invalid_request("Request validation failed.").into_response();
    };
    if state_param.is_empty() || state_param.len() > 256 || code.is_empty() || code.len() > 2048 {
        return SpaceApiError::invalid_request("Request validation failed.").into_response();
    }
    let now = state.inner.clock.now_ms();
    let Some(binding) = extract_cookie(headers, LOGIN_COOKIE_NAME) else {
        return SpaceApiError::unauthenticated("Authentication failed.").into_response();
    };
    let binding_hash: [u8; 32] = Sha256::digest(binding.as_bytes()).into();
    let entry = {
        let mut logins = state.inner.pending_logins.lock().expect("logins lock");
        let Some(entry) = logins.get(state_param) else {
            return SpaceApiError::invalid_request("Request validation failed.").into_response();
        };
        if !bool::from(entry.binding_hash.ct_eq(&binding_hash)) {
            return SpaceApiError::unauthenticated("Authentication failed.").into_response();
        }
        logins.remove(state_param).expect("matched pending login")
    };
    if now >= entry.expires_at_ms {
        return SpaceApiError::unauthenticated("Authentication failed.").into_response();
    }
    let pending = entry.pending;
    let timeout = Duration::from_millis(state.inner.config.request_timeout_ms.max(1));
    let identity = match tokio::time::timeout(timeout, state.inner.oidc.finish_login(pending, code))
        .await
    {
        Ok(Ok(identity)) => identity,
        Ok(Err(err)) => return map_oidc_error(err).into_response(),
        Err(_) => return SpaceApiError::unavailable("Authentication timed out.").into_response(),
    };
    let session = match state.issue_session(identity) {
        Ok(session) => session,
        Err(error) => return error.into_response(),
    };
    let max_age = (state.inner.config.session_ttl_ms / 1000).max(1);
    let cookie = http_only_cookie(SPACE_SESSION_COOKIE_NAME, &session.token, max_age);
    let csrf_cookie = csrf_cookie(&session.csrf_token, max_age);
    let mut response = Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(LOCATION, "/")
        .header(SET_COOKIE, cookie)
        .header(SET_COOKIE, csrf_cookie)
        .header(SPACE_CSRF_HEADER_NAME, &session.csrf_token)
        .body(Body::empty())
        .unwrap_or_else(|_| SpaceApiError::internal().into_response());
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn post_logout(State(state): State<SpaceState>, headers: HeaderMap) -> Response {
    let session = match state.authenticate_browser(&headers) {
        Ok(session) => session,
        Err(error) => return error.into_response(),
    };
    if let Err(error) = SpaceState::require_csrf(&headers, &session) {
        return error.into_response();
    }
    state
        .inner
        .sessions
        .lock()
        .expect("sessions lock")
        .remove(&session.token);
    janitor::logout(&state.inner, &session.token);
    let mut response = Response::builder()
        .status(StatusCode::NO_CONTENT)
        .header(
            SET_COOKIE,
            http_only_cookie(SPACE_SESSION_COOKIE_NAME, "", 0),
        )
        .body(Body::empty())
        .unwrap_or_else(|_| SpaceApiError::internal().into_response());
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn get_session(State(state): State<SpaceState>, headers: HeaderMap) -> Response {
    let session = match state.authenticate_browser(&headers) {
        Ok(session) => session,
        Err(error) => return error.into_response(),
    };
    let features: &[&str] = if state.inner.remote_control_enabled.load(Ordering::SeqCst) {
        SPACE_FEATURES
    } else {
        SPACE_VIEW_FEATURES
    };
    let mut response = json_response(StatusCode::OK, &json!({ "features": features }));
    if let Ok(value) = HeaderValue::from_str(&session.csrf_token) {
        response.headers_mut().insert(SPACE_CSRF_HEADER_NAME, value);
    }
    response
}

async fn get_snapshot(State(state): State<SpaceState>, headers: HeaderMap) -> Response {
    if let Err(error) = state.authenticate_browser(&headers) {
        return error.into_response();
    }
    // Board publishers acquire these locks in the same order. Events at
    // or below this ID are already included, even across a shared revision.
    let (snapshot, event_id, has_meter, has_dns, has_janitor) = {
        let board = state.inner.board.lock().expect("board lock");
        let replica = state.inner.replica.lock().expect("replica lock");
        let Some(snapshot) = replica.snapshot() else {
            return SpaceApiError::unavailable("The board is disconnected or busy.")
                .into_response();
        };
        let hub = state.inner.events.inner.lock().expect("event hub lock");
        let link = board.as_ref();
        (
            snapshot,
            hub.next_id,
            link.is_some_and(|link| link.history.hello) && replica.has_meter(),
            link.is_some_and(|link| link.history.has_dns()),
            link.is_some_and(|link| link.janitor.is_some()),
        )
    };
    let mut response = json_response(StatusCode::OK, &snapshot);
    response.headers_mut().insert(
        "x-home-event-id",
        HeaderValue::from_str(&format!("evt-{event_id}")).expect("numeric event ID"),
    );
    if let Some(channel) = state.inner.config.shelly_grid_channel {
        response.headers_mut().insert(
            "x-home-shelly-grid-channel",
            HeaderValue::from_static(channel.as_str()),
        );
    }
    if has_meter && let Ok(epoch) = HeaderValue::from_str(&snapshot.epoch) {
        response.headers_mut().insert(METER_HISTORY_HEADER, epoch);
    }
    if has_dns && let Ok(epoch) = HeaderValue::from_str(&snapshot.epoch) {
        response.headers_mut().insert(history::DNS_HEADER, epoch);
    }
    if has_janitor {
        response
            .headers_mut()
            .insert(crate::janitor::HEADER, HeaderValue::from_static("1"));
    }
    response
}

fn history_response<Row: Serialize>(query: crate::api::HistoryQuery, rows: Vec<Row>) -> Response {
    json_response(
        StatusCode::OK,
        &crate::api::HistoryResponse {
            capability: query.capability,
            resolution: query.resolution,
            cursor: None,
            rows,
        },
    )
}

// No board request or local history connection. Only the active filtered
// register triple and separately approved aggregate DNS counts can be read.
async fn get_history(
    State(state): State<SpaceState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, SpaceApiError> {
    state.authenticate_browser(&headers)?;
    let query = crate::api::parse_history_query(query.as_deref())
        .map_err(|_| SpaceApiError::invalid_request("Invalid history query."))?;
    let options = state.inner.config.history_options();
    let dns = query.capability == "dns.queries";
    let (scope, resolution, interval) = if dns && options.dns {
        (history::DNS_HEADER, "1m", history::DAY)
    } else if !dns && options.grid.is_some() {
        (METER_HISTORY_HEADER, "raw", history::METER_WINDOW)
    } else {
        return Ok(not_found().await);
    };
    if query.resolution != resolution
        || query.cursor.is_some()
        || query.end_utc_ms - query.start_utc_ms > interval
    {
        return Err(SpaceApiError::invalid_request("Invalid history interval."));
    }
    let now = state.inner.clock.now_ms() as i64;
    let board = state.inner.board.lock().expect("board lock");
    let replica = state.inner.replica.lock().expect("replica lock");
    let Some(link) = board
        .as_ref()
        .filter(|link| link.history.hello && replica.is_ready())
    else {
        return Err(SpaceApiError::unavailable(
            "The board is disconnected or busy.",
        ));
    };
    if headers.get_all(scope).iter().count() != 1
        || headers[scope].as_bytes() != replica.epoch().as_bytes()
    {
        return Err(SpaceApiError::conflict("Refresh the home snapshot."));
    }
    let unknown = || SpaceApiError::new(StatusCode::NOT_FOUND, "not_found", "Not found.", false);
    let (start, end) = (query.start_utc_ms, query.end_utc_ms);
    if dns {
        if !link.history.has_dns() {
            return Err(unknown());
        }
        let rows = link.history.dns_rows(start, end, now);
        drop(replica);
        drop(board);
        Ok(history_response(query, rows))
    } else {
        let rows = replica
            .meter_rows(&query.capability, start, end, now)
            .ok_or_else(unknown)?;
        drop(replica);
        drop(board);
        Ok(history_response(query, rows))
    }
}

fn weather_requested(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(HEADER).into_iter();
    values.next().is_some_and(|value| value == "1") && values.next().is_none()
}

fn weather_event(
    board: &Mutex<Option<BoardLink>>,
    updates: &mut watch::Receiver<()>,
    now_ms: u64,
) -> Option<(u64, Event)> {
    let mut board = board.lock().expect("board lock");
    // Acknowledge every coalesced update while the publisher is excluded.
    updates.borrow_and_update();
    let link = board.as_mut()?;
    let weather = link.weather.as_mut()?;
    weather.expire(now_ms);
    let event = Event::default().event("weather").json_data(weather).ok()?;
    Some((link.id, event))
}

struct WeatherStream {
    inner: Arc<SpaceInner>,
    updates: watch::Receiver<()>,
    source: Option<u64>,
}

impl WeatherStream {
    fn latest(&mut self) -> Option<Event> {
        let (id, event) = weather_event(
            &self.inner.board,
            &mut self.updates,
            self.inner.clock.now_ms(),
        )?;
        // A disconnect and the next forecast can coalesce into one wake.
        if self.source.is_some_and(|source| source != id) {
            return None;
        }
        self.source = Some(id);
        Some(event)
    }

    async fn next(&mut self) -> Option<Event> {
        loop {
            self.updates.changed().await.ok()?;
            let event = self.latest();
            // Wait through unconfigured links, but end the stream once its
            // previous source disappears, even before a first device snapshot.
            if self.source.is_some() {
                return event;
            }
        }
    }
}

async fn get_events(State(state): State<SpaceState>, headers: HeaderMap) -> Response {
    let token = match state.authenticate_browser(&headers) {
        Ok(session) => session.token,
        Err(error) => return error.into_response(),
    };
    let permit = match state.inner.sse_slots.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => return SpaceApiError::unavailable("Too many event streams.").into_response(),
    };
    let mut cursors = headers.get_all("last-event-id").into_iter();
    let last_event_id = match cursors.next().map(HeaderValue::to_str).transpose() {
        Ok(value) if cursors.next().is_none() => value.map(str::trim).filter(|id| !id.is_empty()),
        _ => return SpaceApiError::invalid_request("Invalid event cursor.").into_response(),
    };
    if last_event_id.is_some_and(|id| id.len() > 128 || !id.bytes().all(|b| b.is_ascii_graphic())) {
        return SpaceApiError::invalid_request("Invalid event cursor.").into_response();
    }
    let Some((replay, rx)) = state
        .inner
        .events
        .subscribe(last_event_id, &state.inner.replica)
    else {
        return SpaceApiError::unavailable("The board is disconnected or busy.").into_response();
    };
    // Flush the subscription through the ingress before the browser fetches
    // its baseline. Comments are transport keep-alives, not board activity.
    let open = stream::once(async { Ok::<Event, Infallible>(Event::default().comment("open")) });
    let weather = weather_requested(&headers).then(|| {
        let mut updates = state.inner.events.weather_changed.subscribe();
        updates.mark_changed();
        WeatherStream {
            inner: state.inner.clone(),
            updates,
            source: None,
        }
    });
    let events = stream::unfold(
        (replay.into_iter(), rx, permit, weather),
        |(mut replay, mut rx, permit, mut weather)| async move {
            // Send the initial forecast after `open`, before a long device replay.
            if let Some(subscription) = &mut weather
                && subscription.source.is_none()
                && subscription.updates.has_changed().ok()?
                && let Some(event) = subscription.latest()
            {
                return Some((Ok(event), (replay, rx, permit, weather)));
            }
            let device = async {
                if let Some(event) = replay.next() {
                    return Some(sse_event_to_axum(event));
                }
                match tokio::time::timeout(Duration::from_secs(15), rx.recv()).await {
                    Ok(Ok(event)) => Some(sse_event_to_axum(event)),
                    Ok(Err(_)) => None, // A lagged reader must refetch.
                    Err(_) => Some(Event::default().comment("keep-alive")),
                }
            };
            let event = match &mut weather {
                // Drain any queued resync before ending a replaced link's stream.
                Some(updates) => tokio::select! {
                    biased;
                    event = device => event?,
                    event = updates.next() => event?,
                },
                None => device.await?,
            };
            Some((Ok(event), (replay, rx, permit, weather)))
        },
    );
    // Passive reads never extend a session. Check replay, live traffic and
    // idle streams so logout and expiry also release their streaming slots.
    let authorized = open.chain(events).take_while(move |_| {
        let sessions = state.inner.sessions.lock().expect("sessions lock");
        std::future::ready(sessions.get(&token).is_some_and(|session| {
            session.is_current(
                state.inner.clock.now_ms(),
                state.inner.config.session_idle_ms,
            )
        }))
    });
    let mut response = Sse::new(authorized).into_response();
    response
        .headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    response
}

fn sse_event_to_axum(event: SseEvent) -> Event {
    let data = serde_json::to_string(&event.data).unwrap_or_else(|_| "{}".to_string());
    Event::default()
        .event(event.kind)
        .id(format!("evt-{}", event.id_number))
        .data(data)
}

async fn get_command(
    State(state): State<SpaceState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let session = match state.authenticate_browser(&headers) {
        Ok(session) => session,
        Err(error) => return error.into_response(),
    };
    if !valid_id(&id) {
        return SpaceApiError::invalid_request("Request validation failed.").into_response();
    }
    let replica = state.inner.replica.lock().expect("replica lock");
    let mut control = state.inner.control.lock().expect("control lock");
    control.expire_commands(state.inner.clock.now_ms(), &replica, &state.inner.events);
    drop(replica);
    let Some(record) = control.command_results.get(&id) else {
        return SpaceApiError::forbidden("The principal is not allowed to perform this operation.")
            .into_response();
    };
    if record.principal_id != session.identity.principal_id {
        return SpaceApiError::forbidden("The principal is not allowed to perform this operation.")
            .into_response();
    }
    let body = CommandResponse {
        command_id: id,
        status: record.status.clone(),
    };
    drop(control);
    json_response(StatusCode::OK, &body)
}

async fn post_command(State(state): State<SpaceState>, headers: HeaderMap, body: Body) -> Response {
    let session = match state.authenticate_browser(&headers) {
        Ok(session) => session,
        Err(error) => return error.into_response(),
    };
    if let Err(error) = SpaceState::require_csrf(&headers, &session) {
        return error.into_response();
    }
    let value = match read_json_body(
        &headers,
        body,
        state
            .inner
            .config
            .max_command_body_bytes
            .min(MAX_BODY_LIMIT),
    )
    .await
    {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    let request = match parse_space_command(value) {
        Ok(request) => request,
        Err(error) => return error.into_response(),
    };
    match state.submit_command(&session, Submission::Direct(request)) {
        Ok(response) => json_response(StatusCode::ACCEPTED, &response),
        Err(error) => error.into_response(),
    }
}

// ---------------------------------------------------------------------------
// Machine WSS endpoint and board frame relay
// ---------------------------------------------------------------------------

async fn machine_connect(State(state): State<SpaceState>, req: Request) -> Response {
    let (mut parts, _body) = req.into_parts();
    if parts.uri.query().is_some() {
        return SpaceApiError::invalid_request("Query parameters are not accepted.")
            .into_response();
    }
    if let Err(error) = state.authenticate_machine(&parts.headers).await {
        return error.into_response();
    }
    let ws = match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
        Ok(ws) => ws,
        Err(rejection) => return rejection.into_response(),
    };
    let weather = weather_requested(&parts.headers);
    let janitor = crate::janitor::opted_in(&parts.headers);
    let ready = janitor.then(|| Arc::new(tokio::sync::Notify::new()));
    let history = state
        .inner
        .config
        .history_options()
        .accept_offer(&parts.headers);
    let (tx, rx) = mpsc::channel::<ReplicationFrame>(64);
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    // Queue the cursor before registering the new link for commands.
    let connection_id = state.inner.next_connection.fetch_add(1, Ordering::SeqCst) + 1;
    {
        let mut board = state.inner.board.lock().expect("board lock");
        // Credential rotation can finish while the private-Space check awaits.
        if !parts
            .headers
            .get(DEVICE_CREDENTIAL_HEADER)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|presented| state.verify_device_credential(presented))
        {
            return SpaceApiError::unauthenticated("Authentication is required.").into_response();
        }
        let _ = tx.try_send(state.make_resync_frame(history.enabled()));
        state.inner.reset_board(&mut board);
        *board = Some(BoardLink {
            id: connection_id,
            tx,
            shutdown: Some(shutdown_tx),
            progress: ReplicationProgress::default(),
            weather: None,
            history: history::Remote::new(history),
            janitor: ready.clone().map(janitor::Link::new),
        });
    }
    let ws = ws
        .max_message_size(MAX_FRAME_BYTES)
        .max_frame_size(MAX_FRAME_BYTES)
        .read_buffer_size(16 * 1024)
        .write_buffer_size(8 * 1024);
    let audience = history
        .enabled()
        .then(|| state.inner.history_audience.clone());
    let mut response = ws.on_upgrade(move |socket| {
        handle_board_ws(
            state,
            socket,
            connection_id,
            rx,
            shutdown_rx,
            Extensions {
                weather,
                history_enabled: history.enabled(),
                janitor: ready,
            },
        )
    });
    if weather {
        response
            .headers_mut()
            .insert(HEADER, HeaderValue::from_static("1"));
    }
    if janitor {
        response
            .headers_mut()
            .insert(crate::janitor::HEADER, HeaderValue::from_static("1"));
    }
    history.advertise(response.headers_mut());
    if let Some(audience) = audience {
        response
            .headers_mut()
            .insert(history::AUDIENCE_HEADER, audience);
    }
    response
}

async fn send_board_ws(
    socket: &mut (impl Sink<Message> + Unpin),
    frame: &ReplicationFrame,
    idle_deadline: tokio::time::Instant,
    shutdown: &mut oneshot::Receiver<()>,
) -> Result<(), ()> {
    let bytes = encode_frame(frame).map_err(|_| ())?;
    let text = String::from_utf8(bytes).map_err(|_| ())?;
    send_board_message(socket, Message::text(text), idle_deadline, shutdown).await
}

async fn send_board_message(
    socket: &mut (impl Sink<Message> + Unpin),
    message: Message,
    idle_deadline: tokio::time::Instant,
    shutdown: &mut oneshot::Receiver<()>,
) -> Result<(), ()> {
    tokio::select! {
        biased;
        _ = shutdown => Err(()),
        _ = tokio::time::sleep_until(idle_deadline) => Err(()),
        result = socket.send(message) => result.map_err(|_| ()),
    }
}

struct Extensions {
    weather: bool,
    history_enabled: bool,
    janitor: Option<Arc<tokio::sync::Notify>>,
}

async fn handle_board_ws(
    state: SpaceState,
    mut socket: WebSocket,
    connection_id: u64,
    mut out_rx: mpsc::Receiver<ReplicationFrame>,
    mut shutdown_rx: oneshot::Receiver<()>,
    extensions: Extensions,
) {
    let mut heartbeat = tokio::time::interval(Duration::from_millis(
        state.inner.config.heartbeat_interval_ms.max(1),
    ));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat.tick().await;
    let idle_after = Duration::from_millis(state.inner.config.offline_after_ms.max(1));
    let mut idle_deadline = tokio::time::Instant::now() + idle_after;
    let mut command_deadline = None;
    let mut reported = ReplicationProgress::default();
    tracing::info!("authenticated board stream opened");

    loop {
        if !state.is_active_board(connection_id) {
            break;
        }
        let frame = tokio::select! {
            _ = &mut shutdown_rx => break,
            _ = tokio::time::sleep_until(idle_deadline) => break,
            _ = tokio::time::sleep_until(command_deadline.unwrap_or(idle_deadline)),
                if command_deadline.is_some() => {
                command_deadline = state.inner.expire_commands();
                continue;
            }
            outgoing = out_rx.recv() => {
                let Some(frame) = outgoing else { break };
                if !state.is_active_board(connection_id) { break; }
                if let ReplicationBody::Command(command) = &frame.body {
                    command_deadline = state.inner.expire_commands();
                    // A blocked writer can outlive a timeout or epoch change.
                    // Never dispatch an old entry after its target was released.
                    let control = state.inner.control.lock().expect("control lock");
                    if !control.pending_targets.get(&command.target)
                        .is_some_and(|pending| pending.command_id == command.command_id)
                    {
                        continue;
                    }
                    let Some(record) = control.command_results.get(&command.command_id) else {
                        continue;
                    };
                    let authority = control.command_authority(
                        &record.principal_id,
                        &command.target,
                        Some(&command.grant_id),
                        state.inner.clock.now_ms(),
                    );
                    if !authority.is_some_and(|(_, freshness)| {
                        secrets_equal(&freshness.token, &command.freshness_token)
                    }) {
                        continue;
                    }
                }
                frame
            }
            _ = janitor::notified(extensions.janitor.as_deref()) => {
                let Some(bytes) = janitor::next_request(&state.inner, connection_id) else {
                    continue;
                };
                let message = Message::Binary(bytes.into());
                if send_board_message(&mut socket, message, idle_deadline, &mut shutdown_rx)
                    .await.is_err()
                {
                    break;
                }
                continue;
            }
            message = socket.recv() => {
                let Some(message) = message else { break };
                let Ok(message) = message else { break };
                let received_at = tokio::time::Instant::now();
                let bytes = match &message {
                    Message::Text(text) if text.as_bytes().starts_with(crate::janitor::PREFIX) => {
                        // The negotiated extension is binary-only.
                        continue;
                    }
                    Message::Text(text) => text.as_str().as_bytes(),
                    Message::Binary(bytes) if bytes.starts_with(crate::janitor::PREFIX) => {
                        if extensions.janitor.is_some() {
                            janitor::receive(&state.inner, connection_id, bytes);
                        }
                        // Private inference is never a heartbeat, event or cursor.
                        continue;
                    }
                    Message::Binary(bytes) if extensions.history_enabled && bytes.starts_with(history::PREFIX) => {
                        state.restore_history(connection_id, &bytes[history::PREFIX.len()..]);
                        continue;
                    }
                    Message::Binary(bytes) if extensions.weather => {
                        state.inner.events.publish_weather(
                            &state.inner.board,
                            connection_id,
                            bytes,
                            state.inner.clock.now_ms(),
                        );
                        // Not a v1 frame: no reply, command, or liveness renewal.
                        continue;
                    }
                    Message::Binary(bytes) => bytes.as_ref(),
                    Message::Close(_) => break,
                    Message::Ping(_) | Message::Pong(_) => continue,
                };
                if !state.is_active_board(connection_id) { break; }
                let frame = match parse_frame_for_direction(bytes, Direction::BoardToSpace) {
                    Ok(frame) => frame,
                    Err(_) => {
                        tracing::warn!("board replication frame rejected");
                        break;
                    }
                };
                idle_deadline = received_at + idle_after;
                match state.handle_board_frame(connection_id, frame, received_at) {
                    Ok(Some(response)) => response,
                    Ok(None) => continue,
                    Err(()) => break,
                }
            }
            _ = heartbeat.tick() => {
                let progress = {
                    let board = state.inner.board.lock().expect("board lock");
                    let Some(link) = board.as_ref().filter(|link| link.id == connection_id) else {
                        break;
                    };
                    link.progress
                };
                if progress != reported {
                    tracing::info!(
                        snapshot_committed = progress.snapshot,
                        delta_published = progress.delta,
                        board_heartbeat = progress.heartbeat,
                        meter_window_ready = progress.meter_window,
                        weather_ready = progress.weather,
                        history_restored = progress.history_restored,
                        dns_ready = progress.dns_ready,
                        "board replication milestones"
                    );
                    reported = progress;
                }
                state.make_heartbeat_frame()
            }
        };
        // A cancelled or timed-out send is ambiguous. Drop this transport;
        // never retry the frame or let it block replacement indefinitely.
        if send_board_ws(&mut socket, &frame, idle_deadline, &mut shutdown_rx)
            .await
            .is_err()
        {
            break;
        }
    }
    state.disconnect_board(connection_id);
    tracing::info!("board stream closed");
}

// ---------------------------------------------------------------------------
// Request helpers, middleware, router
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct SpaceApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
    retryable: bool,
    retry_after_secs: Option<u64>,
}

impl SpaceApiError {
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

    fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_request", message, false)
    }

    fn unauthenticated(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthenticated", message, false)
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", message, false)
    }

    fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "conflict", message, false)
    }

    fn invalid_value(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_value",
            message,
            false,
        )
    }

    fn rate_limited(message: impl Into<String>) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", message, true)
    }

    fn unavailable(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            message,
            true,
        )
    }

    fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "Internal error.",
            false,
        )
    }
}

impl IntoResponse for SpaceApiError {
    fn into_response(self) -> Response {
        let request_id = next_request_id();
        let body = json!({
            "code": self.code,
            "request_id": request_id,
            "message": self.message,
            "retryable": self.retryable,
        });
        let mut response = Response::builder()
            .status(self.status)
            .header(CONTENT_TYPE, "application/json")
            .header(CACHE_CONTROL, "no-store")
            .body(Body::from(body.to_string()))
            .unwrap_or_else(|_| Response::new(Body::empty()));
        if let Some(seconds) = self.retry_after_secs {
            response
                .headers_mut()
                .insert("retry-after", HeaderValue::from(seconds));
        }
        response
    }
}

fn map_oidc_error(error: OidcError) -> SpaceApiError {
    match error {
        OidcError::IdentityNotAllowed => {
            SpaceApiError::forbidden("The principal is not allowed to perform this operation.")
        }
        OidcError::InvalidIdToken | OidcError::MissingIdToken | OidcError::TokenExchange => {
            SpaceApiError::unauthenticated("Authentication failed.")
        }
        OidcError::Jwks | OidcError::Http(_) | OidcError::RedirectRejected => {
            SpaceApiError::unavailable("Authentication service unavailable.")
        }
        OidcError::Config(_) => SpaceApiError::internal(),
    }
}

fn next_request_id() -> String {
    format!(
        "space-req-{}",
        REQUEST_COUNTER.fetch_add(1, Ordering::SeqCst) + 1
    )
}

fn json_response(status: StatusCode, value: &impl Serialize) -> Response {
    match serde_json::to_vec(value) {
        Ok(bytes) => Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "application/json")
            .header(CACHE_CONTROL, "no-store")
            .body(Body::from(bytes))
            .unwrap_or_else(|_| SpaceApiError::internal().into_response()),
        Err(_) => SpaceApiError::internal().into_response(),
    }
}

#[derive(Debug, Clone, Serialize)]
struct CommandResponse {
    command_id: String,
    status: String,
}

enum Submission {
    Direct(SpaceCommandRequest),
    Reviewed(String),
}

#[derive(Debug, Clone)]
struct SpaceCommandRequest {
    command_id: String,
    target: String,
    value: TypedValue,
    expected_epoch: String,
    expected_revision: Revision,
}

impl Serialize for SpaceCommandRequest {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("SpaceCommandRequest", 5)?;
        state.serialize_field("command_id", &self.command_id)?;
        state.serialize_field("target", &self.target)?;
        state.serialize_field("value", &self.value)?;
        state.serialize_field("expected_epoch", &self.expected_epoch)?;
        state.serialize_field("expected_revision", &self.expected_revision)?;
        state.end()
    }
}

fn parse_space_command(value: StrictJson) -> Result<SpaceCommandRequest, SpaceApiError> {
    let StrictJson::Object(fields) = value else {
        return Err(SpaceApiError::invalid_request("Request validation failed."));
    };
    let mut map = HashMap::with_capacity(fields.len());
    for (key, value) in fields {
        map.insert(key, value);
    }
    let allowed = [
        "v",
        "command_id",
        "target",
        "value",
        "expected_epoch",
        "expected_revision",
    ];
    if map.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(SpaceApiError::invalid_request("Request validation failed."));
    }
    match map.remove("v") {
        Some(StrictJson::Int(1)) => {}
        _ => return Err(SpaceApiError::invalid_request("Request validation failed.")),
    }
    let command_id = parse_id_field(map.remove("command_id"))?;
    let target = parse_id_field(map.remove("target"))?;
    let value = map
        .remove("value")
        .ok_or_else(|| SpaceApiError::invalid_request("Request validation failed."))
        .and_then(|value| {
            TypedValue::parse(value)
                .map_err(|_| SpaceApiError::invalid_request("Request validation failed."))
        })?;
    let expected_epoch = parse_id_field(map.remove("expected_epoch"))?;
    let expected_revision = match map.remove("expected_revision") {
        Some(StrictJson::Str(text)) => Revision::parse(&text)
            .map_err(|_| SpaceApiError::invalid_request("Request validation failed."))?,
        _ => return Err(SpaceApiError::invalid_request("Request validation failed.")),
    };
    if !map.is_empty() {
        return Err(SpaceApiError::invalid_request("Request validation failed."));
    }
    Ok(SpaceCommandRequest {
        command_id,
        target,
        value,
        expected_epoch,
        expected_revision,
    })
}

fn parse_id_field(value: Option<StrictJson>) -> Result<String, SpaceApiError> {
    match value {
        Some(StrictJson::Str(text)) if valid_id(&text) => Ok(text),
        _ => Err(SpaceApiError::invalid_request("Request validation failed.")),
    }
}

fn valid_id(text: &str) -> bool {
    !text.is_empty() && text.len() <= 256 && !text.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
}

async fn read_json_body(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
) -> Result<StrictJson, SpaceApiError> {
    let content_types: Vec<&HeaderValue> = headers.get_all(CONTENT_TYPE).iter().collect();
    if content_types.len() != 1 {
        return Err(SpaceApiError::invalid_request("Request validation failed."));
    }
    let content_type = content_types[0]
        .to_str()
        .map_err(|_| SpaceApiError::invalid_request("Request validation failed."))?;
    let mut parts = content_type.split(';');
    let essence = parts.next().unwrap_or("").trim();
    if !essence.eq_ignore_ascii_case("application/json") {
        return Err(SpaceApiError::invalid_request("Request validation failed."));
    }
    for parameter in parts {
        let parameter = parameter.trim();
        if !parameter.is_empty() && !parameter.eq_ignore_ascii_case("charset=utf-8") {
            return Err(SpaceApiError::invalid_request("Request validation failed."));
        }
    }
    let lengths: Vec<&HeaderValue> = headers.get_all(CONTENT_LENGTH).iter().collect();
    if lengths.len() > 1 {
        return Err(SpaceApiError::invalid_request("Request validation failed."));
    }
    if let Some(value) = lengths.first() {
        let text = value
            .to_str()
            .map_err(|_| SpaceApiError::invalid_request("Request validation failed."))?;
        let length: u64 = text
            .parse()
            .map_err(|_| SpaceApiError::invalid_request("Request validation failed."))?;
        if length > limit as u64 {
            return Err(SpaceApiError::invalid_request(
                "Request body exceeds the payload budget.",
            ));
        }
    }
    let bytes: Bytes = axum::body::to_bytes(body, limit)
        .await
        .map_err(|_| SpaceApiError::invalid_request("Request body exceeds the payload budget."))?;
    if bytes.is_empty() {
        return Err(SpaceApiError::invalid_request("Request body is required."));
    }
    ipc_client::parse_strict_json(&bytes)
        .map_err(|_| SpaceApiError::invalid_request("Request validation failed."))
}

fn parse_query(query: Option<&str>) -> Result<HashMap<String, String>, SpaceApiError> {
    let mut out = HashMap::new();
    let Some(query) = query else {
        return Ok(out);
    };
    if query.len() > 4096 {
        return Err(SpaceApiError::invalid_request("Request validation failed."));
    }
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if !matches!(
            key.as_ref(),
            "state" | "code" | "error" | "error_description"
        ) {
            return Err(SpaceApiError::invalid_request("Request validation failed."));
        }
        if out.insert(key.to_string(), value.to_string()).is_some() {
            return Err(SpaceApiError::invalid_request("Request validation failed."));
        }
    }
    Ok(out)
}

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
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    } else if !headers.contains_key(CACHE_CONTROL) {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    }
    response
}

fn validate_host_origin(state: &SpaceState, req: &Request) -> Result<(), SpaceApiError> {
    let headers = req.headers();
    let host_values: Vec<&HeaderValue> = headers.get_all(HOST).iter().collect();
    if host_values.len() != 1 {
        return Err(SpaceApiError::invalid_request("Host validation failed."));
    }
    let host = host_values[0]
        .to_str()
        .map_err(|_| SpaceApiError::invalid_request("Host validation failed."))?;
    if host.is_empty()
        || host.len() > 255
        || host
            .bytes()
            .any(|byte| byte <= 0x20 || matches!(byte, b'/' | b'@' | b'\\'))
    {
        return Err(SpaceApiError::invalid_request("Host validation failed."));
    }
    let host_lower = host.to_ascii_lowercase();
    if !state
        .inner
        .config
        .allowed_hosts
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&host_lower))
    {
        return Err(SpaceApiError::invalid_request("Host validation failed."));
    }

    let path = req.uri().path();
    let is_machine = path == "/v1/connect";
    if is_machine {
        if headers.contains_key(ORIGIN)
            || headers.contains_key(HeaderName::from_static("sec-fetch-site"))
        {
            return Err(SpaceApiError::forbidden("Origin validation failed."));
        }
        return Ok(());
    }

    let origin_values: Vec<&HeaderValue> = headers.get_all(ORIGIN).iter().collect();
    if origin_values.len() > 1 {
        return Err(SpaceApiError::forbidden("Origin validation failed."));
    }
    let mut origin_present = false;
    if let Some(value) = origin_values.first() {
        origin_present = true;
        let origin = value
            .to_str()
            .map_err(|_| SpaceApiError::forbidden("Origin validation failed."))?;
        if origin.is_empty() || origin.len() > 512 {
            return Err(SpaceApiError::forbidden("Origin validation failed."));
        }
        let normalized = origin.to_ascii_lowercase();
        if !state
            .inner
            .config
            .allowed_origins
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&normalized))
        {
            return Err(SpaceApiError::forbidden("Origin validation failed."));
        }
    }
    if let Some(value) = headers.get(HeaderName::from_static("sec-fetch-site")) {
        let site = value
            .to_str()
            .map_err(|_| SpaceApiError::forbidden("Origin validation failed."))?;
        // Browsers keep cross-site fetch metadata across the OIDC redirect to
        // `/` and when the Space is opened from a Hugging Face page. Static UI
        // documents are public; all `/v1/` API requests still require
        // same-origin/none fetch metadata (or the bound OIDC callback).
        let is_document_navigation = req.method() == Method::GET
            && headers
                .get("sec-fetch-mode")
                .is_some_and(|mode| mode == "navigate")
            && headers
                .get("sec-fetch-dest")
                .is_some_and(|dest| dest == "document");
        let oidc_redirect = is_document_navigation && path == "/v1/auth/callback";
        let static_document = is_document_navigation && !path.starts_with("/v1/");
        let cross_site_navigation =
            matches!(site, "cross-site" | "same-site") && (oidc_redirect || static_document);
        if !matches!(site, "same-origin" | "none") && !cross_site_navigation {
            return Err(SpaceApiError::forbidden("Origin validation failed."));
        }
    }
    if matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) && path.starts_with("/v1/")
        && !origin_present
    {
        return Err(SpaceApiError::forbidden("Origin validation failed."));
    }
    Ok(())
}

fn validate_body_framing(state: &SpaceState, req: &Request) -> Result<(), SpaceApiError> {
    if !req.uri().path().starts_with("/v1/") {
        return Ok(());
    }
    let headers = req.headers();
    let lengths: Vec<&HeaderValue> = headers.get_all(CONTENT_LENGTH).iter().collect();
    if lengths.len() > 1 {
        return Err(SpaceApiError::invalid_request("Request validation failed."));
    }
    if let Some(value) = lengths.first() {
        let text = value
            .to_str()
            .map_err(|_| SpaceApiError::invalid_request("Request validation failed."))?;
        let length: u64 = text
            .parse()
            .map_err(|_| SpaceApiError::invalid_request("Request validation failed."))?;
        if length
            > state
                .inner
                .config
                .max_general_body_bytes
                .max(MAX_BODY_LIMIT) as u64
        {
            return Err(SpaceApiError::invalid_request(
                "Request body exceeds the payload budget.",
            ));
        }
        if req.method() == Method::GET && length > 0 {
            return Err(SpaceApiError::invalid_request("Request validation failed."));
        }
    }
    if headers.contains_key(TRANSFER_ENCODING) {
        return Err(SpaceApiError::invalid_request("Request validation failed."));
    }
    Ok(())
}

async fn security_gate(
    State((state, html_csp)): State<(SpaceState, HeaderValue)>,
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
    let Ok(_permit) = state.inner.request_slots.clone().try_acquire_owned() else {
        return apply_security_headers(
            &path,
            SpaceApiError::unavailable("The board is disconnected or busy.").into_response(),
            &html_csp,
        );
    };
    let is_sse = req.method() == Method::GET && path == "/v1/events";
    let is_upgrade = path == "/v1/connect";
    let response = if is_sse || is_upgrade {
        next.run(req).await
    } else {
        match tokio::time::timeout(
            Duration::from_millis(state.inner.config.request_timeout_ms.max(1)),
            next.run(req),
        )
        .await
        {
            Ok(response) => response,
            Err(_) => SpaceApiError::unavailable("Request timed out.").into_response(),
        }
    };
    apply_security_headers(&path, response, &html_csp)
}

pub fn build_router(state: SpaceState) -> Router {
    let html_csp = HeaderValue::from_str(&static_csp::load(&state.inner.config.static_dir))
        .expect("static CSP consists of validated ASCII sources");
    let browser_api = Router::new()
        .route("/v1/session", get(get_session))
        .route("/v1/snapshot", get(get_snapshot))
        .route("/v1/events", get(get_events))
        .route("/v1/janitor", post(janitor::ask))
        .route("/v1/janitor/confirm", post(janitor::confirm))
        .route("/v1/commands", post(post_command))
        .route("/v1/commands/{id}", get(get_command));
    let browser_api = if state.inner.config.history_options().enabled() {
        browser_api.route("/v1/history", get(get_history))
    } else {
        browser_api
    };
    let auth_routes = Router::new()
        .route("/v1/auth/login", get(get_login))
        .route("/v1/auth/callback", get(get_callback))
        .route("/v1/auth/logout", post(post_logout));
    let machine_routes = Router::new().route("/v1/connect", any(machine_connect));
    let hidden_routes = Router::new()
        .route("/v1", any(not_found))
        .route("/v1/{*rest}", any(not_found));
    Router::new()
        .route("/healthz", get(liveness))
        .merge(browser_api)
        .merge(auth_routes)
        .merge(machine_routes)
        .merge(hidden_routes)
        .fallback_service(ServeDir::new(state.inner.config.static_dir.clone()))
        .layer(middleware::from_fn_with_state(
            (state.clone(), html_csp),
            security_gate,
        ))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Runtime entry point
// ---------------------------------------------------------------------------

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

fn env_required(name: &'static str) -> Result<String, SpaceError> {
    std::env::var(name).map_err(|_| SpaceError::MissingEnv(name))
}

fn env_optional(name: &'static str) -> Result<Option<String>, SpaceError> {
    match std::env::var(name) {
        Ok(value) if !value.is_empty() => Ok(Some(value)),
        Ok(_) => Ok(None),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(_) => Err(SpaceError::Config("environment variable is not UTF-8")),
    }
}

fn env_exact(name: &'static str) -> Result<Option<String>, SpaceError> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(_) => Err(SpaceError::Config("environment variable is not UTF-8")),
    }
}

pub(crate) fn parse_shelly_grid_channel(
    value: Option<&str>,
) -> Result<Option<ShellyGridChannel>, SpaceError> {
    match value {
        None => Ok(None),
        Some("0") => Ok(Some(ShellyGridChannel::Zero)),
        Some("1") => Ok(Some(ShellyGridChannel::One)),
        Some(_) => Err(SpaceError::Config(
            "HOME_HTTP_SHELLY_GRID_CHANNEL must be 0 or 1",
        )),
    }
}

fn parse_behind_ingress(value: Option<&str>) -> Result<bool, SpaceError> {
    match value {
        None => Ok(false),
        Some(raw)
            if raw.eq_ignore_ascii_case("true")
                || raw.eq_ignore_ascii_case("yes")
                || raw == "1" =>
        {
            Ok(true)
        }
        Some(raw)
            if raw.eq_ignore_ascii_case("false")
                || raw.eq_ignore_ascii_case("no")
                || raw == "0" =>
        {
            Ok(false)
        }
        Some(_) => Err(SpaceError::Config(
            "HOME_HTTP_SPACE_BEHIND_INGRESS must be true, false, 1, 0, yes or no",
        )),
    }
}

fn env_secret(value_name: &'static str, file_name: &'static str) -> Result<String, SpaceError> {
    if let Some(value) = env_optional(value_name)? {
        return Ok(value);
    }
    if let Some(path) = env_optional(file_name)? {
        let text = std::fs::read_to_string(path).map_err(|_| SpaceError::ReadFile(file_name))?;
        let trimmed = text.trim().to_string();
        if trimmed.is_empty() {
            return Err(SpaceError::Config("secret file is empty"));
        }
        return Ok(trimmed);
    }
    Err(SpaceError::MissingEnv(value_name))
}

fn space_tls_config(
    get: impl Fn(&'static str) -> Result<Option<String>, SpaceError>,
) -> Result<rustls::ServerConfig, SpaceError> {
    let cert = get("HOME_HTTP_TLS_CERT_PEM")?;
    let key = get("HOME_HTTP_TLS_KEY_PEM")?;
    let cert_file = get("HOME_HTTP_TLS_CERT_FILE")?;
    let key_file = get("HOME_HTTP_TLS_KEY_FILE")?;
    let (cert, key) = if cert.is_some() || key.is_some() {
        if cert_file.is_some() || key_file.is_some() {
            return Err(SpaceError::Config(
                "cannot mix inline TLS PEM and TLS files",
            ));
        }
        (
            cert.ok_or(SpaceError::MissingEnv("HOME_HTTP_TLS_CERT_PEM"))?
                .into_bytes(),
            key.ok_or(SpaceError::MissingEnv("HOME_HTTP_TLS_KEY_PEM"))?
                .into_bytes(),
        )
    } else {
        let cert_file = cert_file.ok_or(SpaceError::MissingEnv("HOME_HTTP_TLS_CERT_FILE"))?;
        let key_file = key_file.ok_or(SpaceError::MissingEnv("HOME_HTTP_TLS_KEY_FILE"))?;
        (
            std::fs::read(cert_file)
                .map_err(|_| SpaceError::ReadFile("HOME_HTTP_TLS_CERT_FILE"))?,
            std::fs::read(key_file).map_err(|_| SpaceError::ReadFile("HOME_HTTP_TLS_KEY_FILE"))?,
        )
    };
    Ok(tls::server_config(&cert, &key)?)
}

fn oidc_config_from_lookup(
    get: impl Fn(&'static str) -> Result<Option<String>, SpaceError>,
) -> Result<OidcConfig, SpaceError> {
    let required = |name: &'static str| -> Result<String, SpaceError> {
        get(name)?
            .filter(|value| !value.is_empty())
            .ok_or(SpaceError::MissingEnv(name))
    };
    let required_or_fallback =
        |primary: &'static str, fallback: &'static str| -> Result<String, SpaceError> {
            match get(primary)?.filter(|value| !value.is_empty()) {
                Some(value) => Ok(value),
                None => get(fallback)?
                    .filter(|value| !value.is_empty())
                    .ok_or(SpaceError::MissingEnv(primary)),
            }
        };
    let mut config = OidcConfig::new(
        required_or_fallback("HOME_HTTP_OIDC_ISSUER", "OPENID_PROVIDER_URL")?,
        required_or_fallback("HOME_HTTP_OIDC_CLIENT_ID", "OAUTH_CLIENT_ID")?,
        required("HOME_HTTP_OIDC_REDIRECT_URI")?,
        required("HOME_HTTP_OIDC_AUTHORIZATION_ENDPOINT")?,
        required("HOME_HTTP_OIDC_TOKEN_ENDPOINT")?,
        required("HOME_HTTP_OIDC_JWKS_URI")?,
    );
    let identities = required("HOME_HTTP_OIDC_ALLOWED_IDENTITIES")?;
    for entry in identities.split(',') {
        let mut parts = entry.split('|');
        let issuer = parts.next().map(str::trim).filter(|v| !v.is_empty());
        let subject = parts.next().map(str::trim).filter(|v| !v.is_empty());
        let principal = parts.next().map(str::trim).filter(|v| !v.is_empty());
        if issuer.is_none() || subject.is_none() || principal.is_none() || parts.next().is_some() {
            return Err(SpaceError::Config(
                "HOME_HTTP_OIDC_ALLOWED_IDENTITIES must be issuer|subject|principal entries",
            ));
        }
        config = config.allow(AllowedIdentity::new(
            issuer.unwrap_or_default(),
            subject.unwrap_or_default(),
            principal.unwrap_or_default(),
        ));
    }
    Ok(config)
}

fn oidc_config_from_env() -> Result<OidcConfig, SpaceError> {
    oidc_config_from_lookup(env_optional)
}

fn space_config_from_env() -> Result<(SpaceConfig, String, String, String), SpaceError> {
    let static_dir =
        env_optional("HOME_HTTP_STATIC_DIR")?.unwrap_or_else(|| "ui/build".to_string());
    let listen =
        env_optional("HOME_HTTP_SPACE_ADDR")?.unwrap_or_else(|| "0.0.0.0:7860".to_string());
    let host = env_required("HOME_HTTP_SPACE_HOST")?;
    let origin =
        env_optional("HOME_HTTP_SPACE_ORIGIN")?.unwrap_or_else(|| format!("https://{host}"));
    let credential = env_secret(
        "HOME_HTTP_DEVICE_CREDENTIAL",
        "HOME_HTTP_DEVICE_CREDENTIAL_FILE",
    )?;
    let mut config = SpaceConfig::new(static_dir)
        .allow_host(host.clone())
        .allow_origin(origin.clone());
    config.device_credential = credential;
    config.behind_ingress =
        parse_behind_ingress(env_exact("HOME_HTTP_SPACE_BEHIND_INGRESS")?.as_deref())?;
    config.shelly_grid_channel =
        parse_shelly_grid_channel(env_exact("HOME_HTTP_SHELLY_GRID_CHANNEL")?.as_deref())?;
    config.meter_history = match env_exact("HOME_HTTP_SPACE_METER_HISTORY")?.as_deref() {
        None | Some("0") => false,
        Some("1") if config.shelly_grid_channel.is_some() => true,
        _ => {
            return Err(SpaceError::Config(
                "HOME_HTTP_SPACE_METER_HISTORY requires 0 or 1 and a configured grid channel when enabled",
            ));
        }
    };
    config.dns_history = match env_exact("HOME_HTTP_SPACE_DNS_HISTORY")?.as_deref() {
        None | Some("0") => false,
        Some("1") => true,
        _ => {
            return Err(SpaceError::Config(
                "HOME_HTTP_SPACE_DNS_HISTORY must be 0 or 1",
            ));
        }
    };
    config.remote_control_enabled = env_optional("HOME_HTTP_REMOTE_CONTROL_ENABLED")?
        .map(|value| matches!(value.as_str(), "1" | "true" | "TRUE" | "yes"))
        .unwrap_or(false);
    if let Some(path) = env_optional("HOME_HTTP_REMOTE_TARGETS_FILE")? {
        let text = std::fs::read_to_string(path)
            .map_err(|_| SpaceError::ReadFile("HOME_HTTP_REMOTE_TARGETS_FILE"))?;
        let value: Value = serde_json::from_str(&text)
            .map_err(|_| SpaceError::Config("invalid remote targets file"))?;
        let object = value
            .as_object()
            .ok_or(SpaceError::Config("remote targets must be a JSON object"))?;
        for (target, policy) in object {
            let min = policy.get("min").and_then(Value::as_i64);
            let max = policy.get("max").and_then(Value::as_i64);
            let allowed_values = match policy.get("allowed_values") {
                Some(Value::Array(values)) => {
                    let mut parsed = Vec::new();
                    for value in values {
                        let typed = match value {
                            Value::Bool(flag) => TypedValue::Bool(*flag),
                            Value::Number(number) => number
                                .as_i64()
                                .map(TypedValue::Int)
                                .ok_or(SpaceError::Config("invalid remote target value"))?,
                            Value::String(text) => TypedValue::Str(text.clone()),
                            Value::Null => TypedValue::Null,
                            _ => return Err(SpaceError::Config("invalid remote target value")),
                        };
                        parsed.push(typed);
                    }
                    Some(parsed)
                }
                None => None,
                _ => return Err(SpaceError::Config("invalid remote target values")),
            };
            config.remote_targets.insert(
                target.clone(),
                RemoteTargetPolicy {
                    allowed_values,
                    min,
                    max,
                },
            );
        }
    }
    let forwarded_header = env_optional("HOME_HTTP_FORWARDED_IDENTITY_HEADER")?
        .unwrap_or_else(|| FORWARDED_IDENTITY_HEADER.to_string());
    config.forwarded_identity_header = forwarded_header;
    Ok((config, listen, host, origin))
}

pub async fn run() -> Result<(), SpaceError> {
    let (config, listen, _host, _origin) = space_config_from_env()?;
    if config.device_credential.len() < 16
        || config
            .device_credential
            .bytes()
            .any(|byte| byte <= 0x20 || byte >= 0x7f)
    {
        return Err(SpaceError::Config("invalid device credential"));
    }
    let listen_addr: SocketAddr = listen
        .parse()
        .map_err(|_| SpaceError::InvalidListen(listen.clone()))?;
    let behind_ingress = config.behind_ingress;
    let acceptor = if behind_ingress {
        None
    } else {
        let tls_config = space_tls_config(env_optional)?;
        Some(TlsAcceptor::from(Arc::new(tls_config)))
    };
    let tcp = TcpListener::bind(listen_addr).await?;

    let oidc_config = oidc_config_from_env()?;
    let http = Arc::new(HttpsClient::production()?);
    let oidc = Arc::new(OidcProvider::new(oidc_config, http.clone()).await?);

    let owner = env_required("HOME_HTTP_HF_SPACE_OWNER")?;
    let space = env_required("HOME_HTTP_HF_SPACE_NAME")?;
    let api_base = env_optional("HOME_HTTP_HF_API_BASE")?
        .unwrap_or_else(|| "https://huggingface.co".to_string());
    let verifier = Arc::new(HfSpaceVerifier::new(
        http,
        api_base,
        owner,
        space,
        config.forwarded_identity_header.clone(),
    )?);
    let clock: Arc<dyn Clock> = Arc::new(crate::replication::SystemClock);
    let state = SpaceState::new(config, oidc, verifier, clock);
    let router = build_router(state);
    if let Some(acceptor) = acceptor {
        let listener = TlsListener::new(tcp, acceptor);
        tracing::info!(addr = %listen_addr, "Space HTTPS listener bound");
        axum::serve(listener, router)
            .with_graceful_shutdown(shutdown_signal())
            .await?;
    } else {
        tracing::warn!(
            addr = %listen_addr,
            "Space trusted ingress mode active: serving plain HTTP behind the TLS-terminating ingress; never expose this listener directly"
        );
        axum::serve(tcp, router)
            .with_graceful_shutdown(shutdown_signal())
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{Instant, timeout};

    const WEATHER_NOW: u64 = 1_798_545_600_000;

    fn forecast(updated: u64) -> Vec<u8> {
        let days = [
            "2026-12-29",
            "2026-12-30",
            "2026-12-31",
            "2027-01-01",
            "2027-01-02",
        ]
        .map(|date| {
            json!({
                "date": date, "code": 61, "high_c10": 84, "low_c10": 47,
                "precipitation_pct": 13, "wind_kmh": 11,
            })
        });
        serde_json::to_vec(&json!({
            "city": "Lyon", "updated_utc_ms": updated, "days": days,
        }))
        .unwrap()
    }

    fn test_link(id: u64) -> (BoardLink, mpsc::Receiver<ReplicationFrame>) {
        let (tx, rx) = mpsc::channel(1);
        let link = BoardLink {
            id,
            tx,
            shutdown: None,
            progress: ReplicationProgress::default(),
            weather: None,
            history: history::Remote::default(),
            janitor: None,
        };
        (link, rx)
    }

    #[test]
    fn weather_only_publishes_new_forecasts_without_device_activity() {
        let hub = EventHub::new();
        let (link, mut commands) = test_link(1);
        let board = Mutex::new(Some(link));
        let mut updates = hub.weather_changed.subscribe();
        let publish = |bytes: &[u8]| hub.publish_weather(&board, 1, bytes, WEATHER_NOW);
        publish(br#"{"city":"Lyon"}"#);
        assert!(!updates.has_changed().unwrap());
        let unavailable = br#"{"city":"Lyon","updated_utc_ms":null,"days":[]}"#;
        publish(unavailable);
        assert!(updates.has_changed().unwrap());
        assert!(!board.lock().unwrap().as_ref().unwrap().progress.weather);
        updates.borrow_and_update();
        publish(&forecast(WEATHER_NOW - 1));
        publish(&forecast(WEATHER_NOW));
        assert!(updates.has_changed().unwrap());
        updates.borrow_and_update();
        publish(&forecast(WEATHER_NOW));
        publish(&forecast(WEATHER_NOW - 1));
        publish(unavailable);
        assert!(!updates.has_changed().unwrap());
        let board = board.lock().unwrap();
        let link = board.as_ref().unwrap();
        let current = link.weather.as_ref().unwrap();
        assert_eq!(current.updated_utc_ms, Some(WEATHER_NOW));
        assert!(link.progress.weather);
        assert!(!link.progress.heartbeat);
        assert!(commands.try_recv().is_err());
        let device_events = hub.inner.lock().unwrap();
        assert_eq!(device_events.next_id, 0);
        assert!(device_events.ring.is_empty());
    }

    #[test]
    fn weather_pending_at_disconnect_cannot_escape_into_a_replacement_link() {
        let hub = EventHub::new();
        let board = Mutex::new(Some(test_link(1).0));
        let mut updates = hub.weather_changed.subscribe();
        let data = forecast(WEATHER_NOW);
        hub.publish_weather(&board, 1, &data, WEATHER_NOW);
        assert!(updates.has_changed().unwrap());
        board.lock().unwrap().take().unwrap().shutdown();
        assert!(weather_event(&board, &mut updates, WEATHER_NOW).is_none());
        *board.lock().unwrap() = Some(test_link(2).0);
        hub.publish_weather(&board, 1, &data, WEATHER_NOW);
        assert!(!updates.has_changed().unwrap());
        assert!(weather_event(&board, &mut updates, WEATHER_NOW).is_none());
        hub.publish_weather(&board, 2, &data, WEATHER_NOW);
        assert!(weather_event(&board, &mut updates, WEATHER_NOW).is_some());
        let later = WEATHER_NOW + 6 * 60 * 60 * 1000;
        let mut late = hub.weather_changed.subscribe();
        assert!(weather_event(&board, &mut late, later).is_some());
        let board = board.lock().unwrap();
        let expired = board.as_ref().unwrap().weather.as_ref().unwrap();
        assert!(expired.days.is_empty());
        assert_eq!(expired.updated_utc_ms, None);
        assert_eq!(expired.city, "Lyon");
    }

    #[tokio::test]
    async fn stalled_board_write_respects_idle_deadline_and_link_shutdown() {
        let frame = ReplicationFrame::new(
            "ack",
            ReplicationBody::Ack(crate::replication::AckBody {
                epoch: "boot-1".into(),
                revision: Revision::parse("1").unwrap(),
            }),
        );
        for shutdown in [false, true] {
            let stalled = futures_util::sink::unfold((), |(), _: Message| {
                std::future::pending::<Result<(), ()>>()
            });
            let mut socket = std::pin::pin!(stalled);
            let (tx, mut rx) = oneshot::channel();
            let deadline = Instant::now()
                + if shutdown {
                    Duration::from_secs(60)
                } else {
                    Duration::from_millis(10)
                };
            let send = send_board_ws(&mut socket, &frame, deadline, &mut rx);
            let interrupt = async {
                if shutdown {
                    tokio::task::yield_now().await;
                    tx.send(()).unwrap();
                } else {
                    std::future::pending::<()>().await;
                }
            };
            let result = timeout(Duration::from_secs(1), async {
                tokio::pin!(send);
                tokio::select! {
                    result = &mut send => result,
                    _ = interrupt => send.await,
                }
            })
            .await
            .expect("backpressure must not pin the board link");
            assert!(result.is_err());
            if !shutdown {
                assert!(Instant::now() >= deadline);
            }
        }
    }

    const CERT: (&str, &str) = (
        "HOME_HTTP_TLS_CERT_PEM",
        include_str!("../tests/fixtures/localhost.pem"),
    );
    const KEY: (&str, &str) = (
        "HOME_HTTP_TLS_KEY_PEM",
        include_str!("../tests/fixtures/localhost-key.pem"),
    );
    const CERT_FILE: (&str, &str) = (
        "HOME_HTTP_TLS_CERT_FILE",
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/localhost.pem"),
    );
    const KEY_FILE: (&str, &str) = (
        "HOME_HTTP_TLS_KEY_FILE",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/localhost-key.pem"
        ),
    );

    fn tls_config(vars: &[(&str, &str)]) -> Result<rustls::ServerConfig, SpaceError> {
        space_tls_config(|name| {
            Ok(vars
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, v)| (*v).to_owned()))
        })
    }

    #[test]
    fn space_tls_uses_the_same_server_policy_for_inline_pem_and_files() {
        for pair in [[CERT, KEY], [CERT_FILE, KEY_FILE]] {
            let config = tls_config(&pair).unwrap();
            let provider = rustls::crypto::aws_lc_rs::default_provider();
            assert!(std::ptr::eq(
                config.crypto_provider().key_provider,
                provider.key_provider
            ));
            assert_eq!(config.max_early_data_size, 0);
            assert_eq!(config.alpn_protocols, [b"http/1.1".to_vec()]);
        }
    }

    #[test]
    fn space_tls_rejects_mixed_incomplete_and_malformed_sources() {
        for pair in [[CERT, KEY_FILE], [CERT_FILE, KEY]] {
            assert!(matches!(tls_config(&pair), Err(SpaceError::Config(_))));
        }
        for single in [CERT, KEY, CERT_FILE, KEY_FILE] {
            assert!(tls_config(&[single]).is_err());
        }
        assert!(matches!(
            tls_config(&[CERT, KEY, CERT_FILE]),
            Err(SpaceError::Config(_))
        ));
        assert!(matches!(
            tls_config(&[CERT, KEY, KEY_FILE]),
            Err(SpaceError::Config(_))
        ));
        assert!(matches!(
            tls_config(&[CERT, KEY, CERT_FILE, KEY_FILE]),
            Err(SpaceError::Config(_))
        ));
        assert!(matches!(
            tls_config(&[CERT, (KEY.0, "invalid secret")]),
            Err(SpaceError::Tls(_))
        ));
        assert!(matches!(
            tls_config(&[(CERT.0, "not a certificate"), KEY]),
            Err(SpaceError::Tls(_))
        ));
    }

    #[test]
    fn behind_ingress_parses_strictly_and_defaults_off() {
        assert!(!parse_behind_ingress(None).unwrap());
        for value in ["true", "TRUE", "TrUe", "1", "yes", "YES", "Yes"] {
            assert!(parse_behind_ingress(Some(value)).unwrap(), "{value}");
        }
        for value in ["false", "FALSE", "False", "0", "no", "NO", "No"] {
            assert!(!parse_behind_ingress(Some(value)).unwrap(), "{value}");
        }
        for value in ["", " ", "on", "off", "2", "y", "n", " true", "true "] {
            assert!(
                matches!(
                    parse_behind_ingress(Some(value)),
                    Err(SpaceError::Config(_))
                ),
                "{value:?}"
            );
        }
    }

    #[test]
    fn shelly_grid_channel_parses_strictly_without_echoing_input() {
        assert_eq!(parse_shelly_grid_channel(None).unwrap(), None);
        assert_eq!(
            parse_shelly_grid_channel(Some("0")).unwrap(),
            Some(ShellyGridChannel::Zero)
        );
        assert_eq!(
            parse_shelly_grid_channel(Some("1")).unwrap(),
            Some(ShellyGridChannel::One)
        );
        for value in [
            "", " ", " 0", "0 ", " 1", "1 ", "\t0", "0\n", "2", "00", "01", "true", "false", "zero",
        ] {
            assert!(
                matches!(
                    parse_shelly_grid_channel(Some(value)),
                    Err(SpaceError::Config(_))
                ),
                "{value:?} must be rejected"
            );
        }
        let error = parse_shelly_grid_channel(Some("unexpected-channel-value")).unwrap_err();
        let diagnostic = format!("{error} {error:?}");
        assert!(
            !diagnostic.contains("unexpected-channel-value"),
            "diagnostic must not echo input: {diagnostic:?}"
        );
        assert!(SpaceConfig::new("ui/build").shelly_grid_channel.is_none());
    }

    #[test]
    fn space_config_defaults_to_tls_and_missing_tls_pair_fails_closed() {
        let config = SpaceConfig::new("ui/build");
        assert!(!config.behind_ingress);
        assert!(matches!(
            tls_config(&[]),
            Err(SpaceError::MissingEnv("HOME_HTTP_TLS_CERT_FILE"))
        ));
    }

    fn oidc_vars(
        extra: impl IntoIterator<Item = (&'static str, &'static str)>,
    ) -> Vec<(&'static str, &'static str)> {
        let mut vars = vec![
            (
                "HOME_HTTP_OIDC_REDIRECT_URI",
                "https://space.test/v1/auth/callback",
            ),
            (
                "HOME_HTTP_OIDC_AUTHORIZATION_ENDPOINT",
                "https://issuer.test/oauth/authorize",
            ),
            (
                "HOME_HTTP_OIDC_TOKEN_ENDPOINT",
                "https://issuer.test/oauth/token",
            ),
            ("HOME_HTTP_OIDC_JWKS_URI", "https://issuer.test/oauth/jwks"),
            (
                "HOME_HTTP_OIDC_ALLOWED_IDENTITIES",
                "https://issuer.test|subject-1|local-owner",
            ),
        ];
        vars.extend(extra);
        vars
    }

    fn oidc_config_from_vars(
        vars: &[(&'static str, &'static str)],
    ) -> Result<OidcConfig, SpaceError> {
        oidc_config_from_lookup(|name| {
            Ok(vars
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned()))
        })
    }

    #[test]
    fn oidc_uses_hf_fallbacks_and_explicit_values_take_precedence() {
        let mut vars = oidc_vars([
            ("OPENID_PROVIDER_URL", "https://platform-issuer.test"),
            ("OAUTH_CLIENT_ID", "platform-client"),
        ]);
        let from_hf = oidc_config_from_vars(&vars).unwrap();
        assert_eq!(from_hf.issuer, "https://platform-issuer.test");
        assert_eq!(from_hf.client_id, "platform-client");

        vars.extend([
            ("HOME_HTTP_OIDC_ISSUER", "https://explicit-issuer.test"),
            ("HOME_HTTP_OIDC_CLIENT_ID", "explicit-client"),
        ]);
        let explicit = oidc_config_from_vars(&vars).unwrap();
        assert_eq!(explicit.issuer, "https://explicit-issuer.test");
        assert_eq!(explicit.client_id, "explicit-client");
    }

    #[test]
    fn oidc_missing_fallbacks_and_other_required_vars_fail_closed() {
        let vars = oidc_vars([]);
        assert!(matches!(
            oidc_config_from_vars(&vars),
            Err(SpaceError::MissingEnv("HOME_HTTP_OIDC_ISSUER"))
        ));

        let vars = oidc_vars([("HOME_HTTP_OIDC_ISSUER", ""), ("OPENID_PROVIDER_URL", "")]);
        assert!(matches!(
            oidc_config_from_vars(&vars),
            Err(SpaceError::MissingEnv("HOME_HTTP_OIDC_ISSUER"))
        ));

        let vars = oidc_vars([("HOME_HTTP_OIDC_ISSUER", "https://issuer.test")]);
        assert!(matches!(
            oidc_config_from_vars(&vars),
            Err(SpaceError::MissingEnv("HOME_HTTP_OIDC_CLIENT_ID"))
        ));

        for missing in [
            "HOME_HTTP_OIDC_REDIRECT_URI",
            "HOME_HTTP_OIDC_AUTHORIZATION_ENDPOINT",
            "HOME_HTTP_OIDC_TOKEN_ENDPOINT",
            "HOME_HTTP_OIDC_JWKS_URI",
            "HOME_HTTP_OIDC_ALLOWED_IDENTITIES",
        ] {
            let vars: Vec<_> = oidc_vars([
                ("OPENID_PROVIDER_URL", "https://platform-issuer.test"),
                ("OAUTH_CLIENT_ID", "platform-client"),
            ])
            .into_iter()
            .filter(|(key, _)| *key != missing)
            .collect();
            assert!(
                matches!(
                    oidc_config_from_vars(&vars),
                    Err(SpaceError::MissingEnv(name)) if name == missing
                ),
                "missing {missing}"
            );
        }
    }
}

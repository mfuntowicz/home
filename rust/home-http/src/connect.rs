//! Outbound-only `home-http connect` mode.
//!
//! The connector initiates exactly one WSS connection to the configured Space endpoint,
//! authenticates with a Space-scoped HF token plus a distinct random device credential,
//! relays filtered replication frames to the board's `remote.sock` IPC socket, and never
//! binds an inbound listener or queues offline commands.

mod janitor;

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use rustls::RootCertStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::{ReadHalf, WriteHalf};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::watch;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::http::header::{AUTHORIZATION, SEC_WEBSOCKET_EXTENSIONS};
use tokio_tungstenite::tungstenite::protocol::{Message, WebSocketConfig};
use url::Url;

use crate::janitor::{HEADER, PREFIX, opted_in};
use crate::replica::history::{self, Recorder};
use crate::replication::{
    Clock, DEVICE_CREDENTIAL_HEADER, Direction, FORWARDED_IDENTITY_HEADER, HEARTBEAT_INTERVAL_MS,
    MAX_FRAME_BYTES, OFFLINE_AFTER_MS, RECONNECT_MAX_MS, RECONNECT_MIN_MS, ReplicationFrame,
    SystemClock, parse_frame_for_direction,
};
use crate::tls;
use crate::weather::{self, Location, Weather};

type TlsStream = tokio_rustls::client::TlsStream<TcpStream>;
type WsStream = WebSocketStream<TlsStream>;
type WsSink = SplitSink<WsStream, Message>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_REMOTE_SOCKET: &str = "/run/homed/remote.sock";
const JANITOR_SOCKET: &str = "/run/home-janitor.sock";
const DEFAULT_INSTANCE_ID: &str = "home-board";

#[derive(Debug)]
pub enum ConnectError {
    Config(&'static str),
    Tls(&'static str),
    Io(&'static str),
    WebSocket(&'static str),
    Protocol(&'static str),
    Offline,
    Closed,
    MissingEnv(&'static str),
    ReadFile(&'static str),
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(reason) => write!(f, "connect configuration error: {reason}"),
            Self::Tls(reason) => write!(f, "connect TLS error: {reason}"),
            Self::Io(reason) => write!(f, "connect I/O error: {reason}"),
            Self::WebSocket(reason) => write!(f, "connect WebSocket error: {reason}"),
            Self::Protocol(reason) => write!(f, "connect protocol error: {reason}"),
            Self::Offline => f.write_str("Space connection is offline"),
            Self::Closed => f.write_str("Space connection closed"),
            Self::MissingEnv(name) => write!(f, "missing environment variable {name}"),
            Self::ReadFile(name) => write!(f, "failed to read {name}"),
        }
    }
}

impl std::error::Error for ConnectError {}

/// Configuration for the outbound connector. Tokens are redacted from `Debug`.
#[derive(Clone)]
pub struct ConnectConfig {
    pub endpoint: Url,
    pub board_socket: PathBuf,
    pub instance_id: String,
    /// Identity sent as `x-forwarded-user` on the WSS upgrade.
    pub forwarded_user: String,
    pub hf_token: String,
    pub device_credential: String,
    /// Explicit trust anchors; `None` uses the production webpki root set.
    pub trust_roots: Option<RootCertStore>,
    /// Test-only override allowing a non-443/loopback endpoint. Production env never sets it.
    pub allow_test_endpoint: bool,
    pub heartbeat_interval_ms: u64,
    pub offline_after_ms: u64,
    pub reconnect_min_ms: u64,
    pub reconnect_max_ms: u64,
    pub clock: Arc<dyn Clock>,
    /// Only the latest approved forecast survives an interrupted WSS session.
    pub weather: Option<watch::Receiver<Weather>>,
    /// Opt in to a rolling cache of already-filtered, approved series.
    pub history_dir: Option<PathBuf>,
    pub shelly_grid_channel: Option<crate::space::ShellyGridChannel>,
    pub dns_counters: Option<PathBuf>,
    /// Dedicated, opt-in inference socket, never the board or local assistant IPC.
    pub janitor_socket: Option<PathBuf>,
}

impl fmt::Debug for ConnectConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectConfig")
            .field("endpoint", &self.endpoint.as_str())
            .field("board_socket", &self.board_socket)
            .field("instance_id", &self.instance_id)
            .field("forwarded_user", &self.forwarded_user)
            .field("hf_token", &"[redacted]")
            .field("device_credential", &"[redacted]")
            .field("allow_test_endpoint", &self.allow_test_endpoint)
            .field("heartbeat_interval_ms", &self.heartbeat_interval_ms)
            .field("offline_after_ms", &self.offline_after_ms)
            .field("reconnect_min_ms", &self.reconnect_min_ms)
            .field("reconnect_max_ms", &self.reconnect_max_ms)
            .finish()
    }
}

impl ConnectConfig {
    pub fn from_env() -> Result<Self, ConnectError> {
        let endpoint_raw = optional_env("HOME_HTTP_SPACE_WSS_URL")?
            .or(optional_env("HOME_HTTP_CONNECT_ENDPOINT")?)
            .or(optional_env("HOME_HTTP_SPACE_URL")?)
            .ok_or(ConnectError::MissingEnv("HOME_HTTP_SPACE_WSS_URL"))?;
        let endpoint =
            Url::parse(&endpoint_raw).map_err(|_| ConnectError::Config("invalid endpoint URL"))?;
        let board_socket = optional_env("HOME_HTTP_REMOTE_SOCKET")?
            .or(optional_env("HOME_HTTP_IPC_SOCKET")?)
            .unwrap_or_else(|| DEFAULT_REMOTE_SOCKET.to_string());
        let instance_id = optional_env("HOME_HTTP_INSTANCE_ID")?
            .unwrap_or_else(|| DEFAULT_INSTANCE_ID.to_string());
        let forwarded_user = optional_env("HOME_HTTP_FORWARDED_USER")?
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| instance_id.clone());
        let hf_token = secret_from_env("HOME_HTTP_HF_TOKEN", "HOME_HTTP_HF_TOKEN_FILE")?;
        let device_credential = secret_from_env(
            "HOME_HTTP_DEVICE_CREDENTIAL",
            "HOME_HTTP_DEVICE_CREDENTIAL_FILE",
        )?;
        let mut roots = production_roots();
        if let Some(path) = optional_env("HOME_HTTP_SPACE_CA_FILE")? {
            let pem = std::fs::read(&path)
                .map_err(|_| ConnectError::ReadFile("HOME_HTTP_SPACE_CA_FILE"))?;
            add_pem_roots(&mut roots, &pem)?;
        }
        let config = Self {
            endpoint,
            board_socket: PathBuf::from(board_socket),
            instance_id,
            forwarded_user,
            hf_token,
            device_credential,
            trust_roots: Some(roots),
            allow_test_endpoint: false,
            heartbeat_interval_ms: HEARTBEAT_INTERVAL_MS,
            offline_after_ms: OFFLINE_AFTER_MS,
            reconnect_min_ms: RECONNECT_MIN_MS,
            reconnect_max_ms: RECONNECT_MAX_MS,
            clock: Arc::new(SystemClock),
            weather: None,
            history_dir: optional_env("HOME_HTTP_HISTORY_DIR")?.map(PathBuf::from),
            shelly_grid_channel: crate::space::parse_shelly_grid_channel(
                optional_env("HOME_HTTP_SHELLY_GRID_CHANNEL")?.as_deref(),
            )
            .map_err(|_| ConnectError::Config("HOME_HTTP_SHELLY_GRID_CHANNEL must be 0 or 1"))?,
            dns_counters: optional_env("HOME_HTTP_DNS_COUNTERS")?.map(PathBuf::from),
            janitor_socket: (optional_env("HOME_HTTP_JANITOR")?.as_deref() == Some("1"))
                .then(|| PathBuf::from(JANITOR_SOCKET)),
        };
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), ConnectError> {
        if self.endpoint.scheme() != "wss" {
            return Err(ConnectError::Config("endpoint must use wss"));
        }
        if !self.endpoint.username().is_empty() || self.endpoint.password().is_some() {
            return Err(ConnectError::Config("endpoint must not contain userinfo"));
        }
        if self.endpoint.query().is_some() || self.endpoint.fragment().is_some() {
            return Err(ConnectError::Config("secrets are never accepted in URLs"));
        }
        if self.endpoint.path() != "/v1/connect" {
            return Err(ConnectError::Config("endpoint path must be /v1/connect"));
        }
        if self.endpoint.host_str().is_none() {
            return Err(ConnectError::Config("endpoint must contain a host"));
        }
        if !self.allow_test_endpoint && self.endpoint.port().is_some_and(|port| port != 443) {
            return Err(ConnectError::Config(
                "production endpoint must use port 443",
            ));
        }
        if self.board_socket.as_os_str().is_empty() {
            return Err(ConnectError::Config("remote socket path is required"));
        }
        if self.janitor_socket.as_ref().is_some_and(|path| {
            !path.is_absolute()
                || path == &self.board_socket
                || (!self.allow_test_endpoint && path.as_os_str() != JANITOR_SOCKET)
        }) {
            return Err(ConnectError::Config("invalid Janitor socket"));
        }
        if self.history_dir.as_ref().is_some_and(|p| !p.is_absolute())
            || self
                .dns_counters
                .as_ref()
                .is_some_and(|p| !p.is_absolute() || self.history_dir.is_none())
        {
            return Err(ConnectError::Config(
                "history requires an absolute state directory and absolute input paths",
            ));
        }
        validate_secret("hf token", &self.hf_token)?;
        validate_secret("device credential", &self.device_credential)?;
        if self.device_credential == self.hf_token {
            return Err(ConnectError::Config(
                "device credential must be distinct from the HF token",
            ));
        }
        if self.instance_id.is_empty() || self.instance_id.len() > 256 {
            return Err(ConnectError::Config("invalid instance id"));
        }
        if self.forwarded_user.is_empty()
            || self.forwarded_user.len() > 256
            || self
                .forwarded_user
                .bytes()
                .any(|byte| !(0x21..=0x7e).contains(&byte))
        {
            return Err(ConnectError::Config("invalid forwarded user"));
        }
        if self.heartbeat_interval_ms == 0
            || self.offline_after_ms <= self.heartbeat_interval_ms
            || self.reconnect_min_ms == 0
            || self.reconnect_max_ms < self.reconnect_min_ms
        {
            return Err(ConnectError::Config("invalid timing budgets"));
        }
        Ok(())
    }

    pub fn tls_config(&self) -> Result<rustls::ClientConfig, ConnectError> {
        let roots = self.trust_roots.clone().unwrap_or_else(production_roots);
        tls::client_config_with_roots(roots).map_err(|_| ConnectError::Tls("client configuration"))
    }

    fn ws_request(
        &self,
    ) -> Result<tokio_tungstenite::tungstenite::handshake::client::Request, ConnectError> {
        let mut request = self
            .endpoint
            .as_str()
            .into_client_request()
            .map_err(|_| ConnectError::WebSocket("request"))?;
        let mut token = HeaderValue::from_str(&format!("Bearer {}", self.hf_token))
            .map_err(|_| ConnectError::Config("invalid HF token header"))?;
        token.set_sensitive(true);
        request.headers_mut().insert(AUTHORIZATION, token);
        let mut device = HeaderValue::from_str(&self.device_credential)
            .map_err(|_| ConnectError::Config("invalid device credential header"))?;
        device.set_sensitive(true);
        request
            .headers_mut()
            .insert(DEVICE_CREDENTIAL_HEADER, device);
        let forwarded = HeaderValue::from_str(&self.forwarded_user)
            .map_err(|_| ConnectError::Config("invalid forwarded user header"))?;
        request
            .headers_mut()
            .insert(FORWARDED_IDENTITY_HEADER, forwarded);
        if self.weather.is_some() {
            request
                .headers_mut()
                .insert(weather::HEADER, HeaderValue::from_static("1"));
        }
        if self.janitor_socket.is_some() {
            request
                .headers_mut()
                .insert(HEADER, HeaderValue::from_static("1"));
        }
        self.history_options().offer(request.headers_mut());
        Ok(request)
    }

    pub(crate) fn history_options(&self) -> history::Options {
        history::Options {
            grid: self
                .shelly_grid_channel
                .filter(|_| self.history_dir.is_some()),
            dns: self.history_dir.is_some() && self.dns_counters.is_some(),
        }
    }

    async fn connect_ws(&self) -> Result<Upgrade, ConnectError> {
        let host = self
            .endpoint
            .host_str()
            .ok_or(ConnectError::Config("endpoint host"))?
            .to_string();
        let port = self.endpoint.port_or_known_default().unwrap_or(443);
        let tls_config = self.tls_config()?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config));
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|_| ConnectError::Config("invalid TLS server name"))?;
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host.as_str(), port)))
            .await
            .map_err(|_| ConnectError::Io("connect timeout"))?
            .map_err(|_| ConnectError::Io("connect failed"))?;
        let _ = tcp.set_nodelay(true);
        let tls = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .map_err(|_| ConnectError::Tls("handshake timeout"))?
            .map_err(|_| ConnectError::Tls("certificate or hostname verification failed"))?;
        let request = self.ws_request()?;
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_FRAME_BYTES))
            .max_frame_size(Some(MAX_FRAME_BYTES))
            .read_buffer_size(16 * 1024)
            .write_buffer_size(8 * 1024);
        let (stream, response) = tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio_tungstenite::client_async_with_config(request, tls, Some(config)),
        )
        .await
        .map_err(|_| ConnectError::WebSocket("handshake timeout"))?
        .map_err(map_ws_error)?;
        if response.status()
            != tokio_tungstenite::tungstenite::http::StatusCode::SWITCHING_PROTOCOLS
        {
            return Err(ConnectError::WebSocket("unexpected upgrade status"));
        }
        if response.headers().contains_key(SEC_WEBSOCKET_EXTENSIONS) {
            return Err(ConnectError::WebSocket("compression is disabled"));
        }
        // An older Space or a proxy may not negotiate the extension. Never
        // send location data unless the authenticated peer opted in too.
        let updates = self.weather.as_ref().and_then(|rx| {
            let mut headers = response.headers().get_all(weather::HEADER).iter();
            if headers.next().is_some_and(|value| value == "1") && headers.next().is_none() {
                let mut rx = rx.clone();
                rx.mark_changed();
                Some(rx)
            } else {
                tracing::warn!("weather extension not negotiated");
                None
            }
        });
        let history = self.history_options().subscription(response.headers());
        let janitor = self.janitor_socket.is_some() && opted_in(response.headers());
        Ok((stream, updates, history, janitor))
    }
}

fn validate_secret(label: &'static str, value: &str) -> Result<(), ConnectError> {
    if value.len() < 8 || value.len() > 8192 {
        return Err(ConnectError::Config(if label == "hf token" {
            "invalid HF token"
        } else {
            "invalid device credential"
        }));
    }
    if value.bytes().any(|byte| byte <= 0x20 || byte >= 0x7f) {
        return Err(ConnectError::Config("secret contains invalid characters"));
    }
    Ok(())
}

fn production_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

fn add_pem_roots(roots: &mut RootCertStore, pem: &[u8]) -> Result<(), ConnectError> {
    let certs = rustls_pemfile::certs(&mut &pem[..])
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ConnectError::Config("invalid CA PEM"))?;
    if certs.is_empty() {
        return Err(ConnectError::Config("CA PEM contained no certificates"));
    }
    for cert in certs {
        roots
            .add(cert)
            .map_err(|_| ConnectError::Config("invalid CA certificate"))?;
    }
    Ok(())
}

fn optional_env(name: &'static str) -> Result<Option<String>, ConnectError> {
    match std::env::var_os(name) {
        None => Ok(None),
        Some(value) => value
            .into_string()
            .map(Some)
            .map_err(|_| ConnectError::Config("environment variable is not UTF-8")),
    }
}

fn secret_from_env(
    value_name: &'static str,
    file_name: &'static str,
) -> Result<String, ConnectError> {
    if let Some(value) = optional_env(value_name)? {
        if value.is_empty() {
            return Err(ConnectError::Config("secret environment variable is empty"));
        }
        return Ok(value);
    }
    if let Some(path) = optional_env(file_name)? {
        let bytes = std::fs::read_to_string(path).map_err(|_| ConnectError::ReadFile(file_name))?;
        let trimmed = bytes.trim().to_string();
        if trimmed.is_empty() {
            return Err(ConnectError::Config("secret file is empty"));
        }
        return Ok(trimmed);
    }
    Err(ConnectError::MissingEnv(value_name))
}

fn map_ws_error(err: tokio_tungstenite::tungstenite::Error) -> ConnectError {
    use tokio_tungstenite::tungstenite::Error;
    match err {
        Error::Io(_) => ConnectError::Io("websocket I/O"),
        Error::Tls(_) => ConnectError::Tls("websocket TLS"),
        Error::Url(_) => ConnectError::Config("invalid websocket URL"),
        Error::Http(_) => ConnectError::WebSocket("upgrade rejected"),
        _ => ConnectError::WebSocket("protocol"),
    }
}

// ---------------------------------------------------------------------------
// Backoff and liveness helpers (tested deterministically)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ReconnectBackoff {
    min_ms: u64,
    max_ms: u64,
    attempt: u32,
}

impl ReconnectBackoff {
    pub fn new(min_ms: u64, max_ms: u64) -> Self {
        Self {
            min_ms: min_ms.max(1),
            max_ms: max_ms.max(min_ms.max(1)),
            attempt: 0,
        }
    }

    pub fn reset(&mut self) {
        self.attempt = 0;
    }

    pub fn attempt(&self) -> u32 {
        self.attempt
    }

    /// Returns the next delay in `[min_ms, max_ms]`. The sequence grows by powers of
    /// two, then caps at `max_ms`, with additive jitter up to half the base interval.
    pub fn next_delay(&mut self, jitter_unit: f64) -> Duration {
        let shift = self.attempt.min(16);
        let factor = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
        let base = self
            .min_ms
            .saturating_mul(factor)
            .min(self.max_ms)
            .max(self.min_ms);
        let unit = jitter_unit.clamp(0.0, 1.0);
        let jitter = (base as f64 * 0.5 * unit) as u64;
        let delay = base
            .saturating_add(jitter)
            .min(self.max_ms)
            .max(self.min_ms);
        self.attempt = self.attempt.saturating_add(1);
        Duration::from_millis(delay)
    }
}

#[derive(Debug, Clone)]
pub struct HeartbeatTracker {
    last_valid_ms: u64,
    heartbeat_interval_ms: u64,
    offline_after_ms: u64,
}

impl HeartbeatTracker {
    pub fn new(now_ms: u64, heartbeat_interval_ms: u64, offline_after_ms: u64) -> Self {
        Self {
            last_valid_ms: now_ms,
            heartbeat_interval_ms: heartbeat_interval_ms.max(1),
            offline_after_ms: offline_after_ms.max(1),
        }
    }

    pub fn mark_valid(&mut self, now_ms: u64) {
        self.last_valid_ms = now_ms;
    }

    pub fn last_valid_ms(&self) -> u64 {
        self.last_valid_ms
    }

    pub fn is_offline(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.last_valid_ms) >= self.offline_after_ms
    }

    pub fn heartbeat_due(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.last_valid_ms) >= self.heartbeat_interval_ms
    }
}

fn random_unit() -> f64 {
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_err() {
        return 0.5;
    }
    u64::from_le_bytes(bytes) as f64 / u64::MAX as f64
}

// ---------------------------------------------------------------------------
// Session relay
// ---------------------------------------------------------------------------

type Upgrade = (
    WsStream,
    Option<watch::Receiver<Weather>>,
    Option<history::Subscription>,
    bool,
);

pub async fn run_session(config: &ConnectConfig) -> Result<(), ConnectError> {
    config.validate()?;
    let mut history = Recorder::open(config).await;
    let mut established = false;
    let outcome = run_session_inner(config, &mut established, &mut history, None).await;
    if let Some(history) = history {
        history.finish().await;
    }
    outcome
}

async fn run_session_inner(
    config: &ConnectConfig,
    established: &mut bool,
    history: &mut Option<Recorder>,
    upgrade: Option<Upgrade>,
) -> Result<(), ConnectError> {
    let mut board = timeout(CONNECT_TIMEOUT, UnixStream::connect(&config.board_socket))
        .await
        .map_err(|_| ConnectError::Io("board socket timeout"))?
        .map_err(|_| ConnectError::Io("board socket unavailable"))?;
    let (board_read, board_write) = board.split();
    let (ws, weather, accepted, negotiated) = match upgrade {
        Some(link) => link,
        None => config.connect_ws().await?,
    };
    if let Some(recorder) = history {
        recorder.begin(accepted);
    }
    let (sink, stream) = ws.split();
    let idle = Duration::from_millis(config.offline_after_ms);
    let (questions, replies) = janitor::link(config, negotiated);

    // Neither direction queues work or cancels an in-progress length/payload
    // read when the other side is active. Failure drops both halves together.
    tokio::select! {
        result = board_to_space(board_read, sink, config, established, weather, history, replies) => result,
        result = space_to_board(stream, board_write, idle, questions) => result,
    }
}

async fn read_board_message(
    board: &mut ReadHalf<'_>,
) -> Result<(Message, ReplicationFrame), ConnectError> {
    let len = board.read_u32().await.map_err(|_| ConnectError::Closed)? as usize;
    if !(1..=MAX_FRAME_BYTES).contains(&len) {
        return Err(ConnectError::Protocol("invalid_board_frame_length"));
    }
    let mut payload = vec![0; len];
    board
        .read_exact(&mut payload)
        .await
        .map_err(|_| ConnectError::Closed)?;
    let frame = parse_frame_for_direction(&payload, Direction::BoardToSpace)
        .map_err(|_| ConnectError::Protocol("invalid_board_frame"))?;
    // Preserve the board's IDs, epoch, cursor and grant data byte-for-byte.
    let text = String::from_utf8(payload).map_err(|_| ConnectError::Protocol("invalid_utf8"))?;
    Ok((Message::text(text), frame))
}

async fn next_weather(updates: &mut Option<watch::Receiver<Weather>>) -> Message {
    if let Some(rx) = updates
        && rx.changed().await.is_ok()
    {
        let bytes = serde_json::to_vec(&*rx.borrow_and_update()).expect("serializable forecast");
        return Message::binary(bytes);
    }
    // A stopped provider must never terminate the device relay or spin.
    std::future::pending().await
}

async fn board_to_space(
    mut board: ReadHalf<'_>,
    mut sink: WsSink,
    config: &ConnectConfig,
    established: &mut bool,
    mut weather: Option<watch::Receiver<Weather>>,
    history: &mut Option<Recorder>,
    mut replies: Option<janitor::Replies>,
) -> Result<(), ConnectError> {
    let idle = Duration::from_millis(config.offline_after_ms);
    let heartbeat = Duration::from_millis(config.heartbeat_interval_ms);
    let mut ping = tokio::time::interval_at(Instant::now() + heartbeat, heartbeat);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        // Only homed can assert the board's replication liveness and revision.
        // A transport ping neither fabricates that heartbeat nor extends its deadline.
        let next = read_board_message(&mut board);
        tokio::pin!(next);
        timeout(idle, async {
            loop {
                tokio::select! {
                    frame = &mut next => {
                        let (message, frame) = frame?;
                        let replay = history.as_mut().and_then(|h| h.observe(&frame));
                        sink.send(message).await.map_err(map_ws_error)?;
                        if let Some(bytes) = replay {
                            sink.send(Message::binary(bytes)).await.map_err(map_ws_error)?;
                        }
                        return Ok(());
                    }
                    update = Recorder::next_dns(history), if history.is_some() => {
                        if let Some(bytes) = update {
                            sink.send(Message::binary(bytes)).await.map_err(map_ws_error)?;
                        }
                    }
                    // The pinned IPC read and its original deadline survive
                    // extension traffic. Only real board frames reset that timer.
                    message = janitor::next(&mut replies), if replies.is_some() => {
                        sink.send(message).await.map_err(map_ws_error)?;
                    }
                    message = next_weather(&mut weather), if *established && weather.is_some() => {
                        sink.send(message).await.map_err(map_ws_error)?;
                    }
                    _ = ping.tick() => {
                        sink.send(Message::Ping(Default::default())).await.map_err(map_ws_error)?;
                    }
                }
            }
        })
        .await
        .map_err(|_| ConnectError::Offline)??;
        *established = true;
    }
}

async fn space_to_board(
    mut stream: SplitStream<WsStream>,
    mut board: WriteHalf<'_>,
    idle: Duration,
    mut questions: janitor::Questions<'_>,
) -> Result<(), ConnectError> {
    let mut deadline = Instant::now() + idle;
    loop {
        let message = questions
            .during(timeout_at(deadline, stream.next()))
            .await
            .map_err(|_| ConnectError::Offline)?
            .ok_or(ConnectError::Closed)?
            .map_err(map_ws_error)?;
        if Instant::now() >= deadline {
            return Err(ConnectError::Offline);
        }
        let bytes = match &message {
            Message::Text(text) => text.as_bytes(),
            Message::Binary(bytes) => bytes.as_ref(),
            Message::Close(_) => return Err(ConnectError::Closed),
            Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => continue,
        };
        if bytes.starts_with(PREFIX) {
            if matches!(&message, Message::Binary(_)) {
                timeout_at(deadline, questions.receive(bytes))
                    .await
                    .map_err(|_| ConnectError::Offline)?;
            }
            continue;
        }
        parse_frame_for_direction(bytes, Direction::SpaceToBoard)
            .map_err(|_| ConnectError::Protocol("invalid_space_frame"))?;
        // Forward resync and ACK cursors as received: homed owns replay and
        // stale-epoch decisions, including when a full snapshot is required.
        deadline = Instant::now() + idle;
        questions
            .during(timeout_at(deadline, async {
                board.write_u32(bytes.len() as u32).await?;
                board.write_all(bytes).await
            }))
            .await
            .map_err(|_| ConnectError::Offline)?
            .map_err(|_| ConnectError::Closed)?;
    }
}

/// Runs the connector until the process is terminated. Reconnects with jittered
/// 1-60 s backoff after failures or disconnects.
pub async fn run_with_config(config: ConnectConfig) -> Result<(), ConnectError> {
    config.validate()?;
    let mut history = Recorder::open(&config).await;
    let mut backoff = ReconnectBackoff::new(config.reconnect_min_ms, config.reconnect_max_ms);
    let mut upgrade = None;
    loop {
        let mut established = false;
        let outcome =
            run_session_inner(&config, &mut established, &mut history, upgrade.take()).await;
        if established {
            backoff.reset();
        }
        if let Err(err) = &outcome {
            tracing::debug!(error = %err, "Space connector session ended");
        }
        if history.is_none() {
            tokio::time::sleep(backoff.next_delay(random_unit())).await;
            continue;
        }
        // Keep sampling through backoff, TCP, TLS and the authenticated
        // upgrade. Only a successful upgrade needs a new IPC control stream.
        let reconnect = async {
            loop {
                tokio::time::sleep(backoff.next_delay(random_unit())).await;
                match config.connect_ws().await {
                    Ok(link) => return link,
                    Err(err) => tracing::debug!(error = %err, "Space connector session ended"),
                }
            }
        };
        tokio::select! {
            link = reconnect => upgrade = Some(link),
            () = collect_offline(&config, &mut history) => {},
        }
    }
}

// Disconnect the old control stream first. During WSS backoff a fresh,
// read-only subscription keeps the rolling window alive. It cannot acknowledge
// anything for the Space, keep a grant alive, or queue work for the next link.
async fn collect_offline(config: &ConnectConfig, history: &mut Option<Recorder>) {
    let idle = Duration::from_millis(config.offline_after_ms);
    loop {
        if let Ok(mut board) = UnixStream::connect(&config.board_socket).await {
            let (mut reader, _) = board.split();
            if let Some(recorder) = history.as_mut() {
                recorder.begin_passive();
            }
            loop {
                let next = timeout(idle, read_board_message(&mut reader));
                tokio::pin!(next);
                let result = loop {
                    tokio::select! {
                        frame = &mut next => break frame,
                        _ = Recorder::next_dns(history) => {}
                    }
                };
                let Ok(Ok((_, frame))) = result else { break };
                if let Some(recorder) = history.as_mut() {
                    recorder.observe(&frame);
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

pub async fn run() -> Result<(), ConnectError> {
    let mut config = ConnectConfig::from_env()?;
    let location = match Location::from_env() {
        Ok(Some(location)) => location,
        Ok(None) => return run_with_config(config).await,
        Err(_) => {
            tracing::warn!("invalid weather configuration; forecast disabled");
            return run_with_config(config).await;
        }
    };
    let clock = config.clock.clone();
    let (tx, rx) = watch::channel(Weather::empty(&location));
    config.weather = Some(rx);
    // Poll once per process, not per connection or dashboard. Reconnecting
    // republishes the cached reading without another provider request.
    let relay = run_with_config(config);
    tokio::pin!(relay);
    tokio::select! {
        result = &mut relay => result,
        () = weather::poll(location, clock, tx) => relay.await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replication::FixedClock;

    #[test]
    fn backoff_is_jittered_and_bounded() {
        let mut backoff = ReconnectBackoff::new(1_000, 60_000);
        let delays: Vec<u64> = (0..9)
            .map(|_| backoff.next_delay(0.0).as_millis() as u64)
            .collect();
        assert_eq!(
            delays,
            vec![
                1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000, 60_000
            ]
        );
        let mut jittered = ReconnectBackoff::new(1_000, 60_000);
        let first = jittered.next_delay(1.0).as_millis() as u64;
        assert!((1_000..=1_500).contains(&first));
        let capped = jittered.next_delay(1.0).as_millis() as u64;
        assert!((2_000..=3_000).contains(&capped));
        for _ in 0..10 {
            let delay = jittered.next_delay(1.0).as_millis() as u64;
            assert!((1_000..=60_000).contains(&delay));
        }
    }

    #[test]
    fn heartbeat_tracks_offline_window_with_fake_clock() {
        let clock = FixedClock::new(1_000);
        let mut tracker = HeartbeatTracker::new(clock.now_ms(), 15_000, 45_000);
        clock.advance(14_999);
        assert!(!tracker.heartbeat_due(clock.now_ms()));
        assert!(!tracker.is_offline(clock.now_ms()));
        clock.advance(1);
        assert!(tracker.heartbeat_due(clock.now_ms()));
        assert!(!tracker.is_offline(clock.now_ms()));
        tracker.mark_valid(clock.now_ms());
        clock.advance(44_999);
        assert!(!tracker.is_offline(clock.now_ms()));
        clock.advance(1);
        assert!(tracker.is_offline(clock.now_ms()));
    }
}

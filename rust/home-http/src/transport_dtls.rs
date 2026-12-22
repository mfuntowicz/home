//! DTLS transport v2 for OCF/ICDI self-signed device connections.
//!
//! Requests and replies use the existing length-prefixed Unix-socket transport.
//! This module owns the bounded persistent-session registry. It deliberately
//! keeps every failure and diagnostic opaque: endpoints, certificates, keys,
//! application payloads, and AWS-LC error text never reach logs or responses.

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::ffi::{CStr, CString};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::raw::{c_char, c_int, c_void};
use std::ptr;

#[cfg(test)]
use std::os::raw::c_long;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use aws_lc_sys as ffi;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::task::JoinHandle;
use tokio::time::Instant;

const MAX_SESSIONS: usize = 8;
const MAX_COMMAND_QUEUE: usize = 8;
const MAX_ADDRESSES: usize = 32;
const MAX_APP_PAYLOAD: usize = 16 * 1024;
const MAX_EVENT_RING: usize = 64;
const MAX_EVENT_BYTES: usize = 256 * 1024;
#[cfg(test)]
const DTLS_MTU_DEFAULT: u16 = 1200;
const DTLS_INITIAL_TIMEOUT_MS: u32 = 100;
const CLIENT_UUID: &str = "ab0b0ac4-aae9-4958-a04d-8ec36fe1b2f9";
const CIPHER_NAME: &str = "ECDHE-ECDSA-AES128-GCM-SHA256";
const VERSION_NAME: &str = "DTLSv1.2";

// The Samsung OCF trust anchor is compiled into the service. No runtime path
// or process environment can replace it in production builds.
const OCF_ROOT_CA_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIICXTCCAgGgAwIBAgIBATAMBggqhkjOPQQDAgUAMGsxKDAmBgNVBAMTH1NhbXN1\nbmcgRWxlY3Ryb25pY3MgT0NGIFJvb3QgQ0ExFDASBgNVBAsTC09DRiBSb290IENB\nMRwwGgYDVQQKExNTYW1zdW5nIEVsZWN0cm9uaWNzMQswCQYDVQQGEwJLUjAgFw0x\nNjExMjQwMjU1MTFaGA8yMDY5MTIzMTE0NTk1OVowazEoMCYGA1UEAxMfU2Ftc3Vu\nZyBFbGVjdHJvbmljcyBPQ0YgUm9vdCBDQTEUMBIGA1UECxMLT0NGIFJvb3QgQ0Ex\nHDAaBgNVBAoTE1NhbXN1bmcgRWxlY3Ryb25pY3MxCzAJBgNVBAYTAktSMFkwEwYH\nKoZIzj0CAQYIKoZIzj0DAQcDQgAEYsf/Kx+sUFBQESbuytTDPwLPIe0X/8/B1L7b\n3abxE9w0gQZAfI8WYUkKfNfP7HXh1M5SCnOkfwWraltGOKTeX6OBkTCBjjAOBgNV\nHQ8BAf8EBAMCAcYwMgYDVR0fBCswKTAnoCWgI4YhaHR0cDovL3Byb2RjYS5zYW1z\ndW5naW90cy5jb20vY3JsMA8GA1UdEwEB/wQFMAMBAf8wNwYIKwYBBQUHAQEEKzAp\nMCcGCCsGAQUFBzABhhtodHRwOi8vb2NzcC5zYW1zdW5naW90cy5jb20wDAYIKoZI\nzj0EAwIFAANIADBFAiARY9aSE30q31q5v8B4sJczBqOp7AsD9o8ZIuNmH7IwSwIh\nALfR56jcXoFis/nDx0tQ2xTI/f0b7F6tWPqj2vyKQeNR\n-----END CERTIFICATE-----\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DtlsError {
    Unauthorized,
    Timeout,
    Transport,
    InvalidResponse,
    InvalidConfig,
    Busy,
    Closed,
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum CloseReason {
    Peer,
    Timeout,
    Transport,
    Idle,
    Overflow,
    ServiceShutdown,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestWire {
    v: u64,
    request_id: u64,
    protocol: String,
    operation: Operation,
    endpoint: Option<String>,
    port: Option<u16>,
    timeout_ms: Option<u32>,
    mtu: Option<u16>,
    certificate_chain_pem: Option<String>,
    private_key_pem: Option<String>,
    session_id: Option<u64>,
    payload_b64: Option<String>,
    after_seq: Option<u64>,
    wait_ms: Option<u32>,
    max_events: Option<u8>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Operation {
    Open,
    Send,
    Poll,
    Close,
    MintCertificate,
}

struct ParsedRequest {
    request_id: u64,
    operation: ValidOperation,
}

struct OpenRequest {
    endpoint: String,
    port: u16,
    timeout_ms: u32,
    mtu: u16,
    certificate_chain_pem: String,
    private_key_pem: String,
}

struct SendRequest {
    session_id: u64,
    payload: Vec<u8>,
    timeout_ms: u32,
}

struct PollRequest {
    session_id: u64,
    after_seq: u64,
    wait_ms: u32,
    max_events: u8,
}

struct CloseRequest {
    session_id: u64,
    timeout_ms: u32,
}

enum ValidOperation {
    Open(OpenRequest),
    Send(SendRequest),
    Poll(PollRequest),
    Close(CloseRequest),
    MintCertificate,
}

fn parse_request(bytes: &[u8]) -> Result<ParsedRequest, (u64, DtlsError)> {
    let request_id = serde_json::from_slice::<Value>(bytes)
        .ok()
        .and_then(|value| value.get("request_id").and_then(Value::as_u64))
        .unwrap_or(0);
    let wire: RequestWire = match serde_json::from_slice(bytes) {
        Ok(wire) => wire,
        Err(_) => return Err((request_id, DtlsError::InvalidConfig)),
    };
    let request_id = wire.request_id;
    if wire.v != 2 || wire.protocol != "dtls" {
        return Err((request_id, DtlsError::InvalidConfig));
    }
    let value: Value = match serde_json::from_slice(bytes) {
        Ok(value) => value,
        Err(_) => return Err((request_id, DtlsError::InvalidConfig)),
    };
    let Some(object) = value.as_object() else {
        return Err((request_id, DtlsError::InvalidConfig));
    };
    let (allowed, operation) = match wire.operation {
        Operation::Open => {
            let allowed: &[&str] = &[
                "v", "request_id", "protocol", "operation", "endpoint", "port", "timeout_ms",
                "mtu", "certificate_chain_pem", "private_key_pem",
            ];
            let Some(endpoint) = wire.endpoint else {
                return Err((request_id, DtlsError::InvalidConfig));
            };
            if endpoint.is_empty()
                || endpoint.len() > 253
                || endpoint.bytes().any(|b| b <= 0x20 || b == 0x7f)
            {
                return Err((request_id, DtlsError::InvalidConfig));
            }
            let port = wire.port.ok_or(DtlsError::InvalidConfig).map_err(|e| (request_id, e))?;
            let timeout_ms = wire
                .timeout_ms
                .filter(|value| (1..=60_000).contains(value))
                .ok_or(DtlsError::InvalidConfig)
                .map_err(|e| (request_id, e))?;
            let mtu = wire
                .mtu
                .filter(|value| (576..=1500).contains(value))
                .ok_or(DtlsError::InvalidConfig)
                .map_err(|e| (request_id, e))?;
            if port == 0 {
                return Err((request_id, DtlsError::InvalidConfig));
            }
            let certificate_chain_pem = wire
                .certificate_chain_pem
                .filter(|value| !value.is_empty())
                .ok_or(DtlsError::InvalidConfig)
                .map_err(|e| (request_id, e))?;
            let private_key_pem = wire
                .private_key_pem
                .filter(|value| !value.is_empty())
                .ok_or(DtlsError::InvalidConfig)
                .map_err(|e| (request_id, e))?;
            (
                allowed,
                ValidOperation::Open(OpenRequest {
                    endpoint,
                    port,
                    timeout_ms,
                    mtu,
                    certificate_chain_pem,
                    private_key_pem,
                }),
            )
        }
        Operation::Send => {
            let allowed: &[&str] = &[
                "v", "request_id", "protocol", "operation", "session_id", "payload_b64",
                "timeout_ms",
            ];
            let session_id = wire
                .session_id
                .ok_or(DtlsError::InvalidConfig)
                .map_err(|e| (request_id, e))?;
            let payload_b64 = wire
                .payload_b64
                .ok_or(DtlsError::InvalidConfig)
                .map_err(|e| (request_id, e))?;
            let payload = STANDARD
                .decode(payload_b64.as_bytes())
                .map_err(|_| (request_id, DtlsError::InvalidConfig))?;
            if payload.len() > MAX_APP_PAYLOAD {
                return Err((request_id, DtlsError::InvalidConfig));
            }
            let timeout_ms = wire
                .timeout_ms
                .filter(|value| (1..=60_000).contains(value))
                .ok_or(DtlsError::InvalidConfig)
                .map_err(|e| (request_id, e))?;
            (
                allowed,
                ValidOperation::Send(SendRequest {
                    session_id,
                    payload,
                    timeout_ms,
                }),
            )
        }
        Operation::Poll => {
            let allowed: &[&str] = &[
                "v", "request_id", "protocol", "operation", "session_id", "after_seq",
                "wait_ms", "max_events",
            ];
            let session_id = wire
                .session_id
                .ok_or(DtlsError::InvalidConfig)
                .map_err(|e| (request_id, e))?;
            let after_seq = wire
                .after_seq
                .ok_or(DtlsError::InvalidConfig)
                .map_err(|e| (request_id, e))?;
            let wait_ms = wire
                .wait_ms
                .filter(|value| *value <= 50)
                .ok_or(DtlsError::InvalidConfig)
                .map_err(|e| (request_id, e))?;
            let max_events = wire
                .max_events
                .filter(|value| (1..=8).contains(value))
                .ok_or(DtlsError::InvalidConfig)
                .map_err(|e| (request_id, e))?;
            (
                allowed,
                ValidOperation::Poll(PollRequest {
                    session_id,
                    after_seq,
                    wait_ms,
                    max_events,
                }),
            )
        }
        Operation::Close => {
            let allowed: &[&str] = &[
                "v", "request_id", "protocol", "operation", "session_id", "timeout_ms",
            ];
            let session_id = wire
                .session_id
                .ok_or(DtlsError::InvalidConfig)
                .map_err(|e| (request_id, e))?;
            let timeout_ms = wire
                .timeout_ms
                .filter(|value| (1..=60_000).contains(value))
                .ok_or(DtlsError::InvalidConfig)
                .map_err(|e| (request_id, e))?;
            (
                allowed,
                ValidOperation::Close(CloseRequest {
                    session_id,
                    timeout_ms,
                }),
            )
        }
        Operation::MintCertificate => (
            &["v", "request_id", "protocol", "operation"][..],
            ValidOperation::MintCertificate,
        ),
    };
    if object.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err((request_id, DtlsError::InvalidConfig));
    }
    Ok(ParsedRequest { request_id, operation })
}

#[derive(Serialize)]
struct ErrorResponse {
    v: u8,
    request_id: u64,
    protocol: &'static str,
    ok: bool,
    error: DtlsError,
}

#[derive(Serialize)]
struct OpenResponse {
    v: u8,
    request_id: u64,
    protocol: &'static str,
    ok: bool,
    session_id: u64,
    dtls_version: String,
    cipher_suite: String,
}

#[derive(Serialize)]
struct SendResponse {
    v: u8,
    request_id: u64,
    protocol: &'static str,
    ok: bool,
    sent: bool,
}

#[derive(Serialize)]
struct PollResponse {
    v: u8,
    request_id: u64,
    protocol: &'static str,
    ok: bool,
    events: Vec<PollEvent>,
    latest_seq: u64,
    gap: Option<Gap>,
    close_reason: Option<CloseReason>,
}

#[derive(Serialize)]
struct PollEvent {
    seq: u64,
    payload_b64: String,
}

#[derive(Clone, Copy, Serialize)]
struct Gap {
    after_seq: u64,
    dropped: u32,
}

#[derive(Serialize)]
struct CloseResponse {
    v: u8,
    request_id: u64,
    protocol: &'static str,
    ok: bool,
}

#[derive(Serialize)]
struct MintResponse {
    v: u8,
    request_id: u64,
    protocol: &'static str,
    ok: bool,
    certificate_pem_b64: String,
    private_key_pem_b64: String,
}

fn json<T: Serialize>(value: &T) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_else(|_| {
        br#"{"v":2,"request_id":0,"protocol":"dtls","ok":false,"error":"transport"}"#.to_vec()
    })
}

fn error_response(request_id: u64, error: DtlsError) -> Vec<u8> {
    json(&ErrorResponse {
        v: 2,
        request_id,
        protocol: "dtls",
        ok: false,
        error,
    })
}

pub(crate) struct DtlsService {
    registry: Mutex<Registry>,
    root_pem: Cow<'static, [u8]>,
    allow_loopback: bool,
}

struct Registry {
    sessions: HashMap<u64, SessionEntry>,
    opening: usize,
    next_id: u64,
}

struct SessionEntry {
    session: Arc<Session>,
    task: JoinHandle<()>,
}

struct Session {
    state: Mutex<SessionState>,
    changed: Notify,
    commands: mpsc::Sender<Command>,
}

struct SessionState {
    events: VecDeque<Event>,
    event_bytes: usize,
    latest_seq: u64,
    close_reason: Option<CloseReason>,
    terminated: bool,
}

struct Event {
    seq: u64,
    payload: Vec<u8>,
}

enum Command {
    Send {
        payload: Vec<u8>,
        timeout_ms: u32,
        reply: oneshot::Sender<Result<(), DtlsError>>,
    },
    Close {
        timeout_ms: u32,
        reply: oneshot::Sender<Result<(), DtlsError>>,
    },
}

struct PollSnapshot {
    events: Vec<Event>,
    latest_seq: u64,
    gap: Option<Gap>,
    close_reason: Option<CloseReason>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            sessions: HashMap::new(),
            opening: 0,
            next_id: 1,
        }
    }
}

impl DtlsService {
    pub(crate) fn new() -> Self {
        Self {
            registry: Mutex::new(Registry::default()),
            root_pem: Cow::Borrowed(OCF_ROOT_CA_PEM.as_bytes()),
            allow_loopback: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn new_with_root(root_pem: Vec<u8>) -> Self {
        Self {
            registry: Mutex::new(Registry::default()),
            root_pem: Cow::Owned(root_pem),
            allow_loopback: true,
        }
    }

    #[cfg(test)]
    pub(crate) fn new_ocf_loopback() -> Self {
        Self {
            registry: Mutex::new(Registry::default()),
            root_pem: Cow::Borrowed(OCF_ROOT_CA_PEM.as_bytes()),
            allow_loopback: true,
        }
    }

    pub(crate) async fn handle(&self, bytes: &[u8]) -> Vec<u8> {
        let request = match parse_request(bytes) {
            Ok(request) => request,
            Err((request_id, error)) => return error_response(request_id, error),
        };
        let request_id = request.request_id;
        let result = match request.operation {
            ValidOperation::Open(request) => self.open(request).await.map(|reply| {
                json(&OpenResponse {
                    v: 2,
                    request_id,
                    protocol: "dtls",
                    ok: true,
                    session_id: reply.session_id,
                    dtls_version: reply.dtls_version,
                    cipher_suite: reply.cipher_suite,
                })
            }),
            ValidOperation::Send(request) => self.send(request).await.map(|()| {
                json(&SendResponse {
                    v: 2,
                    request_id,
                    protocol: "dtls",
                    ok: true,
                    sent: true,
                })
            }),
            ValidOperation::Poll(request) => self.poll(request).await.map(|reply| {
                json(&PollResponse {
                    v: 2,
                    request_id,
                    protocol: "dtls",
                    ok: true,
                    events: reply
                        .events
                        .into_iter()
                        .map(|event| PollEvent {
                            seq: event.seq,
                            payload_b64: STANDARD.encode(event.payload),
                        })
                        .collect(),
                    latest_seq: reply.latest_seq,
                    gap: reply.gap,
                    close_reason: reply.close_reason,
                })
            }),
            ValidOperation::Close(request) => self.close(request).await.map(|()| {
                json(&CloseResponse {
                    v: 2,
                    request_id,
                    protocol: "dtls",
                    ok: true,
                })
            }),
            ValidOperation::MintCertificate => match tokio::task::spawn_blocking(mint_certificate_pems).await {
                Ok(inner) => inner.map(|(certificate_pem, private_key_pem)| {
                    json(&MintResponse {
                        v: 2,
                        request_id,
                        protocol: "dtls",
                        ok: true,
                        certificate_pem_b64: STANDARD.encode(certificate_pem),
                        private_key_pem_b64: STANDARD.encode(private_key_pem),
                    })
                }),
                Err(_) => Err(DtlsError::Transport),
            },
        };
        match result {
            Ok(payload) => payload,
            Err(error) => error_response(request_id, error),
        }
    }

    fn reserve_session(&self) -> Result<(u64, OpenReservation<'_>), DtlsError> {
        let mut registry = lock(&self.registry);
        if registry.sessions.len() + registry.opening >= MAX_SESSIONS {
            return Err(DtlsError::Busy);
        }
        registry.opening += 1;
        let session_id = registry.next_id;
        registry.next_id = if session_id == u64::MAX { 1 } else { session_id + 1 };
        Ok((
            session_id,
            OpenReservation {
                registry: &self.registry,
                active: true,
            },
        ))
    }

    async fn open(&self, request: OpenRequest) -> Result<OpenInfo, DtlsError> {
        if !valid_dtls_endpoint(&request.endpoint, self.allow_loopback)
            || !valid_dtls_pem(&request.certificate_chain_pem)
            || !valid_dtls_pem(&request.private_key_pem)
        {
            return Err(DtlsError::InvalidConfig);
        }
        let (session_id, mut reservation) = self.reserve_session()?;
        let deadline = Instant::now() + Duration::from_millis(request.timeout_ms.into());
        let address = resolve_endpoint(&request.endpoint, request.port, deadline).await?;
        if !valid_resolved_address(address, self.allow_loopback) {
            return Err(DtlsError::InvalidConfig);
        }
        let bind_address = match address {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let udp = UdpSocket::bind(bind_address)
            .await
            .map_err(|_| DtlsError::Transport)?;
        udp.connect(address).await.map_err(|_| DtlsError::Transport)?;
        let mut connection = SslConnection::new_client(
            request.certificate_chain_pem.as_bytes(),
            request.private_key_pem.as_bytes(),
            self.root_pem.as_ref(),
            request.mtu,
        )?;
        connection.handshake(&udp, false, deadline).await?;
        connection.verify_server()?;
        let dtls_version = connection.version()?;
        let cipher_suite = connection.cipher_suite()?;
        if dtls_version != VERSION_NAME || cipher_suite != CIPHER_NAME {
            return Err(DtlsError::InvalidResponse);
        }
        let (commands, receiver) = mpsc::channel(MAX_COMMAND_QUEUE);
        let session = Arc::new(Session {
            state: Mutex::new(SessionState {
                events: VecDeque::new(),
                event_bytes: 0,
                latest_seq: 0,
                close_reason: None,
                terminated: false,
            }),
            changed: Notify::new(),
            commands,
        });
        let task = tokio::spawn(run_session(
            Arc::clone(&session),
            connection,
            udp,
            receiver,
        ));
        let mut registry = lock(&self.registry);
        registry.opening = registry.opening.saturating_sub(1);
        reservation.active = false;
        if registry.sessions.len() >= MAX_SESSIONS {
            task.abort();
            return Err(DtlsError::Busy);
        }
        registry.sessions.insert(session_id, SessionEntry { session, task });
        Ok(OpenInfo {
            session_id,
            dtls_version,
            cipher_suite,
        })
    }

    async fn send(&self, request: SendRequest) -> Result<(), DtlsError> {
        let session = {
            let registry = lock(&self.registry);
            Arc::clone(&registry.sessions.get(&request.session_id).ok_or(DtlsError::Closed)?.session)
        };
        if lock(&session.state).terminated {
            return Err(DtlsError::Closed);
        }
        let (reply, response) = oneshot::channel();
        tokio::time::timeout(
            Duration::from_millis(request.timeout_ms.into()),
            session.commands.send(Command::Send {
                payload: request.payload,
                timeout_ms: request.timeout_ms,
                reply,
            }),
        )
        .await
        .map_err(|_| DtlsError::Timeout)?
        .map_err(|_| DtlsError::Closed)?;
        let response = tokio::time::timeout(
            Duration::from_millis(u64::from(request.timeout_ms) + 100),
            response,
        )
        .await
        .map_err(|_| DtlsError::Timeout)?
        .map_err(|_| DtlsError::Closed)?;
        response
    }

    async fn poll(&self, request: PollRequest) -> Result<PollSnapshot, DtlsError> {
        let session = {
            let registry = lock(&self.registry);
            Arc::clone(&registry.sessions.get(&request.session_id).ok_or(DtlsError::Closed)?.session)
        };
        let deadline = Instant::now() + Duration::from_millis(request.wait_ms.into());
        loop {
            let notified = session.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = lock(&session.state);
                let snapshot = poll_snapshot(&mut state, request.after_seq, request.max_events);
                if !snapshot.events.is_empty()
                    || snapshot.gap.is_some()
                    || snapshot.close_reason.is_some()
                    || state.terminated
                    || request.wait_ms == 0
                {
                    return Ok(snapshot);
                }
            }
            if Instant::now() >= deadline {
                let mut state = lock(&session.state);
                return Ok(poll_snapshot(&mut state, request.after_seq, request.max_events));
            }
            tokio::select! {
                _ = notified => {}
                _ = tokio::time::sleep_until(deadline) => {
                    let mut state = lock(&session.state);
                    return Ok(poll_snapshot(&mut state, request.after_seq, request.max_events));
                }
            }
        }
    }

    async fn close(&self, request: CloseRequest) -> Result<(), DtlsError> {
        let entry = {
            let mut registry = lock(&self.registry);
            registry.sessions.remove(&request.session_id).ok_or(DtlsError::Closed)?
        };
        let (reply, response) = oneshot::channel();
        let sent = tokio::time::timeout(
            Duration::from_millis(request.timeout_ms.into()),
            entry.session.commands.send(Command::Close {
                timeout_ms: request.timeout_ms,
                reply,
            }),
        )
        .await;
        match sent {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Ok(()),
            Err(_) => {
                entry.task.abort();
                return Err(DtlsError::Timeout);
            }
        }
        let result = tokio::time::timeout(
            Duration::from_millis(u64::from(request.timeout_ms) + 100),
            response,
        )
        .await;
        match result {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Ok(()),
            Err(_) => {
                entry.task.abort();
                Err(DtlsError::Timeout)
            }
        }
    }
}

impl Drop for DtlsService {
    fn drop(&mut self) {
        let sessions = {
            let mut registry = lock(&self.registry);
            registry.sessions.drain().map(|(_, entry)| entry).collect::<Vec<_>>()
        };
        for entry in sessions {
            {
                let mut state = lock(&entry.session.state);
                state.terminated = true;
                if state.close_reason.is_none() {
                    state.close_reason = Some(CloseReason::ServiceShutdown);
                }
            }
            entry.session.changed.notify_waiters();
            entry.task.abort();
        }
    }
}

struct OpenInfo {
    session_id: u64,
    dtls_version: String,
    cipher_suite: String,
}

struct OpenReservation<'a> {
    registry: &'a Mutex<Registry>,
    active: bool,
}

impl Drop for OpenReservation<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut registry = lock(self.registry);
            registry.opening = registry.opening.saturating_sub(1);
        }
    }
}

fn poll_snapshot(state: &mut SessionState, after_seq: u64, max_events: u8) -> PollSnapshot {
    let gap = if after_seq < state.latest_seq {
        match state.events.front() {
            Some(first) if first.seq > after_seq.saturating_add(1) => Some(Gap {
                after_seq,
                dropped: (first.seq - after_seq - 1).min(u64::from(u32::MAX)) as u32,
            }),
            Some(_) => None,
            None => Some(Gap {
                after_seq,
                dropped: (state.latest_seq - after_seq).min(u64::from(u32::MAX)) as u32,
            }),
        }
    } else {
        None
    };
    while state.events.front().is_some_and(|event| event.seq <= after_seq) {
        if let Some(event) = state.events.pop_front() {
            state.event_bytes = state.event_bytes.saturating_sub(event.payload.len());
        }
    }
    let events = state
        .events
        .iter()
        .filter(|event| event.seq > after_seq)
        .take(usize::from(max_events))
        .map(|event| Event {
            seq: event.seq,
            payload: event.payload.clone(),
        })
        .collect();
    PollSnapshot {
        events,
        latest_seq: state.latest_seq,
        gap,
        close_reason: state.close_reason,
    }
}

impl Session {
    fn push_event(&self, payload: Vec<u8>) -> Option<CloseReason> {
        let mut state = lock(&self.state);
        if state.terminated || state.close_reason.is_some() {
            return state.close_reason.or(Some(CloseReason::Transport));
        }
        if payload.len() > MAX_EVENT_BYTES || state.latest_seq == u64::MAX {
            state.terminated = true;
            state.close_reason = Some(CloseReason::Overflow);
            drop(state);
            self.changed.notify_waiters();
            return Some(CloseReason::Overflow);
        }
        while state.events.len() >= MAX_EVENT_RING
            || state.event_bytes + payload.len() > MAX_EVENT_BYTES
        {
            let Some(event) = state.events.pop_front() else {
                break;
            };
            state.event_bytes = state.event_bytes.saturating_sub(event.payload.len());
        }
        state.latest_seq += 1;
        state.event_bytes += payload.len();
        let sequence = state.latest_seq;
        state.events.push_back(Event {
            seq: sequence,
            payload,
        });
        drop(state);
        self.changed.notify_waiters();
        None
    }

    fn terminate(&self, reason: CloseReason) {
        {
            let mut state = lock(&self.state);
            state.terminated = true;
            if state.close_reason.is_none() {
                state.close_reason = Some(reason);
            }
        }
        self.changed.notify_waiters();
    }
}

async fn run_session(
    session: Arc<Session>,
    mut connection: SslConnection,
    udp: UdpSocket,
    mut commands: mpsc::Receiver<Command>,
) {
    let mut datagram = vec![0u8; 65_535];
    let mut application = vec![0u8; MAX_APP_PAYLOAD];
    loop {
        let timer = connection.dtls_timeout();
        tokio::select! {
            command = commands.recv() => {
                let Some(command) = command else {
                    session.terminate(CloseReason::Transport);
                    return;
                };
                match command {
                    Command::Send { payload, timeout_ms, reply } => {
                        let result = connection.write_application_data(&udp, &payload, timeout_ms).await;
                        if result.is_err() {
                            session.terminate(CloseReason::Transport);
                        }
                        let failed = result.is_err();
                        let _ = reply.send(result);
                        if failed {
                            return;
                        }
                    }
                    Command::Close { timeout_ms, reply } => {
                        let result = connection.shutdown(&udp, timeout_ms).await;
                        session.terminate(CloseReason::Peer);
                        let _ = reply.send(result);
                        return;
                    }
                }
            }
            received = udp.recv(&mut datagram) => {
                match received {
                    Ok(size) => {
                        if size == 0 {
                            continue;
                        }
                        if connection.feed_input(&datagram[..size]).is_err() {
                            session.terminate(CloseReason::Transport);
                            return;
                        }
                        match connection.pump_received(&session, &udp, &mut application).await {
                            Ok(()) => {}
                            Err(reason) => {
                                session.terminate(reason);
                                return;
                            }
                        }
                    }
                    Err(_) => {
                        session.terminate(CloseReason::Transport);
                        return;
                    }
                }
            }
            _ = SslConnection::wait_for_dtls_timer(timer) => {
                if connection.handle_dtls_timeout(&udp, None).await.is_err() {
                    session.terminate(CloseReason::Timeout);
                    return;
                }
            }
        }
    }
}

fn valid_dtls_pem(pem: &str) -> bool {
    !pem.is_empty() && pem.len() <= 32 * 1024 && !pem.as_bytes().contains(&0)
}

fn valid_dtls_endpoint(raw: &str, allow_loopback: bool) -> bool {
    if raw.is_empty() || raw.len() > 253 || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return false;
    }
    if raw.contains(':') {
        let zone_start = raw.find('%').unwrap_or(raw.len());
        let Ok(ip) = raw[..zone_start].parse::<Ipv6Addr>() else {
            return false;
        };
        if metadata_ipv6(ip) {
            return false;
        }
        if ip.is_loopback() {
            return allow_loopback;
        }
        if ip.is_unicast_link_local() {
            return zone_start + 1 < raw.len()
                && raw[zone_start + 1..]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
        }
        if zone_start != raw.len() {
            return false;
        }
        if let Some(mapped) = ip.to_ipv4_mapped() {
            return local_ipv4(mapped, allow_loopback);
        }
        let segments = ip.segments();
        return (segments[0] & 0xfe00) == 0xfc00
            || (segments[0] == 0x2001 && segments[1] == 0x0db8);
    }
    if let Ok(ip) = raw.parse::<Ipv4Addr>() {
        return local_ipv4(ip, allow_loopback);
    }
    if raw.eq_ignore_ascii_case("localhost") {
        return false;
    }
    if let Some(dot) = raw.rfind('.') {
        let suffix = &raw[dot..];
        if !suffix.eq_ignore_ascii_case(".local")
            && !suffix.eq_ignore_ascii_case(".lan")
            && !suffix.eq_ignore_ascii_case(".home")
        {
            return false;
        }
    } else if raw.parse::<u32>().is_ok() {
        return false;
    }
    raw.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn metadata_ipv4(ip: Ipv4Addr) -> bool {
    matches!(
        ip.octets(),
        [169, 254, 169, 254] | [169, 254, 170, 2 | 23] | [100, 100, 100, 200]
    )
}

fn metadata_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return metadata_ipv4(mapped);
    }
    let segments = ip.segments();
    if segments[0] == 0xfd00
        && segments[1] == 0x0ec2
        && segments[2..7] == [0; 5]
        && matches!(segments[7], 0x254 | 0x23)
    {
        return true;
    }
    if ip.is_unicast_link_local() {
        let octets = ip.octets();
        return metadata_ipv4(Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]));
    }
    false
}

fn local_ipv4(ip: Ipv4Addr, allow_loopback: bool) -> bool {
    if allow_loopback && ip.is_loopback() {
        return true;
    }
    if metadata_ipv4(ip)
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.octets()[0] == 0
    {
        return false;
    }
    let octets = ip.octets();
    octets[0] == 10
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 168)
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        || matches!(octets, [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _])
}

fn valid_resolved_address(address: SocketAddr, allow_loopback: bool) -> bool {
    match address.ip() {
        IpAddr::V4(ip) => local_ipv4(ip, allow_loopback),
        IpAddr::V6(ip) => {
            if ip.is_loopback() {
                return allow_loopback;
            }
            if metadata_ipv6(ip) {
                return false;
            }
            if ip.is_unicast_link_local() {
                return true;
            }
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return local_ipv4(mapped, allow_loopback);
            }
            let segments = ip.segments();
            (segments[0] & 0xfe00) == 0xfc00
                || (segments[0] == 0x2001 && segments[1] == 0x0db8)
        }
    }
}

async fn resolve_endpoint(
    endpoint: &str,
    port: u16,
    deadline: Instant,
) -> Result<SocketAddr, DtlsError> {
    let raw = endpoint
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(endpoint);
    if let Ok(address) = raw.parse::<IpAddr>() {
        return Ok(SocketAddr::new(address, port));
    }
    let addresses = tokio::time::timeout_at(deadline, tokio::net::lookup_host((raw, port)))
        .await
        .map_err(|_| DtlsError::Timeout)?
        .map_err(|_| DtlsError::Transport)?;
    let mut found = Vec::new();
    for address in addresses.take(MAX_ADDRESSES + 1) {
        found.push(address);
    }
    if found.is_empty() || found.len() > MAX_ADDRESSES {
        return Err(DtlsError::Transport);
    }
    Ok(found[0])
}

struct SslConnection {
    // Drop SSL before its context; SSL also owns both memory BIOs.
    ssl: SslGuard,
    _ctx: CtxGuard,
    rbio: *mut ffi::BIO,
    wbio: *mut ffi::BIO,
    outgoing: Vec<u8>,
}

// SSL and its BIOs are exclusively owned by one handshake/session task. Moving
// that ownership between Tokio workers never permits concurrent SSL access.
unsafe impl Send for SslConnection {}

impl SslConnection {
    fn new_client(
        certificate_chain_pem: &[u8],
        private_key_pem: &[u8],
        root_pem: &[u8],
        mtu: u16,
    ) -> Result<Self, DtlsError> {
        let ctx = CtxGuard::new(unsafe { ffi::SSL_CTX_new(ffi::DTLS_client_method()) })?;
        configure_common(ctx.0)?;
        configure_certificate(ctx.0, certificate_chain_pem, private_key_pem, true)?;
        configure_root(ctx.0, root_pem)?;
        let ssl = SslGuard::new(unsafe { ffi::SSL_new(ctx.0) })?;
        unsafe { ffi::SSL_set_connect_state(ssl.0) };
        Self::with_ssl(ssl, ctx, mtu)
    }

    fn with_ssl(ssl: SslGuard, ctx: CtxGuard, mtu: u16) -> Result<Self, DtlsError> {
        if unsafe { ffi::SSL_set_mtu(ssl.0, u32::from(mtu)) } != 1 {
            return Err(DtlsError::Transport);
        }
        unsafe { ffi::DTLSv1_set_initial_timeout_duration(ssl.0, DTLS_INITIAL_TIMEOUT_MS) };
        let rbio = BioGuard::new(unsafe { ffi::BIO_new(ffi::BIO_s_mem()) })?;
        let wbio = BioGuard::new(unsafe { ffi::BIO_new(ffi::BIO_s_mem()) })?;
        let rbio_ptr = rbio.into_raw();
        let wbio_ptr = wbio.into_raw();
        // Ownership of both BIOs transfers to SSL. Distinct memory BIOs keep
        // incoming and outgoing records separate; record parsing below restores
        // UDP datagram boundaries without sharing the socket fd with AWS-LC.
        unsafe { ffi::SSL_set_bio(ssl.0, rbio_ptr, wbio_ptr) };
        Ok(Self {
            ssl,
            _ctx: ctx,
            rbio: rbio_ptr,
            wbio: wbio_ptr,
            outgoing: Vec::new(),
        })
    }

    fn version(&self) -> Result<String, DtlsError> {
        let ptr = unsafe { ffi::SSL_get_version(self.ssl.0) };
        c_string(ptr).ok_or(DtlsError::InvalidResponse)
    }

    fn cipher_suite(&self) -> Result<String, DtlsError> {
        let cipher = unsafe { ffi::SSL_get_current_cipher(self.ssl.0) };
        if cipher.is_null() {
            return Err(DtlsError::InvalidResponse);
        }
        c_string(unsafe { ffi::SSL_CIPHER_get_name(cipher) }).ok_or(DtlsError::InvalidResponse)
    }

    fn verify_server(&self) -> Result<(), DtlsError> {
        if unsafe { ffi::SSL_get_verify_result(self.ssl.0) } != 0 {
            return Err(DtlsError::Unauthorized);
        }
        let peer = unsafe { ffi::SSL_get_peer_certificate(self.ssl.0) };
        if peer.is_null() {
            return Err(DtlsError::Unauthorized);
        }
        unsafe { ffi::X509_free(peer) };
        Ok(())
    }

    fn verify_failed(&self) -> bool {
        (unsafe { ffi::SSL_get_verify_result(self.ssl.0) }) != 0
    }

    fn dtls_timeout(&self) -> Option<Duration> {
        let mut tv = ffi::timeval::default();
        let present = unsafe { ffi::DTLSv1_get_timeout(self.ssl.0, &mut tv) };
        if present != 1 {
            return None;
        }
        let seconds = tv.tv_sec.max(0) as u64;
        let microseconds = tv.tv_usec.max(0) as u64;
        let milliseconds = seconds
            .saturating_mul(1000)
            .saturating_add(microseconds / 1000);
        Some(Duration::from_millis(milliseconds))
    }

    async fn wait_for_dtls_timer(timer: Option<Duration>) {
        match timer {
            Some(duration) => tokio::time::sleep(duration.max(Duration::from_millis(1))).await,
            None => std::future::pending().await,
        }
    }

    async fn handshake(
        &mut self,
        udp: &UdpSocket,
        server: bool,
        deadline: Instant,
    ) -> Result<(), DtlsError> {
        let mut datagram = vec![0u8; 65_535];
        loop {
            if Instant::now() >= deadline {
                return Err(DtlsError::Timeout);
            }
            unsafe { ffi::ERR_clear_error() };
            let result = unsafe {
                if server {
                    ffi::SSL_accept(self.ssl.0)
                } else {
                    ffi::SSL_connect(self.ssl.0)
                }
            };
            if result == 1 {
                self.drain_outgoing(udp, Some(deadline)).await?;
                return Ok(());
            }
            let error = unsafe { ffi::SSL_get_error(self.ssl.0, result) };
            if error != ffi::SSL_ERROR_WANT_READ && error != ffi::SSL_ERROR_WANT_WRITE {
                if !server && self.verify_failed() {
                    return Err(DtlsError::Unauthorized);
                }
                return Err(DtlsError::Transport);
            }
            self.drain_outgoing(udp, Some(deadline)).await?;
            let timer = self.dtls_timeout();
            tokio::select! {
                received = udp.recv(&mut datagram) => {
                    let size = received.map_err(|_| DtlsError::Transport)?;
                    if size > 0 {
                        self.feed_input(&datagram[..size])?;
                    }
                }
                _ = Self::wait_for_dtls_timer(timer) => {
                    self.handle_dtls_timeout(udp, Some(deadline)).await?;
                }
                _ = tokio::time::sleep_until(deadline) => return Err(DtlsError::Timeout),
            }
        }
    }

    async fn handle_dtls_timeout(
        &mut self,
        udp: &UdpSocket,
        deadline: Option<Instant>,
    ) -> Result<(), DtlsError> {
        unsafe { ffi::ERR_clear_error() };
        let result = unsafe { ffi::DTLSv1_handle_timeout(self.ssl.0) };
        if result < 0 {
            let error = unsafe { ffi::SSL_get_error(self.ssl.0, result) };
            if error != ffi::SSL_ERROR_WANT_READ && error != ffi::SSL_ERROR_WANT_WRITE {
                return Err(DtlsError::Transport);
            }
        }
        self.drain_outgoing(udp, deadline).await
    }

    fn feed_input(&mut self, datagram: &[u8]) -> Result<(), DtlsError> {
        if datagram.is_empty() {
            return Ok(());
        }
        unsafe { ffi::ERR_clear_error() };
        let result = unsafe {
            ffi::BIO_write(
                self.rbio,
                datagram.as_ptr().cast::<c_void>(),
                datagram.len() as c_int,
            )
        };
        if result <= 0 || result as usize != datagram.len() {
            return Err(DtlsError::Transport);
        }
        Ok(())
    }

    async fn drain_outgoing(
        &mut self,
        udp: &UdpSocket,
        deadline: Option<Instant>,
    ) -> Result<(), DtlsError> {
        loop {
            let pending = unsafe { ffi::BIO_ctrl_pending(self.wbio) };
            if pending == 0 {
                break;
            }
            let mut chunk = vec![0u8; pending.min(8192)];
            let read = unsafe {
                ffi::BIO_read(self.wbio, chunk.as_mut_ptr().cast::<c_void>(), chunk.len() as c_int)
            };
            if read <= 0 {
                return Err(DtlsError::Transport);
            }
            self.outgoing.extend_from_slice(&chunk[..read as usize]);
        }
        let mut offset = 0usize;
        while self.outgoing.len() - offset >= 13 {
            let length = u16::from_be_bytes([
                self.outgoing[offset + 11],
                self.outgoing[offset + 12],
            ]) as usize;
            let total = 13 + length;
            if self.outgoing.len() - offset < total {
                break;
            }
            let record = self.outgoing[offset..offset + total].to_vec();
            // Each DTLS record is a complete transport unit. Splitting records
            // preserves BoringSSL's flight/epoch/sequence semantics and keeps
            // every UDP datagram within the configured DTLS MTU.
            send_datagram(udp, &record, deadline).await?;
            offset += total;
        }
        if offset > 0 {
            self.outgoing.drain(..offset);
        }
        Ok(())
    }

    async fn write_application_data(
        &mut self,
        udp: &UdpSocket,
        payload: &[u8],
        timeout_ms: u32,
    ) -> Result<(), DtlsError> {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.into());
        let mut datagram = vec![0u8; 65_535];
        loop {
            if Instant::now() >= deadline {
                return Err(DtlsError::Timeout);
            }
            unsafe { ffi::ERR_clear_error() };
            let result = unsafe {
                ffi::SSL_write(
                    self.ssl.0,
                    payload.as_ptr().cast::<c_void>(),
                    payload.len() as c_int,
                )
            };
            if result > 0 && result as usize == payload.len() {
                self.drain_outgoing(udp, Some(deadline)).await?;
                return Ok(());
            }
            if payload.is_empty() && result == 0 {
                self.drain_outgoing(udp, Some(deadline)).await?;
                return Ok(());
            }
            let error = unsafe { ffi::SSL_get_error(self.ssl.0, result) };
            match error {
                ffi::SSL_ERROR_WANT_WRITE => {
                    self.drain_outgoing(udp, Some(deadline)).await?;
                }
                ffi::SSL_ERROR_WANT_READ => {
                    self.drain_outgoing(udp, Some(deadline)).await?;
                    let timer = self.dtls_timeout();
                    tokio::select! {
                        received = udp.recv(&mut datagram) => {
                            let size = received.map_err(|_| DtlsError::Transport)?;
                            if size > 0 {
                                self.feed_input(&datagram[..size])?;
                            }
                        }
                        _ = Self::wait_for_dtls_timer(timer) => {
                            self.handle_dtls_timeout(udp, Some(deadline)).await?;
                        }
                        _ = tokio::time::sleep_until(deadline) => return Err(DtlsError::Timeout),
                    }
                }
                _ => return Err(DtlsError::Transport),
            }
        }
    }

    async fn pump_received(
        &mut self,
        session: &Session,
        udp: &UdpSocket,
        application: &mut [u8],
    ) -> Result<(), CloseReason> {
        loop {
            unsafe { ffi::ERR_clear_error() };
            let result = unsafe {
                ffi::SSL_read(
                    self.ssl.0,
                    application.as_mut_ptr().cast::<c_void>(),
                    application.len() as c_int,
                )
            };
            if result > 0 {
                if let Some(reason) = session.push_event(application[..result as usize].to_vec()) {
                    return Err(reason);
                }
                continue;
            }
            let error = unsafe { ffi::SSL_get_error(self.ssl.0, result) };
            match error {
                ffi::SSL_ERROR_WANT_READ => return Ok(()),
                ffi::SSL_ERROR_WANT_WRITE => {
                    self.drain_outgoing(udp, None).await.map_err(|_| CloseReason::Transport)?;
                }
                ffi::SSL_ERROR_ZERO_RETURN => return Err(CloseReason::Peer),
                _ => return Err(CloseReason::Transport),
            }
        }
    }

    async fn shutdown(
        &mut self,
        udp: &UdpSocket,
        timeout_ms: u32,
    ) -> Result<(), DtlsError> {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.into());
        loop {
            if Instant::now() >= deadline {
                return Err(DtlsError::Timeout);
            }
            unsafe { ffi::ERR_clear_error() };
            let result = unsafe { ffi::SSL_shutdown(self.ssl.0) };
            if result >= 0 {
                self.drain_outgoing(udp, Some(deadline)).await?;
                return Ok(());
            }
            let error = unsafe { ffi::SSL_get_error(self.ssl.0, result) };
            match error {
                ffi::SSL_ERROR_WANT_READ | ffi::SSL_ERROR_WANT_WRITE => {
                    self.drain_outgoing(udp, Some(deadline)).await?;
                }
                _ => return Err(DtlsError::Transport),
            }
        }
    }
}

async fn send_datagram(
    udp: &UdpSocket,
    datagram: &[u8],
    deadline: Option<Instant>,
) -> Result<(), DtlsError> {
    let result: Result<usize, DtlsError> = match deadline {
        Some(deadline) => tokio::time::timeout_at(deadline, udp.send(datagram))
            .await
            .map_err(|_| DtlsError::Timeout)?
            .map_err(|_| DtlsError::Transport),
        None => udp.send(datagram).await.map_err(|_| DtlsError::Transport),
    };
    let size = result?;
    if size != datagram.len() {
        return Err(DtlsError::Transport);
    }
    Ok(())
}

fn c_string(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    Some(unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned())
}

struct CtxGuard(*mut ffi::SSL_CTX);
struct SslGuard(*mut ffi::SSL);
struct BioGuard(*mut ffi::BIO);
struct X509Guard(*mut ffi::X509);
struct PkeyGuard(*mut ffi::EVP_PKEY);
struct RsaGuard(*mut ffi::RSA);
struct BnGuard(*mut ffi::BIGNUM);
struct NameGuard(*mut ffi::X509_NAME);
struct StoreGuard(*mut ffi::X509_STORE);

macro_rules! null_guard {
    ($name:ident, $kind:ty, $free:path) => {
        impl $name {
            fn new(ptr: *mut $kind) -> Result<Self, DtlsError> {
                if ptr.is_null() {
                    Err(DtlsError::Transport)
                } else {
                    Ok(Self(ptr))
                }
            }
        }
        impl Drop for $name {
            fn drop(&mut self) {
                unsafe { $free(self.0) };
            }
        }
    };
}

null_guard!(CtxGuard, ffi::SSL_CTX, ffi::SSL_CTX_free);
null_guard!(SslGuard, ffi::SSL, ffi::SSL_free);
null_guard!(BioGuard, ffi::BIO, ffi::BIO_free);
null_guard!(X509Guard, ffi::X509, ffi::X509_free);
null_guard!(PkeyGuard, ffi::EVP_PKEY, ffi::EVP_PKEY_free);
null_guard!(RsaGuard, ffi::RSA, ffi::RSA_free);
null_guard!(BnGuard, ffi::BIGNUM, ffi::BN_free);
null_guard!(NameGuard, ffi::X509_NAME, ffi::X509_NAME_free);
null_guard!(StoreGuard, ffi::X509_STORE, ffi::X509_STORE_free);

impl BioGuard {
    fn into_raw(self) -> *mut ffi::BIO {
        let ptr = self.0;
        std::mem::forget(self);
        ptr
    }
}

fn configure_common(ctx: *mut ffi::SSL_CTX) -> Result<(), DtlsError> {
    unsafe {
        ffi::ERR_clear_error();
        if ffi::SSL_CTX_set_cipher_list(ctx, c"ECDHE-ECDSA-AES128-GCM-SHA256".as_ptr()) != 1
            || ffi::SSL_CTX_set1_curves_list(ctx, c"P-256".as_ptr()) != 1
            || ffi::SSL_CTX_set_min_proto_version(ctx, ffi::DTLS1_2_VERSION as u16) != 1
            || ffi::SSL_CTX_set_max_proto_version(ctx, ffi::DTLS1_2_VERSION as u16) != 1
        {
            return Err(DtlsError::Transport);
        }
        ffi::SSL_CTX_set_options(
            ctx,
            (ffi::SSL_OP_NO_QUERY_MTU | ffi::SSL_OP_NO_TICKET) as u32,
        );
    }
    Ok(())
}

unsafe extern "C" fn reject_password(
    _buffer: *mut c_char,
    _size: c_int,
    _write: c_int,
    _userdata: *mut c_void,
) -> c_int {
    0
}

fn configure_certificate(
    ctx: *mut ffi::SSL_CTX,
    certificate_chain_pem: &[u8],
    private_key_pem: &[u8],
    require_client_profile: bool,
) -> Result<(), DtlsError> {
    if certificate_chain_pem.is_empty() || private_key_pem.is_empty() {
        return Err(DtlsError::InvalidConfig);
    }
    let certificate_bio = BioGuard::new(unsafe {
        ffi::BIO_new_mem_buf(
            certificate_chain_pem.as_ptr().cast::<c_void>(),
            certificate_chain_pem.len() as isize,
        )
    })
    .map_err(|_| DtlsError::InvalidConfig)?;
    let mut certificates = Vec::new();
    loop {
        unsafe { ffi::ERR_clear_error() };
        let certificate = unsafe {
            ffi::PEM_read_bio_X509(
                certificate_bio.0,
                ptr::null_mut(),
                None,
                ptr::null_mut(),
            )
        };
        if certificate.is_null() {
            unsafe { ffi::ERR_clear_error() };
            break;
        }
        certificates.push(X509Guard(certificate));
    }
    if certificates.is_empty() {
        return Err(DtlsError::InvalidConfig);
    }
    let key_bio = BioGuard::new(unsafe {
        ffi::BIO_new_mem_buf(
            private_key_pem.as_ptr().cast::<c_void>(),
            private_key_pem.len() as isize,
        )
    })
    .map_err(|_| DtlsError::InvalidConfig)?;
    unsafe { ffi::ERR_clear_error() };
    let key = unsafe {
        ffi::PEM_read_bio_PrivateKey(
            key_bio.0,
            ptr::null_mut(),
            Some(reject_password),
            ptr::null_mut(),
        )
    };
    if key.is_null() {
        unsafe { ffi::ERR_clear_error() };
        return Err(DtlsError::InvalidConfig);
    }
    let key = PkeyGuard(key);
    let leaf = &certificates[0];
    if require_client_profile {
        let subject = unsafe { ffi::X509_get_subject_name(leaf.0) };
        let issuer = unsafe { ffi::X509_get_issuer_name(leaf.0) };
        if subject.is_null()
            || issuer.is_null()
            || unsafe { ffi::X509_NAME_cmp(subject, issuer) } != 0
            || unsafe { ffi::X509_get_signature_nid(leaf.0) } != ffi::NID_sha256WithRSAEncryption
            || unsafe { ffi::EVP_PKEY_id(key.0) } != ffi::EVP_PKEY_RSA
            || unsafe { ffi::EVP_PKEY_bits(key.0) } != 2048
        {
            return Err(DtlsError::InvalidConfig);
        }
        let public_key = unsafe { ffi::X509_get_pubkey(leaf.0) };
        if public_key.is_null() {
            return Err(DtlsError::InvalidConfig);
        }
        let public_key = PkeyGuard(public_key);
        if unsafe { ffi::EVP_PKEY_id(public_key.0) } != ffi::EVP_PKEY_RSA
            || unsafe { ffi::EVP_PKEY_bits(public_key.0) } != 2048
            || unsafe { ffi::X509_verify(leaf.0, public_key.0) } != 1
        {
            return Err(DtlsError::InvalidConfig);
        }
    }
    if unsafe { ffi::X509_check_private_key(leaf.0, key.0) } != 1 {
        return Err(DtlsError::InvalidConfig);
    }
    unsafe {
        ffi::ERR_clear_error();
        if ffi::SSL_CTX_use_certificate(ctx, leaf.0) != 1 {
            return Err(DtlsError::InvalidConfig);
        }
        for certificate in &certificates[1..] {
            if ffi::SSL_CTX_add1_chain_cert(ctx, certificate.0) != 1 {
                return Err(DtlsError::InvalidConfig);
            }
        }
        if ffi::SSL_CTX_use_PrivateKey(ctx, key.0) != 1
            || ffi::SSL_CTX_check_private_key(ctx) != 1
        {
            return Err(DtlsError::InvalidConfig);
        }
    }
    Ok(())
}

fn configure_root(ctx: *mut ffi::SSL_CTX, root_pem: &[u8]) -> Result<(), DtlsError> {
    if root_pem.is_empty() {
        return Err(DtlsError::Transport);
    }
    let store = StoreGuard::new(unsafe { ffi::X509_STORE_new() })?;
    let bio = BioGuard::new(unsafe {
        ffi::BIO_new_mem_buf(root_pem.as_ptr().cast::<c_void>(), root_pem.len() as isize)
    })?;
    let mut count = 0usize;
    loop {
        unsafe { ffi::ERR_clear_error() };
        let certificate = unsafe {
            ffi::PEM_read_bio_X509(bio.0, ptr::null_mut(), None, ptr::null_mut())
        };
        if certificate.is_null() {
            unsafe { ffi::ERR_clear_error() };
            break;
        }
        let certificate = X509Guard(certificate);
        if unsafe { ffi::X509_STORE_add_cert(store.0, certificate.0) } != 1 {
            return Err(DtlsError::Transport);
        }
        count += 1;
    }
    if count == 0 {
        return Err(DtlsError::Transport);
    }
    unsafe {
        ffi::SSL_CTX_set_verify(ctx, ffi::SSL_VERIFY_PEER, None);
        ffi::SSL_CTX_set1_cert_store(ctx, store.0);
    }
    Ok(())
}

fn generate_rsa_key() -> Result<PkeyGuard, DtlsError> {
    let rsa = RsaGuard::new(unsafe { ffi::RSA_new() })?;
    let exponent = BnGuard::new(unsafe { ffi::BN_new() })?;
    if unsafe { ffi::BN_set_word(exponent.0, 65_537) } != 1
        || unsafe { ffi::RSA_generate_key_ex(rsa.0, 2048, exponent.0, ptr::null_mut()) } != 1
    {
        return Err(DtlsError::Transport);
    }
    let key = PkeyGuard::new(unsafe { ffi::EVP_PKEY_new() })?;
    if unsafe { ffi::EVP_PKEY_assign_RSA(key.0, rsa.0) } != 1 {
        return Err(DtlsError::Transport);
    }
    // EVP_PKEY owns RSA only after a successful assignment.
    std::mem::forget(rsa);
    Ok(key)
}

fn add_name(name: *mut ffi::X509_NAME, field: &CStr, value: &str) -> Result<(), DtlsError> {
    let result = unsafe {
        ffi::X509_NAME_add_entry_by_txt(
            name,
            field.as_ptr(),
            ffi::MBSTRING_UTF8,
            value.as_ptr(),
            value.len() as isize,
            -1,
            0,
        )
    };
    if result == 1 {
        Ok(())
    } else {
        Err(DtlsError::Transport)
    }
}

fn add_ext(cert: *mut ffi::X509, nid: c_int, value: &CStr) -> Result<(), DtlsError> {
    let extension = unsafe {
        ffi::X509V3_EXT_conf_nid(ptr::null_mut(), ptr::null_mut(), nid, value.as_ptr())
    };
    if extension.is_null() {
        return Err(DtlsError::Transport);
    }
    let result = unsafe { ffi::X509_add_ext(cert, extension, -1) };
    unsafe { ffi::X509_EXTENSION_free(extension) };
    if result == 1 {
        Ok(())
    } else {
        Err(DtlsError::Transport)
    }
}

fn bio_bytes(bio: *mut ffi::BIO) -> Result<Vec<u8>, DtlsError> {
    let mut output = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let pending = unsafe { ffi::BIO_ctrl_pending(bio) };
        if pending == 0 {
            return Ok(output);
        }
        let size = pending.min(buffer.len());
        let read = unsafe { ffi::BIO_read(bio, buffer.as_mut_ptr().cast::<c_void>(), size as c_int) };
        if read <= 0 {
            return Err(DtlsError::Transport);
        }
        output.extend_from_slice(&buffer[..read as usize]);
    }
}

fn certificate_pem(cert: *mut ffi::X509) -> Result<String, DtlsError> {
    let bio = BioGuard::new(unsafe { ffi::BIO_new(ffi::BIO_s_mem()) })?;
    if unsafe { ffi::PEM_write_bio_X509(bio.0, cert) } != 1 {
        return Err(DtlsError::Transport);
    }
    String::from_utf8(bio_bytes(bio.0)?).map_err(|_| DtlsError::Transport)
}

fn private_key_pem(key: *mut ffi::EVP_PKEY) -> Result<String, DtlsError> {
    let bio = BioGuard::new(unsafe { ffi::BIO_new(ffi::BIO_s_mem()) })?;
    if unsafe {
        ffi::PEM_write_bio_PrivateKey(
            bio.0,
            key,
            ptr::null(),
            ptr::null(),
            0,
            None,
            ptr::null_mut(),
        )
    } != 1
    {
        return Err(DtlsError::Transport);
    }
    String::from_utf8(bio_bytes(bio.0)?).map_err(|_| DtlsError::Transport)
}

fn mint_certificate_pems() -> Result<(String, String), DtlsError> {
    let key = generate_rsa_key()?;
    let cert = X509Guard::new(unsafe { ffi::X509_new() })?;
    unsafe {
        ffi::ERR_clear_error();
        if ffi::X509_set_version(cert.0, 2) != 1 {
            return Err(DtlsError::Transport);
        }
        let serial = ffi::X509_get_serialNumber(cert.0);
        if serial.is_null() || ffi::ASN1_INTEGER_set(serial, 1) != 1 {
            return Err(DtlsError::Transport);
        }
        if ffi::X509_gmtime_adj(ffi::X509_getm_notBefore(cert.0), 0).is_null()
            || ffi::X509_gmtime_adj(ffi::X509_getm_notAfter(cert.0), 365 * 24 * 3600).is_null()
        {
            return Err(DtlsError::Transport);
        }
    }
    let name = NameGuard::new(unsafe { ffi::X509_NAME_new() })?;
    add_name(name.0, c"C", "KR")?;
    add_name(name.0, c"O", "Samsung Electronics")?;
    add_name(name.0, c"OU", &format!("uuid:{CLIENT_UUID}"))?;
    add_name(name.0, c"CN", &format!("urn:uuid:{CLIENT_UUID}"))?;
    unsafe {
        if ffi::X509_set_subject_name(cert.0, name.0) != 1
            || ffi::X509_set_issuer_name(cert.0, name.0) != 1
            || ffi::X509_set_pubkey(cert.0, key.0) != 1
        {
            return Err(DtlsError::Transport);
        }
    }
    add_ext(cert.0, ffi::NID_basic_constraints, c"critical,CA:FALSE")?;
    add_ext(
        cert.0,
        ffi::NID_key_usage,
        c"critical,digitalSignature,keyEncipherment",
    )?;
    add_ext(cert.0, ffi::NID_ext_key_usage, c"clientAuth")?;
    let san = CString::new(format!(
        "URI:urn:uuid:{CLIENT_UUID},URI:uri:uuid:{CLIENT_UUID},URI:uuid:{CLIENT_UUID},DNS:{CLIENT_UUID}"
    ))
    .map_err(|_| DtlsError::Transport)?;
    add_ext(cert.0, ffi::NID_subject_alt_name, &san)?;
    if unsafe { ffi::X509_sign(cert.0, key.0, ffi::EVP_sha256()) } <= 0 {
        return Err(DtlsError::Transport);
    }
    Ok((certificate_pem(cert.0)?, private_key_pem(key.0)?))
}

#[cfg(test)]
struct EcGuard(*mut ffi::EC_KEY);

#[cfg(test)]
impl EcGuard {
    fn new(ptr: *mut ffi::EC_KEY) -> Result<Self, DtlsError> {
        if ptr.is_null() {
            Err(DtlsError::Transport)
        } else {
            Ok(Self(ptr))
        }
    }
}

#[cfg(test)]
impl Drop for EcGuard {
    fn drop(&mut self) {
        unsafe { ffi::EC_KEY_free(self.0) };
    }
}

#[cfg(test)]
fn generate_ec_key() -> Result<PkeyGuard, DtlsError> {
    let ec = EcGuard::new(unsafe { ffi::EC_KEY_new_by_curve_name(ffi::NID_X9_62_prime256v1) })?;
    if unsafe { ffi::EC_KEY_generate_key(ec.0) } != 1 {
        return Err(DtlsError::Transport);
    }
    let key = PkeyGuard::new(unsafe { ffi::EVP_PKEY_new() })?;
    if unsafe { ffi::EVP_PKEY_assign_EC_KEY(key.0, ec.0) } != 1 {
        return Err(DtlsError::Transport);
    }
    std::mem::forget(ec);
    Ok(key)
}

#[cfg(test)]
#[derive(Clone)]
pub(crate) struct TestPki {
    pub(crate) root_pem: String,
    pub(crate) server_cert_pem: String,
    pub(crate) server_key_pem: String,
}

#[cfg(test)]
pub(crate) fn make_test_pki() -> Result<TestPki, DtlsError> {
    let root_key = generate_ec_key()?;
    let root = new_test_certificate(&root_key, "Test Root", None, 1, true)?;
    let server_key = generate_ec_key()?;
    let server = new_test_certificate(
        &server_key,
        "localhost",
        Some((&root, &root_key)),
        2,
        false,
    )?;
    Ok(TestPki {
        root_pem: certificate_pem(root.0)?,
        server_cert_pem: certificate_pem(server.0)?,
        server_key_pem: private_key_pem(server_key.0)?,
    })
}

#[cfg(test)]
fn new_test_certificate(
    key: &PkeyGuard,
    common_name: &str,
    issuer: Option<(&X509Guard, &PkeyGuard)>,
    serial: c_long,
    ca: bool,
) -> Result<X509Guard, DtlsError> {
    let cert = X509Guard::new(unsafe { ffi::X509_new() })?;
    unsafe {
        ffi::ERR_clear_error();
        if ffi::X509_set_version(cert.0, 2) != 1 {
            return Err(DtlsError::Transport);
        }
        let serial_number = ffi::X509_get_serialNumber(cert.0);
        if serial_number.is_null() || ffi::ASN1_INTEGER_set(serial_number, serial) != 1 {
            return Err(DtlsError::Transport);
        }
        if ffi::X509_gmtime_adj(ffi::X509_getm_notBefore(cert.0), 0).is_null()
            || ffi::X509_gmtime_adj(ffi::X509_getm_notAfter(cert.0), 365 * 24 * 3600).is_null()
        {
            return Err(DtlsError::Transport);
        }
    }
    let name = NameGuard::new(unsafe { ffi::X509_NAME_new() })?;
    add_name(name.0, c"CN", common_name)?;
    if unsafe { ffi::X509_set_subject_name(cert.0, name.0) } != 1 {
        return Err(DtlsError::Transport);
    }
    let issuer_name = match issuer {
        Some((issuer_cert, _)) => unsafe { ffi::X509_get_subject_name(issuer_cert.0) },
        None => name.0,
    };
    if issuer_name.is_null() || unsafe { ffi::X509_set_issuer_name(cert.0, issuer_name) } != 1 {
        return Err(DtlsError::Transport);
    }
    if unsafe { ffi::X509_set_pubkey(cert.0, key.0) } != 1 {
        return Err(DtlsError::Transport);
    }
    add_ext(
        cert.0,
        ffi::NID_basic_constraints,
        if ca {
            c"critical,CA:TRUE"
        } else {
            c"critical,CA:FALSE"
        },
    )?;
    if ca {
        add_ext(cert.0, ffi::NID_key_usage, c"critical,keyCertSign,cRLSign")?;
    } else {
        add_ext(
            cert.0,
            ffi::NID_key_usage,
            c"critical,digitalSignature,keyEncipherment",
        )?;
        add_ext(cert.0, ffi::NID_ext_key_usage, c"serverAuth")?;
        add_ext(cert.0, ffi::NID_subject_alt_name, c"DNS:localhost")?;
    }
    let signing_key = issuer.map_or(key.0, |(_, signing_key)| signing_key.0);
    if unsafe { ffi::X509_sign(cert.0, signing_key, ffi::EVP_sha256()) } <= 0 {
        return Err(DtlsError::Transport);
    }
    Ok(cert)
}

#[cfg(test)]
pub(crate) struct TestServer {
    pub(crate) addr: SocketAddr,
    pub(crate) received: mpsc::Receiver<Vec<u8>>,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

#[cfg(test)]
impl TestServer {
    pub(crate) async fn stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
        }
    }
}

#[cfg(test)]
struct DgramServerConnection {
    ssl: SslGuard,
    _ctx: CtxGuard,
}

#[cfg(test)]
unsafe extern "C" fn accept_any_cert(_ok: c_int, _ctx: *mut ffi::X509_STORE_CTX) -> c_int {
    1
}

#[cfg(test)]
fn new_dgram_server(
    certificate_pem: &[u8],
    private_key_pem: &[u8],
    udp: &std::net::UdpSocket,
    peer: SocketAddr,
) -> Result<DgramServerConnection, DtlsError> {
    use std::os::unix::io::AsRawFd;

    let ctx = CtxGuard::new(unsafe { ffi::SSL_CTX_new(ffi::DTLS_server_method()) })?;
    configure_common(ctx.0)?;
    configure_certificate(ctx.0, certificate_pem, private_key_pem, false)?;
    unsafe {
        ffi::SSL_CTX_set_verify(
            ctx.0,
            ffi::SSL_VERIFY_PEER | ffi::SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
            Some(accept_any_cert),
        );
    }
    let ssl = SslGuard::new(unsafe { ffi::SSL_new(ctx.0) })?;
    unsafe {
        ffi::SSL_set_accept_state(ssl.0);
        if ffi::SSL_set_mtu(ssl.0, u32::from(DTLS_MTU_DEFAULT)) != 1 {
            return Err(DtlsError::Transport);
        }
        ffi::DTLSv1_set_initial_timeout_duration(ssl.0, DTLS_INITIAL_TIMEOUT_MS);
    }
    let bio = unsafe { ffi::BIO_new_dgram(udp.as_raw_fd(), 0) };
    if bio.is_null() {
        return Err(DtlsError::Transport);
    }
    let address = unsafe { ffi::BIO_ADDR_new() };
    if address.is_null() {
        unsafe { ffi::BIO_free(bio) };
        return Err(DtlsError::Transport);
    }
    // Linux AF_INET/AF_INET6, matching the working AWS-LC probe.
    let (family, bytes): (c_int, Vec<u8>) = match peer.ip() {
        IpAddr::V4(ip) => (2, ip.octets().to_vec()),
        IpAddr::V6(ip) => (10, ip.octets().to_vec()),
    };
    let made = unsafe {
        ffi::BIO_ADDR_rawmake(
            address,
            family,
            bytes.as_ptr().cast::<c_void>(),
            bytes.len(),
            peer.port().to_be(),
        )
    };
    let connected = made == 1 && unsafe { ffi::BIO_ctrl_set_connected(bio, address) } == 1;
    unsafe { ffi::BIO_ADDR_free(address) };
    if !connected {
        unsafe { ffi::BIO_free(bio) };
        return Err(DtlsError::Transport);
    }
    // The close flag is zero: the std::net::UdpSocket retains fd ownership.
    unsafe { ffi::SSL_set_bio(ssl.0, bio, bio) };
    Ok(DgramServerConnection { ssl, _ctx: ctx })
}

#[cfg(test)]
pub(crate) async fn start_test_server(
    certificate_pem: String,
    private_key_pem: String,
) -> Result<TestServer, DtlsError> {
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").map_err(|_| DtlsError::Transport)?;
    let addr = udp.local_addr().map_err(|_| DtlsError::Transport)?;
    let (received, receiver) = mpsc::channel(16);
    let (stop, stop_receiver) = oneshot::channel();
    let task = tokio::spawn(async move {
        let _ = tokio::task::spawn_blocking(move || {
            run_dgram_server(udp, certificate_pem, private_key_pem, received, stop_receiver);
        })
        .await;
    });
    Ok(TestServer {
        addr,
        received: receiver,
        stop: Some(stop),
        task: Some(task),
    })
}

#[cfg(test)]
fn run_dgram_server(
    udp: std::net::UdpSocket,
    certificate_pem: String,
    private_key_pem: String,
    received: mpsc::Sender<Vec<u8>>,
    mut stop: oneshot::Receiver<()>,
) {
    if udp.set_read_timeout(Some(Duration::from_secs(5))).is_err() {
        return;
    }
    let mut datagram = vec![0u8; 65_535];
    let (_, peer) = match udp.peek_from(&mut datagram) {
        Ok(result) => result,
        Err(_) => return,
    };
    if udp.connect(peer).is_err() {
        return;
    }
    let connection = match new_dgram_server(
        certificate_pem.as_bytes(),
        private_key_pem.as_bytes(),
        &udp,
        peer,
    ) {
        Ok(connection) => connection,
        Err(_) => return,
    };
    if unsafe { ffi::SSL_accept(connection.ssl.0) } != 1 {
        return;
    }
    if udp.set_read_timeout(Some(Duration::from_millis(100))).is_err() {
        return;
    }
    let mut application = vec![0u8; MAX_APP_PAYLOAD];
    loop {
        if stop.try_recv().is_ok() {
            let _ = unsafe { ffi::SSL_shutdown(connection.ssl.0) };
            return;
        }
        unsafe { ffi::ERR_clear_error() };
        let result = unsafe {
            ffi::SSL_read(
                connection.ssl.0,
                application.as_mut_ptr().cast::<c_void>(),
                application.len() as c_int,
            )
        };
        if result > 0 {
            let payload = application[..result as usize].to_vec();
            if received.try_send(payload.clone()).is_err() {
                return;
            }
            let written = unsafe {
                ffi::SSL_write(
                    connection.ssl.0,
                    payload.as_ptr().cast::<c_void>(),
                    payload.len() as c_int,
                )
            };
            if written <= 0 || written as usize != payload.len() {
                return;
            }
            continue;
        }
        let error = unsafe { ffi::SSL_get_error(connection.ssl.0, result) };
        if !matches!(error, ffi::SSL_ERROR_WANT_READ | ffi::SSL_ERROR_WANT_WRITE) {
            return;
        }
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    fn session() -> Session {
        let (commands, _receiver) = mpsc::channel(1);
        Session {
            state: Mutex::new(SessionState {
                events: VecDeque::new(),
                event_bytes: 0,
                latest_seq: 0,
                close_reason: None,
                terminated: false,
            }),
            changed: Notify::new(),
            commands,
        }
    }

    #[tokio::test]
    async fn registry_rejects_more_than_eight_open_or_persistent_sessions() {
        let service = DtlsService::new();
        let mut reservations = Vec::new();
        for _ in 0..MAX_SESSIONS {
            reservations.push(service.reserve_session().unwrap().1);
        }
        assert!(matches!(service.reserve_session(), Err(DtlsError::Busy)));
        drop(reservations);
        assert!(service.reserve_session().is_ok());

        for id in 0..MAX_SESSIONS as u64 {
            let entry = SessionEntry {
                session: Arc::new(session()),
                task: tokio::spawn(async {}),
            };
            lock(&service.registry).sessions.insert(id, entry);
        }
        assert!(matches!(service.reserve_session(), Err(DtlsError::Busy)));
    }

    #[test]
    fn event_ring_acknowledges_sequences_and_reports_front_gaps() {
        let session = session();
        for sequence in 0..70u8 {
            assert_eq!(session.push_event(vec![sequence]), None);
        }
        let mut state = lock(&session.state);
        assert_eq!(state.latest_seq, 70);
        assert_eq!(state.events.front().unwrap().seq, 7);
        let first = poll_snapshot(&mut state, 0, 8);
        assert_eq!(first.latest_seq, 70);
        assert_eq!(first.gap.unwrap().after_seq, 0);
        assert_eq!(first.gap.unwrap().dropped, 6);
        assert_eq!(first.events.first().unwrap().seq, 7);
        assert_eq!(first.events.last().unwrap().seq, 14);
        let next = poll_snapshot(&mut state, 14, 8);
        assert!(next.gap.is_none());
        assert_eq!(next.events.first().unwrap().seq, 15);
        assert_eq!(next.events.last().unwrap().seq, 22);
        let empty = poll_snapshot(&mut state, 70, 8);
        assert!(empty.events.is_empty());
        assert!(empty.gap.is_none());
    }

    #[test]
    fn endpoint_policy_rejects_public_and_loopback_peers_except_in_loopback_tests() {
        assert!(!valid_dtls_endpoint("127.0.0.1", false));
        assert!(valid_dtls_endpoint("127.0.0.1", true));
        assert!(!valid_dtls_endpoint("::1", false));
        assert!(valid_dtls_endpoint("::1", true));
        assert!(valid_dtls_endpoint("192.168.1.50", false));
        assert!(valid_dtls_endpoint("100.64.0.1", false));
        assert!(valid_dtls_endpoint("2001:db8::1", false));
        assert!(valid_dtls_endpoint("fd01::abc", false));
        assert!(valid_dtls_endpoint("fe80::1%lo", false));
        assert!(!valid_dtls_endpoint("fe80::1", false));
        assert!(valid_dtls_endpoint("smartthings.local", false));
        assert!(valid_dtls_endpoint("device.lan", false));
        assert!(!valid_dtls_endpoint("example.com", false));
        assert!(!valid_dtls_endpoint("localhost", false));
        assert!(!valid_dtls_endpoint("8.8.8.8", false));
        assert!(!valid_dtls_endpoint("169.254.169.254", false));
        assert!(!valid_dtls_endpoint("2130706433", false));
        assert!(!valid_dtls_pem("abc\0def"));
        assert!(valid_dtls_pem("certificate"));
    }

    #[test]
    fn event_ring_rejects_unbounded_single_events_as_overflow() {
        let session = session();
        let reason = session.push_event(vec![0; MAX_EVENT_BYTES + 1]);
        assert_eq!(reason, Some(CloseReason::Overflow));
        let state = lock(&session.state);
        assert!(state.terminated);
        assert_eq!(state.close_reason, Some(CloseReason::Overflow));
    }
}

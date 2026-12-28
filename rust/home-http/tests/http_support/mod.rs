#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, BodyDataStream};
use axum::http::request::Builder;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use futures_util::StreamExt as _;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tower::ServiceExt as _;

use crate::api::{self, ApiConfig, AppState};
use crate::auth::{AuthConfig, AuthService, FixedClock};
use crate::ipc_client::{
    Area, Descriptor, Device, DiscoveryBody, Envelope, EnvelopeBody, EnvelopeKind, IpcClient,
    IpcConfig, Observation, ResultBody, Revision, SetupBody, SetupStep, SnapshotBody, TypedValue,
};
use crate::support::{FrameHandler, MockBoard, MockPeer, SoftAuthenticator, wait_until};

pub const TEST_HOST: &str = "home.test:8443";
pub const TEST_ORIGIN: &str = "https://home.test:8443";
pub const TEST_MACHINE_TOKEN: &str = "test-machine-token-0123456789";

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

pub const STATIC_INDEX: &str = r#"<!doctype html><head><title>Home</title>
<meta http-equiv="content-security-policy" content="default-src 'self'; script-src 'self' 'sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0='; style-src 'self' 'unsafe-inline'">
</head><body><script>abc</script></body>"#;

pub fn assert_static_csp(headers: &HeaderMap) {
    let csp = headers["content-security-policy"].to_str().unwrap();
    let directives: Vec<_> = csp.split(';').map(str::trim).collect();
    assert!(
        directives
            .contains(&"script-src 'self' 'sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0='")
    );
    assert!(directives.contains(&"style-src 'self' 'unsafe-inline'"));
    assert!(directives.contains(&"frame-ancestors 'none'"));
    assert!(directives.contains(&"object-src 'none'"));
    assert!(directives.contains(&"base-uri 'none'"));
}

fn unique_static_dir() -> PathBuf {
    let counter = DIR_COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "home-http-static-{}-{}",
        std::process::id(),
        counter
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("assets")).expect("create static dir");
    std::fs::write(dir.join("index.html"), STATIC_INDEX).expect("write index");
    std::fs::write(dir.join("assets/app.js"), "console.log('home');").expect("write asset");
    dir
}

pub fn revision(value: &str) -> Revision {
    Revision::parse(value).expect("test revision")
}

pub fn reply_body(peer: &MockPeer, request: &Envelope, body: Value) {
    let kind = if body.get("code").is_some() {
        "error"
    } else {
        request.kind.as_str()
    };
    peer.send_payload(
        &serde_json::to_vec(&json!({
            "v": 1, "kind": kind, "request_id": request.request_id, "body": body
        }))
        .unwrap(),
    );
}

pub fn board_error(code: &str) -> Value {
    json!({ "code": code, "message": "private device detail", "retryable": false })
}

pub fn default_board_handler() -> FrameHandler {
    let ignored = std::sync::atomic::AtomicBool::new(false);
    let page = crate::support::fixture_json("api/valid/discovery-response.json");
    Arc::new(
        move |envelope: Envelope, peer: MockPeer| match &envelope.body {
            EnvelopeBody::Command(command) => {
                peer.send(&Envelope::new(
                    EnvelopeKind::Result,
                    envelope.request_id.clone(),
                    EnvelopeBody::Result(ResultBody {
                        command_id: command.command_id.clone(),
                        status: "accepted".to_string(),
                    }),
                ));
            }
            EnvelopeBody::Discovery(DiscoveryBody::Scan { .. }) => {
                peer.send(&Envelope::new(
                    EnvelopeKind::Discovery,
                    envelope.request_id.clone(),
                    EnvelopeBody::Discovery(DiscoveryBody::ScanStarted {
                        scan_id: "scan-1".to_string(),
                        diagnostics: Default::default(),
                    }),
                ));
            }
            EnvelopeBody::Discovery(DiscoveryBody::Candidates { .. }) => {
                let mut candidates = page["candidates"].clone();
                if ignored.load(Ordering::Relaxed) {
                    candidates = json!([]);
                }
                reply_body(
                    &peer,
                    &envelope,
                    json!({"action":"candidates", "candidates": candidates}),
                );
            }
            EnvelopeBody::Discovery(DiscoveryBody::SetIgnore {
                candidate_id,
                ignored: flag,
            }) => {
                assert_eq!(candidate_id, "cand-hue-1");
                ignored.store(*flag, Ordering::Relaxed);
                reply_body(
                    &peer,
                    &envelope,
                    json!({
                        "action":"ignore_result", "candidate_id":candidate_id, "ignored":flag,
                    }),
                );
            }
            EnvelopeBody::Discovery(DiscoveryBody::IgnoredRequest) => {
                let mut candidates = page["ignored"].clone();
                if ignored.load(Ordering::Relaxed) {
                    candidates
                        .as_array_mut()
                        .unwrap()
                        .push(page["candidates"][0].clone());
                }
                reply_body(
                    &peer,
                    &envelope,
                    json!({"action":"ignored", "candidates": candidates}),
                );
            }
            EnvelopeBody::Discovery(DiscoveryBody::PendingLocatorsRequest) => {
                reply_body(
                    &peer,
                    &envelope,
                    json!({
                        "action":"pending_locators", "locators":page["pending_locators"]
                    }),
                );
            }
            EnvelopeBody::Setup(SetupBody::Start { .. }) => {
                peer.send(&Envelope::new(
                    EnvelopeKind::Setup,
                    envelope.request_id.clone(),
                    EnvelopeBody::Setup(SetupBody::Step {
                        setup_id: "setup-1".to_string(),
                        step: SetupStep::PhysicalButton {
                            step_token: "step-1".to_string(),
                            text: "Press the button on the Hue bridge.".to_string(),
                        },
                    }),
                ));
            }
            EnvelopeBody::Setup(SetupBody::Advance {
                setup_id,
                step_token,
                ..
            }) => {
                let step = if step_token == "step-1" {
                    SetupStep::Completion {
                        step_token: "step-2".to_string(),
                        instance_id: "hue-bridge-1".to_string(),
                    }
                } else {
                    SetupStep::RecoverableFailure {
                        step_token: step_token.clone(),
                        message: "Stale step.".to_string(),
                        retryable: false,
                    }
                };
                peer.send(&Envelope::new(
                    EnvelopeKind::Setup,
                    envelope.request_id.clone(),
                    EnvelopeBody::Setup(SetupBody::Step {
                        setup_id: setup_id.clone(),
                        step,
                    }),
                ));
            }
            EnvelopeBody::Setup(SetupBody::Cancel { setup_id }) => {
                peer.send(&Envelope::new(
                    EnvelopeKind::Setup,
                    envelope.request_id.clone(),
                    EnvelopeBody::Setup(SetupBody::Cancel {
                        setup_id: setup_id.clone(),
                    }),
                ));
            }
            _ => {}
        },
    )
}

pub fn snapshot_envelope(
    epoch: &str,
    rev: &str,
    devices: Vec<Device>,
    descriptors: Vec<Descriptor>,
    observations: Vec<Observation>,
) -> Envelope {
    Envelope::new(
        EnvelopeKind::Snapshot,
        format!("req-snapshot-{rev}"),
        EnvelopeBody::Snapshot(SnapshotBody {
            snapshot_id: format!("snap-{rev}"),
            part: 1,
            final_: true,
            epoch: epoch.to_string(),
            revision: revision(rev),
            areas: vec![Area {
                id: "living-room".to_string(),
                name: "Living room".to_string(),
                parent_id: None,
            }],
            devices,
            descriptors,
            observations,
        }),
    )
}

pub fn default_snapshot_envelope(epoch: &str, rev: &str) -> Envelope {
    snapshot_envelope(
        epoch,
        rev,
        vec![Device {
            id: "hue-bridge-1/bulb-3".to_string(),
            instance_id: "hue-bridge-1".to_string(),
            name: "Living room lamp".to_string(),
            area_id: Some("living-room".to_string()),
            available: true,
        }],
        vec![Descriptor {
            target: "hue-bridge-1/bulb-3/main/brightness".to_string(),
            device_id: "hue-bridge-1/bulb-3".to_string(),
            kind: "brightness".to_string(),
            unit: "percent".to_string(),
            access: "read_write".to_string(),
            min: Some(0),
            max: Some(100),
            step: Some(1),
            precision: Some(0),
            enum_values: None,
        }],
        vec![Observation {
            target: "hue-bridge-1/bulb-3/main/brightness".to_string(),
            device_id: "hue-bridge-1/bulb-3".to_string(),
            value: TypedValue::Int(60),
            quality: "confirmed".to_string(),
            observed_utc_ms: 1_766_352_000_000,
            revision: revision(rev),
            desired: Some(TypedValue::Int(60)),
            pending_command_id: None,
        }],
    )
}

pub fn snapshot_with_climate(epoch: &str, rev: &str) -> Envelope {
    snapshot_envelope(
        epoch,
        rev,
        vec![
            Device {
                id: "hue-bridge-1/bulb-3".to_string(),
                instance_id: "hue-bridge-1".to_string(),
                name: "Living room lamp".to_string(),
                area_id: Some("living-room".to_string()),
                available: true,
            },
            Device {
                id: "climate-1/unit".to_string(),
                instance_id: "climate-1".to_string(),
                name: "Hallway climate".to_string(),
                area_id: Some("hallway".to_string()),
                available: true,
            },
        ],
        vec![
            Descriptor {
                target: "hue-bridge-1/bulb-3/main/brightness".to_string(),
                device_id: "hue-bridge-1/bulb-3".to_string(),
                kind: "brightness".to_string(),
                unit: "percent".to_string(),
                access: "read_write".to_string(),
                min: Some(0),
                max: Some(100),
                step: Some(1),
                precision: Some(0),
                enum_values: None,
            },
            Descriptor {
                target: "living-room-climate-mode".to_string(),
                device_id: "climate-1/unit".to_string(),
                kind: "climate_mode".to_string(),
                unit: "symbol".to_string(),
                access: "read_write".to_string(),
                min: None,
                max: None,
                step: None,
                precision: None,
                enum_values: Some(vec![
                    "off".to_string(),
                    "heat".to_string(),
                    "cool".to_string(),
                ]),
            },
            Descriptor {
                target: "doorbell".to_string(),
                device_id: "hue-bridge-1/bulb-3".to_string(),
                kind: "button".to_string(),
                unit: "boolean".to_string(),
                access: "action".to_string(),
                min: None,
                max: None,
                step: None,
                precision: None,
                enum_values: None,
            },
        ],
        vec![Observation {
            target: "hue-bridge-1/bulb-3/main/brightness".to_string(),
            device_id: "hue-bridge-1/bulb-3".to_string(),
            value: TypedValue::Int(60),
            quality: "confirmed".to_string(),
            observed_utc_ms: 1_766_352_000_000,
            revision: revision(rev),
            desired: Some(TypedValue::Int(60)),
            pending_command_id: None,
        }],
    )
}

pub struct TestEnv {
    pub board: MockBoard,
    pub peers: mpsc::UnboundedReceiver<MockPeer>,
    pub ipc: IpcClient,
    pub auth: Arc<AuthService>,
    pub state: Arc<AppState>,
    pub app: Router,
    pub clock: Arc<FixedClock>,
    pub static_dir: PathBuf,
}

impl TestEnv {
    pub async fn new(name: &str, handler: FrameHandler) -> Self {
        Self::with_setup(name, handler, |_, _, _| {}).await
    }

    pub async fn with_setup<F>(name: &str, handler: FrameHandler, setup: F) -> Self
    where
        F: FnOnce(&mut ApiConfig, &mut AuthConfig, &mut IpcConfig),
    {
        let (board, peers) = MockBoard::start(name, handler);
        let clock = Arc::new(FixedClock::new(1_760_000_000_000));
        let static_dir = unique_static_dir();
        let mut auth_config = AuthConfig::new("home.test", TEST_ORIGIN);
        let mut api_config = ApiConfig::new(static_dir.clone());
        api_config.allowed_hosts = vec![TEST_HOST.to_string()];
        api_config.allowed_origins = vec![TEST_ORIGIN.to_string()];
        api_config.machine_token = Some(TEST_MACHINE_TOKEN.to_string());
        api_config.request_timeout = Duration::from_secs(2);
        let mut ipc_config = IpcConfig::new(board.path.clone());
        ipc_config.request_timeout = Duration::from_millis(500);
        ipc_config.reconnect_min = Duration::from_millis(10);
        ipc_config.reconnect_max = Duration::from_millis(40);
        setup(&mut api_config, &mut auth_config, &mut ipc_config);
        let auth =
            Arc::new(AuthService::new(auth_config, clock.clone()).expect("auth configuration"));
        let ipc = IpcClient::start(ipc_config);
        let state = AppState::new(ipc.clone(), auth.clone(), api_config);
        let app = api::build_router(state.clone());
        Self {
            board,
            peers,
            ipc,
            auth,
            state,
            app,
            clock,
            static_dir,
        }
    }

    pub fn builder(&self, method: Method, uri: &str) -> Builder {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("host", TEST_HOST)
    }

    pub async fn send(&self, request: Request<Body>) -> axum::response::Response {
        self.app
            .clone()
            .oneshot(request)
            .await
            .expect("router response")
    }

    pub async fn send_raw_json(
        &self,
        method: Method,
        uri: &str,
        session: Option<&BrowserSession>,
        bytes: Vec<u8>,
        include_origin: bool,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut builder = self.builder(method.clone(), uri);
        if include_origin
            && matches!(
                method,
                Method::POST | Method::PUT | Method::PATCH | Method::DELETE
            )
        {
            builder = builder.header("origin", TEST_ORIGIN);
        }
        if let Some(session) = session {
            builder = builder.header("cookie", &session.cookie);
            if method != Method::GET {
                builder = builder.header("x-csrf-token", &session.csrf);
            }
        }
        builder = builder.header("content-type", "application/json");
        let response = self
            .send(builder.body(Body::from(bytes)).expect("request"))
            .await;
        read_response(response).await
    }

    pub async fn send_json(
        &self,
        method: Method,
        uri: &str,
        session: Option<&BrowserSession>,
        body: Option<Value>,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut builder = self.builder(method.clone(), uri);
        if matches!(
            method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        ) {
            builder = builder.header("origin", TEST_ORIGIN);
        }
        if let Some(session) = session {
            builder = builder.header("cookie", &session.cookie);
            if method != Method::GET {
                builder = builder.header("x-csrf-token", &session.csrf);
            }
        }
        let bytes = match body {
            Some(value) => {
                builder = builder.header("content-type", "application/json");
                serde_json::to_vec(&value).expect("serialize request")
            }
            None => Vec::new(),
        };
        let response = self
            .send(builder.body(Body::from(bytes)).expect("request"))
            .await;
        read_response(response).await
    }

    /// Waits for the IPC connection and pushes the given snapshot through the mock board.
    pub async fn connect_and_snapshot(&mut self, snapshot: Option<Envelope>) -> MockPeer {
        let peer = tokio::time::timeout(Duration::from_secs(2), self.peers.recv())
            .await
            .expect("timed out waiting for board connection")
            .expect("peer channel closed");
        wait_until("IPC connected", || self.ipc.is_connected()).await;
        let envelope = snapshot.unwrap_or_else(|| default_snapshot_envelope("boot-6dd9", "34"));
        peer.send(&envelope);
        wait_until("snapshot committed", || self.ipc.snapshot().is_some()).await;
        wait_until("event pump processed snapshot", || {
            self.state.event_count() >= 1
        })
        .await;
        peer
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        self.ipc.shutdown();
        let _ = std::fs::remove_dir_all(&self.static_dir);
    }
}

#[derive(Debug, Clone)]
pub struct BrowserSession {
    pub cookie: String,
    pub csrf: String,
}

pub fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for value in headers.get_all(axum::http::header::SET_COOKIE) {
        let text = value.to_str().ok()?;
        if let Some(rest) = text.strip_prefix("home_session=") {
            let token = rest.split(';').next().unwrap_or("");
            if !token.is_empty() {
                return Some(format!("home_session={token}"));
            }
        }
    }
    None
}

fn session_from_finish(headers: &HeaderMap, body: &Value) -> BrowserSession {
    let cookie = extract_session_cookie(headers).expect("session Set-Cookie header");
    let csrf = body["csrf_token"]
        .as_str()
        .expect("csrf_token in session response")
        .to_string();
    BrowserSession { cookie, csrf }
}

pub async fn enroll_owner(env: &TestEnv, authenticator: &SoftAuthenticator) -> BrowserSession {
    let code = env.auth.issue_enrollment_code().expect("enrollment code");
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/auth/enroll/start",
            None,
            Some(json!({ "code": code })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "enroll start: {body}");
    let ceremony_id = body["ceremony_id"]
        .as_str()
        .expect("ceremony_id")
        .to_string();
    let credential = authenticator.registration_response(&body);
    let (status, headers, body) = env
        .send_json(
            Method::POST,
            "/v1/auth/enroll/finish",
            None,
            Some(json!({ "ceremony_id": ceremony_id, "credential": credential })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "enroll finish: {body}");
    session_from_finish(&headers, &body)
}

pub async fn login_owner(env: &TestEnv, authenticator: &mut SoftAuthenticator) -> BrowserSession {
    let (status, _, body) = env
        .send_json(Method::POST, "/v1/auth/login/start", None, Some(json!({})))
        .await;
    assert_eq!(status, StatusCode::OK, "login start: {body}");
    let login_id = body["login_id"].as_str().expect("login_id").to_string();
    let credential = authenticator.assertion_response(&body);
    let (status, headers, body) = env
        .send_json(
            Method::POST,
            "/v1/auth/login/finish",
            None,
            Some(json!({ "login_id": login_id, "credential": credential })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "login finish: {body}");
    session_from_finish(&headers, &body)
}

#[derive(Debug, Clone)]
pub struct SseFrame {
    pub id: Option<String>,
    pub event: Option<String>,
    pub data: Value,
}

pub struct SseReader {
    stream: BodyDataStream,
    buffer: String,
}

impl SseReader {
    pub fn new(body: Body) -> Self {
        Self {
            stream: body.into_data_stream(),
            buffer: String::new(),
        }
    }

    fn parse_frame(&mut self) -> Option<SseFrame> {
        loop {
            let index = self.buffer.find("\n\n")?;
            let raw: String = self.buffer.drain(..index + 2).collect();
            let mut id = None;
            let mut event = None;
            let mut data_lines = Vec::new();
            for line in raw.lines() {
                if line.starts_with(':') || line.is_empty() {
                    continue;
                }
                let Some((key, value)) = line.split_once(':') else {
                    continue;
                };
                let value = value.strip_prefix(' ').unwrap_or(value);
                match key {
                    "id" => id = Some(value.to_string()),
                    "event" => event = Some(value.to_string()),
                    "data" => data_lines.push(value.to_string()),
                    _ => {}
                }
            }
            if data_lines.is_empty() {
                continue;
            }
            let data_text = data_lines.join("\n");
            let data = serde_json::from_str(&data_text).unwrap_or(Value::String(data_text));
            return Some(SseFrame { id, event, data });
        }
    }

    pub async fn next_frame(&mut self, timeout: Duration) -> Option<SseFrame> {
        loop {
            if let Some(frame) = self.parse_frame() {
                return Some(frame);
            }
            let next = tokio::time::timeout(timeout, self.stream.next())
                .await
                .ok()??;
            match next {
                Ok(bytes) => self.buffer.push_str(&String::from_utf8_lossy(&bytes)),
                Err(_) => return None,
            }
        }
    }
}

pub async fn read_response(response: axum::response::Response) -> (StatusCode, HeaderMap, Value) {
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap_or_default();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).to_string()))
    };
    (status, headers, value)
}

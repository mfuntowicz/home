use home_http::{ipc_client, oidc, replica, replication, space, tls};

#[path = "space_commands/history.rs"]
mod history;
#[path = "space_commands/janitor.rs"]
mod janitor;
mod support;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use futures_util::{SinkExt as _, StreamExt as _};
use ipc_client::{Area, Descriptor, Device, Observation, Revision, TypedValue};
use oidc::{AllowedIdentity, HttpsClient, OidcConfig, OidcProvider};
use replica::ReplicaSnapshot;
use replication::{
    AckBody, AuthorizeBody, Clock as _, CommandBody, DeltaBody, DeltaChange, HeartbeatBody,
    HelloBody, MAX_FRAME_BYTES, ReplicationBody, ReplicationFrame, ResyncReason, SnapshotEndBody,
    SnapshotPartBody, encode_frame, parse_frame,
};
use space::{
    RemoteTargetPolicy, ShellyGridChannel, SpaceConfig, SpaceState, StaticHfVerifier, build_router,
};
use support::space_http::{
    TestOidcServer, login_cookie, raw_https_get_location, start_tls_router_on, tls_root_store,
};
use tokio::net::TcpListener;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{HeaderValue, StatusCode as WsStatusCode};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tower::ServiceExt as _;

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);
const DEVICE_CREDENTIAL: &str = "space-command-device-credential";
const HF_TOKEN: &str = "hf_space_machine_token";
const ORIGIN: &str = "https://space.test";
const HOST: &str = "space.test";
const OWNER: &str = "local-owner";
const LAMP: &str = "dev-1/main/brightness";
const CLIMATE: &str = "climate-1/main/climate_mode";

fn static_dir() -> PathBuf {
    let counter = DIR_COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "home-space-commands-{}-{counter}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("index.html"), "<!doctype html>").unwrap();
    dir
}

fn rev(value: &str) -> Revision {
    Revision::parse(value).unwrap()
}

fn descriptor(
    device_id: &str,
    target: &str,
    kind: &str,
    unit: &str,
    min: Option<i64>,
    max: Option<i64>,
    enums: Option<Vec<&str>>,
) -> Descriptor {
    Descriptor {
        device_id: device_id.to_string(),
        target: target.to_string(),
        kind: kind.to_string(),
        unit: unit.to_string(),
        access: "read_write".to_string(),
        min,
        max,
        step: Some(1),
        precision: Some(0),
        enum_values: enums.map(|values| values.into_iter().map(str::to_string).collect()),
    }
}

fn test_devices_and_descriptors() -> (Vec<Device>, Vec<Descriptor>, Vec<Observation>) {
    let devices = vec![
        Device {
            id: "dev-1".to_string(),
            instance_id: "inst-1".to_string(),
            name: "Living room lamp".to_string(),
            area_id: Some("living-room".to_string()),
            available: true,
        },
        Device {
            id: "climate-1".to_string(),
            instance_id: "inst-1".to_string(),
            name: "Hall climate".to_string(),
            area_id: Some("hall".to_string()),
            available: true,
        },
    ];
    let descriptors = vec![
        descriptor(
            "dev-1",
            LAMP,
            "brightness",
            "percent",
            Some(0),
            Some(100),
            None,
        ),
        descriptor(
            "climate-1",
            "climate-1/main/climate_mode",
            "climate_mode",
            "symbol",
            None,
            None,
            Some(vec!["heat", "off"]),
        ),
        descriptor(
            "climate-1",
            "climate-1/main/target_temperature",
            "target_temperature",
            "tenths_c",
            Some(100),
            Some(300),
            None,
        ),
    ];
    let observations = vec![
        Observation {
            device_id: "dev-1".to_string(),
            target: "dev-1/main/brightness".to_string(),
            value: TypedValue::Int(40),
            quality: "confirmed".to_string(),
            observed_utc_ms: 1_766_352_000_000,
            revision: rev("1"),
            desired: None,
            pending_command_id: None,
        },
        Observation {
            device_id: "climate-1".to_string(),
            target: "climate-1/main/climate_mode".to_string(),
            value: TypedValue::Str("off".to_string()),
            quality: "confirmed".to_string(),
            observed_utc_ms: 1_766_352_000_000,
            revision: rev("1"),
            desired: None,
            pending_command_id: None,
        },
        Observation {
            device_id: "climate-1".to_string(),
            target: "climate-1/main/target_temperature".to_string(),
            value: TypedValue::Int(210),
            quality: "confirmed".to_string(),
            observed_utc_ms: 1_766_352_000_000,
            revision: rev("1"),
            desired: None,
            pending_command_id: None,
        },
    ];
    (devices, descriptors, observations)
}

fn hello(epoch: &str, revision: &str) -> ReplicationFrame {
    ReplicationFrame::new(
        "hello-1",
        ReplicationBody::Hello(HelloBody {
            instance_id: "home-board-1".to_string(),
            epoch: epoch.to_string(),
            revision: rev(revision),
        }),
    )
}

fn snapshot_part(
    snapshot_id: &str,
    part: i64,
    epoch: &str,
    revision: &str,
    devices: Vec<Device>,
    descriptors: Vec<Descriptor>,
    observations: Vec<Observation>,
) -> ReplicationFrame {
    ReplicationFrame::new(
        "snapshot",
        ReplicationBody::SnapshotPart(SnapshotPartBody {
            snapshot_id: snapshot_id.to_string(),
            part,
            epoch: epoch.to_string(),
            revision: rev(revision),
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

fn snapshot_end(snapshot_id: &str, epoch: &str, revision: &str, parts: i64) -> ReplicationFrame {
    ReplicationFrame::new(
        "snapshot-end",
        ReplicationBody::SnapshotEnd(SnapshotEndBody {
            snapshot_id: snapshot_id.to_string(),
            epoch: epoch.to_string(),
            revision: rev(revision),
            parts,
        }),
    )
}

fn grant(
    principal: &str,
    scope: Vec<&str>,
    expires_utc_ms: i64,
    freshness_expires_utc_ms: i64,
) -> ReplicationFrame {
    grant_with_token(
        principal,
        scope,
        expires_utc_ms,
        "00000000000000000000000000000002",
        freshness_expires_utc_ms,
    )
}

fn grant_with_token(
    principal: &str,
    scope: Vec<&str>,
    expires_utc_ms: i64,
    token: &str,
    freshness_expires_utc_ms: i64,
) -> ReplicationFrame {
    ReplicationFrame::new(
        "grant",
        ReplicationBody::Authorize(AuthorizeBody::Grant {
            grant_id: "00000000000000000000000000000001".to_string(),
            principal_id: principal.to_string(),
            policy_version: "1".to_string(),
            scope: scope.into_iter().map(str::to_string).collect(),
            expires_utc_ms,
            freshness_token: token.to_string(),
            freshness_expires_utc_ms,
        }),
    )
}

fn delta(epoch: &str, revision: &str, target: &str, value: TypedValue) -> ReplicationFrame {
    ReplicationFrame::new(
        "delta",
        ReplicationBody::Delta(DeltaBody {
            epoch: epoch.to_string(),
            revision: rev(revision),
            changes: vec![DeltaChange::Observation(Observation {
                device_id: "dev-1".to_string(),
                target: target.to_string(),
                value,
                quality: "confirmed".to_string(),
                observed_utc_ms: 1_766_352_001_000,
                revision: rev(revision),
                desired: None,
                pending_command_id: None,
            })],
        }),
    )
}

fn lamp_command(id: &str) -> serde_json::Value {
    serde_json::json!({
        "v": 1, "command_id": id, "target": LAMP, "value": 60,
        "expected_epoch": "boot-1", "expected_revision": "1"
    })
}

fn result(id: &str, status: &str) -> ReplicationFrame {
    ReplicationFrame::new(
        format!("result-{status}"),
        ReplicationBody::Result(replication::ResultBody {
            command_id: id.into(),
            status: status.into(),
        }),
    )
}

struct TestEnv {
    state: SpaceState,
    app: Router,
    server: support::space_http::TestServer,
    oidc_server: TestOidcServer,
    clock: Arc<replication::FixedClock>,
    static_dir: PathBuf,
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.static_dir);
    }
}

impl TestEnv {
    async fn new() -> Self {
        Self::with_config(|_| {}).await
    }

    async fn with_config(configure: impl FnOnce(&mut SpaceConfig)) -> Self {
        Self::with_issuer(TestOidcServer::start().await, configure, |_| {}).await
    }

    async fn with_issuer(
        oidc_server: TestOidcServer,
        configure: impl FnOnce(&mut SpaceConfig),
        configure_viewers: impl FnOnce(&mut OidcConfig),
    ) -> Self {
        let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = tcp.local_addr().unwrap().port();
        let mut config = SpaceConfig::new(static_dir());
        config.allowed_hosts.push(format!("localhost:{port}"));
        config.allowed_hosts.push(HOST.to_string());
        config.allowed_origins.push(ORIGIN.to_string());
        config.device_credential = DEVICE_CREDENTIAL.to_string();
        config.remote_control_enabled = true;
        config.remote_targets.insert(
            "dev-1/main/brightness".to_string(),
            RemoteTargetPolicy::bounds(0, 100),
        );
        config.remote_targets.insert(
            "climate-1/main/climate_mode".to_string(),
            RemoteTargetPolicy::exact(vec![
                TypedValue::Str("heat".to_string()),
                TypedValue::Str("off".to_string()),
            ]),
        );
        config.remote_targets.insert(
            "climate-1/main/target_temperature".to_string(),
            RemoteTargetPolicy::bounds(150, 250),
        );
        configure(&mut config);
        let static_dir = config.static_dir.clone();
        let mut oidc_config = OidcConfig::new(
            oidc_server.issuer.clone(),
            oidc_server.client_id.clone(),
            oidc_server.redirect_uri.clone(),
            oidc_server.authorization_endpoint.clone(),
            oidc_server.token_endpoint.clone(),
            oidc_server.jwks_uri.clone(),
        )
        .allow(AllowedIdentity::new(
            &oidc_server.issuer,
            "subject-1",
            OWNER,
        ))
        .allow(AllowedIdentity::new(
            &oidc_server.issuer,
            "subject-2",
            "guest",
        ));
        configure_viewers(&mut oidc_config);
        let http = Arc::new(HttpsClient::with_roots(tls_root_store()).expect("https client"));
        let oidc = Arc::new(OidcProvider::new(oidc_config, http).await.expect("oidc"));
        let clock = Arc::new(replication::FixedClock::new(1_760_000_000_000));
        let verifier = Arc::new(StaticHfVerifier::new(vec![HF_TOKEN.to_string()]));
        let state = SpaceState::new(config, oidc, verifier, clock.clone());
        let app = build_router(state.clone());
        let server = start_tls_router_on(tcp, app.clone()).await;
        Self {
            state,
            app,
            server,
            oidc_server,
            clock,
            static_dir,
        }
    }

    async fn send(&self, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
        let response = self
            .app
            .clone()
            .oneshot(request)
            .await
            .expect("router response");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap_or_default()
            .to_vec();
        (status, headers, bytes)
    }

    async fn login(&self) -> (String, String) {
        let request = Request::builder()
            .method(Method::GET)
            .uri("/v1/auth/login")
            .header("host", format!("localhost:{}", self.server.port))
            .body(Body::empty())
            .unwrap();
        let (status, headers, _) = self.send(request).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let location = headers
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let callback = raw_https_get_location(&location).await.expect("authorize");
        let callback_url = url::Url::parse(&callback).unwrap();
        let params: HashMap<String, String> = callback_url
            .query_pairs()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let path = format!(
            "/v1/auth/callback?code={}&state={}",
            params.get("code").unwrap(),
            params.get("state").unwrap()
        );
        let request = Request::builder()
            .method(Method::GET)
            .uri(&path)
            .header("host", format!("localhost:{}", self.server.port))
            .header("cookie", login_cookie(&headers))
            .body(Body::empty())
            .unwrap();
        let (status, headers, _) = self.send(request).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "callback");
        let cookie = headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|c| c.starts_with("__Host-home_space_session="))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let csrf = headers
            .get("x-csrf-token")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        (cookie, csrf)
    }

    async fn post_command(
        &self,
        session: &(String, String),
        body: serde_json::Value,
        origin: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri("/v1/commands")
            .header("host", format!("localhost:{}", self.server.port))
            .header("cookie", &session.0)
            .header("x-csrf-token", &session.1)
            .header("content-type", "application/json");
        if let Some(origin) = origin {
            builder = builder.header("origin", origin);
        }
        let request = builder
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let (status, _, bytes) = self.send(request).await;
        let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, value)
    }

    async fn get_command(
        &self,
        session: &(String, String),
        id: &str,
    ) -> (StatusCode, serde_json::Value) {
        let request = Request::builder()
            .uri(format!("/v1/commands/{id}"))
            .header("host", format!("localhost:{}", self.server.port))
            .header("cookie", &session.0)
            .body(Body::empty())
            .unwrap();
        let (status, _, bytes) = self.send(request).await;
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    async fn events(&self, session: &(String, String), cursor: &str) -> axum::response::Response {
        let request = Request::builder()
            .uri("/v1/events")
            .header("host", format!("localhost:{}", self.server.port))
            .header("cookie", &session.0)
            .header("last-event-id", cursor)
            .body(Body::empty())
            .unwrap();
        self.app.clone().oneshot(request).await.unwrap()
    }

    async fn connect_board(
        &self,
        headers: &[(&str, &str)],
        query: &str,
    ) -> Result<
        (
            WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
            tokio_tungstenite::tungstenite::handshake::client::Response,
        ),
        String,
    > {
        let uri = format!("wss://localhost:{}/v1/connect{query}", self.server.port);
        let mut request = uri.into_client_request().map_err(|e| e.to_string())?;
        for (name, value) in headers {
            let header_name =
                tokio_tungstenite::tungstenite::http::HeaderName::from_bytes(name.as_bytes())
                    .map_err(|e| e.to_string())?;
            request.headers_mut().append(
                header_name,
                HeaderValue::from_str(value).map_err(|e| e.to_string())?,
            );
        }
        let roots = tls_root_store();
        let config = tls::client_config_with_roots(roots).map_err(|e| e.to_string())?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", self.server.port))
            .await
            .map_err(|e| e.to_string())?;
        let server_name = rustls::pki_types::ServerName::try_from("localhost".to_string())
            .map_err(|e| e.to_string())?;
        let stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| e.to_string())?;
        let ws_config = WebSocketConfig::default()
            .max_message_size(Some(MAX_FRAME_BYTES))
            .max_frame_size(Some(MAX_FRAME_BYTES));
        tokio_tungstenite::client_async_with_config(request, stream, Some(ws_config))
            .await
            .map_err(|e| e.to_string())
    }

    async fn connect_authorized_board(
        &self,
    ) -> WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
        let (mut ws, response) = self
            .connect_board(
                &[
                    ("authorization", &format!("Bearer {HF_TOKEN}")),
                    ("x-home-device-credential", DEVICE_CREDENTIAL),
                    ("x-forwarded-user", "owner"),
                ],
                "",
            )
            .await
            .expect("board WSS connect");
        assert_eq!(response.status(), WsStatusCode::SWITCHING_PROTOCOLS);
        assert!(!response.headers().contains_key("sec-websocket-extensions"));
        // Space asks the board for a fresh snapshot immediately on reconnect.
        let initial = recv_frame(&mut ws).await;
        match initial.body {
            ReplicationBody::Resync(body) => assert_eq!(body.reason, ResyncReason::Reconnect),
            other => panic!("expected initial resync, got {other:?}"),
        }
        ws
    }
}

async fn next_event(stream: &mut axum::body::BodyDataStream, kind: &str) -> serde_json::Value {
    let bytes = loop {
        let bytes = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("timed out receiving SSE")
            .expect("stream ended")
            .unwrap();
        if !bytes.starts_with(b":") {
            break bytes;
        }
    };
    let text = std::str::from_utf8(&bytes).unwrap();
    let field = |prefix: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(prefix))
            .unwrap()
            .trim()
    };
    assert_eq!(field("event:"), kind);
    let data: serde_json::Value = serde_json::from_str(field("data:")).unwrap();
    if kind == "weather" {
        assert!(!text.lines().any(|line| line.starts_with("id:")));
        return data;
    }
    assert_eq!(data["type"], kind);
    assert_eq!(data["event_id"], field("id:"));
    data
}

async fn next_delta(stream: &mut axum::body::BodyDataStream) -> serde_json::Value {
    next_event(stream, "delta").await
}

async fn send_frame(
    ws: &mut WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    frame: &ReplicationFrame,
) {
    let bytes = encode_frame(frame).expect("encode frame");
    let text = String::from_utf8(bytes).expect("utf8");
    ws.send(Message::text(text)).await.expect("send ws frame");
    // These frame types have no protocol ACK. A pong from the same socket
    // establishes that the preceding update ran before the next browser request.
    if matches!(
        &frame.body,
        ReplicationBody::Authorize(_) | ReplicationBody::Result(_)
    ) {
        ws.send(Message::Ping(Default::default())).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("board barrier timed out");
        assert!(matches!(reply, Some(Ok(Message::Pong(_)))), "{reply:?}");
    }
}

async fn recv_frame(
    ws: &mut WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
) -> ReplicationFrame {
    loop {
        let message = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("timed out receiving ws frame")
            .expect("ws stream ended")
            .expect("ws frame error");
        match message {
            Message::Text(text) => {
                return parse_frame(text.as_bytes()).expect("space sent valid frame");
            }
            Message::Binary(bytes) => return parse_frame(&bytes).expect("space sent valid frame"),
            Message::Ping(_) | Message::Pong(_) => continue,
            Message::Close(frame) => panic!("unexpected close: {frame:?}"),
            Message::Frame(_) => continue,
        }
    }
}

async fn try_recv_frame(
    ws: &mut WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    timeout: Duration,
) -> Option<Result<ReplicationFrame, String>> {
    let message = tokio::time::timeout(timeout, ws.next()).await.ok()?;
    match message {
        Some(Ok(Message::Text(text))) => {
            Some(parse_frame(text.as_bytes()).map_err(|e| e.to_string()))
        }
        Some(Ok(Message::Binary(bytes))) => Some(parse_frame(&bytes).map_err(|e| e.to_string())),
        Some(Ok(Message::Close(_))) | None => Some(Err("closed".to_string())),
        Some(Ok(_)) => None,
        Some(Err(err)) => Some(Err(err.to_string())),
    }
}

async fn install_snapshot(
    env: &TestEnv,
    ws: &mut WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
) -> ReplicaSnapshot {
    let (devices, descriptors, observations) = test_devices_and_descriptors();
    send_frame(ws, &hello("boot-1", "1")).await;
    send_frame(
        ws,
        &snapshot_part(
            "snap-1",
            1,
            "boot-1",
            "1",
            devices,
            descriptors,
            observations,
        ),
    )
    .await;
    send_frame(ws, &snapshot_end("snap-1", "boot-1", "1", 1)).await;
    let ack = recv_frame(ws).await;
    match ack.body {
        ReplicationBody::Ack(AckBody { epoch, revision }) => {
            assert_eq!(epoch, "boot-1");
            assert_eq!(revision.as_str(), "1");
        }
        other => panic!("expected ack, got {other:?}"),
    }
    env.state.replica_snapshot().expect("replica ready")
}

#[tokio::test]
async fn board_wss_machine_auth_headers_and_unauthorized_upgrades_are_rejected() {
    let env = TestEnv::new().await;
    // Missing device credential: stolen HF token alone is not enough.
    assert!(
        env.connect_board(
            &[
                ("authorization", &format!("Bearer {HF_TOKEN}")),
                ("x-forwarded-user", "owner")
            ],
            ""
        )
        .await
        .is_err()
    );
    // Wrong device credential.
    assert!(
        env.connect_board(
            &[
                ("authorization", &format!("Bearer {HF_TOKEN}")),
                ("x-home-device-credential", "wrong-credential-1234"),
                ("x-forwarded-user", "owner"),
            ],
            "",
        )
        .await
        .is_err()
    );
    // Wrong HF token.
    assert!(
        env.connect_board(
            &[
                ("authorization", "Bearer hf_wrong_token"),
                ("x-home-device-credential", DEVICE_CREDENTIAL),
                ("x-forwarded-user", "owner"),
            ],
            "",
        )
        .await
        .is_err()
    );
    // Missing forwarded HF identity header (private Space header forwarding check).
    assert!(
        env.connect_board(
            &[
                ("authorization", &format!("Bearer {HF_TOKEN}")),
                ("x-home-device-credential", DEVICE_CREDENTIAL),
            ],
            "",
        )
        .await
        .is_err()
    );
    // Wrong origin on a browser-originated machine request.
    assert!(
        env.connect_board(
            &[
                ("authorization", &format!("Bearer {HF_TOKEN}")),
                ("x-home-device-credential", DEVICE_CREDENTIAL),
                ("x-forwarded-user", "owner"),
                ("origin", "https://evil.example"),
            ],
            "",
        )
        .await
        .is_err()
    );
    // Secrets in query are rejected.
    assert!(
        env.connect_board(
            &[
                ("authorization", &format!("Bearer {HF_TOKEN}")),
                ("x-home-device-credential", DEVICE_CREDENTIAL),
                ("x-forwarded-user", "owner"),
            ],
            "?token=secret",
        )
        .await
        .is_err()
    );
    assert!(!env.state.board_connected());

    // Valid connection upgrades, does not negotiate compression, and receives initial resync.
    let ws = env.connect_authorized_board().await;
    assert!(env.state.board_connected());
    // Compression extension requested by a client is not negotiated in the response.
    let (_, response) = env
        .connect_board(
            &[
                ("authorization", &format!("Bearer {HF_TOKEN}")),
                ("x-home-device-credential", DEVICE_CREDENTIAL),
                ("x-forwarded-user", "owner"),
                ("sec-websocket-extensions", "permessage-deflate"),
            ],
            "",
        )
        .await
        .expect("compression-handshake");
    assert!(!response.headers().contains_key("sec-websocket-extensions"));
    // Drop the replacement; the first connection is shut down and no longer active.
    drop(ws);
}

#[tokio::test]
async fn space_relays_snapshot_delta_resync_heartbeat_command_and_result() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    let mut board = env.connect_authorized_board().await;
    let snapshot = install_snapshot(&env, &mut board).await;
    assert_eq!(snapshot.descriptors.len(), 3);

    // The browser snapshot projection is served only after authentication and carries
    // the filtered replica with no-store semantics.
    let request = Request::builder()
        .method(Method::GET)
        .uri("/v1/snapshot")
        .header("host", format!("localhost:{}", env.server.port))
        .header("cookie", &session.0)
        .body(Body::empty())
        .unwrap();
    let (status, headers, bytes) = env.send(request).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let snapshot_json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(snapshot_json["epoch"], "boot-1");
    assert_eq!(snapshot_json["revision"], "1");
    assert_eq!(snapshot_json["devices"].as_array().unwrap().len(), 2);
    assert_eq!(snapshot_json["descriptors"].as_array().unwrap().len(), 3);
    assert!(
        snapshot_json["descriptors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| { d["target"] == LAMP && d["device_id"] == "dev-1" })
    );
    assert!(
        snapshot_json["observations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| { o["target"] == CLIMATE && o["device_id"] == "climate-1" })
    );

    // Immediate board delta and heartbeat are applied/acknowledged.
    send_frame(
        &mut board,
        &delta("boot-1", "2", "dev-1/main/brightness", TypedValue::Int(55)),
    )
    .await;
    match recv_frame(&mut board).await.body {
        ReplicationBody::Ack(AckBody { revision, .. }) => assert_eq!(revision.as_str(), "2"),
        other => panic!("expected delta ack: {other:?}"),
    }
    send_frame(
        &mut board,
        &ReplicationFrame::new(
            "heartbeat-1",
            ReplicationBody::Heartbeat(HeartbeatBody {
                sent_utc_ms: 1_766_352_001_000,
                epoch: "boot-1".to_string(),
                revision: rev("2"),
            }),
        ),
    )
    .await;
    let snapshot = env.state.replica_snapshot().expect("replica");
    assert_eq!(snapshot.revision.as_str(), "2");
    let lamp = snapshot
        .observations
        .iter()
        .find(|observation| observation.target == "dev-1/main/brightness")
        .expect("lamp observation");
    assert_eq!(lamp.value, TypedValue::Int(55));
    assert_eq!(lamp.device_id, "dev-1");

    // Resync request from Space after a gap: board receives resync and replies with a fresh snapshot.
    send_frame(
        &mut board,
        &delta("boot-1", "4", "dev-1/main/brightness", TypedValue::Int(99)),
    )
    .await;
    match recv_frame(&mut board).await.body {
        ReplicationBody::Resync(_) => {}
        other => panic!("expected resync on gap: {other:?}"),
    }
    assert!(env.state.replica_snapshot().is_none());

    // Fresh snapshot recovery, then authorize a principal and relay a command.
    let (devices, descriptors, observations) = test_devices_and_descriptors();
    send_frame(&mut board, &hello("boot-1", "4")).await;
    send_frame(
        &mut board,
        &snapshot_part(
            "snap-2",
            1,
            "boot-1",
            "4",
            devices,
            descriptors,
            observations,
        ),
    )
    .await;
    send_frame(&mut board, &snapshot_end("snap-2", "boot-1", "4", 1)).await;
    let _ = recv_frame(&mut board).await;
    let now_ms = env.clock.now_ms() as i64;
    send_frame(
        &mut board,
        &grant(
            OWNER,
            vec![
                "dev-1/main/brightness",
                "climate-1/main/climate_mode",
                "climate-1/main/target_temperature",
            ],
            now_ms + 15 * 60 * 1000,
            now_ms + 5_000,
        ),
    )
    .await;
    let mut stale = lamp_command("cmd-lamp-1");
    stale["expected_revision"] = "4".into();
    assert_eq!(
        env.post_command(&session, stale, Some(ORIGIN)).await.0,
        StatusCode::CONFLICT
    );
    let (status, response) = env
        .post_command(&session, lamp_command("cmd-lamp-1"), Some(ORIGIN))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{response}");
    assert_eq!(response["command_id"], "cmd-lamp-1");
    assert_eq!(response["status"], "submitted");
    let command = recv_frame(&mut board).await;
    match command.body {
        ReplicationBody::Command(CommandBody {
            grant_id,
            freshness_token,
            command_id,
            target,
            value,
            expected_epoch,
            expected_revision,
        }) => {
            assert_eq!(grant_id, "00000000000000000000000000000001");
            assert_eq!(freshness_token, "00000000000000000000000000000002");
            assert_eq!(command_id, "cmd-lamp-1");
            assert_eq!(target, "dev-1/main/brightness");
            assert_eq!(value, TypedValue::Int(60));
            assert_eq!(expected_epoch, "boot-1");
            assert_eq!(expected_revision.as_str(), "1");
        }
        other => panic!("expected command frame, got {other:?}"),
    }

    // Result is relayed back to the browser command status.
    send_frame(&mut board, &result("cmd-lamp-1", "confirmed")).await;
    let (status, value) = env.get_command(&session, "cmd-lamp-1").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["status"], "confirmed");

    // One pending command per target: second command while first is unacked is rate-limited.
    let body = serde_json::json!({
        "v": 1,
        "command_id": "cmd-lamp-2",
        "target": "dev-1/main/brightness",
        "value": 70,
        "expected_epoch": "boot-1",
        "expected_revision": "1"
    });
    // First command already finished (result removes pending target); advance past the
    // per-target minimum interval, then this one is accepted.
    env.clock.advance(400);
    let (status, response) = env.post_command(&session, body, Some(ORIGIN)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{response}");
    let _ = recv_frame(&mut board).await;
    let body_next = serde_json::json!({
        "v": 1,
        "command_id": "cmd-lamp-3",
        "target": "dev-1/main/brightness",
        "value": 75,
        "expected_epoch": "boot-1",
        "expected_revision": "1"
    });
    env.clock.advance(400);
    let (status, _) = env.post_command(&session, body_next, Some(ORIGIN)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(
        try_recv_frame(&mut board, Duration::from_millis(100))
            .await
            .is_none()
    );
}

#[tokio::test]
async fn view_only_snapshot_fences_buffered_events_and_expired_streams_stop() {
    let env = TestEnv::with_config(|config| {
        config.remote_control_enabled = false;
        config.session_idle_ms = 60_000;
    })
    .await;
    let session = env.login().await;
    let mut board = env.connect_authorized_board().await;
    install_snapshot(&env, &mut board).await;
    let mut stream = env
        .events(&session, "")
        .await
        .into_body()
        .into_data_stream();
    send_frame(&mut board, &delta("boot-1", "2", LAMP, TypedValue::Int(42))).await;
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Ack(_)
    ));
    let (status, headers, body) = env
        .send(
            Request::builder()
                .uri("/v1/snapshot")
                .header("host", format!("localhost:{}", env.server.port))
                .header("cookie", &session.0)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let snapshot: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(snapshot["revision"], "2");
    let buffered = next_delta(&mut stream).await;
    assert_eq!(
        headers["x-home-event-id"],
        buffered["event_id"].as_str().unwrap()
    );
    env.clock.advance(60_001);
    send_frame(&mut board, &delta("boot-1", "3", LAMP, TypedValue::Int(73))).await;
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Ack(_)
    ));
    assert!(
        tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn weather_reaches_only_opted_in_sessions_without_consuming_device_events() {
    use home_http::connect::{ConnectConfig, run_session};
    use home_http::weather::Weather;
    use tokio::io::AsyncWriteExt as _;

    let env = TestEnv::with_config(|config| config.remote_control_enabled = false).await;
    let session = env.login().await;
    let subscribe = |cookie: &str| {
        let request = Request::builder()
            .uri("/v1/events")
            .header("host", format!("localhost:{}", env.server.port))
            .header("cookie", cookie)
            .header("x-home-weather", "1")
            .body(Body::empty())
            .unwrap();
        env.app.clone().oneshot(request)
    };
    assert_eq!(
        subscribe("").await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let (tx, rx) = tokio::sync::watch::channel(Weather {
        city: "Lyon".into(),
        updated_utc_ms: None,
        days: vec![],
    });
    let board_socket = env.static_dir.join("weather.sock");
    let listener = tokio::net::UnixListener::bind(&board_socket).unwrap();
    let config = ConnectConfig {
        endpoint: format!("wss://localhost:{}/v1/connect", env.server.port)
            .parse()
            .unwrap(),
        board_socket,
        instance_id: "board".into(),
        forwarded_user: "owner".into(),
        hf_token: HF_TOKEN.into(),
        device_credential: DEVICE_CREDENTIAL.into(),
        trust_roots: Some(tls_root_store()),
        allow_test_endpoint: true,
        heartbeat_interval_ms: 15_000,
        offline_after_ms: 45_000,
        reconnect_min_ms: 1000,
        reconnect_max_ms: 60_000,
        clock: env.clock.clone(),
        weather: Some(rx),
        history_dir: None,
        shelly_grid_channel: None,
        dns_counters: None,
        janitor_socket: None,
    };
    let connector = tokio::spawn(async move { run_session(&config).await });
    let (mut board, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let (devices, descriptors, observations) = test_devices_and_descriptors();
    for frame in [
        hello("boot-1", "1"),
        snapshot_part(
            "snapshot",
            1,
            "boot-1",
            "1",
            devices,
            descriptors,
            observations,
        ),
        snapshot_end("snapshot", "boot-1", "1", 1),
    ] {
        let data = encode_frame(&frame).unwrap();
        board.write_u32(data.len() as u32).await.unwrap();
        board.write_all(&data).await.unwrap();
    }
    support::wait_until("weather baseline", || {
        env.state.replica_snapshot().is_some()
    })
    .await;
    let mut live = subscribe(&session.0)
        .await
        .unwrap()
        .into_body()
        .into_data_stream();
    let mut legacy = env
        .events(&session, "")
        .await
        .into_body()
        .into_data_stream();
    let initial = next_event(&mut live, "weather").await;
    assert_eq!(initial["city"], "Lyon");
    assert_eq!(initial["days"], serde_json::json!([]));

    // The update must not cancel an in-progress IPC read, even partway
    // through the four-byte device frame prefix.
    let bytes = encode_frame(&delta("boot-1", "2", LAMP, TypedValue::Int(42))).unwrap();
    let len = (bytes.len() as u32).to_be_bytes();
    board.write_all(&len[..2]).await.unwrap();
    let days: Vec<_> = (9..=13)
        .map(|d| {
            serde_json::json!({
                "date": format!("2025-10-{d:02}"), "code": 61, "high_c10": 174,
                "low_c10": 80, "precipitation_pct": 35, "wind_kmh": 19,
            })
        })
        .collect();
    let update = serde_json::json!({
        "city": "Lyon", "updated_utc_ms": env.clock.now_ms(), "days": days
    });
    tx.send(serde_json::from_value(update.clone()).unwrap())
        .unwrap();
    assert_eq!(next_event(&mut live, "weather").await, update);
    let mut late = subscribe(&session.0)
        .await
        .unwrap()
        .into_body()
        .into_data_stream();
    assert_eq!(next_event(&mut late, "weather").await, update);
    board.write_all(&len[2..]).await.unwrap();
    board.write_all(&bytes).await.unwrap();
    let change = next_delta(&mut live).await;
    assert_eq!(change["revision"], "2");
    assert_eq!(change["event_id"], "evt-2");
    assert_eq!(next_delta(&mut legacy).await, change);
    env.clock.advance(1_800_001);
    tx.send_modify(|weather| weather.updated_utc_ms = Some(env.clock.now_ms()));
    assert!(
        tokio::time::timeout(Duration::from_secs(2), live.next())
            .await
            .unwrap()
            .is_none()
    );
    connector.abort();
}

#[tokio::test]
async fn live_and_resumed_streams_refetch_committed_inventory_across_reconnect() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    let mut board = env.connect_authorized_board().await;
    install_snapshot(&env, &mut board).await;
    let mut stream = env
        .events(&session, "")
        .await
        .into_body()
        .into_data_stream();
    send_frame(&mut board, &delta("boot-1", "2", LAMP, TypedValue::Int(42))).await;
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Ack(_)
    ));
    let first = next_delta(&mut stream).await;
    let cursor = first["event_id"].as_str().unwrap();
    let mut id = cursor.strip_prefix("evt-").unwrap().parse::<u64>().unwrap();
    drop(board);
    support::wait_until("board disconnect", || !env.state.board_connected()).await;
    let offline = next_event(&mut stream, "resync").await;
    id += 1;
    assert_eq!(offline["event_id"], format!("evt-{id}"));
    assert_eq!(offline["revision"], "2");
    assert!(env.state.replica_snapshot().is_none());
    let mut board = env.connect_authorized_board().await;
    send_frame(&mut board, &hello("boot-1", "7")).await;
    for revision in ["7", "8"] {
        let (mut devices, descriptors, observations) = test_devices_and_descriptors();
        if revision == "8" {
            devices.clear();
        } else {
            devices[0].name = "Replacement lamp".into();
        }
        send_frame(
            &mut board,
            &snapshot_part(
                revision,
                1,
                "boot-1",
                revision,
                devices,
                descriptors,
                observations,
            ),
        )
        .await;
        send_frame(&mut board, &snapshot_end(revision, "boot-1", revision, 1)).await;
        assert!(matches!(
            recv_frame(&mut board).await.body,
            ReplicationBody::Ack(_)
        ));
        if revision == "8" {
            let replacing = next_event(&mut stream, "resync").await;
            id += 1;
            assert_eq!(replacing["event_id"], format!("evt-{id}"));
            assert_eq!(replacing["revision"], "7");
        }
        let event = next_event(&mut stream, "resync").await;
        id += 1;
        assert_eq!(
            event,
            serde_json::json!({
                "type":"resync", "event_id":format!("evt-{id}"), "epoch":"boot-1", "revision":revision
            })
        );
        support::validate_with_schema("api-responses.schema.json", &event).unwrap();
        let snapshot = env.state.replica_snapshot().expect("committed replacement");
        assert_eq!(snapshot.revision.as_str(), revision);
        if revision == "7" {
            assert!(
                snapshot
                    .devices
                    .iter()
                    .any(|device| device.name == "Replacement lamp")
            );
        } else {
            assert!(snapshot.devices.is_empty() && snapshot.observations.is_empty());
        }
    }
    let mut resumed = env
        .events(&session, cursor)
        .await
        .into_body()
        .into_data_stream();
    for revision in ["2", "7", "7", "8"] {
        assert_eq!(
            next_event(&mut resumed, "resync").await["revision"],
            revision
        );
    }
}

#[tokio::test]
async fn board_disconnect_publishes_unknown_for_each_pending_target() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    let mut board = env.connect_authorized_board().await;
    install_snapshot(&env, &mut board).await;
    let now = env.clock.now_ms() as i64;
    send_frame(
        &mut board,
        &grant(OWNER, vec![LAMP, CLIMATE], now + 900_000, now + 10_000),
    )
    .await;
    let mut stream = env
        .events(&session, "")
        .await
        .into_body()
        .into_data_stream();
    let mut heat = lamp_command("heat");
    heat["target"] = CLIMATE.into();
    heat["value"] = "heat".into();
    for request in [lamp_command("lamp"), heat] {
        assert_eq!(
            env.post_command(&session, request, Some(ORIGIN)).await.0,
            StatusCode::ACCEPTED
        );
        assert!(matches!(
            recv_frame(&mut board).await.body,
            ReplicationBody::Command(_)
        ));
    }
    drop(board);
    let mut ids = Vec::new();
    for _ in 0..2 {
        let event = next_event(&mut stream, "command_result").await;
        support::validate_with_schema("api-responses.schema.json", &event).unwrap();
        assert_eq!(event["status"], "unknown");
        assert_eq!(event["epoch"], "boot-1");
        assert_eq!(event["revision"], "1");
        let id = event["command_id"].as_str().unwrap();
        assert_eq!(env.get_command(&session, id).await.1["status"], "unknown");
        ids.push(id.to_owned());
    }
    ids.sort();
    assert_eq!(ids, ["heat", "lamp"]);
}

#[tokio::test]
async fn remote_color_temperature_checks_mired_descriptor_before_relay() {
    const MIRED: &str = "dev-1/main/color_temperature";
    const UNKNOWN: &str = "dev-1/main/unknown";
    let env = TestEnv::with_config(|config| {
        for target in [MIRED, UNKNOWN] {
            config
                .remote_targets
                .insert(target.into(), RemoteTargetPolicy::bounds(100, 500));
        }
    })
    .await;
    let session = env.login().await;
    let mut board = env.connect_authorized_board().await;
    let (devices, mut descriptors, mut observations) = test_devices_and_descriptors();
    for (target, unit) in [(MIRED, "mired"), (UNKNOWN, "unknown")] {
        descriptors.push(descriptor(
            "dev-1",
            target,
            "color_temperature",
            unit,
            Some(175),
            Some(420),
            None,
        ));
        observations.push(Observation {
            target: target.into(),
            value: TypedValue::Int(250),
            ..observations[0].clone()
        });
    }
    send_frame(&mut board, &hello("boot-1", "1")).await;
    send_frame(
        &mut board,
        &snapshot_part(
            "mired",
            1,
            "boot-1",
            "1",
            devices,
            descriptors,
            observations,
        ),
    )
    .await;
    send_frame(&mut board, &snapshot_end("mired", "boot-1", "1", 1)).await;
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Ack(_)
    ));
    let now = env.clock.now_ms() as i64;
    send_frame(
        &mut board,
        &grant(OWNER, vec![MIRED, UNKNOWN], now + 900_000, now + 10_000),
    )
    .await;
    for (id, target, value) in [
        ("too-low", MIRED, serde_json::json!(174)),
        ("too-high", MIRED, serde_json::json!(421)),
        ("string", MIRED, serde_json::json!("250")),
        ("unknown", UNKNOWN, serde_json::json!(250)),
    ] {
        let mut request = lamp_command(id);
        request["target"] = target.into();
        request["value"] = value;
        let (status, response) = env.post_command(&session, request, Some(ORIGIN)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{id}: {response}");
    }
    let mut request = lamp_command("valid");
    request["target"] = MIRED.into();
    request["value"] = 175.into();
    assert_eq!(
        env.post_command(&session, request, Some(ORIGIN)).await.0,
        StatusCode::ACCEPTED
    );
    let ReplicationBody::Command(command) = recv_frame(&mut board).await.body else {
        panic!("command")
    };
    assert_eq!(command.target, MIRED);
    assert_eq!(command.value, TypedValue::Int(175));
}

#[tokio::test]
async fn capability_extension_kinds_are_not_remote_writable() {
    const STATE: &str = "dev-1/main/machine_state";
    const REMAINING: &str = "dev-1/main/remaining_time";
    const ACTION: &str = "dev-1/main/machine_action";
    const WRINKLE: &str = "dev-1/main/wrinkle_prevention";
    const SANITIZE: &str = "dev-1/main/sanitize";
    const REMOTE_CONTROL: &str = "dev-1/main/machine_remote_control";
    let capabilities = [
        (
            STATE,
            "machine_state",
            "symbol",
            "read",
            Some(vec![
                "off", "ready", "delayed", "running", "paused", "finished", "error",
            ]),
            TypedValue::Str("running".to_string()),
        ),
        (
            REMAINING,
            "remaining_time",
            "seconds",
            "read",
            None,
            TypedValue::Int(120),
        ),
        (
            ACTION,
            "machine_action",
            "symbol",
            "action",
            Some(vec!["start", "pause", "stop"]),
            TypedValue::Str("start".to_string()),
        ),
        (
            WRINKLE,
            "wrinkle_prevention",
            "boolean",
            "read_write",
            None,
            TypedValue::Bool(true),
        ),
        (
            SANITIZE,
            "sanitize",
            "boolean",
            "read_write",
            None,
            TypedValue::Bool(false),
        ),
        (
            REMOTE_CONTROL,
            "machine_remote_control",
            "boolean",
            "read",
            None,
            TypedValue::Bool(true),
        ),
    ];
    let env = TestEnv::with_config(|config| {
        for (target, _, _, _, _, value) in &capabilities {
            config.remote_targets.insert(
                (*target).to_string(),
                RemoteTargetPolicy::exact(vec![value.clone()]),
            );
        }
    })
    .await;
    let session = env.login().await;
    let mut board = env.connect_authorized_board().await;
    let (devices, mut descriptors, mut observations) = test_devices_and_descriptors();
    for (target, kind, unit, access, enums, value) in capabilities {
        let mut item = descriptor("dev-1", target, kind, unit, None, None, enums);
        item.access = access.to_string();
        if kind == "remaining_time" {
            item.min = Some(0);
            item.max = Some(31_536_000);
        }
        descriptors.push(item);
        observations.push(Observation {
            device_id: "dev-1".to_string(),
            target: target.to_string(),
            value,
            quality: "confirmed".to_string(),
            observed_utc_ms: 1_766_352_000_000,
            revision: rev("1"),
            desired: None,
            pending_command_id: None,
        });
    }
    send_frame(&mut board, &hello("boot-1", "1")).await;
    send_frame(
        &mut board,
        &snapshot_part(
            "capability-extension",
            1,
            "boot-1",
            "1",
            devices,
            descriptors,
            observations,
        ),
    )
    .await;
    send_frame(
        &mut board,
        &snapshot_end("capability-extension", "boot-1", "1", 1),
    )
    .await;
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Ack(_)
    ));
    let now = env.clock.now_ms() as i64;
    send_frame(
        &mut board,
        &grant(
            OWNER,
            vec![STATE, REMAINING, ACTION, WRINKLE, SANITIZE, REMOTE_CONTROL],
            now + 900_000,
            now + 10_000,
        ),
    )
    .await;

    for (id, target, value) in [
        ("state", STATE, serde_json::json!("running")),
        ("remaining", REMAINING, serde_json::json!(120)),
        ("action", ACTION, serde_json::json!("start")),
        ("wrinkle", WRINKLE, serde_json::json!(true)),
        ("sanitize", SANITIZE, serde_json::json!(false)),
        ("remote-control", REMOTE_CONTROL, serde_json::json!(true)),
    ] {
        let mut request = lamp_command(id);
        request["target"] = target.into();
        request["value"] = value;
        let (status, response) = env.post_command(&session, request, Some(ORIGIN)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{target}: {response}");
        assert_eq!(response["code"], "forbidden");
    }
    if let Some(Ok(frame)) = try_recv_frame(&mut board, Duration::from_millis(150)).await {
        panic!("capability extension command must not relay: {frame:?}");
    }
}

#[tokio::test]
async fn forged_unifi_access_and_units_cannot_enable_remote_commands() {
    // All descriptors claim read_write and have both a policy and a live grant.
    // Even a unit that accepts the submitted integer cannot authorize these kinds.
    let unifi = [
        ("device_status", "percent"),
        ("wan_status", "percent"),
        ("client_count", "count"),
        ("port_state", "percent"),
        ("link_speed", "Mbps"),
        ("recording_state", "percent"),
        ("event", "percent"),
    ];
    let units = ["count", "Mbps", "mbps"];
    let targets = || unifi.iter().map(|&(kind, _)| kind).chain(units);
    let env = TestEnv::with_config(|config| {
        for target in targets() {
            config
                .remote_targets
                .insert(target.into(), RemoteTargetPolicy::bounds(0, 100));
        }
    })
    .await;
    let session = env.login().await;
    let mut board = env.connect_authorized_board().await;
    let (devices, mut descriptors, mut observations) = test_devices_and_descriptors();
    let mut add = |target: &str, kind: &str, unit: &str| {
        descriptors.push(descriptor(
            "dev-1",
            target,
            kind,
            unit,
            Some(10),
            Some(90),
            None,
        ));
        observations.push(Observation {
            target: target.into(),
            ..observations[0].clone()
        });
    };
    for (kind, unit) in unifi {
        add(kind, kind, unit);
    }
    for unit in units {
        add(unit, "brightness", unit);
    }
    send_frame(&mut board, &hello("boot-1", "1")).await;
    send_frame(
        &mut board,
        &snapshot_part(
            "forged-unifi",
            1,
            "boot-1",
            "1",
            devices,
            descriptors,
            observations,
        ),
    )
    .await;
    send_frame(&mut board, &snapshot_end("forged-unifi", "boot-1", "1", 1)).await;
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Ack(_)
    ));
    let now = env.clock.now_ms() as i64;
    send_frame(
        &mut board,
        &grant(OWNER, targets().collect(), now + 900_000, now + 10_000),
    )
    .await;
    let post = async |id: &str, target: &str, value: serde_json::Value| {
        let mut request = lamp_command(id);
        request["target"] = target.into();
        request["value"] = value;
        env.post_command(&session, request, Some(ORIGIN)).await
    };
    for (kind, _) in unifi {
        let (status, body) = post(kind, kind, 60.into()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{kind}: {body}");
        assert_eq!(body["code"], "forbidden");
    }
    let (status, body) = post("wrong-case", "mbps", 60.into()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    for unit in ["count", "Mbps"] {
        for (suffix, value) in [
            ("low", 9.into()),
            ("high", 91.into()),
            ("string", "60".into()),
        ] {
            let id = format!("{unit}-{suffix}");
            let (status, body) = post(&id, unit, value).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{id}: {body}");
            assert_eq!(body["code"], "invalid_value");
        }
        let (status, body) = post(unit, unit, 60.into()).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{unit}: {body}");
        let ReplicationBody::Command(command) = recv_frame(&mut board).await.body else {
            panic!("command")
        };
        assert_eq!(command.target, unit);
        assert_eq!(command.value, TypedValue::Int(60));
    }
}

#[tokio::test]
async fn stale_sse_cursor_recovers_all_observations_and_availability_before_live_deltas() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    let mut board = env.connect_authorized_board().await;
    let snapshot = install_snapshot(&env, &mut board).await;
    let mut initial = env
        .events(&session, "")
        .await
        .into_body()
        .into_data_stream();
    send_frame(&mut board, &delta("boot-1", "2", LAMP, TypedValue::Int(41))).await;
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Ack(_)
    ));
    let first = next_delta(&mut initial).await;
    let cursor = first["event_id"].as_str().unwrap();
    let first_id = cursor.strip_prefix("evt-").unwrap().parse::<u64>().unwrap();
    drop(initial);

    // Both climate changes are lost from the ring before the browser reconnects.
    let mut climate = snapshot
        .observations
        .into_iter()
        .find(|o| o.target == CLIMATE)
        .unwrap();
    climate.value = TypedValue::Str("heat".into());
    climate.revision = rev("3");
    let missed = ReplicationFrame::new(
        "climate",
        ReplicationBody::Delta(DeltaBody {
            epoch: "boot-1".into(),
            revision: rev("3"),
            changes: vec![
                DeltaChange::Observation(climate),
                DeltaChange::Availability {
                    device_id: "climate-1".into(),
                    available: false,
                },
            ],
        }),
    );
    send_frame(&mut board, &missed).await;
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Ack(_)
    ));
    for revision in 4..=259 {
        let update = delta(
            "boot-1",
            &revision.to_string(),
            LAMP,
            TypedValue::Int(revision % 100),
        );
        send_frame(&mut board, &update).await;
        assert!(matches!(
            recv_frame(&mut board).await.body,
            ReplicationBody::Ack(_)
        ));
    }

    let response = env.events(&session, cursor).await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut stale = response.into_body().into_data_stream();
    let checkpoint = next_delta(&mut stale).await;
    support::validate_with_schema("api-responses.schema.json", &checkpoint).unwrap();
    let checkpoint_id = format!("evt-{}", first_id + 257);
    assert_eq!(checkpoint["event_id"], checkpoint_id);
    assert_eq!(checkpoint["epoch"], "boot-1");
    assert_eq!(checkpoint["revision"], "259");
    let changes = checkpoint["changes"].as_array().unwrap();
    let snapshot = env.state.replica_snapshot().unwrap();
    assert_eq!(
        changes.len(),
        snapshot.observations.len() + snapshot.devices.len()
    );
    for observation in snapshot.observations {
        let change = DeltaChange::Observation(observation);
        assert!(changes.contains(&serde_json::to_value(change).unwrap()));
    }
    for device in snapshot.devices {
        let change = DeltaChange::Availability {
            device_id: device.id,
            available: device.available,
        };
        assert!(changes.contains(&serde_json::to_value(change).unwrap()));
    }
    assert!(
        changes
            .iter()
            .any(|change| change["target"] == CLIMATE && change["value"] == "heat")
    );
    assert!(
        changes
            .iter()
            .any(|change| change["device_id"] == "climate-1" && change["available"] == false)
    );

    // The last evicted ID and a cursor unknown to this Space both need the
    // same private checkpoint, without advancing anyone else's event IDs.
    let evicted = format!("evt-{}", first_id + 1);
    for cursor in [evicted.as_str(), "evt-999999"] {
        let mut unknown = env
            .events(&session, cursor)
            .await
            .into_body()
            .into_data_stream();
        assert_eq!(next_delta(&mut unknown).await, checkpoint);
    }
    send_frame(
        &mut board,
        &delta("boot-1", "260", LAMP, TypedValue::Int(80)),
    )
    .await;
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Ack(_)
    ));
    let live = next_delta(&mut stale).await;
    assert_eq!(live["event_id"], format!("evt-{}", first_id + 258));
    assert_eq!(live["changes"][0]["value"], 80);
    assert_eq!(live["changes"].as_array().unwrap().len(), 1);
    let mut resumed = env
        .events(&session, &checkpoint_id)
        .await
        .into_body()
        .into_data_stream();
    assert_eq!(next_delta(&mut resumed).await, live);

    // A resync in progress has no coherent checkpoint to bridge the gap.
    send_frame(
        &mut board,
        &delta("boot-1", "262", LAMP, TypedValue::Int(90)),
    )
    .await;
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Resync(_)
    ));
    assert_eq!(next_event(&mut resumed, "resync").await["revision"], "260");
    assert_eq!(
        env.events(&session, cursor).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );

    // Missing a replacement as well as many deltas requires the actual
    // inventory, which an observation/availability checkpoint cannot convey.
    install_snapshot(&env, &mut board).await;
    let mut stale = env
        .events(&session, cursor)
        .await
        .into_body()
        .into_data_stream();
    let invalidation = next_event(&mut stale, "resync").await;
    assert_eq!(invalidation["epoch"], "boot-1");
    assert_eq!(invalidation["revision"], "1");

    // The same evicted cursor needs a refetch even when the replacement
    // has no observations or devices from which to build a checkpoint.
    let mut empty = snapshot_part("empty", 1, "boot-1", "2", vec![], vec![], vec![]);
    let ReplicationBody::SnapshotPart(part) = &mut empty.body else {
        unreachable!()
    };
    part.areas.clear();
    send_frame(&mut board, &empty).await;
    send_frame(&mut board, &snapshot_end("empty", "boot-1", "2", 1)).await;
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Ack(_)
    ));
    let snapshot = env
        .state
        .replica_snapshot()
        .expect("empty snapshot committed");
    assert!(snapshot.devices.is_empty() && snapshot.observations.is_empty());
    let response = env.events(&session, cursor).await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut resumed = response.into_body().into_data_stream();
    let event = next_event(&mut resumed, "resync").await;
    assert_eq!(
        event,
        serde_json::json!({
            "type": "resync",
            "event_id": format!("evt-{}", first_id + 262),
            "epoch": "boot-1",
            "revision": "2"
        })
    );
}

#[tokio::test]
async fn retries_return_the_stored_principal_scoped_outcome_before_revalidation() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    let mut board = env.connect_authorized_board().await;
    install_snapshot(&env, &mut board).await;
    let now = env.clock.now_ms() as i64;
    send_frame(
        &mut board,
        &grant(OWNER, vec![LAMP], now + 900_000, now + 10_000),
    )
    .await;
    let request = lamp_command("lost-ack");
    assert_eq!(
        env.post_command(&session, request.clone(), Some(ORIGIN))
            .await
            .0,
        StatusCode::ACCEPTED
    );
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Command(_)
    ));
    send_frame(&mut board, &result("lost-ack", "confirmed")).await;
    send_frame(&mut board, &delta("boot-1", "2", LAMP, TypedValue::Int(60))).await;
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Ack(_)
    ));

    let (status, response) = env
        .post_command(&session, request.clone(), Some(ORIGIN))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(response["status"], "confirmed");
    env.state.set_remote_targets(HashMap::new());
    env.clock.advance(10_001);
    let mut different = request.clone();
    different["value"] = 255.into();
    assert_eq!(
        env.post_command(&session, different, Some(ORIGIN)).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        env.post_command(&session, request.clone(), Some(ORIGIN))
            .await
            .1["status"],
        "confirmed"
    );
    env.oidc_server
        .update_settings(|s| s.subject = "subject-2".into());
    let guest = env.login().await;
    assert_eq!(
        env.get_command(&guest, "lost-ack").await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.post_command(&guest, request.clone(), Some(ORIGIN))
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert!(
        try_recv_frame(&mut board, Duration::from_millis(100))
            .await
            .is_none()
    );
    env.state.revoke_device_credential();
    assert_eq!(
        env.post_command(&session, request, Some(ORIGIN)).await.1["status"],
        "confirmed"
    );
}

#[tokio::test]
async fn nonterminal_results_hold_the_target_and_timeout_reports_unknown_without_replay() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    let mut board = env.connect_authorized_board().await;
    install_snapshot(&env, &mut board).await;
    let now = env.clock.now_ms() as i64;
    send_frame(
        &mut board,
        &grant(OWNER, vec![LAMP], now + 900_000, now + 10_000),
    )
    .await;
    let first = lamp_command("slow");
    assert_eq!(
        env.post_command(&session, first.clone(), Some(ORIGIN))
            .await
            .0,
        StatusCode::ACCEPTED
    );
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Command(_)
    ));
    for status in ["accepted", "submitted"] {
        send_frame(&mut board, &result("slow", status)).await;
        env.clock.advance(500);
        assert_eq!(env.get_command(&session, "slow").await.1["status"], status);
        assert_eq!(
            env.post_command(&session, lamp_command("next"), Some(ORIGIN))
                .await
                .0,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    env.clock.advance(9_000);
    assert_eq!(
        env.get_command(&session, "slow").await.1["status"],
        "unknown"
    );
    assert_eq!(
        env.post_command(&session, first, Some(ORIGIN)).await.1["status"],
        "unknown"
    );
    send_frame(
        &mut board,
        &grant_with_token(
            OWNER,
            vec![LAMP],
            now + 900_000,
            "00000000000000000000000000000003",
            now + 20_000,
        ),
    )
    .await;
    assert_eq!(
        env.post_command(&session, lamp_command("next"), Some(ORIGIN))
            .await
            .0,
        StatusCode::ACCEPTED
    );
    assert!(
        matches!(recv_frame(&mut board).await.body, ReplicationBody::Command(c) if c.command_id == "next")
    );
    send_frame(&mut board, &result("slow", "submitted")).await;
    assert_eq!(
        env.get_command(&session, "slow").await.1["status"],
        "unknown"
    );
    send_frame(&mut board, &result("next", "submitted")).await;
    send_frame(&mut board, &result("next", "confirmed")).await;
    assert_eq!(
        env.get_command(&session, "next").await.1["status"],
        "confirmed"
    );
    env.clock.advance(500);
    assert_eq!(
        env.post_command(&session, lamp_command("last"), Some(ORIGIN))
            .await
            .0,
        StatusCode::ACCEPTED
    );
    assert!(
        matches!(recv_frame(&mut board).await.body, ReplicationBody::Command(c) if c.command_id == "last")
    );
}

#[tokio::test]
async fn freshness_uses_first_local_receipt_despite_board_clock_skew() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    for (name, skew) in [("ahead", 3_600_000), ("behind", -3_600_000)] {
        let mut board = env.connect_authorized_board().await;
        install_snapshot(&env, &mut board).await;
        let board_now = env.clock.now_ms() as i64 + skew;
        let live = grant(OWNER, vec![LAMP], board_now + 900_000, board_now + 10_000);
        send_frame(&mut board, &live).await;
        env.clock.advance(9_000);
        send_frame(&mut board, &live).await;
        assert_eq!(
            env.post_command(&session, lamp_command(name), Some(ORIGIN))
                .await
                .0,
            StatusCode::ACCEPTED
        );
        assert!(
            matches!(recv_frame(&mut board).await.body, ReplicationBody::Command(c) if c.freshness_token == "00000000000000000000000000000002")
        );
        send_frame(&mut board, &result(name, "confirmed")).await;

        // Neither the duplicate at 9s nor another at expiry can renew this generation.
        env.clock.advance(1_000);
        send_frame(&mut board, &live).await;
        let expired = lamp_command(&format!("{name}-expired"));
        assert_eq!(
            env.post_command(&session, expired, Some(ORIGIN)).await.0,
            StatusCode::FORBIDDEN
        );
    }
}

#[tokio::test]
async fn invalid_refresh_and_stale_rotation_preserve_the_live_grant() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    let mut board = env.connect_authorized_board().await;
    install_snapshot(&env, &mut board).await;
    let now = env.clock.now_ms() as i64;
    let expires = now + 900_000;
    let first = grant(OWNER, vec![LAMP], expires, now + 10_000);
    send_frame(&mut board, &first).await;
    env.clock.advance(5_000);
    let rotation = grant_with_token(
        OWNER,
        vec![LAMP],
        expires,
        "00000000000000000000000000000003",
        now + 15_000,
    );
    send_frame(&mut board, &rotation).await;
    // An expired replacement must not evict grant-1, change the scope or rotate the token.
    let invalid = grant_with_token(
        OWNER,
        vec![CLIMATE],
        now,
        "00000000000000000000000000000006",
        now + 16_000,
    );
    send_frame(&mut board, &invalid).await;
    send_frame(&mut board, &first).await;
    assert_eq!(
        env.post_command(&session, lamp_command("live"), Some(ORIGIN))
            .await
            .0,
        StatusCode::ACCEPTED
    );
    let ReplicationBody::Command(command) = recv_frame(&mut board).await.body else {
        panic!("command")
    };
    assert_eq!(command.grant_id, "00000000000000000000000000000001");
    assert_eq!(command.freshness_token, "00000000000000000000000000000003");
    send_frame(&mut board, &result("live", "confirmed")).await;

    env.clock.advance(10_000);
    send_frame(&mut board, &first).await;
    let reused = grant_with_token(
        OWNER,
        vec![LAMP],
        expires,
        "00000000000000000000000000000003",
        now + 25_000,
    );
    send_frame(&mut board, &reused).await;
    assert_eq!(
        env.post_command(&session, lamp_command("expired"), Some(ORIGIN))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn only_matching_grants_use_the_current_connection_freshness_token() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    let mut board = env.connect_authorized_board().await;
    install_snapshot(&env, &mut board).await;
    let now = env.clock.now_ms() as i64;
    let expires = now + 900_000;
    send_frame(
        &mut board,
        &grant("remote-uid-42", vec![LAMP], expires, now + 10_000),
    )
    .await;
    assert_eq!(
        env.post_command(&session, lamp_command("uid"), Some(ORIGIN))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    send_frame(&mut board, &grant(OWNER, vec![LAMP], expires, now + 10_001)).await;
    env.clock.advance(1);
    assert_eq!(
        env.post_command(&session, lamp_command("changed-token-expiry"), Some(ORIGIN))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    send_frame(&mut board, &grant(OWNER, vec![LAMP], expires, now + 10_000)).await;
    env.clock.advance(10_000);
    assert_eq!(
        env.post_command(&session, lamp_command("expired"), Some(ORIGIN))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let mut rotation = grant(OWNER, vec![CLIMATE], expires, now + 20_001);
    if let ReplicationBody::Authorize(AuthorizeBody::Grant {
        grant_id,
        freshness_token,
        ..
    }) = &mut rotation.body
    {
        *grant_id = "00000000000000000000000000000004".into();
        *freshness_token = "00000000000000000000000000000005".into();
    }
    send_frame(&mut board, &rotation).await;
    assert_eq!(
        env.post_command(&session, lamp_command("fresh"), Some(ORIGIN))
            .await
            .0,
        StatusCode::ACCEPTED
    );
    let ReplicationBody::Command(command) = recv_frame(&mut board).await.body else {
        panic!("command")
    };
    assert_eq!(command.grant_id, "00000000000000000000000000000001");
    assert_eq!(command.freshness_token, "00000000000000000000000000000005");
    let mut climate = lamp_command("climate");
    climate["target"] = CLIMATE.into();
    climate["value"] = "heat".into();
    assert_eq!(
        env.post_command(&session, climate, Some(ORIGIN)).await.0,
        StatusCode::ACCEPTED
    );
    let ReplicationBody::Command(command) = recv_frame(&mut board).await.body else {
        panic!("command")
    };
    assert_eq!(command.grant_id, "00000000000000000000000000000004");
    assert_eq!(command.freshness_token, "00000000000000000000000000000005");
}

#[tokio::test]
async fn full_command_cache_preserves_retries_until_retention_expires() {
    let env = TestEnv::with_config(|config| config.max_command_results = 1).await;
    let session = env.login().await;
    let mut board = env.connect_authorized_board().await;
    install_snapshot(&env, &mut board).await;
    let now = env.clock.now_ms() as i64;
    send_frame(
        &mut board,
        &grant(OWNER, vec![LAMP], now + 900_000, now + 10_000),
    )
    .await;
    assert_eq!(
        env.post_command(&session, lamp_command("first"), Some(ORIGIN))
            .await
            .0,
        StatusCode::ACCEPTED
    );
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Command(_)
    ));
    send_frame(&mut board, &result("first", "failed")).await;
    env.clock.advance(500);
    assert_eq!(
        env.post_command(&session, lamp_command("second"), Some(ORIGIN))
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        env.post_command(&session, lamp_command("first"), Some(ORIGIN))
            .await
            .1["status"],
        "failed"
    );
    env.clock.advance(86_400_000 - 501);
    let session = env.login().await;
    assert_eq!(
        env.get_command(&session, "first").await.1["status"],
        "failed"
    );
    env.clock.advance(1);
    assert_eq!(
        env.get_command(&session, "first").await.0,
        StatusCode::FORBIDDEN
    );
    let now = env.clock.now_ms() as i64;
    send_frame(
        &mut board,
        &grant_with_token(
            OWNER,
            vec![LAMP],
            now + 900_000,
            "00000000000000000000000000000003",
            now + 10_000,
        ),
    )
    .await;
    assert_eq!(
        env.post_command(&session, lamp_command("second"), Some(ORIGIN))
            .await
            .0,
        StatusCode::ACCEPTED
    );
    assert!(
        matches!(recv_frame(&mut board).await.body, ReplicationBody::Command(c) if c.command_id == "second")
    );
}

#[tokio::test]
async fn stale_epoch_stops_writes_and_new_scope_cannot_reuse_old_grants() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    let mut board = env.connect_authorized_board().await;
    install_snapshot(&env, &mut board).await;
    let now = env.clock.now_ms() as i64;
    send_frame(
        &mut board,
        &grant(OWNER, vec![LAMP], now + 900_000, now + 10_000),
    )
    .await;
    assert_eq!(
        env.post_command(&session, lamp_command("old"), Some(ORIGIN))
            .await
            .0,
        StatusCode::ACCEPTED
    );
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Command(_)
    ));
    let mut stream = env
        .events(&session, "")
        .await
        .into_body()
        .into_data_stream();
    send_frame(
        &mut board,
        &delta("new-scope", "2", LAMP, TypedValue::Int(20)),
    )
    .await;
    let ReplicationBody::Resync(body) = recv_frame(&mut board).await.body else {
        panic!("resync")
    };
    assert_eq!(body.reason, ResyncReason::StaleEpoch);
    assert_eq!((body.last_epoch, body.last_revision), (None, None));
    let invalidation = next_event(&mut stream, "resync").await;
    assert_eq!(invalidation["epoch"], "boot-1");
    assert_eq!(invalidation["revision"], "1");
    env.clock.advance(500);
    assert_eq!(
        env.post_command(&session, lamp_command("during"), Some(ORIGIN))
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let (devices, descriptors, observations) = test_devices_and_descriptors();
    send_frame(&mut board, &hello("new-scope", "0")).await;
    send_frame(
        &mut board,
        &snapshot_part(
            "fresh",
            1,
            "new-scope",
            "0",
            devices,
            descriptors,
            observations,
        ),
    )
    .await;
    send_frame(&mut board, &snapshot_end("fresh", "new-scope", "0", 1)).await;
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Ack(_)
    ));
    let result = next_event(&mut stream, "command_result").await;
    assert_eq!(result["command_id"], "old");
    assert_eq!(result["status"], "unknown");
    assert_eq!(result["epoch"], "boot-1");
    assert_eq!(result["revision"], "1");
    let resync = next_event(&mut stream, "resync").await;
    assert_eq!(resync["epoch"], "new-scope");
    assert_eq!(resync["revision"], "0");
    assert_eq!(
        env.post_command(&session, lamp_command("old"), Some(ORIGIN))
            .await
            .1["status"],
        "unknown"
    );
    let mut fresh = lamp_command("after");
    fresh["expected_epoch"] = "new-scope".into();
    assert_eq!(
        env.post_command(&session, fresh.clone(), Some(ORIGIN))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    send_frame(
        &mut board,
        &grant(OWNER, vec![LAMP], now + 900_000, now + 10_000),
    )
    .await;
    assert_eq!(
        env.post_command(&session, fresh, Some(ORIGIN)).await.0,
        StatusCode::ACCEPTED
    );
    assert!(
        matches!(recv_frame(&mut board).await.body, ReplicationBody::Command(c) if c.command_id == "after")
    );
}

#[tokio::test]
async fn unauthorized_origin_target_temperature_and_stale_commands_send_zero_frames() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    let mut board = env.connect_authorized_board().await;
    install_snapshot(&env, &mut board).await;
    let now_ms = env.clock.now_ms() as i64;
    send_frame(
        &mut board,
        &grant(
            OWNER,
            vec![
                "dev-1/main/brightness",
                "climate-1/main/climate_mode",
                "climate-1/main/target_temperature",
            ],
            now_ms + 15 * 60 * 1000,
            now_ms + 5_000,
        ),
    )
    .await;

    let cases = [
        // Wrong origin is rejected before the command handler.
        (
            serde_json::json!({
                "v": 1,
                "command_id": "cmd-origin",
                "target": "dev-1/main/brightness",
                "value": 50,
                "expected_epoch": "boot-1",
                "expected_revision": "1"
            }),
            Some("https://evil.example"),
            StatusCode::FORBIDDEN,
        ),
        // Disallowed target (not in local Space policy).
        (
            serde_json::json!({
                "v": 1,
                "command_id": "cmd-target",
                "target": "hidden/target",
                "value": true,
                "expected_epoch": "boot-1",
                "expected_revision": "1"
            }),
            Some(ORIGIN),
            StatusCode::FORBIDDEN,
        ),
        // Widened temperature range beyond locally scoped bounds.
        (
            serde_json::json!({
                "v": 1,
                "command_id": "cmd-temp",
                "target": "climate-1/main/target_temperature",
                "value": 300,
                "expected_epoch": "boot-1",
                "expected_revision": "1"
            }),
            Some(ORIGIN),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        // Stale revision.
        (
            serde_json::json!({
                "v": 1,
                "command_id": "cmd-stale",
                "target": "dev-1/main/brightness",
                "value": 55,
                "expected_epoch": "boot-1",
                "expected_revision": "0"
            }),
            Some(ORIGIN),
            StatusCode::CONFLICT,
        ),
    ];
    for (body, origin, expected) in cases {
        let (status, response) = env.post_command(&session, body, origin).await;
        assert_eq!(status, expected, "{response}");
    }
    if let Some(Ok(frame)) = try_recv_frame(&mut board, Duration::from_millis(150)).await {
        panic!("unauthorized command should not relay: {frame:?}");
    }
}

#[tokio::test]
async fn revoked_grant_and_revoked_credential_and_replaced_board_stop_relaying() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    let mut board = env.connect_authorized_board().await;
    install_snapshot(&env, &mut board).await;
    let now_ms = env.clock.now_ms() as i64;
    send_frame(
        &mut board,
        &grant(
            OWNER,
            vec!["dev-1/main/brightness"],
            now_ms + 15 * 60 * 1000,
            now_ms + 5_000,
        ),
    )
    .await;

    // Revoke the grant: command is forbidden and no frame is relayed.
    send_frame(
        &mut board,
        &ReplicationFrame::new(
            "revoke-1",
            ReplicationBody::Authorize(AuthorizeBody::Revoked {
                grant_id: "00000000000000000000000000000001".to_string(),
                reason: "revoked".to_string(),
            }),
        ),
    )
    .await;
    let body = serde_json::json!({
        "v": 1,
        "command_id": "cmd-revoked-grant",
        "target": "dev-1/main/brightness",
        "value": 60,
        "expected_epoch": "boot-1",
        "expected_revision": "1"
    });
    let (status, _) = env.post_command(&session, body, Some(ORIGIN)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    if let Some(Ok(frame)) = try_recv_frame(&mut board, Duration::from_millis(100)).await {
        panic!("revoked grant should not relay: {frame:?}");
    }

    // Re-authorize, then replace the board connection: the old socket closes and only the
    // replacement receives subsequent commands.
    send_frame(
        &mut board,
        &grant(
            OWNER,
            vec!["dev-1/main/brightness"],
            now_ms + 15 * 60 * 1000,
            now_ms + 5_000,
        ),
    )
    .await;
    let mut replacement = env.connect_authorized_board().await;
    let _ = install_snapshot(&env, &mut replacement).await;
    let old_closed = try_recv_frame(&mut board, Duration::from_millis(200)).await;
    assert!(old_closed.is_none() || matches!(old_closed, Some(Err(_))));
    let now_ms = env.clock.now_ms() as i64;
    send_frame(
        &mut replacement,
        &grant(
            OWNER,
            vec!["dev-1/main/brightness"],
            now_ms + 15 * 60 * 1000,
            now_ms + 5_000,
        ),
    )
    .await;
    let body = serde_json::json!({
        "v": 1,
        "command_id": "cmd-replaced-1",
        "target": "dev-1/main/brightness",
        "value": 65,
        "expected_epoch": "boot-1",
        "expected_revision": "1"
    });
    let (status, _) = env.post_command(&session, body, Some(ORIGIN)).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    match recv_frame(&mut replacement).await.body {
        ReplicationBody::Command(command) => assert_eq!(command.command_id, "cmd-replaced-1"),
        other => panic!("unexpected replacement frame: {other:?}"),
    }
    if let Some(Ok(frame)) = try_recv_frame(&mut board, Duration::from_millis(100)).await {
        panic!("replaced board should not receive commands: {frame:?}");
    }

    // Revoking the device credential closes the live connection and rejects reconnect + commands.
    env.state.revoke_device_credential();
    let closed = try_recv_frame(&mut replacement, Duration::from_millis(250)).await;
    assert!(closed.is_none() || matches!(closed, Some(Err(_))));
    assert!(!env.state.board_connected());
    let body = serde_json::json!({
        "v": 1,
        "command_id": "cmd-after-revoke",
        "target": "dev-1/main/brightness",
        "value": 70,
        "expected_epoch": "boot-1",
        "expected_revision": "1"
    });
    let (status, _) = env.post_command(&session, body, Some(ORIGIN)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        env.connect_board(
            &[
                ("authorization", &format!("Bearer {HF_TOKEN}")),
                ("x-home-device-credential", DEVICE_CREDENTIAL),
                ("x-forwarded-user", "owner"),
            ],
            "",
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn offline_board_rejects_commands_and_never_replays_them() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    let body = serde_json::json!({
        "v": 1,
        "command_id": "cmd-offline",
        "target": "dev-1/main/brightness",
        "value": 80,
        "expected_epoch": "boot-1",
        "expected_revision": "1"
    });
    let (status, _) = env.post_command(&session, body.clone(), Some(ORIGIN)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    // Connect a board, install state and a live grant, then drop the board.
    let mut board = env.connect_authorized_board().await;
    install_snapshot(&env, &mut board).await;
    let now_ms = env.clock.now_ms() as i64;
    send_frame(
        &mut board,
        &grant(
            OWNER,
            vec!["dev-1/main/brightness"],
            now_ms + 15 * 60 * 1000,
            now_ms + 5_000,
        ),
    )
    .await;
    drop(board);
    support::wait_until("board disconnect", || !env.state.board_connected()).await;
    assert!(!env.state.board_connected());
    let (status, _) = env.post_command(&session, body, Some(ORIGIN)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    // Reconnect: the offline command is not queued/replayed. New connection gets only resync.
    let mut reconnected = env.connect_authorized_board().await;
    assert!(
        try_recv_frame(&mut reconnected, Duration::from_millis(150))
            .await
            .is_none()
    );
}

#[tokio::test]
async fn hvac_commands_have_a_stricter_minimum_interval_than_general_targets() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    let mut board = env.connect_authorized_board().await;
    install_snapshot(&env, &mut board).await;
    let now_ms = env.clock.now_ms() as i64;
    send_frame(
        &mut board,
        &grant(
            OWNER,
            vec!["climate-1/main/climate_mode", "dev-1/main/brightness"],
            now_ms + 15 * 60 * 1000,
            now_ms + 10_000,
        ),
    )
    .await;
    let climate = serde_json::json!({
        "v": 1,
        "command_id": "cmd-hvac-1",
        "target": "climate-1/main/climate_mode",
        "value": "heat",
        "expected_epoch": "boot-1",
        "expected_revision": "1"
    });
    let (status, _) = env.post_command(&session, climate, Some(ORIGIN)).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let _ = recv_frame(&mut board).await;
    // Result clears pending, but the HVAC target interval remains stricter (5 s).
    send_frame(
        &mut board,
        &ReplicationFrame::new(
            "result-hvac",
            ReplicationBody::Result(replication::ResultBody {
                command_id: "cmd-hvac-1".to_string(),
                status: "confirmed".to_string(),
            }),
        ),
    )
    .await;
    env.clock.advance(1_000);
    let climate2 = serde_json::json!({
        "v": 1,
        "command_id": "cmd-hvac-2",
        "target": "climate-1/main/climate_mode",
        "value": "off",
        "expected_epoch": "boot-1",
        "expected_revision": "1"
    });
    let (status, _) = env.post_command(&session, climate2, Some(ORIGIN)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    env.clock.advance(5_000);
    let climate3 = serde_json::json!({
        "v": 1,
        "command_id": "cmd-hvac-3",
        "target": "climate-1/main/climate_mode",
        "value": "off",
        "expected_epoch": "boot-1",
        "expected_revision": "1"
    });
    let (status, _) = env.post_command(&session, climate3, Some(ORIGIN)).await;
    assert_eq!(status, StatusCode::ACCEPTED);
}

async fn get_with_session(
    env: &TestEnv,
    path: &str,
    session: Option<&(String, String)>,
) -> (StatusCode, HeaderMap) {
    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header("host", format!("localhost:{}", env.server.port));
    if let Some(session) = session {
        builder = builder.header("cookie", &session.0);
    }
    let (status, headers, _) = env.send(builder.body(Body::empty()).unwrap()).await;
    (status, headers)
}

#[tokio::test]
async fn snapshot_shelly_grid_channel_header_requires_explicit_config() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    let mut board = env.connect_authorized_board().await;
    install_snapshot(&env, &mut board).await;
    let (status, headers) = get_with_session(&env, "/v1/snapshot", Some(&session)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !headers.contains_key("x-home-shelly-grid-channel"),
        "unconfigured Space must not expose a grid channel"
    );
}

#[tokio::test]
async fn snapshot_shelly_grid_channel_header_only_on_authenticated_success() {
    for (channel, expected) in [
        (ShellyGridChannel::Zero, "0"),
        (ShellyGridChannel::One, "1"),
    ] {
        let env = TestEnv::with_config(|config| {
            config.shelly_grid_channel = Some(channel);
        })
        .await;

        let (status, headers) = get_with_session(&env, "/v1/snapshot", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(!headers.contains_key("x-home-shelly-grid-channel"));

        let session = env.login().await;
        let (status, headers) = get_with_session(&env, "/v1/snapshot", Some(&session)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(!headers.contains_key("x-home-shelly-grid-channel"));

        let mut board = env.connect_authorized_board().await;
        install_snapshot(&env, &mut board).await;
        let (status, headers) = get_with_session(&env, "/v1/snapshot", Some(&session)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.contains_key("x-home-event-id"));
        assert_eq!(
            headers
                .get("x-home-shelly-grid-channel")
                .and_then(|value| value.to_str().ok()),
            Some(expected)
        );

        let (status, headers) = get_with_session(&env, "/v1/session", Some(&session)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!headers.contains_key("x-home-shelly-grid-channel"));

        let (status, headers) = get_with_session(&env, "/index.html", None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!headers.contains_key("x-home-shelly-grid-channel"));
    }
}

fn meter_fixture(at: i64) -> (Vec<Device>, Vec<Descriptor>, Vec<Observation>) {
    let (mut devices, _, _) = test_devices_and_descriptors();
    let mut descriptors = Vec::new();
    let mut observations = Vec::new();
    for (index, device) in devices.iter_mut().enumerate() {
        device.name = format!("Shelly Pro EM channel {index}");
        device.area_id = None;
        for (i, kind) in ["power_flow", "energy", "energy_returned"]
            .iter()
            .enumerate()
        {
            let target = format!("{:032x}", 3 * index + i + 1);
            let unit = if i == 0 { "W" } else { "Wh" };
            let mut field = descriptor(&device.id, &target, kind, unit, None, None, None);
            field.access = "read".to_owned();
            descriptors.push(field);
            observations.push(Observation {
                device_id: device.id.clone(),
                target,
                value: TypedValue::Int(100 * (1 + observations.len() as i64)),
                quality: "confirmed".to_owned(),
                observed_utc_ms: at,
                revision: rev("1"),
                desired: None,
                pending_command_id: None,
            });
        }
    }
    (devices, descriptors, observations)
}

#[tokio::test]
async fn rolling_meter_history_is_bound_to_the_authenticated_filtered_epoch() {
    let env = TestEnv::with_config(|config| {
        config.shelly_grid_channel = Some(ShellyGridChannel::Zero);
        config.meter_history = true;
        config.remote_control_enabled = false;
    })
    .await;
    let mut board = env.connect_authorized_board().await;
    let now = env.clock.now_ms() as i64;
    let (devices, fields, mut readings) = meter_fixture(now);
    let request = |session: &(String, String), target: usize, epoch: &str| {
        let path = format!(
            "/v1/history?capability={target:032x}&start_utc_ms={now}&end_utc_ms={}&resolution=raw",
            now + 120_000
        );
        Request::builder()
            .uri(path)
            .header("host", format!("localhost:{}", env.server.port))
            .header("cookie", &session.0)
            .header("x-home-meter-history", epoch)
            .body(Body::empty())
            .unwrap()
    };
    send_frame(&mut board, &hello("scope-1", "1")).await;
    let snapshot = snapshot_part("day", 1, "scope-1", "1", devices, fields, readings.clone());
    send_frame(&mut board, &snapshot).await;
    send_frame(&mut board, &snapshot_end("day", "scope-1", "1", 1)).await;
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Ack(_)
    ));

    env.clock.advance(60_000);
    for (n, index) in [1, 2, 4].into_iter().enumerate() {
        let reading = &mut readings[index];
        reading.value = TypedValue::Int(800 + n as i64);
        reading.observed_utc_ms = now + 60_000;
        reading.revision = rev("2");
        let change = ReplicationFrame::new(
            "meter",
            ReplicationBody::Delta(DeltaBody {
                epoch: "scope-1".into(),
                revision: rev(&(n + 2).to_string()),
                changes: vec![DeltaChange::Observation(reading.clone())],
            }),
        );
        send_frame(&mut board, &change).await;
        assert!(matches!(
            recv_frame(&mut board).await.body,
            ReplicationBody::Ack(_)
        ));
    }
    // Nothing was connected in the browser during the two polls.
    let session = env.login().await;
    let (status, headers, body) = env.send(request(&session, 2, "scope-1")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["cache-control"], "no-store");
    let data: serde_json::Value = serde_json::from_slice(&body).unwrap();
    support::validate_with_schema("api-responses.schema.json", &data).unwrap();
    assert_eq!(
        data["rows"],
        serde_json::json!([
            {"value":200,"ts_utc_ms":now,"quality":"confirmed"},
            {"value":800,"ts_utc_ms":now+60_000,"quality":"confirmed"}
        ])
    );
    let (_, headers) = get_with_session(&env, "/v1/snapshot", Some(&session)).await;
    assert_eq!(headers["x-home-meter-history"], "scope-1");
    let (_, public) = get_with_session(&env, "/v1/snapshot", None).await;
    assert!(!public.contains_key("x-home-meter-history"));
    for (target, wh) in [(5, 802), (3, 801)] {
        let (_, _, bytes) = env.send(request(&session, target, "scope-1")).await;
        let data: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(data["rows"][1]["value"], wh);
    }
    let mut unscoped = request(&session, 2, "scope-1");
    unscoped.headers_mut().remove("x-home-meter-history");
    assert_eq!(env.send(unscoped).await.0, StatusCode::CONFLICT);
    for params in [
        "end_utc_ms=90000000&resolution=raw",
        "end_utc_ms=1000&resolution=1h",
        "end_utc_ms=1000&resolution=raw&cursor=next",
    ] {
        let mut invalid = request(&session, 2, "scope-1");
        *invalid.uri_mut() = format!("/v1/history?capability={:032x}&start_utc_ms=0&{params}", 2)
            .parse()
            .unwrap();
        assert_eq!(env.send(invalid).await.0, StatusCode::BAD_REQUEST);
    }
    assert_eq!(
        get_with_session(&env, "/v1/history", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get_with_session(&env, "/v1/history", Some(&session))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    for target in [1, 4, 6, 9] {
        assert_eq!(
            env.send(request(&session, target, "scope-1")).await.0,
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(
        env.send(request(&session, 2, "old")).await.0,
        StatusCode::CONFLICT
    );
    send_frame(&mut board, &hello("scope-2", "1")).await;
    let (devices, fields, readings) = meter_fixture(now + 60_000);
    send_frame(
        &mut board,
        &snapshot_part("new", 1, "scope-2", "1", devices, fields, readings),
    )
    .await;
    send_frame(&mut board, &snapshot_end("new", "scope-2", "1", 1)).await;
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Ack(_)
    ));
    let (status, _, body) = env.send(request(&session, 2, "scope-2")).await;
    assert_eq!(status, StatusCode::OK);
    let data: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        data["rows"],
        serde_json::json!([
            {"value":200,"ts_utc_ms":now+60_000,"quality":"confirmed"}
        ])
    );

    // Same epoch, different inventory: a writeable or cross-instance
    // capability must not retain or expose the previous binding.
    for mode in ["writeable", "different-instance", "missing"] {
        let (mut devices, mut fields, readings) = meter_fixture(now + 60_000);
        match mode {
            "writeable" => fields[1].access = "read_write".into(),
            "different-instance" => devices[1].instance_id = "another".into(),
            _ => {
                fields.remove(4);
            }
        }
        send_frame(
            &mut board,
            &snapshot_part(mode, 1, "scope-2", "1", devices, fields, readings),
        )
        .await;
        send_frame(&mut board, &snapshot_end(mode, "scope-2", "1", 1)).await;
        assert!(matches!(
            recv_frame(&mut board).await.body,
            ReplicationBody::Ack(_)
        ));
        let (status, headers) = get_with_session(&env, "/v1/snapshot", Some(&session)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!headers.contains_key("x-home-meter-history"), "{mode}");
        assert_eq!(
            env.send(request(&session, 2, "scope-2")).await.0,
            StatusCode::NOT_FOUND
        );
    }
}

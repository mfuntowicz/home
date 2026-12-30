use home_http::{connect, ipc_client, replication, tls};

#[path = "connect_relay/janitor.rs"]
mod janitor;
mod support;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::HeaderMap;
use connect::{ConnectConfig, ConnectError, HeartbeatTracker, ReconnectBackoff};
use futures_util::{SinkExt as _, StreamExt as _};
use ipc_client::{Area, Descriptor, Device, Observation, Revision, TypedValue};
use replication::{
    Clock as _, FixedClock, MAX_FRAME_BYTES, ReplicationBody, ReplicationFrame, encode_frame,
    parse_frame,
};
use support::read_fixture;
use support::space_http::tls_root_store;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::mpsc;
use tokio_rustls::server::TlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::server::{
    Request as WsRequest, Response as WsResponse,
};
use tokio_tungstenite::tungstenite::protocol::{Message, WebSocketConfig};

const CERT_PEM: &[u8] = include_bytes!("fixtures/localhost.pem");
const KEY_PEM: &[u8] = include_bytes!("fixtures/localhost-key.pem");
const HF_TOKEN: &str = "hf_test_space_access_token_123456";
const DEVICE_CREDENTIAL: &str = "test-device-credential-123456";

type ServerWs = WebSocketStream<TlsStream<TcpStream>>;

struct MockWssConn {
    ws: ServerWs,
    headers: HeaderMap,
}

struct MockWssServer {
    port: u16,
    conns_rx: mpsc::UnboundedReceiver<MockWssConn>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockWssServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn mock_wss_server() -> MockWssServer {
    mock_wss_server_with_janitor(&[]).await
}

async fn mock_wss_server_with_janitor(versions: &'static [&'static str]) -> MockWssServer {
    let tcp = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock wss");
    let port = tcp.local_addr().unwrap().port();
    let config = tls::server_config(CERT_PEM, KEY_PEM).expect("server tls");
    let acceptor = tokio_rustls::server::TlsAcceptor::from(Arc::new(config));
    let (tx, rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = tcp.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let headers = Arc::new(Mutex::new(HeaderMap::new()));
                let captured = headers.clone();
                let ws_config = WebSocketConfig::default()
                    .max_message_size(Some(MAX_FRAME_BYTES))
                    .max_frame_size(Some(MAX_FRAME_BYTES));
                let ws = match tokio_tungstenite::accept_hdr_async_with_config(
                    tls,
                    move |request: &WsRequest, mut response: WsResponse| {
                        *captured.lock().expect("headers lock") = request.headers().clone();
                        for version in versions {
                            response
                                .headers_mut()
                                .append("x-home-janitor", version.parse().unwrap());
                        }
                        Ok(response)
                    },
                    Some(ws_config),
                )
                .await
                {
                    Ok(ws) => ws,
                    Err(_) => return,
                };
                let headers = headers.lock().expect("headers lock").clone();
                let _ = tx.send(MockWssConn { ws, headers });
            });
        }
    });
    MockWssServer {
        port,
        conns_rx: rx,
        task,
    }
}

impl MockWssServer {
    async fn next_conn(&mut self) -> MockWssConn {
        tokio::time::timeout(Duration::from_secs(3), self.conns_rx.recv())
            .await
            .expect("timed out waiting for mock WSS connection")
            .expect("mock WSS channel closed")
    }
}

async fn send_frame(ws: &mut ServerWs, frame: &ReplicationFrame) {
    let bytes = encode_frame(frame).expect("encode frame");
    let text = String::from_utf8(bytes).expect("utf8");
    ws.send(Message::text(text))
        .await
        .expect("send server ws frame");
}

async fn recv_message(ws: &mut ServerWs) -> Message {
    loop {
        let message = tokio::time::timeout(Duration::from_secs(3), ws.next())
            .await
            .expect("timed out waiting for client ws frame")
            .expect("client ws stream closed")
            .expect("client ws error");
        match message {
            Message::Text(_) | Message::Binary(_) => return message,
            Message::Ping(_) | Message::Pong(_) => continue,
            Message::Close(frame) => panic!("unexpected close: {frame:?}"),
            Message::Frame(_) => continue,
        }
    }
}

async fn recv_frame(ws: &mut ServerWs) -> ReplicationFrame {
    parse_frame(&recv_message(ws).await.into_data()).expect("valid schema frame")
}

struct RawBoard {
    path: PathBuf,
    listener: UnixListener,
}

impl RawBoard {
    fn new(name: &str) -> Self {
        let path = support::unique_socket_path(name);
        let listener = UnixListener::bind(&path).expect("bind mock Unix socket");
        Self { path, listener }
    }

    async fn accept(&self) -> UnixStream {
        tokio::time::timeout(Duration::from_secs(3), self.listener.accept())
            .await
            .expect("connector did not open Unix socket")
            .expect("Unix socket accept")
            .0
    }
}

impl Drop for RawBoard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

async fn send_board(board: &mut UnixStream, frame: &ReplicationFrame) {
    let payload = encode_frame(frame).unwrap();
    board.write_u32(payload.len() as u32).await.unwrap();
    board.write_all(&payload).await.unwrap();
}

async fn recv_board(board: &mut UnixStream) -> ReplicationFrame {
    tokio::time::timeout(Duration::from_secs(3), async {
        let length = board.read_u32().await.unwrap() as usize;
        assert!((1..=MAX_FRAME_BYTES).contains(&length));
        let mut payload = vec![0; length];
        board.read_exact(&mut payload).await.unwrap();
        parse_frame(&payload).expect("raw replication frame on remote.sock")
    })
    .await
    .expect("missing Space frame")
}

fn fixture(name: &str) -> ReplicationFrame {
    parse_frame(&read_fixture(&format!("replication/valid/{name}.json"))).unwrap()
}

fn rev(value: &str) -> Revision {
    Revision::parse(value).unwrap()
}

fn board_snapshot_part(
    snapshot_id: &str,
    part: i64,
    epoch: &str,
    revision: &str,
) -> ReplicationFrame {
    let areas = if part == 1 {
        vec![Area {
            id: "living-room".to_string(),
            name: "Living room".to_string(),
            parent_id: None,
        }]
    } else {
        Vec::new()
    };
    let devices = if part == 1 {
        vec![Device {
            id: "dev-1".to_string(),
            instance_id: "inst-1".to_string(),
            name: "Living room lamp".to_string(),
            area_id: Some("living-room".to_string()),
            available: true,
        }]
    } else {
        Vec::new()
    };
    let descriptors = if part == 1 {
        vec![Descriptor {
            device_id: "dev-1".to_string(),
            target: "dev-1/main/brightness".to_string(),
            kind: "brightness".to_string(),
            unit: "percent".to_string(),
            access: "read_write".to_string(),
            min: Some(0),
            max: Some(100),
            step: Some(1),
            precision: Some(0),
            enum_values: None,
        }]
    } else {
        Vec::new()
    };
    let observations = if part == 2 {
        vec![Observation {
            device_id: "dev-1".to_string(),
            target: "dev-1/main/brightness".to_string(),
            value: TypedValue::Int(41),
            quality: "confirmed".to_string(),
            observed_utc_ms: 1_766_352_000_000,
            revision: rev(revision),
            desired: None,
            pending_command_id: None,
        }]
    } else {
        Vec::new()
    };
    ReplicationFrame::new(
        format!("board-part-{part}"),
        ReplicationBody::SnapshotPart(replication::SnapshotPartBody {
            snapshot_id: snapshot_id.to_string(),
            part,
            epoch: epoch.to_string(),
            revision: rev(revision),
            areas,
            devices,
            descriptors,
            observations,
        }),
    )
}

async fn greeting(board: &mut UnixStream, ws: &mut ServerWs, epoch: &str, revision: &str) {
    let frames = [
        ReplicationFrame::new(
            "board-hello",
            ReplicationBody::Hello(replication::HelloBody {
                instance_id: "actual-board".to_string(),
                epoch: epoch.to_string(),
                revision: rev(revision),
            }),
        ),
        board_snapshot_part("snap", 1, epoch, revision),
        board_snapshot_part("snap", 2, epoch, revision),
        ReplicationFrame::new(
            "board-end",
            ReplicationBody::SnapshotEnd(replication::SnapshotEndBody {
                snapshot_id: "snap".to_string(),
                epoch: epoch.to_string(),
                revision: rev(revision),
                parts: 2,
            }),
        ),
    ];
    for frame in frames {
        send_board(board, &frame).await;
        assert_eq!(recv_frame(ws).await, frame);
    }
}

fn make_config(
    port: u16,
    board_socket: PathBuf,
    trust_roots: Option<rustls::RootCertStore>,
) -> ConnectConfig {
    ConnectConfig {
        endpoint: url::Url::parse(&format!("wss://localhost:{port}/v1/connect")).unwrap(),
        board_socket,
        instance_id: "home-board-1".to_string(),
        forwarded_user: "owner".to_string(),
        hf_token: HF_TOKEN.to_string(),
        device_credential: DEVICE_CREDENTIAL.to_string(),
        trust_roots,
        allow_test_endpoint: true,
        heartbeat_interval_ms: 1_000,
        offline_after_ms: 5_000,
        reconnect_min_ms: 50,
        reconnect_max_ms: 200,
        clock: Arc::new(FixedClock::new(1_760_000_000_000)),
        weather: None,
        history_dir: None,
        shelly_grid_channel: None,
        dns_counters: None,
        janitor_socket: None,
    }
}

#[tokio::test]
async fn history_requires_private_paths_and_bilateral_negotiation() {
    let mut server = mock_wss_server().await;
    let board = RawBoard::new("history-legacy");
    let mut config = make_config(server.port, board.path.clone(), Some(tls_root_store()));
    config.dns_counters = Some("relative".into());
    assert!(config.validate().is_err());
    config.dns_counters = Some(board.path.with_extension("counters.json"));
    config.history_dir = Some("relative".into());
    assert!(config.validate().is_err());
    // Missing local inputs may not interrupt live filtered replication.
    config.history_dir = Some(board.path.with_extension("missing"));
    let task = tokio::spawn(async move { connect::run_session(&config).await });
    let mut conn = server.next_conn().await;
    assert_eq!(conn.headers["x-home-history"], "1");
    assert_eq!(conn.headers["x-home-dns-history"], "1");
    assert!(!conn.headers.contains_key("x-home-shelly-grid-channel"));
    let mut peer = board.accept().await;
    greeting(&mut peer, &mut conn.ws, "boot-1", "1").await;
    let heartbeat = fixture("heartbeat");
    send_board(&mut peer, &heartbeat).await;
    assert_eq!(recv_frame(&mut conn.ws).await, heartbeat);
    // Neither the extension nor a binary lookalike is ever a board command.
    conn.ws
        .send(Message::binary(b"history:1\n{}".to_vec()))
        .await
        .unwrap();
    assert!(matches!(
        task.await.unwrap(),
        Err(ConnectError::Protocol(_))
    ));
    assert!(peer.read_u32().await.is_err());
}

#[tokio::test]
async fn history_keeps_sampling_until_the_next_secure_upgrade_finishes() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let board = RawBoard::new("history-upgrade");
    let mut config = make_config(
        server.local_addr().unwrap().port(),
        board.path.clone(),
        Some(tls_root_store()),
    );
    config.shelly_grid_channel = Some(home_http::space::ShellyGridChannel::Zero);
    config.history_dir = Some(board.path.with_extension("missing"));
    let task = tokio::spawn(connect::run_with_config(config));
    let mut first = board.accept().await;
    drop(server.accept().await.unwrap());
    let mut passive = board.accept().await;
    assert!(first.read_u32().await.is_err());
    // The TCP peer is up, but a delayed TLS handshake isn't a new Space
    // session. The passive board reader must still consume local frames.
    let _handshake = tokio::time::timeout(Duration::from_secs(2), server.accept())
        .await
        .unwrap()
        .unwrap();
    send_board(&mut passive, &fixture("heartbeat")).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(50), passive.read_u32())
            .await
            .is_err()
    );
    task.abort();
}

#[tokio::test]
async fn connect_mode_wss_handshake_authenticates_with_headers_and_no_compression() {
    let mut server = mock_wss_server().await;
    let board = RawBoard::new("connect-auth");
    let config = make_config(server.port, board.path.clone(), Some(tls_root_store()));
    let expected_forwarded_user = config.forwarded_user.clone();
    let task = tokio::spawn(async move { connect::run_session(&config).await });
    let conn = server.next_conn().await;
    let auth = conn
        .headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .expect("authorization header");
    assert_eq!(auth, format!("Bearer {HF_TOKEN}"));
    assert_eq!(
        conn.headers
            .get("x-home-device-credential")
            .and_then(|value| value.to_str().ok()),
        Some(DEVICE_CREDENTIAL)
    );
    let forwarded: Vec<_> = conn.headers.get_all("x-forwarded-user").iter().collect();
    assert_eq!(
        forwarded.len(),
        1,
        "expected exactly one x-forwarded-user header"
    );
    assert_eq!(
        forwarded[0].to_str().ok(),
        Some(expected_forwarded_user.as_str())
    );
    assert!(conn.headers.get("origin").is_none());
    assert!(!conn.headers.contains_key("sec-websocket-extensions"));
    assert!(!conn.headers.contains_key("x-home-weather"));
    assert_eq!(
        conn.headers
            .get("host")
            .and_then(|value| value.to_str().ok()),
        Some(format!("localhost:{}", server.port).as_str())
    );
    let mut conn = conn;
    let mut peer = board.accept().await;
    greeting(&mut peer, &mut conn.ws, "boot-1", "1").await;
    // The first board-bound frame must be the actual Space acknowledgement,
    // not a connector-generated IPC snapshot request.
    let ack = fixture("ack");
    send_frame(&mut conn.ws, &ack).await;
    assert_eq!(recv_board(&mut peer).await, ack);
    task.abort();
}

#[tokio::test]
async fn weather_stays_local_if_the_space_does_not_negotiate_it() {
    let mut server = mock_wss_server().await;
    let board = RawBoard::new("weather-legacy");
    let mut config = make_config(server.port, board.path.clone(), Some(tls_root_store()));
    let (_tx, rx) = tokio::sync::watch::channel(home_http::weather::Weather {
        city: "Lyon".into(),
        updated_utc_ms: None,
        days: vec![],
    });
    config.weather = Some(rx);
    let task = tokio::spawn(async move { connect::run_session(&config).await });
    let mut conn = server.next_conn().await;
    assert_eq!(conn.headers["x-home-weather"], "1");
    let mut peer = board.accept().await;
    // This server does not acknowledge the extension: only v1 device frames
    // may appear, including after hello and between snapshot parts.
    greeting(&mut peer, &mut conn.ws, "boot-1", "1").await;
    task.abort();
}

#[tokio::test]
async fn connect_relays_resync_command_and_result_and_handles_sleep_restart_snapshot_recovery() {
    let mut server = mock_wss_server().await;
    let board = RawBoard::new("connect-relay");
    let config = make_config(server.port, board.path.clone(), Some(tls_root_store()));
    let task = tokio::spawn(async move { connect::run_session(&config).await });
    let mut conn = server.next_conn().await;
    let mut peer = board.accept().await;
    greeting(&mut peer, &mut conn.ws, "boot-1", "1").await;

    for reason in [
        replication::ResyncReason::Reconnect,
        replication::ResyncReason::Gap,
        replication::ResyncReason::StaleEpoch,
    ] {
        let resync = ReplicationFrame::new(
            "space-request",
            ReplicationBody::Resync(replication::ResyncBody {
                reason,
                last_epoch: Some("boot-1".to_string()),
                last_revision: Some(rev("1")),
            }),
        );
        send_frame(&mut conn.ws, &resync).await;
        assert_eq!(recv_board(&mut peer).await, resync);
    }
    greeting(&mut peer, &mut conn.ws, "boot-2", "2").await;
    for frame in [fixture("ack"), fixture("heartbeat"), fixture("authorize")] {
        send_frame(&mut conn.ws, &frame).await;
        assert_eq!(recv_board(&mut peer).await, frame);
    }
    let grant = ReplicationFrame::new(
        "board-grant",
        ReplicationBody::Authorize(replication::AuthorizeBody::Grant {
            grant_id: "00000000000000000000000000000001".to_string(),
            principal_id: "local-owner".to_string(),
            policy_version: "v1".to_string(),
            scope: vec!["dev-1/main/brightness".to_string()],
            expires_utc_ms: 1_760_000_900_000,
            freshness_token: "00000000000000000000000000000002".to_string(),
            freshness_expires_utc_ms: 1_760_000_010_000,
        }),
    );
    for frame in [fixture("heartbeat"), fixture("delta"), grant] {
        send_board(&mut peer, &frame).await;
        assert_eq!(recv_frame(&mut conn.ws).await, frame);
    }
    let command = ReplicationFrame::new(
        "space-command-1",
        ReplicationBody::Command(replication::CommandBody {
            grant_id: "00000000000000000000000000000001".to_string(),
            freshness_token: "00000000000000000000000000000002".to_string(),
            command_id: "cmd-1".to_string(),
            target: "dev-1/main/brightness".to_string(),
            value: TypedValue::Int(70),
            expected_epoch: "boot-2".to_string(),
            expected_revision: rev("2"),
        }),
    );
    send_frame(&mut conn.ws, &command).await;
    assert_eq!(recv_board(&mut peer).await, command);
    for status in ["submitted", "confirmed"] {
        let frame = ReplicationFrame::new(
            format!("result-{status}"),
            ReplicationBody::Result(replication::ResultBody {
                command_id: "cmd-1".to_string(),
                status: status.to_string(),
            }),
        );
        send_board(&mut peer, &frame).await;
        assert_eq!(recv_frame(&mut conn.ws).await, frame);
    }
    let revoked = ReplicationFrame::new(
        "revoke",
        ReplicationBody::Authorize(replication::AuthorizeBody::Revoked {
            grant_id: "00000000000000000000000000000001".to_string(),
            reason: "expired".to_string(),
        }),
    );
    send_board(&mut peer, &revoked).await;
    assert_eq!(recv_frame(&mut conn.ws).await, revoked);

    // Closing the server connection ends the session (simulating sleep/restart); the next
    // session reconnects and recovers a fresh snapshot with the next revision.
    drop(conn);
    assert!(
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    let config = make_config(server.port, board.path.clone(), Some(tls_root_store()));
    let second_task = tokio::spawn(async move { connect::run_session(&config).await });
    let mut server_conn = server.next_conn().await;
    let mut second_peer = board.accept().await;
    greeting(&mut second_peer, &mut server_conn.ws, "boot-3", "3").await;
    let resync = ReplicationFrame::new(
        "restart",
        ReplicationBody::Resync(replication::ResyncBody {
            reason: replication::ResyncReason::Reconnect,
            last_epoch: None,
            last_revision: None,
        }),
    );
    send_frame(&mut server_conn.ws, &resync).await;
    assert_eq!(recv_board(&mut second_peer).await, resync);
    second_task.abort();
}

#[tokio::test]
async fn relay_rejects_wrong_directions_and_invalid_lengths_before_forwarding() {
    let mut server = mock_wss_server().await;
    let board = RawBoard::new("connect-deny");
    for case in [
        "forged-hello",
        "board-command",
        "zero",
        "oversize",
        "malformed",
    ] {
        let config = make_config(server.port, board.path.clone(), Some(tls_root_store()));
        let task = tokio::spawn(async move { connect::run_session(&config).await });
        let mut conn = server.next_conn().await;
        let mut peer = board.accept().await;
        match case {
            "forged-hello" => send_frame(&mut conn.ws, &fixture("hello")).await,
            "board-command" => send_board(&mut peer, &fixture("command")).await,
            "zero" => peer.write_u32(0).await.unwrap(),
            "oversize" => peer.write_u32(MAX_FRAME_BYTES as u32 + 1).await.unwrap(),
            "malformed" => peer.write_all(b"\0\0\0\x02{}").await.unwrap(),
            _ => unreachable!(),
        }
        let outcome = tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(outcome, Err(ConnectError::Protocol(_))),
            "{case}: {outcome:?}"
        );
        if case == "forged-hello" {
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        } else {
            assert!(!matches!(
                conn.ws.next().await,
                Some(Ok(Message::Text(_) | Message::Binary(_)))
            ));
        }
    }
}

#[tokio::test]
async fn partial_board_read_is_not_cancelled_by_space_traffic() {
    let mut server = mock_wss_server().await;
    let board = RawBoard::new("connect-partial");
    let config = make_config(server.port, board.path.clone(), Some(tls_root_store()));
    let task = tokio::spawn(async move { connect::run_session(&config).await });
    let mut conn = server.next_conn().await;
    let mut peer = board.accept().await;
    let frame = fixture("hello");
    let bytes = encode_frame(&frame).unwrap();
    peer.write_u32(bytes.len() as u32).await.unwrap();
    peer.write_all(&bytes[..3]).await.unwrap();
    let heartbeat = fixture("heartbeat");
    conn.ws
        .send(Message::binary(encode_frame(&heartbeat).unwrap()))
        .await
        .unwrap();
    assert_eq!(recv_board(&mut peer).await, heartbeat);
    peer.write_all(&bytes[3..]).await.unwrap();
    assert_eq!(recv_frame(&mut conn.ws).await, frame);
    task.abort();
}

#[tokio::test]
async fn connect_rejects_untrusted_roots_and_hostname_mismatch() {
    let mut server = mock_wss_server().await;
    let board = RawBoard::new("connect-tls");

    // No trust anchors: TLS verification fails.
    let config = make_config(
        server.port,
        board.path.clone(),
        Some(rustls::RootCertStore::empty()),
    );
    let error = connect::run_session(&config)
        .await
        .expect_err("untrusted root");
    assert!(
        matches!(
            error,
            ConnectError::Tls(_) | ConnectError::Io(_) | ConnectError::WebSocket(_)
        ),
        "unexpected error: {error:?}"
    );

    // Trusted root but hostname mismatch: ServerName is 127.0.0.1, certificate is localhost.
    let mut bad_host = make_config(server.port, board.path.clone(), Some(tls_root_store()));
    bad_host.endpoint =
        url::Url::parse(&format!("wss://127.0.0.1:{}/v1/connect", server.port)).unwrap();
    let error = connect::run_session(&bad_host)
        .await
        .expect_err("hostname mismatch");
    assert!(
        matches!(
            error,
            ConnectError::Tls(_) | ConnectError::Io(_) | ConnectError::WebSocket(_)
        ),
        "unexpected error: {error:?}"
    );
    // The mock server may have seen a failed TLS handshake but no valid WebSocket session.
    assert!(
        server
            .next_conn_timeout(Duration::from_millis(100))
            .await
            .is_none()
    );
}

impl MockWssServer {
    async fn next_conn_timeout(&mut self, timeout: Duration) -> Option<MockWssConn> {
        tokio::time::timeout(timeout, self.conns_rx.recv())
            .await
            .ok()
            .flatten()
    }
}

#[tokio::test]
async fn connect_config_sets_tls13_no_early_data_and_production_endpoint_rules() {
    let config = ConnectConfig {
        endpoint: url::Url::parse("wss://space.hf.space/v1/connect").unwrap(),
        board_socket: PathBuf::from("/run/homed/remote.sock"),
        instance_id: "home-board-1".to_string(),
        forwarded_user: "owner".to_string(),
        hf_token: HF_TOKEN.to_string(),
        device_credential: DEVICE_CREDENTIAL.to_string(),
        trust_roots: None,
        allow_test_endpoint: false,
        heartbeat_interval_ms: 15_000,
        offline_after_ms: 45_000,
        reconnect_min_ms: 1_000,
        reconnect_max_ms: 60_000,
        clock: Arc::new(FixedClock::new(0)),
        weather: None,
        history_dir: None,
        shelly_grid_channel: None,
        dns_counters: None,
        janitor_socket: None,
    };
    config.validate().expect("valid production config");
    let tls = config.tls_config().expect("tls config");
    assert!(!tls.enable_early_data);
    assert!(
        tls.crypto_provider()
            .cipher_suites
            .iter()
            .all(|suite| matches!(suite, rustls::SupportedCipherSuite::Tls13(_)))
    );

    let mut bad_port = config.clone();
    bad_port.endpoint = url::Url::parse("wss://space.hf.space:8443/v1/connect").unwrap();
    assert!(bad_port.validate().is_err());
    let mut bad_scheme = config.clone();
    bad_scheme.endpoint = url::Url::parse("ws://space.hf.space/v1/connect").unwrap();
    assert!(bad_scheme.validate().is_err());
    let mut query = config.clone();
    query.endpoint = url::Url::parse("wss://space.hf.space/v1/connect?token=secret").unwrap();
    assert!(query.validate().is_err());
    let mut empty_user = config.clone();
    empty_user.forwarded_user.clear();
    assert!(empty_user.validate().is_err());
    let mut control_user = config.clone();
    control_user.forwarded_user = "bad\nuser".to_string();
    assert!(control_user.validate().is_err());
    let mut space_user = config.clone();
    space_user.forwarded_user = "bad user".to_string();
    assert!(space_user.validate().is_err());
    let mut oversize_user = config.clone();
    oversize_user.forwarded_user = "a".repeat(257);
    assert!(oversize_user.validate().is_err());
    let mut max_user = config.clone();
    max_user.forwarded_user = "a".repeat(256);
    assert!(max_user.validate().is_ok());
    let mut same = config;
    same.device_credential = same.hf_token.clone();
    assert!(same.validate().is_err());
}

#[tokio::test]
async fn connect_offline_timeout_and_backoff_helpers_are_bounded() {
    let clock = FixedClock::new(1_000);
    let mut tracker = HeartbeatTracker::new(clock.now_ms(), 15_000, 45_000);
    clock.advance(44_999);
    assert!(!tracker.is_offline(clock.now_ms()));
    clock.advance(1);
    assert!(tracker.is_offline(clock.now_ms()));
    assert!(tracker.heartbeat_due(clock.now_ms()));
    tracker.mark_valid(clock.now_ms());
    assert!(!tracker.is_offline(clock.now_ms()));

    let mut backoff = ReconnectBackoff::new(1_000, 60_000);
    let mut previous = 0;
    for _ in 0..8 {
        let delay = backoff.next_delay(0.5).as_millis() as u64;
        assert!((1_000..=60_000).contains(&delay));
        assert!(delay >= previous);
        previous = delay;
    }
    backoff.reset();
    assert_eq!(backoff.attempt(), 0);
}

#[tokio::test]
async fn connect_marks_connection_offline_after_silent_frame_budget() {
    let mut server = mock_wss_server().await;
    let board = RawBoard::new("connect-offline");
    let mut config = make_config(server.port, board.path.clone(), Some(tls_root_store()));
    config.heartbeat_interval_ms = 50;
    config.offline_after_ms = 200;
    let task = tokio::spawn(async move { connect::run_session(&config).await });
    let mut conn = server.next_conn().await;
    let mut peer = board.accept().await;
    greeting(&mut peer, &mut conn.ws, "boot-1", "1").await;
    let outcome = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("session should time out")
        .expect("session task");
    assert!(
        matches!(outcome, Err(ConnectError::Offline)),
        "unexpected outcome: {outcome:?}"
    );
}

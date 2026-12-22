#[path = "../src/ipc_client.rs"]
mod ipc_client;
mod support;

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ipc_client::{
    BoardEvent, CommandBody, DiscoveryBody, Envelope, EnvelopeBody, EnvelopeKind, IpcCallError,
    IpcClient, IpcConfig, Observation, ResultBody, Revision, SnapshotBody, TypedValue,
};
use support::{wait_for_connections, wait_until, FrameHandler, MockBoard, MockPeer};

fn test_config(path: PathBuf, timeout_ms: u64) -> IpcConfig {
    let mut config = IpcConfig::new(path);
    config.request_timeout = Duration::from_millis(timeout_ms);
    config.reconnect_min = Duration::from_millis(10);
    config.reconnect_max = Duration::from_millis(40);
    config
}

async fn next_peer(rx: &mut tokio::sync::mpsc::UnboundedReceiver<MockPeer>) -> MockPeer {
    tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timed out waiting for mock peer")
        .expect("mock peer channel closed")
}

fn revision(value: &str) -> Revision {
    Revision::parse(value).expect("valid test revision")
}

fn snapshot_envelope(
    request_id: &str,
    snapshot_id: &str,
    part: i64,
    final_part: bool,
    epoch: &str,
    rev: &str,
    value: Option<i64>,
    available: Option<bool>,
) -> Envelope {
    let observations = value
        .map(|value| Observation {
            target: "cap-1".to_string(),
            device_id: "dev-1".to_string(),
            value: TypedValue::Int(value),
            quality: "confirmed".to_string(),
            observed_utc_ms: 1_000 + value,
            revision: revision(rev),
            desired: None,
            pending_command_id: None,
        })
        .into_iter()
        .collect();
    let devices = available
        .map(|available| ipc_client::Device {
            id: "dev-1".to_string(),
            instance_id: "inst-1".to_string(),
            name: "Test device".to_string(),
            area_id: None,
            available,
        })
        .into_iter()
        .collect();
    Envelope::new(
        EnvelopeKind::Snapshot,
        request_id.to_string(),
        EnvelopeBody::Snapshot(SnapshotBody {
            snapshot_id: snapshot_id.to_string(),
            part,
            final_: final_part,
            epoch: epoch.to_string(),
            revision: revision(rev),
            areas: Vec::new(),
            devices,
            descriptors: Vec::new(),
            observations,
        }),
    )
}

fn command_body(command_id: &str) -> CommandBody {
    CommandBody {
        command_id: command_id.to_string(),
        target: "cap-1".to_string(),
        value: TypedValue::Int(10),
        expected_epoch: "boot-1".to_string(),
        expected_revision: revision("1"),
    }
}

#[tokio::test]
async fn snapshot_poll_does_not_overlap_parts_and_restarts_on_reconnect() {
    let (tx, mut requests) = tokio::sync::mpsc::unbounded_channel();
    let handler: FrameHandler = Arc::new(move |request, peer| {
        match request.body {
            EnvelopeBody::Snapshot(body) => {
                assert_eq!(body.part, 1);
                assert!(body.final_);
                assert!(!body.snapshot_id.is_empty() && !body.epoch.is_empty());
                assert!(body.areas.is_empty() && body.devices.is_empty());
                assert!(body.descriptors.is_empty() && body.observations.is_empty());
                tx.send((request.request_id, peer)).unwrap();
            }
            EnvelopeBody::Command(command) => {
                for (id, status) in [("other", "confirmed"), (command.command_id.as_str(), "submitted")] {
                    peer.send(&Envelope::new(
                        EnvelopeKind::Result,
                        request.request_id.clone(),
                        EnvelopeBody::Result(ResultBody {
                            command_id: id.into(),
                            status: status.into(),
                        }),
                    ));
                }
            }
            _ => panic!("unexpected request"),
        }
    });
    let (board, _peers) = MockBoard::start("ipc-pull", handler);
    let client = IpcClient::start(test_config(board.path.clone(), 5_000));
    let (first_id, first) = tokio::time::timeout(Duration::from_secs(2), requests.recv())
        .await.unwrap().unwrap();
    first.send(&snapshot_envelope(&first_id, "partial", 1, false, "boot-1", "1", Some(9), None));
    let reply = client.request(EnvelopeBody::Command(command_body("during-poll"))).await.unwrap();
    assert!(matches!(reply.body, EnvelopeBody::Result(result) if result.status == "submitted"));
    assert_ne!(reply.request_id, first_id);
    // Let a refresh tick pass while the final part is outstanding.
    assert!(tokio::time::timeout(Duration::from_millis(1_200), requests.recv()).await.is_err());
    assert!(client.snapshot().is_none());
    first.close();
    let (second_id, second) = tokio::time::timeout(Duration::from_secs(2), requests.recv())
        .await.unwrap().unwrap();
    assert_ne!(first.connection, second.connection);
    assert_ne!(first_id, second_id);
    second.send(&snapshot_envelope(&second_id, "full", 1, true, "boot-2", "2", Some(10), Some(true)));
    wait_until("snapshot after interrupted pull", || client.snapshot().is_some()).await;
    let snapshot = client.snapshot().unwrap();
    assert_eq!(snapshot.epoch, "boot-2");
    assert_eq!(snapshot.observations[0].value, TypedValue::Int(10));
    client.shutdown();
}

#[tokio::test]
async fn snapshot_parts_commit_only_on_terminal_marker_and_keep_prior_state() {
    let handler: FrameHandler = Arc::new(|_, _| {});
    let (board, mut peers_rx) = MockBoard::start("ipc-assembly", handler);
    let client = IpcClient::start(test_config(board.path.clone(), 500));
    let first_peer = next_peer(&mut peers_rx).await;
    wait_until("first connection", || client.is_connected()).await;

    first_peer.send(&snapshot_envelope(
        "req-snap-1",
        "snap-1",
        1,
        false,
        "boot-1",
        "1",
        Some(10),
        Some(true),
    ));
    wait_until("part 1 delivered", || {
        !client.is_connected() || client.snapshot().is_none()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(client.snapshot().is_none(), "partial part must not commit");

    first_peer.send(&snapshot_envelope(
        "req-snap-2",
        "snap-1",
        2,
        true,
        "boot-1",
        "1",
        None,
        None,
    ));
    wait_until("snapshot committed", || client.snapshot().is_some()).await;
    let snapshot = client.snapshot().unwrap();
    assert_eq!(snapshot.revision.as_str(), "1");
    assert_eq!(snapshot.observations.len(), 1);
    assert_eq!(snapshot.observations[0].value, TypedValue::Int(10));
    assert_eq!(snapshot.observations[0].device_id, snapshot.devices[0].id);
    assert_eq!(snapshot.devices.len(), 1);
    assert!(snapshot.devices[0].available);

    // A partial replacement sequence must not replace the valid snapshot.
    first_peer.send(&snapshot_envelope(
        "req-snap-3",
        "snap-2",
        1,
        false,
        "boot-1",
        "2",
        Some(99),
        Some(false),
    ));
    tokio::time::sleep(Duration::from_millis(30)).await;
    let snapshot = client.snapshot().unwrap();
    assert_eq!(snapshot.revision.as_str(), "1");
    assert_eq!(snapshot.observations[0].value, TypedValue::Int(10));

    // Closing mid-sequence discards the partial and reconnects for resync.
    first_peer.close();
    wait_for_connections(&board, 2).await;
    let second_peer = next_peer(&mut peers_rx).await;
    wait_until("reconnected", || client.is_connected()).await;
    assert_eq!(client.snapshot().unwrap().revision.as_str(), "1");

    second_peer.send(&snapshot_envelope(
        "req-snap-4",
        "snap-3",
        1,
        true,
        "boot-1",
        "3",
        Some(30),
        Some(true),
    ));
    wait_until("resynced snapshot", || {
        client
            .snapshot()
            .map(|snapshot| snapshot.revision.as_str() == "3")
            .unwrap_or(false)
    })
    .await;
    assert_eq!(
        client.snapshot().unwrap().observations[0].value,
        TypedValue::Int(30)
    );
    client.shutdown();
}

#[tokio::test]
async fn snapshot_sequence_violation_closes_and_reconnects() {
    let handler: FrameHandler = Arc::new(|_, _| {});
    let (board, mut peers_rx) = MockBoard::start("ipc-sequence", handler);
    let client = IpcClient::start(test_config(board.path.clone(), 500));
    let peer = next_peer(&mut peers_rx).await;
    wait_until("connected", || client.is_connected()).await;

    peer.send(&snapshot_envelope(
        "req-snap-bad",
        "snap-bad",
        2,
        true,
        "boot-1",
        "1",
        None,
        None,
    ));
    wait_for_connections(&board, 2).await;
    wait_until("reconnected", || client.is_connected()).await;
    assert!(client.snapshot().is_none());
    client.shutdown();
}

#[tokio::test]
async fn malformed_and_oversized_frames_close_and_reconnect() {
    let handler: FrameHandler = Arc::new(|_, _| {});
    let (board, mut peers_rx) = MockBoard::start("ipc-malformed", handler);
    let client = IpcClient::start(test_config(board.path.clone(), 500));
    let first_peer = next_peer(&mut peers_rx).await;
    wait_until("connected", || client.is_connected()).await;

    // Length prefix above 256 KiB is rejected before payload allocation.
    first_peer.send_header((ipc_client::MAX_FRAME_LEN + 1) as u32);
    wait_for_connections(&board, 2).await;
    let second_peer = next_peer(&mut peers_rx).await;
    wait_until("second connection", || client.is_connected()).await;

    // Duplicate JSON keys at the parser boundary.
    second_peer.send_payload(
        br#"{"v":1,"kind":"command","kind":"command","request_id":"req-x","body":{"command_id":"c","target":"t","value":1,"expected_epoch":"e","expected_revision":"1"}}"#,
    );
    wait_for_connections(&board, 3).await;
    let _third_peer = next_peer(&mut peers_rx).await;
    wait_until("third connection", || client.is_connected()).await;

    // Unsupported envelope kind also closes the stream.
    {
        let handler: FrameHandler = Arc::new(|_, _| {});
        let (second_board, mut second_peers) = MockBoard::start("ipc-kind", handler);
        let second_client = IpcClient::start(test_config(second_board.path.clone(), 500));
        let peer = next_peer(&mut second_peers).await;
        wait_until("second client connected", || second_client.is_connected()).await;
        peer.send_payload(
            br#"{"v":1,"kind":"telemetry","request_id":"req-t","body":{}}"#,
        );
        wait_for_connections(&second_board, 2).await;
        wait_until("second client reconnected", || second_client.is_connected()).await;
        second_client.shutdown();
    }
    client.shutdown();
}

#[tokio::test]
async fn correlated_requests_map_results_and_remote_errors() {
    let seen: Arc<Mutex<Vec<Envelope>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_handler = seen.clone();
    let handler: FrameHandler = Arc::new(move |envelope, peer| {
        if envelope.kind == EnvelopeKind::Snapshot {
            return;
        }
        seen_handler.lock().unwrap().push(envelope.clone());
        match &envelope.body {
            EnvelopeBody::Command(command) => {
                let body = EnvelopeBody::Result(ResultBody {
                    command_id: command.command_id.clone(),
                    status: "accepted".to_string(),
                });
                peer.send(&Envelope::new(
                    EnvelopeKind::Result,
                    envelope.request_id.clone(),
                    body,
                ));
            }
            EnvelopeBody::Discovery(DiscoveryBody::Scan { .. }) => {
                peer.send(&Envelope::new(
                    EnvelopeKind::Error,
                    envelope.request_id.clone(),
                    EnvelopeBody::Error(ipc_client::ErrorBody {
                        code: "unavailable".to_string(),
                        message: "board busy".to_string(),
                        retryable: true,
                    }),
                ));
            }
            EnvelopeBody::Discovery(DiscoveryBody::Candidates { .. }) => {
                peer.send(&Envelope::new(
                    EnvelopeKind::Discovery,
                    envelope.request_id.clone(),
                    EnvelopeBody::Discovery(DiscoveryBody::Candidates {
                        candidates: Vec::new(),
                        diagnostics: Default::default(),
                    }),
                ));
            }
            _ => {}
        }
    });
    let (board, mut peers_rx) = MockBoard::start("ipc-requests", handler);
    let client = IpcClient::start(test_config(board.path.clone(), 500));
    let _peer = next_peer(&mut peers_rx).await;
    wait_until("connected", || client.is_connected()).await;

    let mut events = client.subscribe();
    let response = client
        .request(EnvelopeBody::Command(command_body("cmd-1")))
        .await
        .expect("command result");
    assert_eq!(response.kind, EnvelopeKind::Result);
    match response.body {
        EnvelopeBody::Result(result) => {
            assert_eq!(result.command_id, "cmd-1");
            assert_eq!(result.status, "accepted");
        }
        other => panic!("unexpected body {other:?}"),
    }
    let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
        .await
        .expect("result event")
        .expect("event channel");
    match event {
        BoardEvent::Result(result) => assert_eq!(result.status, "accepted"),
        other => panic!("unexpected event {other:?}"),
    }

    let error = client
        .request(EnvelopeBody::Discovery(DiscoveryBody::Scan {
            integrations: None,
        }))
        .await
        .expect_err("remote error expected");
    match error {
        IpcCallError::Remote {
            code, retryable, ..
        } => {
            assert_eq!(code, "unavailable");
            assert!(retryable);
        }
        other => panic!("unexpected error {other:?}"),
    }

    let candidates = client
        .request(EnvelopeBody::Discovery(DiscoveryBody::Candidates {
            candidates: Vec::new(),
            diagnostics: Default::default(),
        }))
        .await
        .expect("candidates");
    assert_eq!(candidates.kind, EnvelopeKind::Discovery);

    let requests = seen.lock().unwrap();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0].v, 1);
    assert!(requests[0].request_id.starts_with("req-http-"));
    assert_ne!(requests[0].request_id, requests[1].request_id);
    client.shutdown();
}

#[tokio::test]
async fn admin_replies_must_match_the_action_and_requested_identity() {
    let handler: FrameHandler = Arc::new(|request, peer| {
        let reply = match request.kind {
            EnvelopeKind::Snapshot => return,
            EnvelopeKind::Commands => "commands-status-response",
            EnvelopeKind::Instances => "instances-patched",
            EnvelopeKind::Rules => "rules-delete-response",
            EnvelopeKind::Discovery => "discovery-ignore-result",
            other => panic!("unexpected request: {other:?}"),
        };
        let mut frame = ipc_client::parse_frame(
            &support::read_fixture(&format!("ipc/valid/{reply}.json")),
        ).unwrap();
        frame.request_id = request.request_id;
        peer.send(&frame);
    });
    let (board, mut peers) = MockBoard::start("ipc-admin", handler);
    let client = IpcClient::start(test_config(board.path.clone(), 500));
    let _peer = next_peer(&mut peers).await;
    wait_until("connected", || client.is_connected()).await;
    assert!(matches!(client.command_status(uuid::Uuid::nil()).await, Err(IpcCallError::Protocol(_))));
    assert!(matches!(client.list_instances().await, Err(IpcCallError::Protocol(_))));
    assert!(matches!(client.delete_rule("other", revision("1")).await, Err(IpcCallError::Protocol(_))));
    assert!(matches!(client.set_ignore("cand-hue-1", false).await, Err(IpcCallError::Protocol(_))));
    client.shutdown();
}

#[tokio::test]
async fn timeout_and_disconnect_report_uncertain_delivery() {
    let handler: FrameHandler = Arc::new(|_, _| {});
    let (board, mut peers_rx) = MockBoard::start("ipc-timeout", handler);
    let client = IpcClient::start(test_config(board.path.clone(), 60));
    let _peer = next_peer(&mut peers_rx).await;
    wait_until("connected", || client.is_connected()).await;

    let error = client
        .request(EnvelopeBody::Discovery(DiscoveryBody::Candidates {
            candidates: Vec::new(),
            diagnostics: Default::default(),
        }))
        .await
        .expect_err("timeout expected");
    assert_eq!(error, IpcCallError::SentUncertain);

    client.shutdown();

    let handler: FrameHandler = Arc::new(|request, peer| {
        if request.kind == EnvelopeKind::Command {
            peer.close();
        }
    });
    let (second_board, mut second_peers) = MockBoard::start("ipc-close", handler);
    let second_client = IpcClient::start(test_config(second_board.path.clone(), 2_000));
    let _peer = next_peer(&mut second_peers).await;
    wait_until("second connected", || second_client.is_connected()).await;
    let error = second_client
        .request(EnvelopeBody::Command(command_body("cmd-2")))
        .await
        .expect_err("disconnect expected");
    assert_eq!(error, IpcCallError::SentUncertain);
    second_client.shutdown();
}

#[tokio::test]
async fn request_when_disconnected_is_not_connected() {
    let path = support::unique_socket_path("ipc-nobody");
    let client = IpcClient::start(test_config(path, 100));
    tokio::time::sleep(Duration::from_millis(30)).await;
    let error = client
        .request(EnvelopeBody::Command(command_body("cmd-3")))
        .await
        .expect_err("not connected");
    assert_eq!(error, IpcCallError::NotConnected);
    client.shutdown();
}

#[tokio::test]
async fn snapshot_frame_length_is_checked_before_payload_read() {
    let handler: FrameHandler = Arc::new(|_, _| {});
    let (board, mut peers_rx) = MockBoard::start("ipc-len0", handler);
    let client = IpcClient::start(test_config(board.path.clone(), 500));
    let peer = next_peer(&mut peers_rx).await;
    wait_until("connected", || client.is_connected()).await;
    peer.send_header(0);
    wait_for_connections(&board, 2).await;
    wait_until("reconnected", || client.is_connected()).await;
    assert_eq!(board.connections.load(Ordering::SeqCst) >= 2, true);
    client.shutdown();
}

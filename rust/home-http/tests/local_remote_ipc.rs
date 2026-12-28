mod support;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use home_http::ipc_client;
use ipc_client::{
    Envelope, EnvelopeBody, EnvelopeKind, ErrorBody, IpcCallError, IpcClient, IpcConfig,
    RemoteBody, RemoteChallengeResponse, RemoteGrant, RemoteStatus, RemoteStatusTarget,
    RemoteTargetPolicy, RemoteVerifyResult, TypedValue,
};
use support::{FrameHandler, MockBoard, MockPeer, wait_for_connections, wait_until};

fn client_config(path: std::path::PathBuf, timeout_ms: u64) -> IpcConfig {
    let mut config = IpcConfig::new(path);
    config.request_timeout = Duration::from_millis(timeout_ms);
    config.reconnect_min = Duration::from_millis(10);
    config.reconnect_max = Duration::from_millis(40);
    config
}

fn remote_envelope(body_json: &str) -> Vec<u8> {
    let payload = format!(
        "{{\"v\":1,\"kind\":\"remote\",\"request_id\":\"req-remote-1\",\"body\":{body_json}}}"
    );
    payload.into_bytes()
}

fn assert_frame(payload: &[u8], accepted: bool, label: &str) {
    let result = ipc_client::parse_frame(payload);
    assert_eq!(
        result.is_ok(),
        accepted,
        "{label}: expected accepted={accepted}, got {result:?}"
    );
    if let Ok(envelope) = result {
        let encoded = ipc_client::encode_frame(&envelope).expect("encode frame");
        let reparsed = ipc_client::parse_frame(&encoded[4..]).expect("reparse frame");
        assert_eq!(envelope, reparsed, "{label}: round-trip changed envelope");
    }
}

#[test]
fn remote_request_envelopes_are_strictly_parsed() {
    assert_frame(
        &remote_envelope(r#"{"action":"status"}"#),
        true,
        "status request",
    );
    assert_frame(
        &remote_envelope(
            r#"{"action":"set_targets","enabled":true,"targets":[{"target":"dev-1/main/brightness","allowed_values":[0,100]}]}"#,
        ),
        true,
        "set_targets request",
    );
    assert_frame(
        &remote_envelope(
            r#"{"action":"challenge","principal":"local-owner","credential_id":"dGVzdC1jcmVk","origin":"https://space.test","rp_id":"space.test","scope":["dev-1/main/brightness"]}"#,
        ),
        true,
        "challenge request",
    );
    assert_frame(
        &remote_envelope(
            r#"{"action":"verify_result","challenge_id":"0123456789abcdef0123456789abcdef","verified":true,"credential_id":"dGVzdC1jcmVk","origin":"https://space.test","rp_id":"space.test","user_verification":true,"fingerprint":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
        ),
        true,
        "verify_result request",
    );
    assert_frame(
        &remote_envelope(r#"{"action":"revoke","grant_id":"0123456789abcdef0123456789abcdef"}"#),
        true,
        "revoke request",
    );
    assert_frame(
        &remote_envelope(r#"{"action":"kill_switch","engage":true}"#),
        true,
        "kill_switch request",
    );
}

#[test]
fn remote_response_envelopes_are_strictly_parsed() {
    assert_frame(
        &remote_envelope(
            r#"{"enabled":false,"kill_switch":false,"policy_version":1,"connector_connected":false,"targets":[],"grants":[]}"#,
        ),
        true,
        "status response",
    );
    assert_frame(
        &remote_envelope(
            r#"{"challenge_id":"0123456789abcdef0123456789abcdef","challenge_b64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","origin":"https://space.test","rp_id":"space.test","expires_utc_ms":1760000060000}"#,
        ),
        true,
        "challenge response",
    );
    assert_frame(
        &remote_envelope(
            r#"{"grant_id":"0123456789abcdef0123456789abcdef","expires_mono_ms":1760000900000}"#,
        ),
        true,
        "grant response",
    );
    assert_frame(&remote_envelope(r#"{"ok":true}"#), true, "ok response");
}

#[test]
fn malformed_remote_envelopes_are_rejected() {
    assert_frame(
        &remote_envelope(
            r#"{"action":123,"enabled":false,"kill_switch":false,"policy_version":1,"connector_connected":false,"targets":[],"grants":[]}"#,
        ),
        false,
        "non-string action cannot be consumed as an absent status discriminator",
    );
    for action in ["null", "false", "[]", "{}"] {
        assert_frame(
            &remote_envelope(&format!(r#"{{"action":{action},"ok":true}}"#)),
            false,
            "non-string action cannot be consumed as an absent ok discriminator",
        );
    }
    assert_frame(
        &remote_envelope(r#"{"action":"status","extra":true}"#),
        false,
        "unknown status field",
    );
    assert_frame(
        &remote_envelope(r#"{"action":"set_targets","enabled":true}"#),
        false,
        "missing set_targets targets",
    );
    assert_frame(
        &remote_envelope(
            r#"{"action":"set_targets","enabled":true,"targets":[{"target":"dev-1/main/brightness","allowed_values":[]}]}"#,
        ),
        false,
        "empty allowed_values",
    );
    assert_frame(
        &remote_envelope(
            r#"{"action":"challenge","principal":"local-owner","credential_id":"dGVzdC1jcmVk","origin":"https://space.test","rp_id":"space.test","scope":[]}"#,
        ),
        false,
        "empty challenge scope",
    );
    assert_frame(
        &remote_envelope(
            r#"{"action":"challenge","principal":"local-owner","credential_id":"dGVzdC1jcmVk","origin":"https://space.test","rp_id":"space.test","scope":["dev-1/main/brightness"],"scope":["dev-1/main/brightness"]}"#,
        ),
        false,
        "duplicate scope",
    );
    assert_frame(
        &remote_envelope(
            r#"{"enabled":false,"kill_switch":false,"policy_version":"1","connector_connected":false,"targets":[],"grants":[]}"#,
        ),
        false,
        "status policy_version must be integer",
    );
    assert_frame(
        &remote_envelope(r#"{"ok":false}"#),
        false,
        "ok response must be true",
    );
    assert_frame(
        &remote_envelope(r#"{"action":"unknown"}"#),
        false,
        "unknown remote action",
    );
}

#[tokio::test]
async fn remote_envelopes_route_through_mock_board() {
    let handler: FrameHandler = Arc::new(|_, _| {});
    let (board, _peers) = MockBoard::start("ipc-remote-routing", handler);
    let client = IpcClient::start(client_config(board.path.clone(), 500));
    wait_for_connections(&board, 1).await;
    assert!(board.connections.load(Ordering::SeqCst) >= 1);
    let _ = client;
    client.shutdown();
}

async fn next_peer(rx: &mut tokio::sync::mpsc::UnboundedReceiver<MockPeer>) -> MockPeer {
    tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timed out waiting for mock peer")
        .expect("mock peer channel closed")
}

#[tokio::test]
async fn typed_remote_calls_round_trip_over_mock_board() {
    let handler: FrameHandler =
        Arc::new(|envelope: Envelope, peer: MockPeer| match &envelope.body {
            EnvelopeBody::Remote(RemoteBody::StatusRequest) => peer.send(&Envelope::new(
                EnvelopeKind::Remote,
                envelope.request_id.clone(),
                EnvelopeBody::Remote(RemoteBody::Status(RemoteStatus {
                    enabled: true,
                    kill_switch: false,
                    policy_version: 3,
                    connector_connected: true,
                    targets: vec![RemoteStatusTarget {
                        target: "dev-1/main/brightness".to_string(),
                        kind: "brightness".to_string(),
                        allowed_values: vec![TypedValue::Int(0), TypedValue::Int(100)],
                    }],
                    grants: vec![],
                })),
            )),
            EnvelopeBody::Remote(RemoteBody::SetTargetsRequest { .. }) => {
                peer.send(&Envelope::new(
                    EnvelopeKind::Remote,
                    envelope.request_id.clone(),
                    EnvelopeBody::Remote(RemoteBody::Ok(true)),
                ))
            }
            EnvelopeBody::Remote(RemoteBody::ChallengeRequest { .. }) => peer.send(&Envelope::new(
                EnvelopeKind::Remote,
                envelope.request_id.clone(),
                EnvelopeBody::Remote(RemoteBody::Challenge(RemoteChallengeResponse {
                    challenge_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                    challenge_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
                    origin: "https://space.test".to_string(),
                    rp_id: "space.test".to_string(),
                    expires_utc_ms: 1_760_000_060_000,
                })),
            )),
            EnvelopeBody::Remote(RemoteBody::VerifyResultRequest { .. }) => {
                peer.send(&Envelope::new(
                    EnvelopeKind::Remote,
                    envelope.request_id.clone(),
                    EnvelopeBody::Remote(RemoteBody::Grant(RemoteGrant {
                        grant_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
                        expires_mono_ms: 1_760_000_900_000,
                    })),
                ))
            }
            EnvelopeBody::Remote(RemoteBody::RevokeRequest { .. })
            | EnvelopeBody::Remote(RemoteBody::KillSwitchRequest { .. }) => {
                peer.send(&Envelope::new(
                    EnvelopeKind::Remote,
                    envelope.request_id.clone(),
                    EnvelopeBody::Remote(RemoteBody::Ok(true)),
                ))
            }
            _ => {}
        });
    let (board, mut peers) = MockBoard::start("ipc-remote-typed", handler);
    let client = IpcClient::start(client_config(board.path.clone(), 500));
    let _peer = next_peer(&mut peers).await;
    wait_until("remote IPC connected", || client.is_connected()).await;

    let status = client.remote_status().await.expect("remote status");
    assert!(status.enabled);
    assert_eq!(status.policy_version, 3);
    assert_eq!(status.targets.len(), 1);

    client
        .remote_set_targets(
            true,
            vec![RemoteTargetPolicy {
                target: "dev-1/main/brightness".to_string(),
                allowed_values: vec![TypedValue::Int(0), TypedValue::Int(100)],
            }],
        )
        .await
        .expect("set targets");

    let challenge = client
        .remote_challenge(
            "local-owner".to_string(),
            "dGVzdC1jcmVk".to_string(),
            "https://space.test".to_string(),
            "space.test".to_string(),
            vec!["dev-1/main/brightness".to_string()],
        )
        .await
        .expect("challenge");
    assert_eq!(challenge.challenge_id, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");

    let grant = client
        .remote_verify_result(RemoteVerifyResult {
            challenge_id: challenge.challenge_id,
            verified: true,
            credential_id: "dGVzdC1jcmVk".to_string(),
            origin: "https://space.test".to_string(),
            rp_id: "space.test".to_string(),
            user_verification: true,
            fingerprint: "0".repeat(64),
        })
        .await
        .expect("verify result");
    assert_eq!(grant.grant_id, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");

    client.remote_revoke(grant.grant_id).await.expect("revoke");
    client.remote_kill_switch(true).await.expect("kill switch");
    client.shutdown();
}

#[tokio::test]
async fn remote_board_errors_map_to_ipc_errors() {
    let handler: FrameHandler = Arc::new(|envelope: Envelope, peer: MockPeer| {
        if matches!(
            &envelope.body,
            EnvelopeBody::Remote(RemoteBody::StatusRequest)
        ) {
            peer.send(&Envelope::new(
                EnvelopeKind::Error,
                envelope.request_id.clone(),
                EnvelopeBody::Error(ErrorBody {
                    code: "forbidden".to_string(),
                    message: "Denied.".to_string(),
                    retryable: false,
                }),
            ));
        }
    });
    let (board, mut peers) = MockBoard::start("ipc-remote-error", handler);
    let client = IpcClient::start(client_config(board.path.clone(), 500));
    let _peer = next_peer(&mut peers).await;
    wait_until("remote IPC connected", || client.is_connected()).await;
    let err = client.remote_status().await.expect_err("board error");
    assert!(matches!(err, IpcCallError::Remote { code, .. } if code == "forbidden"));
    client.shutdown();
}

#[tokio::test]
async fn malformed_remote_status_closes_the_connection() {
    let handler: FrameHandler = Arc::new(|envelope: Envelope, peer: MockPeer| {
        if matches!(
            &envelope.body,
            EnvelopeBody::Remote(RemoteBody::StatusRequest)
        ) {
            peer.send_payload(
                br#"{"v":1,"kind":"remote","request_id":"bad","body":{"enabled":false,"kill_switch":false,"policy_version":"1","connector_connected":false,"targets":[],"grants":[]}}"#,
            );
        }
    });
    let (board, mut peers) = MockBoard::start("ipc-remote-malformed", handler);
    let client = IpcClient::start(client_config(board.path.clone(), 300));
    let _peer = next_peer(&mut peers).await;
    wait_until("remote IPC connected", || client.is_connected()).await;
    let err = client
        .remote_status()
        .await
        .expect_err("malformed response");
    assert!(
        matches!(
            err,
            IpcCallError::NotConnected | IpcCallError::SentUncertain
        ),
        "{err:?}"
    );
    client.shutdown();
}

use home_http::{api, auth, ipc_client, oidc, replication, space};

mod http_support;
mod support;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Method, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt as _;
use uuid::Uuid;

use auth::OWNER_PRINCIPAL;
use http_support::{BrowserSession, TEST_ORIGIN, TestEnv, enroll_owner};
use ipc_client::{
    Descriptor, Device, Envelope, EnvelopeBody, EnvelopeKind, ErrorBody, Observation, RemoteBody,
    RemoteStatusGrant, RemoteStatusTarget, RemoteTargetPolicy, TypedValue,
};
use oidc::{AllowedIdentity, HttpsClient, OidcConfig, OidcProvider};
use space::{SpaceConfig, SpaceState, StaticHfVerifier, build_router as build_space_router};
use support::{
    FrameHandler, MockPeer, SoftAuthenticator, enroll_soft_passkey, standard_b64_decode,
    standard_b64_encode, webauthn_for,
};

const REMOTE_RP_ID: &str = "space.test";
const REMOTE_ORIGIN: &str = "https://space.test";
const CHALLENGE_BYTES: [u8; 32] = [0x5au8; 32];
const CHALLENGE_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const GRANT_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const CHALLENGE_EXPIRES_MS: u64 = 1_760_000_060_000;
const GRANT_EXPIRES_MONO_MS: u64 = 1_760_000_900_000;

#[derive(Debug, Clone, PartialEq)]
enum RemoteCall {
    Status,
    SetTargets {
        enabled: bool,
        targets: Vec<RemoteTargetPolicy>,
    },
    Challenge {
        principal: String,
        credential_id: String,
        origin: String,
        rp_id: String,
        scope: Vec<String>,
    },
    VerifyResult {
        challenge_id: String,
        verified: bool,
        credential_id: String,
        origin: String,
        rp_id: String,
        user_verification: bool,
        fingerprint: String,
    },
    Revoke {
        grant_id: String,
    },
    KillSwitch {
        engage: bool,
    },
}

#[derive(Default)]
struct RemoteMockInner {
    enabled: bool,
    kill_switch: bool,
    connector_connected: bool,
    policy_version: i64,
    targets: Vec<RemoteTargetPolicy>,
    grants: Vec<RemoteStatusGrant>,
    challenge: Option<(String, String, Vec<String>)>,
    calls: Vec<RemoteCall>,
}

#[derive(Clone)]
struct RemoteMock {
    inner: Arc<Mutex<RemoteMockInner>>,
}

impl RemoteMock {
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(RemoteMockInner::default())),
        }
    }

    fn calls(&self) -> Vec<RemoteCall> {
        self.inner.lock().expect("remote mock lock").calls.clone()
    }

    fn call_count(&self, predicate: impl Fn(&RemoteCall) -> bool) -> usize {
        self.calls().iter().filter(|call| predicate(call)).count()
    }
}

fn remote_status(inner: &RemoteMockInner) -> ipc_client::RemoteStatus {
    ipc_client::RemoteStatus {
        enabled: inner.enabled,
        kill_switch: inner.kill_switch,
        policy_version: inner.policy_version,
        connector_connected: inner.connector_connected,
        targets: inner
            .targets
            .iter()
            .map(|target| RemoteStatusTarget {
                target: target.target.clone(),
                kind: "brightness".to_string(),
                allowed_values: target.allowed_values.clone(),
            })
            .collect(),
        grants: inner.grants.clone(),
    }
}

fn remote_handler(mock: RemoteMock) -> FrameHandler {
    Arc::new(move |envelope: Envelope, peer: MockPeer| {
        let mut inner = mock.inner.lock().expect("remote mock lock");
        inner.calls.push(match &envelope.body {
            EnvelopeBody::Remote(RemoteBody::StatusRequest) => RemoteCall::Status,
            EnvelopeBody::Remote(RemoteBody::SetTargetsRequest { enabled, targets }) => {
                RemoteCall::SetTargets {
                    enabled: *enabled,
                    targets: targets.clone(),
                }
            }
            EnvelopeBody::Remote(RemoteBody::ChallengeRequest {
                principal,
                credential_id,
                origin,
                rp_id,
                scope,
            }) => RemoteCall::Challenge {
                principal: principal.clone(),
                credential_id: credential_id.clone(),
                origin: origin.clone(),
                rp_id: rp_id.clone(),
                scope: scope.clone(),
            },
            EnvelopeBody::Remote(RemoteBody::VerifyResultRequest {
                challenge_id,
                verified,
                credential_id,
                origin,
                rp_id,
                user_verification,
                fingerprint,
            }) => RemoteCall::VerifyResult {
                challenge_id: challenge_id.clone(),
                verified: *verified,
                credential_id: credential_id.clone(),
                origin: origin.clone(),
                rp_id: rp_id.clone(),
                user_verification: *user_verification,
                fingerprint: fingerprint.clone(),
            },
            EnvelopeBody::Remote(RemoteBody::RevokeRequest { grant_id }) => RemoteCall::Revoke {
                grant_id: grant_id.clone(),
            },
            EnvelopeBody::Remote(RemoteBody::KillSwitchRequest { engage }) => {
                RemoteCall::KillSwitch { engage: *engage }
            }
            _ => return,
        });

        match &envelope.body {
            EnvelopeBody::Remote(RemoteBody::StatusRequest) => {
                let status = remote_status(&inner);
                peer.send(&Envelope::new(
                    EnvelopeKind::Remote,
                    envelope.request_id.clone(),
                    EnvelopeBody::Remote(RemoteBody::Status(status)),
                ));
            }
            EnvelopeBody::Remote(RemoteBody::SetTargetsRequest { enabled, targets }) => {
                inner.enabled = *enabled;
                inner.targets = targets.clone();
                inner.policy_version += 1;
                inner.grants.clear();
                inner.challenge = None;
                peer.send(&Envelope::new(
                    EnvelopeKind::Remote,
                    envelope.request_id.clone(),
                    EnvelopeBody::Remote(RemoteBody::Ok(true)),
                ));
            }
            EnvelopeBody::Remote(RemoteBody::ChallengeRequest {
                origin,
                rp_id,
                scope,
                ..
            }) => {
                if !inner.enabled || inner.kill_switch {
                    peer.send(&Envelope::new(
                        EnvelopeKind::Error,
                        envelope.request_id.clone(),
                        EnvelopeBody::Error(ErrorBody {
                            code: "unavailable".to_string(),
                            message: "Remote control is disabled.".to_string(),
                            retryable: true,
                        }),
                    ));
                    return;
                }
                if scope.is_empty() {
                    peer.send(&Envelope::new(
                        EnvelopeKind::Error,
                        envelope.request_id.clone(),
                        EnvelopeBody::Error(ErrorBody {
                            code: "invalid_request".to_string(),
                            message: "No scope.".to_string(),
                            retryable: false,
                        }),
                    ));
                    return;
                }
                inner.challenge = Some((
                    CHALLENGE_ID.to_string(),
                    standard_b64_encode(&CHALLENGE_BYTES),
                    scope.clone(),
                ));
                peer.send(&Envelope::new(
                    EnvelopeKind::Remote,
                    envelope.request_id.clone(),
                    EnvelopeBody::Remote(RemoteBody::Challenge(
                        ipc_client::RemoteChallengeResponse {
                            challenge_id: CHALLENGE_ID.to_string(),
                            challenge_b64: standard_b64_encode(&CHALLENGE_BYTES),
                            origin: origin.clone(),
                            rp_id: rp_id.clone(),
                            expires_utc_ms: CHALLENGE_EXPIRES_MS,
                        },
                    )),
                ));
            }
            EnvelopeBody::Remote(RemoteBody::VerifyResultRequest {
                challenge_id,
                verified,
                user_verification,
                fingerprint,
                ..
            }) => {
                let granted = inner
                    .challenge
                    .as_ref()
                    .map(|(id, _, _scope)| {
                        *verified
                            && *user_verification
                            && !fingerprint.is_empty()
                            && id == challenge_id
                    })
                    .unwrap_or(false);
                if !granted {
                    peer.send(&Envelope::new(
                        EnvelopeKind::Error,
                        envelope.request_id.clone(),
                        EnvelopeBody::Error(ErrorBody {
                            code: "conflict".to_string(),
                            message: "Challenge denied.".to_string(),
                            retryable: false,
                        }),
                    ));
                    return;
                }
                let target = inner
                    .challenge
                    .as_ref()
                    .and_then(|(_, _, scope)| scope.first().cloned())
                    .unwrap_or_default();
                inner.grants.push(RemoteStatusGrant {
                    grant_id: GRANT_ID.to_string(),
                    target,
                    expires_mono_ms: GRANT_EXPIRES_MONO_MS,
                });
                inner.challenge = None;
                peer.send(&Envelope::new(
                    EnvelopeKind::Remote,
                    envelope.request_id.clone(),
                    EnvelopeBody::Remote(RemoteBody::Grant(ipc_client::RemoteGrant {
                        grant_id: GRANT_ID.to_string(),
                        expires_mono_ms: GRANT_EXPIRES_MONO_MS,
                    })),
                ));
            }
            EnvelopeBody::Remote(RemoteBody::RevokeRequest { grant_id }) => {
                inner.grants.retain(|grant| grant.grant_id != *grant_id);
                peer.send(&Envelope::new(
                    EnvelopeKind::Remote,
                    envelope.request_id.clone(),
                    EnvelopeBody::Remote(RemoteBody::Ok(true)),
                ));
            }
            EnvelopeBody::Remote(RemoteBody::KillSwitchRequest { engage }) => {
                if *engage {
                    inner.kill_switch = true;
                    inner.enabled = false;
                    inner.connector_connected = false;
                    inner.grants.clear();
                    inner.challenge = None;
                } else {
                    inner.kill_switch = false;
                }
                peer.send(&Envelope::new(
                    EnvelopeKind::Remote,
                    envelope.request_id.clone(),
                    EnvelopeBody::Remote(RemoteBody::Ok(true)),
                ));
            }
            _ => {}
        }
    })
}

async fn remote_test_env(name: &str) -> (TestEnv, RemoteMock, SoftAuthenticator) {
    let mock = RemoteMock::new();
    let env = TestEnv::with_setup(name, remote_handler(mock.clone()), |_, auth_config, _| {
        auth_config.remote_rp_id = Some(REMOTE_RP_ID.to_string());
        auth_config.remote_origin = Some(REMOTE_ORIGIN.to_string());
    })
    .await;
    let authenticator = SoftAuthenticator::new(REMOTE_RP_ID, REMOTE_ORIGIN);
    let webauthn = webauthn_for(REMOTE_RP_ID, REMOTE_ORIGIN);
    let passkey = enroll_soft_passkey(
        &webauthn,
        &authenticator,
        Uuid::from_u128(0x7265_6d6f_7465_0000_0000_0000_0000_0002),
    );
    env.auth
        .install_remote_credential(passkey, OWNER_PRINCIPAL)
        .expect("install remote credential");
    (env, mock, authenticator)
}

fn remote_credential_id(env: &TestEnv) -> String {
    env.auth
        .remote_credential_info()
        .expect("remote credential info")
        .credential_id
}

async fn enable_policy(env: &mut TestEnv, session: &BrowserSession, mock: &RemoteMock) {
    env.connect_and_snapshot(None).await;
    let (status, _, body) = env
        .send_json(
            Method::PUT,
            "/v1/remote/policy",
            Some(session),
            Some(json!({
                "enabled": true,
                "targets": [{
                    "target": "hue-bridge-1/bulb-3/main/brightness",
                    "allowed_values": [0, 100]
                }]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({ "ok": true }));
    assert_eq!(
        mock.call_count(|call| matches!(call, RemoteCall::SetTargets { enabled: true, .. })),
        1
    );
}

async fn start_remote_enrollment(env: &TestEnv, session: &BrowserSession) -> Value {
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/remote/enroll/start",
            Some(session),
            Some(json!({
                "credential_id": remote_credential_id(env),
                "origin": REMOTE_ORIGIN,
                "rp_id": REMOTE_RP_ID
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["challenge_id"], CHALLENGE_ID);
    assert_eq!(body["origin"], REMOTE_ORIGIN);
    assert_eq!(body["rp_id"], REMOTE_RP_ID);
    assert_eq!(body["expires_utc_ms"], CHALLENGE_EXPIRES_MS);
    body
}

fn assertion_for_challenge(authenticator: &mut SoftAuthenticator, challenge_b64: &str) -> Value {
    let challenge = standard_b64_decode(challenge_b64).expect("board challenge");
    authenticator.assertion_for_challenge(&challenge)
}

fn corrupt_signature(response: &mut Value) {
    let encoded = response["response"]["signature"]
        .as_str()
        .expect("signature");
    let mut bytes = support::b64url_decode(encoded).expect("signature bytes");
    if let Some(first) = bytes.first_mut() {
        *first ^= 0xff;
    }
    response["response"]["signature"] = Value::String(support::b64url_encode(&bytes));
}

fn remote_policy_snapshot() -> Envelope {
    http_support::snapshot_envelope(
        "boot-1",
        "3",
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
                area_id: None,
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
                target: "climate-1/main/climate_mode".to_string(),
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
                target: "climate-1/main/target_temperature".to_string(),
                device_id: "climate-1/unit".to_string(),
                kind: "target_temperature".to_string(),
                unit: "tenths_c".to_string(),
                access: "read_write".to_string(),
                min: Some(50),
                max: Some(350),
                step: Some(5),
                precision: Some(1),
                enum_values: None,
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
            observed_utc_ms: 1_760_000_000_000,
            revision: http_support::revision("3"),
            desired: Some(TypedValue::Int(60)),
            pending_command_id: None,
        }],
    )
}

#[tokio::test]
async fn remote_status_requires_session_and_reports_disabled_default() {
    let (mut env, _mock, _) = remote_test_env("remote-status-default").await;
    let (status, _, _) = env.send_json(Method::GET, "/v1/remote", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let authenticator = SoftAuthenticator::new("home.test", TEST_ORIGIN);
    let session = enroll_owner(&env, &authenticator).await;
    env.connect_and_snapshot(None).await;
    let (status, _, body) = env
        .send_json(Method::GET, "/v1/remote", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], false);
    assert_eq!(body["kill_switch"], false);
    assert_eq!(body["policy_version"], 0);
    assert_eq!(body["connector_connected"], false);
    assert_eq!(body["targets"], json!([]));
    assert_eq!(body["grants"], json!([]));
}

#[tokio::test]
async fn remote_mutations_require_session_csrf_and_origin() {
    let (env, mock, _) = remote_test_env("remote-csrf").await;
    let mut env = env;
    let authenticator = SoftAuthenticator::new("home.test", TEST_ORIGIN);
    let session = enroll_owner(&env, &authenticator).await;
    env.connect_and_snapshot(None).await;
    let calls_before = mock.call_count(|call| matches!(call, RemoteCall::SetTargets { .. }));

    let (status, _, _) = env
        .send_json(
            Method::PUT,
            "/v1/remote/policy",
            None,
            Some(json!({ "enabled": true, "targets": [] })),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let request = env
        .builder(Method::PUT, "/v1/remote/policy")
        .header("cookie", &session.cookie)
        .header("origin", TEST_ORIGIN)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({ "enabled": true, "targets": [] })).unwrap(),
        ))
        .unwrap();
    let response = env.send(request).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let request = env
        .builder(Method::PUT, "/v1/remote/policy")
        .header("cookie", &session.cookie)
        .header("x-csrf-token", &session.csrf)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({ "enabled": true, "targets": [] })).unwrap(),
        ))
        .unwrap();
    let response = env.send(request).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    assert_eq!(
        mock.call_count(|call| matches!(call, RemoteCall::SetTargets { .. })),
        calls_before
    );
}

#[tokio::test]
async fn policy_allowlist_validates_targets_and_values() {
    let (env, mock, _) = remote_test_env("remote-policy").await;
    let mut env = env;
    let authenticator = SoftAuthenticator::new("home.test", TEST_ORIGIN);
    let session = enroll_owner(&env, &authenticator).await;
    env.connect_and_snapshot(Some(remote_policy_snapshot()))
        .await;
    let calls_before = mock.call_count(|call| matches!(call, RemoteCall::SetTargets { .. }));

    let (status, _, body) = env
        .send_json(
            Method::PUT,
            "/v1/remote/policy",
            Some(&session),
            Some(json!({ "enabled": true, "targets": [] })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "invalid_request");

    let (status, _, body) = env
        .send_json(
            Method::PUT,
            "/v1/remote/policy",
            Some(&session),
            Some(json!({
                "enabled": true,
                "targets": [{ "target": "doorbell", "allowed_values": [true] }]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["code"], "forbidden");

    let (status, _, body) = env
        .send_json(
            Method::PUT,
            "/v1/remote/policy",
            Some(&session),
            Some(json!({
                "enabled": true,
                "targets": [{ "target": "missing/target", "allowed_values": [0, 1] }]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let (status, _, body) = env
        .send_json(
            Method::PUT,
            "/v1/remote/policy",
            Some(&session),
            Some(json!({
                "enabled": true,
                "targets": [{ "target": "hue-bridge-1/bulb-3/main/brightness", "allowed_values": [] }]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "invalid_value");

    let (status, _, body) = env
        .send_json(
            Method::PUT,
            "/v1/remote/policy",
            Some(&session),
            Some(json!({
                "enabled": true,
                "targets": [{ "target": "climate-1/main/target_temperature", "allowed_values": [150, 400] }]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");

    let (status, _, body) = env
        .send_json(
            Method::PUT,
            "/v1/remote/policy",
            Some(&session),
            Some(json!({
                "enabled": true,
                "targets": [{ "target": "climate-1/main/climate_mode", "allowed_values": ["cool"] }]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");

    let (status, _, body) = env
        .send_json(
            Method::PUT,
            "/v1/remote/policy",
            Some(&session),
            Some(json!({
                "enabled": true,
                "targets": [
                    { "target": "climate-1/main/climate_mode", "allowed_values": ["heat", "off"] },
                    { "target": "climate-1/main/climate_mode", "allowed_values": ["off"] }
                ]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    let (status, _, body) = env
        .send_json(
            Method::PUT,
            "/v1/remote/policy",
            Some(&session),
            Some(json!({
                "enabled": true,
                "targets": [],
                "extra": true
            })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    assert_eq!(
        mock.call_count(|call| matches!(call, RemoteCall::SetTargets { .. })),
        calls_before,
        "invalid policies must not reach the board"
    );

    let (status, _, body) = env
        .send_json(
            Method::PUT,
            "/v1/remote/policy",
            Some(&session),
            Some(json!({
                "enabled": true,
                "targets": [
                    { "target": "hue-bridge-1/bulb-3/main/brightness", "allowed_values": [0, 100] },
                    { "target": "climate-1/main/climate_mode", "allowed_values": ["heat", "off"] },
                    { "target": "climate-1/main/target_temperature", "allowed_values": [150, 250] }
                ]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({ "ok": true }));
    assert_eq!(
        mock.call_count(|call| matches!(call, RemoteCall::SetTargets { enabled: true, .. })),
        calls_before + 1
    );

    let (status, _, body) = env
        .send_json(Method::GET, "/v1/remote", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enabled"], true);
    assert_eq!(body["targets"].as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn capability_extension_targets_are_denied_remote_control() {
    const WASHER: &str = "washer-1";
    let (env, mock, _) = remote_test_env("remote-policy-capability-extension").await;
    let mut env = env;
    let authenticator = SoftAuthenticator::new("home.test", TEST_ORIGIN);
    let session = enroll_owner(&env, &authenticator).await;
    let mut snapshot = remote_policy_snapshot();
    let EnvelopeBody::Snapshot(body) = &mut snapshot.body else {
        unreachable!()
    };
    body.devices.push(Device {
        id: WASHER.to_string(),
        instance_id: "samsung-1".to_string(),
        name: "Washer".to_string(),
        area_id: None,
        available: true,
    });
    let base = |target: &str, kind: &str, unit: &str, access: &str| Descriptor {
        target: target.to_string(),
        device_id: WASHER.to_string(),
        kind: kind.to_string(),
        unit: unit.to_string(),
        access: access.to_string(),
        min: None,
        max: None,
        step: None,
        precision: None,
        enum_values: None,
    };
    body.descriptors.extend([
        Descriptor {
            enum_values: Some(
                [
                    "off", "ready", "delayed", "running", "paused", "finished", "error",
                ]
                .into_iter()
                .map(str::to_string)
                .collect(),
            ),
            ..base(
                "washer-1/main/machine_state",
                "machine_state",
                "symbol",
                "read",
            )
        },
        Descriptor {
            min: Some(0),
            max: Some(31_536_000),
            step: Some(1),
            precision: Some(0),
            ..base(
                "washer-1/main/remaining_time",
                "remaining_time",
                "seconds",
                "read",
            )
        },
        Descriptor {
            enum_values: Some(
                ["start", "pause", "stop"]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
            ),
            ..base(
                "washer-1/main/machine_action",
                "machine_action",
                "symbol",
                "action",
            )
        },
        base(
            "washer-1/main/wrinkle_prevention",
            "wrinkle_prevention",
            "boolean",
            "read_write",
        ),
        base(
            "washer-1/main/sanitize",
            "sanitize",
            "boolean",
            "read_write",
        ),
        base(
            "washer-1/main/machine_remote_control",
            "machine_remote_control",
            "boolean",
            "read",
        ),
    ]);
    env.connect_and_snapshot(Some(snapshot)).await;
    let calls_before = mock.call_count(|call| matches!(call, RemoteCall::SetTargets { .. }));

    for (target, allowed_values) in [
        ("washer-1/main/machine_state", json!(["running"])),
        ("washer-1/main/remaining_time", json!([0, 31_536_000])),
        (
            "washer-1/main/machine_action",
            json!(["start", "pause", "stop"]),
        ),
        ("washer-1/main/wrinkle_prevention", json!([true, false])),
        ("washer-1/main/sanitize", json!([true])),
        ("washer-1/main/machine_remote_control", json!([true])),
    ] {
        let (status, _, body) = env
            .send_json(
                Method::PUT,
                "/v1/remote/policy",
                Some(&session),
                Some(json!({
                    "enabled": true,
                    "targets": [{ "target": target, "allowed_values": allowed_values }]
                })),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{target}: {body}");
        assert_eq!(body["code"], "forbidden");
    }
    assert_eq!(
        mock.call_count(|call| matches!(call, RemoteCall::SetTargets { .. })),
        calls_before,
        "denied capability policies must not reach the board"
    );
}

#[tokio::test]
async fn enroll_finish_success_returns_board_grant() {
    let (env, mock, mut remote_auth) = remote_test_env("remote-enroll-success").await;
    let mut env = env;
    let local_auth = SoftAuthenticator::new("home.test", TEST_ORIGIN);
    let session = enroll_owner(&env, &local_auth).await;
    enable_policy(&mut env, &session, &mock).await;
    let start = start_remote_enrollment(&env, &session).await;
    let challenge_b64 = start["challenge_b64"].as_str().unwrap().to_string();
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/remote/enroll/finish",
            Some(&session),
            Some(json!({
                "challenge_id": CHALLENGE_ID,
                "credential_id": remote_credential_id(&env),
                "response": assertion_for_challenge(&mut remote_auth, &challenge_b64)
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["grant_id"], GRANT_ID);
    assert_eq!(body["expires_mono_ms"], GRANT_EXPIRES_MONO_MS);

    let expected_fingerprint = env.auth.remote_credential_info().unwrap().fingerprint;
    assert_eq!(expected_fingerprint.len(), 64);
    assert!(
        expected_fingerprint
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    );

    let credential_id = remote_credential_id(&env);
    let verify = mock
        .calls()
        .into_iter()
        .find_map(|call| match call {
            RemoteCall::VerifyResult {
                challenge_id,
                verified,
                credential_id,
                origin,
                rp_id,
                user_verification,
                fingerprint,
            } => Some((
                challenge_id,
                verified,
                credential_id,
                origin,
                rp_id,
                user_verification,
                fingerprint,
            )),
            _ => None,
        })
        .expect("board verify_result call");
    assert_eq!(
        verify,
        (
            CHALLENGE_ID.to_string(),
            true,
            credential_id,
            REMOTE_ORIGIN.to_string(),
            REMOTE_RP_ID.to_string(),
            true,
            expected_fingerprint,
        )
    );
    let challenge_calls = mock.calls();
    assert!(challenge_calls.iter().any(|call| matches!(
        call,
        RemoteCall::Challenge { scope, .. } if !scope.is_empty()
    )));
}

#[tokio::test]
async fn wrong_origin_rp_and_credential_are_rejected_before_board_challenge() {
    let (env, mock, _) = remote_test_env("remote-enroll-reject").await;
    let mut env = env;
    let local_auth = SoftAuthenticator::new("home.test", TEST_ORIGIN);
    let session = enroll_owner(&env, &local_auth).await;
    enable_policy(&mut env, &session, &mock).await;
    let challenge_calls_before =
        mock.call_count(|call| matches!(call, RemoteCall::Challenge { .. }));

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/remote/enroll/start",
            Some(&session),
            Some(json!({
                "credential_id": remote_credential_id(&env),
                "origin": "https://evil.test",
                "rp_id": REMOTE_RP_ID
            })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/remote/enroll/start",
            Some(&session),
            Some(json!({
                "credential_id": remote_credential_id(&env),
                "origin": REMOTE_ORIGIN,
                "rp_id": "evil.test"
            })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/remote/enroll/start",
            Some(&session),
            Some(json!({
                "credential_id": "not-the-remote-credential",
                "origin": REMOTE_ORIGIN,
                "rp_id": REMOTE_RP_ID
            })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    assert_eq!(
        mock.call_count(|call| matches!(call, RemoteCall::Challenge { .. })),
        challenge_calls_before,
        "invalid enrollment requests must not reach the board"
    );
}

#[tokio::test]
async fn local_passkey_and_bad_assertions_are_rejected_before_grant() {
    let (env, mock, mut remote_auth) = remote_test_env("remote-enroll-assertion").await;
    let mut env = env;
    let mut local_auth = SoftAuthenticator::new("home.test", TEST_ORIGIN);
    let session = enroll_owner(&env, &local_auth).await;
    enable_policy(&mut env, &session, &mock).await;
    let verify_before = mock.call_count(|call| matches!(call, RemoteCall::VerifyResult { .. }));

    // The local owner passkey is not the separate remote credential.
    let start = start_remote_enrollment(&env, &session).await;
    let challenge_b64 = start["challenge_b64"].as_str().unwrap().to_string();
    let local_assertion = assertion_for_challenge(&mut local_auth, &challenge_b64);
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/remote/enroll/finish",
            Some(&session),
            Some(json!({
                "challenge_id": CHALLENGE_ID,
                "credential_id": remote_credential_id(&env),
                "response": local_assertion
            })),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    // User verification is required for the remote credential.
    let start = start_remote_enrollment(&env, &session).await;
    let challenge = standard_b64_decode(start["challenge_b64"].as_str().unwrap()).unwrap();
    let no_uv_assertion = remote_auth.assertion_for_challenge_with_uv(&challenge, false);
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/remote/enroll/finish",
            Some(&session),
            Some(json!({
                "challenge_id": CHALLENGE_ID,
                "credential_id": remote_credential_id(&env),
                "response": no_uv_assertion
            })),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    // A wrong signature is rejected.
    let start = start_remote_enrollment(&env, &session).await;
    let mut bad_signature =
        assertion_for_challenge(&mut remote_auth, start["challenge_b64"].as_str().unwrap());
    corrupt_signature(&mut bad_signature);
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/remote/enroll/finish",
            Some(&session),
            Some(json!({
                "challenge_id": CHALLENGE_ID,
                "credential_id": remote_credential_id(&env),
                "response": bad_signature
            })),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    // An unknown challenge ID is rejected.
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/remote/enroll/finish",
            Some(&session),
            Some(json!({
                "challenge_id": "deadbeefdeadbeefdeadbeefdeadbeef",
                "credential_id": remote_credential_id(&env),
                "response": local_assertion
            })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    assert_eq!(
        mock.call_count(|call| matches!(call, RemoteCall::VerifyResult { .. })),
        verify_before,
        "rejected assertions must not reach board verify_result"
    );
}

#[tokio::test]
async fn reused_and_expired_challenges_are_rejected() {
    let (env, mock, mut remote_auth) = remote_test_env("remote-challenge-lifecycle").await;
    let mut env = env;
    let local_auth = SoftAuthenticator::new("home.test", TEST_ORIGIN);
    let session = enroll_owner(&env, &local_auth).await;
    enable_policy(&mut env, &session, &mock).await;

    let start = start_remote_enrollment(&env, &session).await;
    let challenge_b64 = start["challenge_b64"].as_str().unwrap().to_string();
    let finish_body = json!({
        "challenge_id": CHALLENGE_ID,
        "credential_id": remote_credential_id(&env),
        "response": assertion_for_challenge(&mut remote_auth, &challenge_b64)
    });
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/remote/enroll/finish",
            Some(&session),
            Some(finish_body.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/remote/enroll/finish",
            Some(&session),
            Some(finish_body.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        mock.call_count(|call| matches!(call, RemoteCall::VerifyResult { .. })),
        1,
        "reused challenge must not call the board twice"
    );

    // An expired challenge is rejected locally before the board call.
    let _start = start_remote_enrollment(&env, &session).await;
    env.clock.advance(60_001);
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/remote/enroll/finish",
            Some(&session),
            Some(json!({
                "challenge_id": CHALLENGE_ID,
                "credential_id": remote_credential_id(&env),
                "response": assertion_for_challenge(&mut remote_auth, &challenge_b64)
            })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        mock.call_count(|call| matches!(call, RemoteCall::VerifyResult { .. })),
        1,
        "expired challenge must not call the board"
    );
}

#[tokio::test]
async fn revoke_and_kill_switch_propagate_to_board() {
    let (env, mock, mut remote_auth) = remote_test_env("remote-revoke-kill").await;
    let mut env = env;
    let local_auth = SoftAuthenticator::new("home.test", TEST_ORIGIN);
    let session = enroll_owner(&env, &local_auth).await;
    enable_policy(&mut env, &session, &mock).await;
    let start = start_remote_enrollment(&env, &session).await;
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/remote/enroll/finish",
            Some(&session),
            Some(json!({
                "challenge_id": CHALLENGE_ID,
                "credential_id": remote_credential_id(&env),
                "response": assertion_for_challenge(&mut remote_auth, start["challenge_b64"].as_str().unwrap())
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/remote/revoke",
            Some(&session),
            Some(json!({ "grant_id": GRANT_ID })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({ "ok": true }));
    assert_eq!(
        mock.call_count(
            |call| matches!(call, RemoteCall::Revoke { grant_id } if grant_id == GRANT_ID)
        ),
        1
    );

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/remote/kill-switch",
            Some(&session),
            Some(json!({ "engage": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({ "ok": true }));
    assert_eq!(
        mock.call_count(|call| matches!(call, RemoteCall::KillSwitch { engage: true })),
        1
    );
    let (status, _, body) = env
        .send_json(Method::GET, "/v1/remote", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["kill_switch"], true);
    assert_eq!(body["enabled"], false);
    assert_eq!(body["grants"], json!([]));
}

#[tokio::test]
async fn enroll_rate_limit_is_strict() {
    let (env, _mock, _) = remote_test_env("remote-rate").await;
    let local_auth = SoftAuthenticator::new("home.test", TEST_ORIGIN);
    let session = enroll_owner(&env, &local_auth).await;
    let mut rate_limited = false;
    for _ in 0..6 {
        let (status, _, _) = env
            .send_json(
                Method::POST,
                "/v1/remote/enroll/start",
                Some(&session),
                Some(json!({
                    "credential_id": remote_credential_id(&env),
                    "origin": "https://evil.test",
                    "rp_id": REMOTE_RP_ID
                })),
            )
            .await;
        if status == StatusCode::TOO_MANY_REQUESTS {
            rate_limited = true;
            break;
        }
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    assert!(rate_limited, "enrollment must be rate limited");
}

#[tokio::test]
async fn remote_admin_routes_are_hidden_in_the_space_router() {
    let oidc_server = support::space_http::TestOidcServer::start().await;
    let static_dir = std::env::temp_dir().join(format!(
        "home-remote-space-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&static_dir);
    std::fs::create_dir_all(&static_dir).unwrap();
    std::fs::write(static_dir.join("index.html"), http_support::STATIC_INDEX).unwrap();

    let mut config = SpaceConfig::new(static_dir.clone());
    config.allowed_hosts.push("space.test:8443".to_string());
    config
        .allowed_origins
        .push("https://space.test:8443".to_string());
    config.device_credential = "test-device-credential".to_string();
    let oidc_config = OidcConfig::new(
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
        "owner-1",
    ));
    let http = Arc::new(
        HttpsClient::with_roots(support::space_http::tls_root_store()).expect("https client"),
    );
    let oidc = Arc::new(OidcProvider::new(oidc_config, http).await.expect("oidc"));
    let clock = Arc::new(replication::FixedClock::new(1_760_000_000_000));
    let verifier = Arc::new(StaticHfVerifier::new(vec!["hf-test".to_string()]));
    let state = SpaceState::new(config, oidc, verifier, clock);
    let app = build_space_router(state);
    for path in ["/", "/index.html"] {
        let request = axum::http::Request::builder()
            .uri(path)
            .header("host", "space.test:8443")
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        http_support::assert_static_csp(response.headers());
    }

    for (method, path) in [
        (Method::POST, "/v1/discovery/locators/confirm"),
        (Method::GET, "/v1/remote"),
        (Method::PUT, "/v1/remote/policy"),
        (Method::POST, "/v1/remote/enroll/start"),
        (Method::POST, "/v1/remote/enroll/finish"),
        (Method::POST, "/v1/remote/revoke"),
        (Method::POST, "/v1/remote/kill-switch"),
    ] {
        let request = if matches!(method, Method::POST | Method::PUT) {
            axum::http::Request::builder()
                .method(method.clone())
                .uri(path)
                .header("host", "space.test:8443")
                .header("origin", "https://space.test:8443")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap()
        } else {
            axum::http::Request::builder()
                .method(method.clone())
                .uri(path)
                .header("host", "space.test:8443")
                .body(Body::empty())
                .unwrap()
        };
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
    }
    let _ = std::fs::remove_dir_all(&static_dir);
}

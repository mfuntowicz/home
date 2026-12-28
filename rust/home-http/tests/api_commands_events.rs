mod http_support;
mod support;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, StatusCode};
use home_http::{api, auth, ipc_client};
use serde_json::{Value, json};

use http_support::{
    BrowserSession, SseReader, TEST_ORIGIN, TestEnv, default_board_handler,
    default_snapshot_envelope, enroll_owner, read_response, revision, snapshot_envelope,
    snapshot_with_climate,
};
use ipc_client::{
    Descriptor, Device, Envelope, EnvelopeBody, EnvelopeKind, ErrorBody, Observation, ResultBody,
    TypedValue,
};
use support::{
    FrameHandler, SoftAuthenticator, fixture_json, read_fixture, validate_with_schema,
    wait_for_connections, wait_until,
};

fn assert_error_shape(body: &Value, code: &str) {
    assert_eq!(body["code"], code, "unexpected error body {body}");
    assert!(
        body["request_id"]
            .as_str()
            .map(|id| !id.is_empty())
            .unwrap_or(false)
    );
    assert!(
        body["message"]
            .as_str()
            .map(|message| !message.is_empty())
            .unwrap_or(false)
    );
    assert!(body["retryable"].is_boolean());
    validate_with_schema("api-error.schema.json", body)
        .unwrap_or_else(|err| panic!("error body schema: {err}"));
}

fn command_json(id: &str, target: &str, value: Value) -> Value {
    json!({
        "v": 1,
        "command_id": id,
        "target": target,
        "value": value,
        "expected_epoch": "boot-6dd9",
        "expected_revision": "34",
    })
}

async fn wait_command_status(
    env: &TestEnv,
    session: &BrowserSession,
    command_id: &str,
    expected: &str,
) {
    let uri = format!("/v1/commands/{command_id}");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let (status, _, body) = env.send_json(Method::GET, &uri, Some(session), None).await;
        if status == StatusCode::OK && body["status"] == expected {
            validate_with_schema("api-responses.schema.json", &body).unwrap();
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "timed out waiting for command {command_id} status {expected}, last: {status} {body}"
            );
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn result_envelope(request_id: &str, command_id: &str, status: &str) -> Envelope {
    Envelope::new(
        EnvelopeKind::Result,
        request_id.to_string(),
        EnvelopeBody::Result(ResultBody {
            command_id: command_id.to_string(),
            status: status.to_string(),
        }),
    )
}

#[tokio::test]
async fn snapshot_route_and_live_events_follow_requested_multipart_refreshes() {
    let (tx, mut pulls) = tokio::sync::mpsc::unbounded_channel();
    let handler: FrameHandler = Arc::new(move |request, peer| {
        assert_eq!(request.kind, EnvelopeKind::Snapshot);
        tx.send((request.request_id, peer)).unwrap();
    });
    let env = TestEnv::new("api-pull", handler).await;
    let session = enroll_owner(&env, &SoftAuthenticator::new("home.test", TEST_ORIGIN)).await;
    let mut stream = SseReader::new(open_events(&env, &session, None).await.into_body());
    let mut previous = None;
    for (revision, value) in [("34", 60), ("35", 72)] {
        let (request_id, peer) = tokio::time::timeout(Duration::from_secs(3), pulls.recv())
            .await
            .expect("snapshot request")
            .unwrap();
        assert_ne!(previous.as_ref(), Some(&request_id));
        previous = Some(request_id.clone());
        let mut first = default_snapshot_envelope("board-epoch", revision);
        first.request_id = request_id;
        let mut last = first.clone();
        let EnvelopeBody::Snapshot(head) = &mut first.body else {
            unreachable!()
        };
        head.final_ = false;
        head.observations.clear();
        let EnvelopeBody::Snapshot(tail) = &mut last.body else {
            unreachable!()
        };
        tail.part = 2;
        tail.areas.clear();
        tail.devices.clear();
        tail.descriptors.clear();
        tail.observations[0].value = TypedValue::Int(value);
        peer.send(&first);
        peer.send(&last);
        let delta = stream.next_frame(Duration::from_secs(2)).await.unwrap();
        assert_eq!(delta.event.as_deref(), Some("delta"));
        assert_eq!(delta.data["revision"], revision);
        assert_eq!(delta.data["changes"][0]["value"], value);
        if revision == "34" {
            let availability = stream.next_frame(Duration::from_secs(2)).await.unwrap();
            assert_eq!(availability.event.as_deref(), Some("availability"));
        }
        let (status, _, snapshot) = env
            .send_json(Method::GET, "/v1/snapshot", Some(&session), None)
            .await;
        assert_eq!(status, StatusCode::OK, "{snapshot}");
        assert_eq!(snapshot["epoch"], "board-epoch");
        assert_eq!(snapshot["revision"], revision);
        assert_eq!(
            snapshot["devices"][0]["id"],
            snapshot["observations"][0]["device_id"]
        );
        assert_eq!(snapshot["observations"][0]["value"], value);
    }
    assert_eq!(env.board.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn large_inventory_refresh_preserves_delta_and_removed_device_order() {
    let inventory = |rev: &str, ids: Vec<i64>| {
        let mut frame = default_snapshot_envelope("boot-6dd9", rev);
        let EnvelopeBody::Snapshot(body) = &mut frame.body else {
            unreachable!()
        };
        let device = body.devices.pop().unwrap();
        let descriptor = body.descriptors.pop().unwrap();
        let observation = body.observations.pop().unwrap();
        for id in ids {
            let device_id = format!("lamp-{id}");
            let target = format!("{device_id}/brightness");
            let mut available = id % 2 == 0;
            if rev == "35" && matches!(id, 19 | 20) {
                available = !available;
            }
            body.devices.push(Device {
                id: device_id.clone(),
                available,
                ..device.clone()
            });
            body.descriptors.push(Descriptor {
                target: target.clone(),
                device_id: device_id.clone(),
                ..descriptor.clone()
            });
            let mut item = Observation {
                device_id,
                target,
                revision: revision("34"),
                ..observation.clone()
            };
            if rev == "35" {
                match id {
                    94 => item.value = TypedValue::Int(15),
                    11 => item.quality = "stale".into(),
                    _ => {}
                }
            }
            body.observations.push(item);
        }
        frame
    };
    let mut env = TestEnv::new("api-inventory", default_board_handler()).await;
    let peer = env
        .connect_and_snapshot(Some(inventory("34", (0..128).collect())))
        .await;
    let session = enroll_owner(&env, &SoftAuthenticator::new("home.test", TEST_ORIGIN)).await;
    let mut stream = SseReader::new(open_events(&env, &session, None).await.into_body());
    let next = inventory(
        "35",
        (0..=128).rev().filter(|&id| id != 2 && id != 7).collect(),
    );
    peer.send(&next);

    let delta = stream.next_frame(Duration::from_secs(2)).await.unwrap();
    assert_eq!(delta.event.as_deref(), Some("delta"));
    assert_eq!(delta.data["revision"], "35");
    let EnvelopeBody::Snapshot(body) = next.body else {
        unreachable!()
    };
    let mut expected = Vec::new();
    for id in [128, 94, 11] {
        let target = format!("lamp-{id}/brightness");
        let observation = body
            .observations
            .iter()
            .find(|item| item.target == target)
            .unwrap();
        let mut change = serde_json::to_value(observation).unwrap();
        change["type"] = "observation".into();
        expected.push(change);
    }
    // New/changed devices follow current order. Removals follow previous
    // order, even when the removed device was already unavailable.
    for (id, available) in [(128, true), (20, false), (19, true), (2, false), (7, false)] {
        let device_id = format!("lamp-{id}");
        expected.push(json!({"type":"availability", "device_id":device_id, "available":available}));
        let event = stream.next_frame(Duration::from_secs(2)).await.unwrap();
        assert_eq!(event.event.as_deref(), Some("availability"));
        assert_eq!(event.data["device_id"], device_id);
        assert_eq!(event.data["available"], available);
        assert_eq!(event.data["revision"], "35");
    }
    assert_eq!(delta.data["changes"], Value::Array(expected));
}

#[tokio::test]
async fn color_temperature_requires_bounded_mired_integers_before_dispatch() {
    let mut snapshot = default_snapshot_envelope("boot-6dd9", "34");
    let EnvelopeBody::Snapshot(body) = &mut snapshot.body else {
        unreachable!()
    };
    let descriptor = &mut body.descriptors[0];
    descriptor.kind = "color_temperature".into();
    descriptor.target = "lamp/color_temperature".into();
    descriptor.unit = "mired".into();
    descriptor.min = Some(175);
    descriptor.max = Some(420);
    body.observations[0].target = descriptor.target.clone();
    body.observations[0].value = TypedValue::Int(250);
    let unknown = Descriptor {
        target: "lamp/unknown".into(),
        unit: "unknown".into(),
        ..descriptor.clone()
    };
    body.descriptors.push(unknown);
    let (tx, mut commands) = tokio::sync::mpsc::unbounded_channel();
    let handler: FrameHandler = Arc::new(move |request, peer| {
        if let EnvelopeBody::Command(command) = request.body {
            peer.send(&result_envelope(
                &request.request_id,
                &command.command_id,
                "confirmed",
            ));
            tx.send(command).unwrap();
        }
    });
    let mut env = TestEnv::new("api-mired", handler).await;
    env.connect_and_snapshot(Some(snapshot)).await;
    let session = enroll_owner(&env, &SoftAuthenticator::new("home.test", TEST_ORIGIN)).await;
    for (id, target, value) in [
        ("too-low", "lamp/color_temperature", json!(174)),
        ("too-high", "lamp/color_temperature", json!(421)),
        ("string", "lamp/color_temperature", json!("250")),
        ("unknown", "lamp/unknown", json!(250)),
    ] {
        let request = command_json(id, target, value);
        let (status, _, error) = env
            .send_json(Method::POST, "/v1/commands", Some(&session), Some(request))
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{id}: {error}");
        assert_error_shape(&error, "invalid_value");
    }
    let request = command_json("valid", "lamp/color_temperature", json!(420));
    let (status, _, _) = env
        .send_json(Method::POST, "/v1/commands", Some(&session), Some(request))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let command = commands.try_recv().unwrap();
    assert_eq!(command.target, "lamp/color_temperature");
    assert_eq!(command.value, TypedValue::Int(420));
    assert!(commands.try_recv().is_err());
}

#[tokio::test]
async fn capability_extension_validates_seconds_actions_options_and_read_only_descriptors() {
    const WASHER: &str = "washer-1";
    const STATE: &str = "washer-1/main/machine_state";
    const REMAINING: &str = "washer-1/main/remaining_time";
    const ACTION: &str = "washer-1/main/machine_action";
    const WRINKLE: &str = "washer-1/main/wrinkle_prevention";
    const SANITIZE: &str = "washer-1/main/sanitize";
    const REMOTE_CONTROL: &str = "washer-1/main/machine_remote_control";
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
    // Exercise numeric units independently of the read-only kinds that use them.
    let bounded_integer = |unit: &str| Descriptor {
        min: Some(0),
        max: Some(3_600),
        step: Some(1),
        precision: Some(0),
        ..base(
            &format!("{WASHER}/main/{unit}"),
            "brightness",
            unit,
            "read_write",
        )
    };
    let snapshot = snapshot_envelope(
        "boot-6dd9",
        "34",
        vec![Device {
            id: WASHER.to_string(),
            instance_id: "samsung-1".to_string(),
            name: "Washer".to_string(),
            area_id: None,
            available: true,
        }],
        vec![
            Descriptor {
                enum_values: Some(
                    [
                        "off", "ready", "delayed", "running", "paused", "finished", "error",
                    ]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
                ),
                ..base(STATE, "machine_state", "symbol", "read")
            },
            Descriptor {
                min: Some(0),
                max: Some(31_536_000),
                step: Some(1),
                precision: Some(0),
                ..base(REMAINING, "remaining_time", "seconds", "read")
            },
            Descriptor {
                enum_values: Some(
                    ["start", "pause", "stop"]
                        .into_iter()
                        .map(str::to_string)
                        .collect(),
                ),
                ..base(ACTION, "machine_action", "symbol", "action")
            },
            base(WRINKLE, "wrinkle_prevention", "boolean", "read_write"),
            base(SANITIZE, "sanitize", "boolean", "read_write"),
            base(REMOTE_CONTROL, "machine_remote_control", "boolean", "read"),
            bounded_integer("seconds"),
            bounded_integer("count"),
            bounded_integer("Mbps"),
            bounded_integer("mbps"),
        ],
        vec![],
    );
    let (tx, mut commands) = tokio::sync::mpsc::unbounded_channel();
    let handler: FrameHandler = Arc::new(move |request, peer| {
        if let EnvelopeBody::Command(command) = request.body {
            peer.send(&result_envelope(
                &request.request_id,
                &command.command_id,
                "confirmed",
            ));
            tx.send(command).unwrap();
        }
    });
    let mut env = TestEnv::new("api-capability-extension", handler).await;
    env.connect_and_snapshot(Some(snapshot)).await;
    let session = enroll_owner(&env, &SoftAuthenticator::new("home.test", TEST_ORIGIN)).await;
    let post = async |id: &str, target: &str, value: Value| {
        env.send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json(id, target, value)),
        )
        .await
    };

    for unit in ["seconds", "count", "Mbps"] {
        let target = format!("{WASHER}/main/{unit}");
        let id = format!("{unit}-valid");
        let (status, _, body) = post(&id, &target, json!(120)).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{id}: {body}");
        let command = commands.try_recv().expect("dispatched integer command");
        assert_eq!(command.target, target);
        assert_eq!(command.value, TypedValue::Int(120));
        wait_command_status(&env, &session, &id, "confirmed").await;
        env.clock.advance(300);
        for (suffix, value) in [
            ("low", json!(-1)),
            ("high", json!(3_601)),
            ("string", json!("120")),
            ("null", json!(null)),
        ] {
            let id = format!("{unit}-{suffix}");
            let (status, _, body) = post(&id, &target, value).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{id}: {body}");
            assert_error_shape(&body, "invalid_value");
        }
    }
    let (status, _, body) = post("wrong-case", "washer-1/main/mbps", json!(120)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_error_shape(&body, "invalid_value");

    for (id, action) in [
        ("action-start", "start"),
        ("action-pause", "pause"),
        ("action-stop", "stop"),
    ] {
        let (status, _, body) = post(id, ACTION, json!(action)).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{action}: {body}");
        let command = commands.try_recv().expect("dispatched machine action");
        assert_eq!(command.target, ACTION);
        assert_eq!(command.value, TypedValue::Str(action.to_string()));
        wait_command_status(&env, &session, id, "confirmed").await;
        env.clock.advance(300);
    }
    for (id, value) in [
        ("action-unknown", json!("spin")),
        ("action-null", json!(null)),
        ("action-bool", json!(true)),
        ("action-int", json!(1)),
    ] {
        let (status, _, body) = post(id, ACTION, value).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{id}: {body}");
        assert_error_shape(&body, "invalid_value");
    }

    for (target, name) in [(WRINKLE, "wrinkle"), (SANITIZE, "sanitize")] {
        for (suffix, value) in [("true", true), ("false", false)] {
            let id = format!("{name}-{suffix}");
            let (status, _, body) = post(&id, target, json!(value)).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{id}: {body}");
            let command = commands.try_recv().expect("dispatched boolean option");
            assert_eq!(command.target, target);
            assert_eq!(command.value, TypedValue::Bool(value));
            wait_command_status(&env, &session, &id, "confirmed").await;
            env.clock.advance(300);
        }
        for (suffix, value) in [
            ("int", json!(1)),
            ("string", json!("true")),
            ("null", json!(null)),
        ] {
            let id = format!("{name}-bad-{suffix}");
            let (status, _, body) = post(&id, target, value).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{id}: {body}");
            assert_error_shape(&body, "invalid_value");
        }
    }

    for (id, target, value) in [
        ("state-read-only", STATE, json!("running")),
        ("remaining-read-only", REMAINING, json!(120)),
        ("remote-control-read-only", REMOTE_CONTROL, json!(true)),
    ] {
        let (status, _, body) = post(id, target, value).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{id}: {body}");
        assert_error_shape(&body, "forbidden");
    }
    assert!(
        commands.try_recv().is_err(),
        "invalid or read-only commands must not dispatch"
    );
}

#[tokio::test]
async fn network_descriptor_kinds_and_units_are_read_only() {
    let bytes = read_fixture("ipc/valid/snapshot-unifi.json");
    let snapshot = ipc_client::parse_frame(&bytes).expect("UniFi board snapshot");
    let (tx, mut commands) = tokio::sync::mpsc::unbounded_channel();
    let handler: FrameHandler = Arc::new(move |request, _peer| {
        if let EnvelopeBody::Command(command) = request.body {
            tx.send(command).unwrap();
        }
    });
    let mut env = TestEnv::new("api-network-descriptors", handler).await;
    env.connect_and_snapshot(Some(snapshot)).await;
    let session = enroll_owner(&env, &SoftAuthenticator::new("home.test", TEST_ORIGIN)).await;

    let (status, _, response) = env
        .send_json(Method::GET, "/v1/snapshot", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    validate_with_schema("api-responses.schema.json", &response).expect("browser snapshot");
    let wire: Value = serde_json::from_slice(&bytes).unwrap();
    for field in [
        "epoch",
        "revision",
        "areas",
        "devices",
        "descriptors",
        "observations",
    ] {
        assert_eq!(
            response[field], wire["body"][field],
            "changed {field} in HTTP projection"
        );
    }

    let committed = env.ipc.snapshot().expect("UniFi snapshot committed");
    for (kind, unit) in [
        ("device_status", "symbol"),
        ("wan_status", "symbol"),
        ("client_count", "count"),
        ("port_state", "symbol"),
        ("link_speed", "Mbps"),
        ("recording_state", "symbol"),
        ("event", "boolean"),
    ] {
        let descriptor = committed
            .descriptors
            .iter()
            .find(|d| d.kind == kind)
            .expect(kind);
        assert_eq!(descriptor.unit, unit, "{kind}");
        assert_eq!(descriptor.access, "read", "{kind}");
        let observation = committed
            .observations
            .iter()
            .find(|o| o.target == descriptor.target)
            .expect(kind);
        assert_eq!(observation.device_id, descriptor.device_id, "{kind}");
        let value = serde_json::to_value(&observation.value).unwrap();
        let id = format!("{kind}-read-only");
        let (status, _, body) = env
            .send_json(
                Method::POST,
                "/v1/commands",
                Some(&session),
                Some(command_json(&id, &descriptor.target, value)),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{id}: {body}");
        assert_error_shape(&body, "forbidden");
    }
    assert!(
        commands.try_recv().is_err(),
        "read-only network commands must not dispatch"
    );
}

#[tokio::test]
async fn forged_unifi_access_and_units_cannot_enable_local_commands() {
    let mut snapshot =
        ipc_client::parse_frame(&read_fixture("ipc/valid/snapshot-unifi.json")).unwrap();
    let EnvelopeBody::Snapshot(data) = &mut snapshot.body else {
        unreachable!()
    };
    for descriptor in &mut data.descriptors {
        // The event's null value would be a valid action. A forged generic
        // numeric unit must not turn a link speed into a writable setting.
        descriptor.access = if descriptor.kind == "event" {
            "action"
        } else {
            "read_write"
        }
        .into();
        if descriptor.kind == "link_speed" {
            descriptor.unit = "percent".into();
        }
    }
    let (tx, mut commands) = tokio::sync::mpsc::unbounded_channel();
    let handler: FrameHandler = Arc::new(move |request, peer| {
        if let EnvelopeBody::Command(command) = request.body {
            peer.send(&result_envelope(
                &request.request_id,
                &command.command_id,
                "confirmed",
            ));
            tx.send(command).unwrap();
        }
    });
    let mut env = TestEnv::new("api-forged-unifi", handler).await;
    env.connect_and_snapshot(Some(snapshot)).await;
    let session = enroll_owner(&env, &SoftAuthenticator::new("home.test", TEST_ORIGIN)).await;
    let committed = env.ipc.snapshot().expect("forged snapshot committed");
    for descriptor in &committed.descriptors {
        let observation = committed
            .observations
            .iter()
            .find(|o| o.target == descriptor.target)
            .expect(&descriptor.kind);
        let value = serde_json::to_value(&observation.value).unwrap();
        let request = command_json(&descriptor.kind, &descriptor.target, value);
        let (status, _, body) = env
            .send_json(Method::POST, "/v1/commands", Some(&session), Some(request))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{}: {body}", descriptor.kind);
        assert_error_shape(&body, "forbidden");
    }
    assert!(
        commands.try_recv().is_err(),
        "forged UniFi commands must not dispatch"
    );
}

#[tokio::test]
async fn command_id_resolution_precedes_new_bounds_and_access_checks() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let handler: FrameHandler = Arc::new(move |request, peer| {
        if let EnvelopeBody::Command(command) = request.body {
            counter.fetch_add(1, Ordering::SeqCst);
            peer.send(&result_envelope(
                &request.request_id,
                &command.command_id,
                "accepted",
            ));
        }
    });
    let mut env = TestEnv::new("api-retry-policy", handler).await;
    let peer = env.connect_and_snapshot(None).await;
    let session = enroll_owner(&env, &SoftAuthenticator::new("home.test", TEST_ORIGIN)).await;
    let target = "hue-bridge-1/bulb-3/main/brightness";
    let post = async |id: &str, value: i64| {
        let request = command_json(id, target, json!(value));
        env.send_json(Method::POST, "/v1/commands", Some(&session), Some(request))
            .await
    };
    let (status, _, original) = post("saved", 70).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(original["status"], "accepted");
    for (rev, access, denial) in [
        ("35", "read_write", StatusCode::UNPROCESSABLE_ENTITY),
        ("36", "read", StatusCode::FORBIDDEN),
    ] {
        let mut update = default_snapshot_envelope("boot-6dd9", rev);
        let EnvelopeBody::Snapshot(data) = &mut update.body else {
            unreachable!()
        };
        data.descriptors[0].max = Some(60);
        data.descriptors[0].access = access.into();
        let before = env.state.event_count();
        peer.send(&update);
        wait_until("updated descriptor projected", || {
            env.state.event_count() > before
        })
        .await;
        let (status, _, retry) = post("saved", 70).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(retry, original);
        let (status, _, error) = post("saved", 101).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_error_shape(&error, "conflict");
        assert_eq!(post("fresh", 70).await.0, denial);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn unsolicited_completion_updates_only_known_commands_and_releases_both_reservations() {
    let handler: FrameHandler = Arc::new(|request, peer| {
        if let EnvelopeBody::Command(command) = request.body {
            peer.send(&result_envelope(
                &request.request_id,
                &command.command_id,
                "submitted",
            ));
        }
    });
    let mut env = TestEnv::new("api-command-push", handler).await;
    let peer = env.connect_and_snapshot(None).await;
    let session = enroll_owner(&env, &SoftAuthenticator::new("home.test", TEST_ORIGIN)).await;
    let mut stream = SseReader::new(open_events(&env, &session, None).await.into_body());
    let id = "018fd7e6-40b5-75a0-972d-44c2f78ccd78";
    let post = async |id| {
        let request = command_json(id, "hue-bridge-1/bulb-3/main/brightness", json!(70));
        env.send_json(Method::POST, "/v1/commands", Some(&session), Some(request))
            .await
    };
    let (status, _, response) = post(id).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(response["status"], "submitted");
    let event = stream.next_frame(Duration::from_secs(2)).await.unwrap();
    assert_eq!(event.data["status"], "submitted");
    let mut pending = default_snapshot_envelope("boot-6dd9", "35");
    let EnvelopeBody::Snapshot(data) = &mut pending.body else {
        unreachable!()
    };
    // homed encodes the internal 16-byte command ID as compact hex in snapshots.
    data.observations[0].pending_command_id = Some(id.replace('-', ""));
    peer.send(&pending);
    let snapshot = stream.next_frame(Duration::from_secs(2)).await.unwrap();
    assert_eq!(snapshot.event.as_deref(), Some("delta"));
    env.clock.advance(300);
    assert_eq!(post("next").await.0, StatusCode::TOO_MANY_REQUESTS);
    peer.send(&result_envelope("other", "unrecognized", "confirmed"));
    peer.send(&result_envelope("late-ack", id, "accepted"));
    peer.send(&result_envelope(
        "completion",
        &id.replace('-', ""),
        "confirmed",
    ));
    let event = stream.next_frame(Duration::from_secs(2)).await.unwrap();
    assert_eq!(event.event.as_deref(), Some("command_result"));
    assert_eq!(event.data["command_id"], id);
    assert_eq!(event.data["status"], "confirmed");
    assert_eq!(event.data["revision"], "35");
    wait_command_status(&env, &session, id, "confirmed").await;
    assert_eq!(post(id).await.2["status"], "confirmed");
    peer.send(&result_envelope("duplicate", id, "confirmed"));
    assert_eq!(post("next").await.0, StatusCode::ACCEPTED);
    let event = stream.next_frame(Duration::from_secs(2)).await.unwrap();
    assert_eq!(event.data["command_id"], "next");
}

#[tokio::test]
async fn polled_outcomes_survive_reconnect_dedupe_and_release_the_target() {
    let id = "018fd7e6-40b5-75a0-972d-44c2f78ccd78";
    let canonical = id.replace('-', "");
    let dispatches = Arc::new(AtomicUsize::new(0));
    let writes = dispatches.clone();
    let polls = AtomicUsize::new(0);
    let handler: FrameHandler = Arc::new(move |request, peer| match &request.body {
        EnvelopeBody::Command(command) => {
            writes.fetch_add(1, Ordering::Relaxed);
            let status = if command.command_id == id {
                "accepted"
            } else {
                "confirmed"
            };
            peer.send(&result_envelope(
                &request.request_id,
                &command.command_id,
                status,
            ));
        }
        EnvelopeBody::Commands(_) => {
            assert_eq!(
                serde_json::to_value(&request.body).unwrap(),
                json!({
                    "action":"status", "command_id":canonical,
                })
            );
            let status = match polls.fetch_add(1, Ordering::Relaxed) {
                0 => return peer.close(),
                1 => "accepted",
                2 | 3 => "submitted",
                _ => "confirmed",
            };
            http_support::reply_body(
                &peer,
                &request,
                json!({
                    "action":"status", "command_id":canonical, "status":status,
                }),
            );
        }
        _ => {}
    });
    let mut env = TestEnv::new("api-command-status", handler).await;
    let _peer = env.connect_and_snapshot(None).await;
    let session = enroll_owner(&env, &SoftAuthenticator::new("home.test", TEST_ORIGIN)).await;
    let mut stream = SseReader::new(open_events(&env, &session, None).await.into_body());
    let post = async |id| {
        let body = command_json(id, "lamp", json!(true));
        env.send_json(Method::POST, "/v1/commands", Some(&session), Some(body))
            .await
    };
    assert_eq!(
        post(id).await.2,
        json!({"command_id":id, "status":"accepted"})
    );
    for expected in ["accepted", "submitted", "confirmed"] {
        let frame = stream.next_frame(Duration::from_secs(3)).await.unwrap();
        assert_eq!(frame.event.as_deref(), Some("command_result"));
        assert_eq!(frame.data["command_id"], id);
        assert_eq!(frame.data["status"], expected);
    }
    wait_command_status(&env, &session, id, "confirmed").await;
    assert_eq!(post(id).await.2["status"], "confirmed");
    assert_eq!(dispatches.load(Ordering::Relaxed), 1);
    env.clock.advance(300);
    assert_eq!(post("next").await.0, StatusCode::ACCEPTED);
    let next = stream.next_frame(Duration::from_secs(2)).await.unwrap();
    assert_eq!(next.data["command_id"], "next");
}

#[tokio::test]
async fn polled_failures_and_unknown_are_terminal_and_survive_retries() {
    let writes = Arc::new(AtomicUsize::new(0));
    let dispatched = writes.clone();
    let handler: FrameHandler = Arc::new(move |request, peer| match &request.body {
        EnvelopeBody::Command(command) => {
            dispatched.fetch_add(1, Ordering::Relaxed);
            peer.send(&result_envelope(
                &request.request_id,
                &command.command_id,
                "submitted",
            ));
        }
        EnvelopeBody::Commands(ipc_client::CommandsBody::StatusRequest { command_id }) => {
            let status =
                if command_id == &ipc_client::board_command_id("first").simple().to_string() {
                    "failed"
                } else {
                    "unknown"
                };
            http_support::reply_body(
                &peer,
                &request,
                json!({
                    "action":"status", "command_id":command_id, "status":status,
                }),
            );
        }
        _ => {}
    });
    let mut env = TestEnv::new("api-polled-errors", handler).await;
    let _peer = env.connect_and_snapshot(None).await;
    let session = enroll_owner(&env, &SoftAuthenticator::new("home.test", TEST_ORIGIN)).await;
    let mut stream = SseReader::new(open_events(&env, &session, None).await.into_body());
    let post = async |id| {
        let body = command_json(id, "lamp", json!(true));
        env.send_json(Method::POST, "/v1/commands", Some(&session), Some(body))
            .await
    };
    for (id, result, retry) in [
        ("first", "failed", StatusCode::SERVICE_UNAVAILABLE),
        ("second", "unknown", StatusCode::ACCEPTED),
    ] {
        assert_eq!(post(id).await.2["status"], "submitted");
        for expected in ["submitted", result] {
            let frame = stream.next_frame(Duration::from_secs(2)).await.unwrap();
            assert_eq!(frame.event.as_deref(), Some("command_result"));
            assert_eq!(frame.data["command_id"], id);
            assert_eq!(frame.data["status"], expected);
        }
        let canonical = ipc_client::board_command_id(id).simple().to_string();
        let (_, _, outcome) = env
            .send_json(
                Method::GET,
                &format!("/v1/commands/{canonical}"),
                Some(&session),
                None,
            )
            .await;
        assert_eq!(outcome, json!({"command_id":id, "status":result}));
        assert_eq!(post(id).await.0, retry);
        env.clock.advance(300);
    }
    assert_eq!(post("third").await.0, StatusCode::ACCEPTED);
    assert_eq!(writes.load(Ordering::Relaxed), 3);
}

#[tokio::test]
async fn missing_status_expires_once_without_a_browser_read_or_a_second_write() {
    let polls = Arc::new(AtomicUsize::new(0));
    let seen = polls.clone();
    let writes = Arc::new(AtomicUsize::new(0));
    let dispatched = writes.clone();
    let handler: FrameHandler = Arc::new(move |request, peer| match &request.body {
        EnvelopeBody::Command(command) => {
            dispatched.fetch_add(1, Ordering::Relaxed);
            let status = if command.command_id == "opaque-id" {
                "submitted"
            } else {
                "confirmed"
            };
            peer.send(&result_envelope(
                &request.request_id,
                &command.command_id,
                status,
            ));
        }
        EnvelopeBody::Commands(_) => {
            let body = serde_json::to_value(&request.body).unwrap();
            assert_eq!(
                body["command_id"],
                ipc_client::board_command_id("opaque-id")
                    .simple()
                    .to_string()
            );
            seen.fetch_add(1, Ordering::Relaxed);
            // Leave this lookup outstanding across the command deadline.
        }
        _ => {}
    });
    let mut env = TestEnv::with_setup("api-command-expiry", handler, |_, _, ipc| {
        ipc.request_timeout = Duration::from_secs(5);
    })
    .await;
    let peer = env.connect_and_snapshot(None).await;
    let session = enroll_owner(&env, &SoftAuthenticator::new("home.test", TEST_ORIGIN)).await;
    let mut stream = SseReader::new(open_events(&env, &session, None).await.into_body());
    let post = async |id| {
        let body = command_json(id, "hue-bridge-1/bulb-3/main/brightness", json!(55));
        env.send_json(Method::POST, "/v1/commands", Some(&session), Some(body))
            .await
    };
    assert_eq!(post("opaque-id").await.0, StatusCode::ACCEPTED);
    assert_eq!(
        stream
            .next_frame(Duration::from_secs(2))
            .await
            .unwrap()
            .data["status"],
        "submitted"
    );
    wait_until("first status lookup", || polls.load(Ordering::Relaxed) > 0).await;
    env.clock.advance(29_000);
    let mut pending = default_snapshot_envelope("boot-6dd9", "35");
    let EnvelopeBody::Snapshot(data) = &mut pending.body else {
        unreachable!()
    };
    data.observations[0].pending_command_id = Some("opaque-id".into());
    peer.send(&pending);
    assert_eq!(
        stream
            .next_frame(Duration::from_secs(2))
            .await
            .unwrap()
            .event
            .as_deref(),
        Some("delta")
    );
    env.clock.advance(1_000);
    let expired = stream.next_frame(Duration::from_secs(2)).await.unwrap();
    assert_eq!(expired.event.as_deref(), Some("command_result"));
    assert_eq!(expired.data["command_id"], "opaque-id");
    assert_eq!(expired.data["status"], "unknown");
    assert_eq!(polls.load(Ordering::Relaxed), 1);
    assert_eq!(post("opaque-id").await.2["status"], "unknown");
    assert_eq!(writes.load(Ordering::Relaxed), 1);
    assert_eq!(post("after-expiry").await.0, StatusCode::ACCEPTED);
    assert_eq!(
        stream
            .next_frame(Duration::from_secs(2))
            .await
            .unwrap()
            .data["command_id"],
        "after-expiry"
    );
}

#[tokio::test]
async fn command_lifecycle_retry_conflict_uncertain_and_error_mapping() {
    let received: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let received_handler = received.clone();
    let handler: FrameHandler = Arc::new(move |envelope: Envelope, peer| {
        if let EnvelopeBody::Command(command) = &envelope.body {
            received_handler
                .lock()
                .unwrap()
                .push(command.command_id.clone());
            match command.command_id.as_str() {
                "cmd-invalid" => peer.send(&Envelope::new(
                    EnvelopeKind::Error,
                    envelope.request_id.clone(),
                    EnvelopeBody::Error(ErrorBody {
                        code: "invalid_value".to_string(),
                        message: "raw secret 192.0.2.55".to_string(),
                        retryable: false,
                    }),
                )),
                "cmd-conflict" => peer.send(&Envelope::new(
                    EnvelopeKind::Error,
                    envelope.request_id.clone(),
                    EnvelopeBody::Error(ErrorBody {
                        code: "conflict".to_string(),
                        message: "secret conflict detail".to_string(),
                        retryable: false,
                    }),
                )),
                "cmd-failed" => peer.send(&result_envelope(
                    &envelope.request_id,
                    &command.command_id,
                    "failed",
                )),
                "cmd-rejected" => peer.send(&result_envelope(
                    &envelope.request_id,
                    &command.command_id,
                    "rejected",
                )),
                "cmd-expired" => peer.send(&result_envelope(
                    &envelope.request_id,
                    &command.command_id,
                    "expired",
                )),
                "cmd-uncertain" => {}
                "cmd-disconnect" => peer.close(),
                _ => peer.send(&result_envelope(
                    &envelope.request_id,
                    &command.command_id,
                    "accepted",
                )),
            }
        }
    });
    let mut env = TestEnv::with_setup("api-commands", handler, |_, _, ipc| {
        ipc.request_timeout = Duration::from_millis(80);
    })
    .await;
    let peer = env.connect_and_snapshot(None).await;
    let authenticator = SoftAuthenticator::new("home.test", TEST_ORIGIN);
    let session = enroll_owner(&env, &authenticator).await;

    let count_for = |id: &str| {
        received
            .lock()
            .unwrap()
            .iter()
            .filter(|command| command.as_str() == id)
            .count()
    };

    // Fixture command request and identical retry.
    let fixture_request = fixture_json("api/valid/command-request.json");
    let fixture_id = fixture_request["command_id"].as_str().unwrap().to_string();
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(fixture_request.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body, fixture_json("api/valid/commands-response.json"));
    validate_with_schema("api-responses.schema.json", &body).unwrap();
    assert_eq!(count_for(&fixture_id), 1);

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(fixture_request.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(body["status"], "accepted");
    assert_eq!(
        count_for(&fixture_id),
        1,
        "identical retry must not redispatch"
    );

    let mut reused = fixture_request.clone();
    reused["target"] = json!("hue-bridge-1/bulb-3/main/brightness");
    reused["value"] = json!(40);
    let (status, _, body) = env
        .send_json(Method::POST, "/v1/commands", Some(&session), Some(reused))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_error_shape(&body, "conflict");
    assert_eq!(count_for(&fixture_id), 1);

    let (status, _, body) = env
        .send_json(
            Method::GET,
            &format!("/v1/commands/{fixture_id}"),
            Some(&session),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "accepted");

    // Terminal result arrives asynchronously and updates the stored result.
    peer.send(&result_envelope(
        "req-unsolicited-confirm",
        &fixture_id,
        "confirmed",
    ));
    wait_command_status(&env, &session, &fixture_id, "confirmed").await;
    let count_before = count_for(&fixture_id);
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(fixture_request),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(body["status"], "confirmed");
    assert_eq!(count_for(&fixture_id), count_before);

    // Board error mapping with sanitized messages.
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json(
                "cmd-invalid",
                "err-target-invalid",
                json!("heat"),
            )),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_error_shape(&body, "invalid_value");
    assert_eq!(body["message"], "The capability value is invalid.");
    assert!(!body.to_string().contains("192.0.2.55"));
    assert_eq!(count_for("cmd-invalid"), 1);
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json(
                "cmd-invalid",
                "err-target-invalid",
                json!("heat"),
            )),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_error_shape(&body, "invalid_value");
    assert_eq!(
        count_for("cmd-invalid"),
        1,
        "stored error must be returned on retry"
    );
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json(
                "cmd-invalid",
                "err-target-other",
                json!("heat"),
            )),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_error_shape(&body, "conflict");

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json(
                "cmd-conflict",
                "err-target-conflict",
                json!("heat"),
            )),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_error_shape(&body, "conflict");

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json(
                "cmd-failed",
                "err-target-failed",
                json!("heat"),
            )),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_error_shape(&body, "unavailable");
    assert_eq!(body["retryable"], true);

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json(
                "cmd-rejected",
                "err-target-rejected",
                json!("heat"),
            )),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_error_shape(&body, "forbidden");

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json(
                "cmd-expired",
                "err-target-expired",
                json!("heat"),
            )),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_error_shape(&body, "conflict");

    // Local descriptor range check returns 422 without dispatching.
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json(
                "cmd-local-range",
                "hue-bridge-1/bulb-3/main/brightness",
                json!(150),
            )),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_error_shape(&body, "invalid_value");
    assert_eq!(count_for("cmd-local-range"), 0);

    // Uncertain delivery reports unknown and never blindly replays.
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json(
                "cmd-uncertain",
                "uncertain-target",
                json!("heat"),
            )),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "unknown");
    validate_with_schema("api-responses.schema.json", &body).unwrap();
    assert_eq!(count_for("cmd-uncertain"), 1);

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json(
                "cmd-uncertain",
                "uncertain-target",
                json!("heat"),
            )),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(body["status"], "unknown");
    assert_eq!(count_for("cmd-uncertain"), 1);

    let (status, headers, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json(
                "cmd-uncertain-2",
                "uncertain-target",
                json!("heat"),
            )),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "uncertainty must not bypass target throttling"
    );
    assert_error_shape(&body, "rate_limited");
    assert!(headers.get("retry-after").is_some());
    assert_eq!(count_for("cmd-uncertain-2"), 0);

    peer.send(&result_envelope(
        "req-unsolicited-uncertain",
        "cmd-uncertain",
        "confirmed",
    ));
    wait_command_status(&env, &session, "cmd-uncertain", "confirmed").await;
    env.clock.advance(300);
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json(
                "cmd-uncertain-3",
                "uncertain-target",
                json!("heat"),
            )),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "accepted");

    // Disconnect after dispatch is also uncertain, and the client reconnects.
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json(
                "cmd-disconnect",
                "disconnect-target",
                json!("heat"),
            )),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "unknown");
    assert_eq!(count_for("cmd-disconnect"), 1);
    wait_for_connections(&env.board, 2).await;
    let reconnected_peer = tokio::time::timeout(Duration::from_secs(2), env.peers.recv())
        .await
        .expect("reconnected peer")
        .expect("peer channel");
    wait_until("reconnected", || env.ipc.is_connected()).await;
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json(
                "cmd-disconnect",
                "disconnect-target",
                json!("heat"),
            )),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(body["status"], "unknown");
    assert_eq!(count_for("cmd-disconnect"), 1);

    // A reconnect snapshot can still show the operation in progress. A later
    // snapshot without it releases the target even if no result ever arrived.
    let mut snapshot = default_snapshot_envelope("boot-6dd9", "35");
    let EnvelopeBody::Snapshot(data) = &mut snapshot.body else {
        unreachable!()
    };
    data.descriptors[0].target = "disconnect-target".into();
    data.observations[0].target = "disconnect-target".into();
    data.observations[0].pending_command_id = Some("cmd-disconnect".into());
    let before = env.state.event_count();
    reconnected_peer.send(&snapshot);
    wait_until("pending reconnect snapshot", || {
        env.state.event_count() > before
    })
    .await;
    env.clock.advance(300);
    let next = command_json("cmd-after-disconnect", "disconnect-target", json!(70));
    let (status, _, _) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(next.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(count_for("cmd-after-disconnect"), 0);

    let EnvelopeBody::Snapshot(data) = &mut snapshot.body else {
        unreachable!()
    };
    data.observations[0].pending_command_id = None;
    let before = env.state.event_count();
    reconnected_peer.send(&snapshot);
    wait_until("reconciled reconnect snapshot", || {
        env.state.event_count() > before
    })
    .await;
    let (status, _, body) = env
        .send_json(Method::POST, "/v1/commands", Some(&session), Some(next))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(count_for("cmd-after-disconnect"), 1);
    wait_command_status(&env, &session, "cmd-disconnect", "unknown").await;

    // Late evidence updates only the old record, never a newer reservation.
    reconnected_peer.send(&result_envelope("late", "cmd-disconnect", "confirmed"));
    wait_command_status(&env, &session, "cmd-disconnect", "confirmed").await;
    env.clock.advance(300);
    let next = command_json("cmd-after-expiry", "disconnect-target", json!(80));
    let (status, _, _) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(next.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(count_for("cmd-after-expiry"), 0);
    env.clock.advance(30_000);
    let (status, _, body) = env
        .send_json(Method::POST, "/v1/commands", Some(&session), Some(next))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    wait_command_status(&env, &session, "cmd-after-disconnect", "unknown").await;
    assert_eq!(count_for("cmd-after-disconnect"), 1);

    // Unknown command IDs are hidden behind forbidden.
    let (status, _, body) = env
        .send_json(
            Method::GET,
            "/v1/commands/does-not-exist",
            Some(&session),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_error_shape(&body, "forbidden");

    // Every invalid command fixture is rejected as invalid input.
    for name in [
        "duplicate-json-keys.json",
        "i64-overflow.json",
        "missing-required-field.json",
        "revision-as-number.json",
        "temperature-not-in-tenths.json",
        "unknown-command-field.json",
        "wrong-type.json",
        "unknown-request-field.json",
    ] {
        let bytes = read_fixture(&format!("api/invalid/{name}"));
        let (status, _, body) = env
            .send_raw_json(Method::POST, "/v1/commands", Some(&session), bytes, true)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "fixture {name}: {body}");
        assert_error_shape(&body, "invalid_request");
    }
}

#[tokio::test]
async fn uncertain_and_terminal_unknown_commands_release_without_replay() {
    let received = Arc::new(Mutex::new(Vec::new()));
    let calls = received.clone();
    let handler: FrameHandler = Arc::new(move |envelope, peer| {
        let EnvelopeBody::Command(command) = envelope.body else {
            return;
        };
        calls.lock().unwrap().push(command.command_id.clone());
        match command.command_id.as_str() {
            "timeout" => (),
            "mismatch" => peer.send(&result_envelope(&envelope.request_id, "wrong", "confirmed")),
            "unknown" => peer.send(&result_envelope(&envelope.request_id, "unknown", "unknown")),
            _ => peer.send(&result_envelope(
                &envelope.request_id,
                &command.command_id,
                "submitted",
            )),
        }
    });
    let mut env = TestEnv::with_setup("api-uncertain", handler, |_, _, ipc| {
        ipc.request_timeout = Duration::from_millis(80);
    })
    .await;
    let peer = env.connect_and_snapshot(None).await;
    let session = enroll_owner(&env, &SoftAuthenticator::new("home.test", TEST_ORIGIN)).await;
    for (id, expected) in [
        ("timeout", "unknown"),
        ("mismatch", "unknown"),
        ("unknown", "unknown"),
        ("submitted", "submitted"),
        ("next", "submitted"),
    ] {
        let request = command_json(id, "same-target", json!(true));
        for _ in 0..2 {
            let (status, _, body) = env
                .send_json(
                    Method::POST,
                    "/v1/commands",
                    Some(&session),
                    Some(request.clone()),
                )
                .await;
            assert_eq!(status, StatusCode::ACCEPTED, "{id}: {body}");
            assert_eq!(body["status"], expected);
        }
        if id == "submitted" {
            peer.send(&result_envelope("terminal", id, "unknown"));
            wait_command_status(&env, &session, id, "unknown").await;
        }
        env.clock.advance(300);
    }
    assert_eq!(
        received.lock().unwrap().as_slice(),
        ["timeout", "mismatch", "unknown", "submitted", "next"]
    );
}

#[tokio::test]
async fn dropping_a_command_request_does_not_pin_its_target_or_reissue_its_id() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let handler: FrameHandler = Arc::new(move |envelope, peer| {
        let EnvelopeBody::Command(command) = envelope.body else {
            return;
        };
        if command.command_id == "aborted" {
            tx.send(()).unwrap();
        } else {
            peer.send(&result_envelope(
                &envelope.request_id,
                &command.command_id,
                "accepted",
            ));
        }
    });
    let mut env = TestEnv::new("api-cancel", handler).await;
    let _peer = env.connect_and_snapshot(None).await;
    let session = enroll_owner(&env, &SoftAuthenticator::new("home.test", TEST_ORIGIN)).await;
    let request = command_json("aborted", "target", json!(true));
    tokio::select! {
        result = env.send_json(Method::POST, "/v1/commands", Some(&session), Some(request.clone())) => {
            panic!("request finished before cancellation: {result:?}");
        }
        received = rx.recv() => received.unwrap(),
    }
    let (status, _, body) = env
        .send_json(Method::POST, "/v1/commands", Some(&session), Some(request))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "unknown");
    assert!(rx.try_recv().is_err(), "cancelled command was sent twice");
    env.clock.advance(300);
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json("next", "target", json!(false))),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "accepted");
}

#[tokio::test]
async fn command_rate_limits_pending_targets_and_hvac() {
    let handler: FrameHandler = Arc::new(move |envelope: Envelope, peer| {
        if let EnvelopeBody::Command(command) = &envelope.body {
            peer.send(&result_envelope(
                &envelope.request_id,
                &command.command_id,
                "accepted",
            ));
        }
    });
    let mut env = TestEnv::new("api-rate", handler).await;
    let peer = env
        .connect_and_snapshot(Some(snapshot_with_climate("boot-6dd9", "34")))
        .await;
    let authenticator = SoftAuthenticator::new("home.test", TEST_ORIGIN);
    let session = enroll_owner(&env, &authenticator).await;

    let brightness = "hue-bridge-1/bulb-3/main/brightness";
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json("gen-1", brightness, json!(40))),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json("gen-2", brightness, json!(41))),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "one pending operation per target"
    );
    assert_error_shape(&body, "rate_limited");

    peer.send(&result_envelope("req-confirm-gen-1", "gen-1", "confirmed"));
    wait_command_status(&env, &session, "gen-1", "confirmed").await;
    env.clock.advance(300);
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json("gen-3", brightness, json!(42))),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");

    peer.send(&result_envelope("req-confirm-gen-3", "gen-3", "confirmed"));
    wait_command_status(&env, &session, "gen-3", "confirmed").await;
    env.clock.advance(100);
    let (status, _, _) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json("gen-4", brightness, json!(43))),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "minimum target interval"
    );
    env.clock.advance(200);
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json("gen-5", brightness, json!(44))),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");

    // HVAC limits are stricter: four commands per minute and a 5 s interval.
    env.clock.advance(10_000);
    let climate = "living-room-climate-mode";
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json("hvac-1", climate, json!("heat"))),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    peer.send(&result_envelope(
        "req-confirm-hvac-1",
        "hvac-1",
        "confirmed",
    ));
    wait_command_status(&env, &session, "hvac-1", "confirmed").await;

    env.clock.advance(1_000);
    let (status, headers, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json("hvac-2", climate, json!("heat"))),
        )
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_error_shape(&body, "rate_limited");
    assert!(headers.get("retry-after").is_some());

    env.clock.advance(4_500);
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json("hvac-3", climate, json!("heat"))),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    peer.send(&result_envelope(
        "req-confirm-hvac-3",
        "hvac-3",
        "confirmed",
    ));
    wait_command_status(&env, &session, "hvac-3", "confirmed").await;

    for index in 4..=5 {
        env.clock.advance(5_100);
        let id = format!("hvac-{index}");
        let (status, _, body) = env
            .send_json(
                Method::POST,
                "/v1/commands",
                Some(&session),
                Some(command_json(&id, climate, json!("heat"))),
            )
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "hvac-{index}: {body}");
        peer.send(&result_envelope(
            &format!("req-confirm-{id}"),
            &id,
            "confirmed",
        ));
        wait_command_status(&env, &session, &id, "confirmed").await;
    }

    env.clock.advance(5_100);
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json("hvac-6", climate, json!("heat"))),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "HVAC window limit of four per minute"
    );
    assert_error_shape(&body, "rate_limited");

    // Invalid symbol values for the climate descriptor are rejected locally.
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json("hvac-bad", climate, json!("warp"))),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_error_shape(&body, "invalid_value");

    // Action descriptors accept the null trigger value.
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json("action-1", "doorbell", json!(null))),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "accepted");
}

async fn open_events(
    env: &TestEnv,
    session: &BrowserSession,
    last_event_id: Option<&str>,
) -> axum::response::Response {
    let mut builder = env
        .builder(Method::GET, "/v1/events")
        .header("cookie", &session.cookie);
    if let Some(last) = last_event_id {
        builder = builder.header("last-event-id", last);
    }
    env.send(builder.body(Body::empty()).unwrap()).await
}

#[tokio::test]
async fn sse_streams_command_results_availability_deltas_and_resume() {
    let mut env = TestEnv::new("api-sse", default_board_handler()).await;
    let peer = env.connect_and_snapshot(None).await;
    let authenticator = SoftAuthenticator::new("home.test", TEST_ORIGIN);
    let session = enroll_owner(&env, &authenticator).await;

    // Fresh stream starts from live events only.
    let response = open_events(&env, &session, None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let headers = response.headers().clone();
    let content_type = headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    assert!(content_type.starts_with("text/event-stream"));
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let mut reader = SseReader::new(response.into_body());

    let brightness = "hue-bridge-1/bulb-3/main/brightness";
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json("evt-cmd-1", brightness, json!(50))),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");

    let first = reader
        .next_frame(Duration::from_secs(2))
        .await
        .expect("accepted command result event");
    assert_eq!(first.event.as_deref(), Some("command_result"));
    let first_id = first.id.clone().expect("event id");
    let first_number: u64 = first_id.strip_prefix("evt-").unwrap().parse().unwrap();
    let check_id = |frame: &http_support::SseFrame, offset| {
        let expected = format!("evt-{}", first_number + offset);
        assert_eq!(frame.id.as_ref(), Some(&expected));
        assert_eq!(frame.data["event_id"], expected);
    };
    assert_eq!(first.data["type"], "command_result");
    assert_eq!(first.data["event_id"], first_id);
    assert_eq!(first.data["command_id"], "evt-cmd-1");
    assert_eq!(first.data["status"], "accepted");
    assert_eq!(first.data["epoch"], "boot-6dd9");
    assert_eq!(first.data["revision"], "34");
    validate_with_schema("api-responses.schema.json", &first.data).unwrap();

    // Drop the stream, produce an asynchronous confirmation, then resume by Last-Event-ID.
    drop(reader);
    peer.send(&result_envelope(
        "req-confirm-evt-cmd-1",
        "evt-cmd-1",
        "confirmed",
    ));
    wait_command_status(&env, &session, "evt-cmd-1", "confirmed").await;

    let response = open_events(&env, &session, Some(&first_id)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut resumed = SseReader::new(response.into_body());
    let replayed = resumed
        .next_frame(Duration::from_secs(2))
        .await
        .expect("replayed command result");
    assert_eq!(replayed.data["type"], "command_result");
    assert_eq!(replayed.data["command_id"], "evt-cmd-1");
    assert_eq!(replayed.data["status"], "confirmed");
    check_id(&replayed, 1_u64);
    assert_eq!(replayed.data["revision"], first.data["revision"]);
    validate_with_schema("api-responses.schema.json", &replayed.data).unwrap();

    // A live event follows the replay.
    env.clock.advance(300);
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json("evt-cmd-2", brightness, json!(51))),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let live = resumed
        .next_frame(Duration::from_secs(2))
        .await
        .expect("live command result");
    assert_eq!(live.data["type"], "command_result");
    assert_eq!(live.data["command_id"], "evt-cmd-2");
    assert_eq!(live.data["status"], "accepted");
    check_id(&live, 2);
    assert_eq!(live.data["revision"], first.data["revision"]);
    validate_with_schema("api-responses.schema.json", &live.data).unwrap();

    // Snapshot changes produce delta and availability events.
    let mut latest_snapshot = snapshot_envelope(
        "boot-6dd9",
        "35",
        vec![Device {
            id: "hue-bridge-1/bulb-3".to_string(),
            instance_id: "hue-bridge-1".to_string(),
            name: "Living room lamp".to_string(),
            area_id: Some("living-room".to_string()),
            available: false,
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
            value: TypedValue::Int(75),
            quality: "confirmed".to_string(),
            observed_utc_ms: 1_766_352_001_000,
            revision: revision("35"),
            desired: Some(TypedValue::Int(75)),
            pending_command_id: None,
        }],
    );
    peer.send(&latest_snapshot);
    wait_until("snapshot rev 35", || {
        env.ipc
            .snapshot()
            .map(|snapshot| snapshot.revision.as_str() == "35")
            .unwrap_or(false)
    })
    .await;

    for (offset, kind) in [(3, "delta"), (4, "availability")] {
        let frame = resumed
            .next_frame(Duration::from_secs(2))
            .await
            .expect("snapshot delta or availability event");
        check_id(&frame, offset);
        assert_eq!(frame.event.as_deref(), Some(kind));
        validate_with_schema("api-responses.schema.json", &frame.data).unwrap();
        match frame.data["type"].as_str() {
            Some("delta") => {
                assert_eq!(frame.data["revision"], "35");
                let changes = frame.data["changes"].as_array().unwrap();
                assert!(changes.iter().any(|change| {
                    change["type"] == "observation"
                        && change["device_id"] == "hue-bridge-1/bulb-3"
                        && change["value"] == 75
                }));
                assert!(
                    changes
                        .iter()
                        .any(|change| change["type"] == "availability"
                            && change["available"] == false)
                );
            }
            Some("availability") => {
                assert_eq!(frame.data["device_id"], "hue-bridge-1/bulb-3");
                assert_eq!(frame.data["available"], false);
                assert_eq!(frame.data["revision"], "35");
            }
            other => panic!("unexpected event type {other:?}: {}", frame.data),
        }
    }

    // Unknown Last-Event-ID falls back to a full-state snapshot delta.
    let response = open_events(&env, &session, Some("evt-999999")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut fallback = SseReader::new(response.into_body());
    let frame = fallback
        .next_frame(Duration::from_secs(2))
        .await
        .expect("snapshot fallback delta");
    assert_eq!(frame.data["type"], "delta");
    assert_eq!(frame.data["revision"], "35");
    let changes = frame.data["changes"].as_array().unwrap();
    assert!(changes.iter().any(|change| {
        change["type"] == "observation"
            && change["device_id"] == "hue-bridge-1/bulb-3"
            && change["value"] == 75
    }));
    assert!(
        changes.iter().any(|change| change["type"] == "availability"
            && change["device_id"] == "hue-bridge-1/bulb-3")
    );
    check_id(&frame, 4);
    validate_with_schema("api-responses.schema.json", &frame.data).unwrap();

    // A private fallback is a checkpoint, not a new global event. All three
    // streams must observe the same contiguous next event, including on resume.
    let response = open_events(&env, &session, frame.id.as_deref()).await;
    let mut from_checkpoint = SseReader::new(response.into_body());
    peer.send(&result_envelope(
        "req-confirm-evt-cmd-2",
        "evt-cmd-2",
        "confirmed",
    ));
    for stream in [&mut resumed, &mut fallback, &mut from_checkpoint] {
        let event = stream.next_frame(Duration::from_secs(2)).await.unwrap();
        check_id(&event, 5);
        assert_eq!(event.data["type"], "command_result");
        assert_eq!(event.data["status"], "confirmed");
        assert_eq!(event.data["revision"], "35");
    }

    // Once the cursor falls off the ring, the fallback covers the entire
    // retained history through the newest event without consuming another ID.
    // Each reachability change produces one delta and one availability event.
    for _ in 0..128 {
        let EnvelopeBody::Snapshot(data) = &mut latest_snapshot.body else {
            unreachable!()
        };
        data.devices[0].available = !data.devices[0].available;
        peer.send(&latest_snapshot);
    }
    wait_until("SSE ring overflow", || {
        env.state.event_count() >= first_number + 261
    })
    .await;
    let response = open_events(&env, &session, Some(&first_id)).await;
    let mut stale = SseReader::new(response.into_body());
    let checkpoint = stale.next_frame(Duration::from_secs(2)).await.unwrap();
    check_id(&checkpoint, 261);
    assert_eq!(checkpoint.data["type"], "delta");
    assert_eq!(checkpoint.data["changes"], frame.data["changes"]);
    env.clock.advance(300);
    let (status, _, _) = env
        .send_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            Some(command_json("latest", brightness, json!(52))),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let next = stale.next_frame(Duration::from_secs(2)).await.unwrap();
    check_id(&next, 262);
    assert_eq!(next.data["command_id"], "latest");

    // Event stream requires authentication and validates Last-Event-ID header syntax.
    let request = env
        .builder(Method::GET, "/v1/events")
        .body(Body::empty())
        .unwrap();
    let response = env.send(request).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let (_, _, body) = read_response(response).await;
    assert_error_shape(&body, "unauthenticated");

    let request = env
        .builder(Method::GET, "/v1/events")
        .header("cookie", &session.cookie)
        .header("last-event-id", "bad id with spaces")
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = read_response(env.send(request).await).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_error_shape(&body, "invalid_request");
}

#[tokio::test]
async fn sse_connection_budget_rejects_extra_streams() {
    let mut env = TestEnv::with_setup(
        "api-sse-limit",
        default_board_handler(),
        |api_config, _, _| {
            api_config.max_sse_connections = 1;
        },
    )
    .await;
    let _peer = env.connect_and_snapshot(None).await;
    let authenticator = SoftAuthenticator::new("home.test", TEST_ORIGIN);
    let session = enroll_owner(&env, &authenticator).await;

    let first = open_events(&env, &session, None).await;
    assert_eq!(first.status(), StatusCode::OK);

    let second = open_events(&env, &session, None).await;
    assert_eq!(second.status(), StatusCode::SERVICE_UNAVAILABLE);
    let (status, _, body) = read_response(second).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_error_shape(&body, "unavailable");

    drop(first);
    tokio::time::sleep(Duration::from_millis(20)).await;
    let third = open_events(&env, &session, None).await;
    assert_eq!(third.status(), StatusCode::OK);
    drop(third);
}

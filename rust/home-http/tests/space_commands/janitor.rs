use super::*;
use axum::body::BodyDataStream;
use axum::response::Response;
use serde_json::{Value, json};
use tokio::time::timeout;

type Board = WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>;
type Session = (String, String);
const WAIT: Duration = Duration::from_secs(2);
const HEADER: &str = "x-home-janitor";
const ASK: &str = "/v1/janitor";
const CONFIRM: &str = "/v1/janitor/confirm";
const QUESTION: &str = "Quelle luminosité ?\nEt à 55 % ?";

async fn link(env: &TestEnv, offers: &[&str]) -> Board {
    let bearer = format!("Bearer {HF_TOKEN}");
    let mut headers = vec![
        ("authorization", bearer.as_str()),
        ("x-home-device-credential", DEVICE_CREDENTIAL),
        ("x-forwarded-user", "owner"),
        ("x-home-weather", "1"),
    ];
    headers.extend(offers.iter().map(|&value| (HEADER, value)));
    let (mut board, upgrade) = env.connect_board(&headers, "").await.unwrap();
    let accepted = upgrade.headers().get_all(HEADER);
    if offers == ["1"] {
        assert_eq!(accepted.iter().count(), 1);
        assert_eq!(upgrade.headers()[HEADER], "1");
    } else {
        assert!(accepted.iter().next().is_none());
    }
    assert_eq!(upgrade.headers()["x-home-weather"], "1");
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Resync(_)
    ));
    board
}

async fn install_inventory(
    board: &mut Board,
    cursor: &str,
    (devices, descriptors, observations): (Vec<Device>, Vec<Descriptor>, Vec<Observation>),
) {
    send_frame(board, &hello("boot-1", cursor)).await;
    send_frame(
        board,
        &snapshot_part(
            "snap",
            1,
            "boot-1",
            cursor,
            devices,
            descriptors,
            observations,
        ),
    )
    .await;
    send_frame(board, &snapshot_end("snap", "boot-1", cursor, 1)).await;
    assert!(matches!(
        recv_frame(board).await.body,
        ReplicationBody::Ack(_)
    ));
}

async fn allow_lamp(env: &TestEnv, board: &mut Board) {
    let now = env.clock.now_ms() as i64;
    send_frame(board, &grant(OWNER, vec![LAMP], now + 900_000, now + 5_000)).await;
}

async fn session_with_feature(env: &TestEnv, cookie: String, feature: &str) -> Session {
    let request = Request::get("/v1/session")
        .header("host", HOST)
        .header("cookie", &cookie)
        .body(Body::empty())
        .unwrap();
    let (status, headers, body) = env.send(request).await;
    assert_eq!(status, StatusCode::OK);
    let info: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(info["features"], json!([feature]));
    (cookie, headers["x-csrf-token"].to_str().unwrap().to_owned())
}

pub(super) fn post(session: &Session, path: &str, body: impl Into<Body>) -> Request<Body> {
    Request::post(path)
        .header("host", HOST)
        .header("origin", ORIGIN)
        .header("cookie", &session.0)
        .header("x-csrf-token", &session.1)
        .header("content-type", "application/json")
        .body(body.into())
        .unwrap()
}

fn question(session: &Session) -> Request<Body> {
    let body = json!({"question": format!("  {QUESTION}  "), "view": "lights"});
    post(session, ASK, body.to_string())
}

fn confirm(session: &Session, id: &str) -> Request<Body> {
    post(session, CONFIRM, json!({"command_id": id}).to_string())
}

async fn dispatch(env: &TestEnv, request: Request<Body>) -> Response {
    timeout(WAIT, env.app.clone().oneshot(request))
        .await
        .expect("HTTP headers must not wait for inference")
        .unwrap()
}

async fn incoming(board: &mut Board) -> Message {
    timeout(WAIT, board.next()).await.unwrap().unwrap().unwrap()
}

// A pong fences preceding writes without a quiet-period timing assertion.
async fn no_dispatch(board: &mut Board) {
    board.send(Message::Ping(Default::default())).await.unwrap();
    assert!(matches!(incoming(board).await, Message::Pong(_)));
}

async fn receive(board: &mut Board) -> Value {
    let Message::Binary(bytes) = incoming(board).await else {
        panic!("expected a binary Janitor frame");
    };
    assert!(bytes.len() <= 16 * 1024);
    serde_json::from_slice(bytes.strip_prefix(b"HJ1\n").unwrap()).unwrap()
}

async fn reply(board: &mut Board, message: Value) {
    let bytes = format!("HJ1\n{message}").into_bytes();
    board.send(Message::Binary(bytes.into())).await.unwrap();
}

struct Query {
    id: String,
    context: Value,
    stream: BodyDataStream,
}

async fn ask(env: &TestEnv, session: &Session, board: &mut Board, writable: bool) -> Query {
    let response = dispatch(env, question(session)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let content_type = response.headers()["content-type"].to_str().unwrap();
    assert_eq!(content_type.split(';').next(), Some("application/x-ndjson"));
    assert_eq!(response.headers()["cache-control"], "no-store");
    let request = receive(board).await;
    assert_eq!(request.as_object().unwrap().len(), 4);
    assert_eq!(request["type"], "ask");
    assert_eq!(request["question"], QUESTION);
    let id = request["id"].as_str().unwrap();
    assert_eq!(uuid::Uuid::parse_str(id).unwrap().get_version_num(), 4);
    let context = request["context"].as_str().unwrap();
    assert!(context.len() <= 8192);
    for private in [
        "dev-1",
        "climate-1",
        "inst-1",
        "living-room",
        "boot-1",
        OWNER,
        DEVICE_CREDENTIAL,
        HF_TOKEN,
        &session.0,
        &session.1,
        "00000000000000000000000000000001",
        "00000000000000000000000000000002",
    ] {
        assert!(!context.contains(private));
    }
    let context: Value = serde_json::from_str(context).unwrap();
    assert_eq!(context["view"], "lights");
    let facts = context["facts"].as_array().unwrap();
    let lamp = facts.iter().find(|f| f["kind"] == "brightness").unwrap();
    assert_eq!(lamp["name"], "Living room lamp");
    assert_eq!(lamp["unit"], "percent");
    assert_eq!(lamp["value"], 40);
    assert_eq!(lamp["quality"], "confirmed");
    assert_eq!(lamp["writable"], writable);
    for fact in facts {
        if fact["kind"] != "brightness" {
            assert_eq!(fact["writable"], false);
        }
    }
    let handle = lamp["target"].as_str().unwrap();
    assert!(handle.strip_prefix('t').unwrap().parse::<usize>().is_ok());
    Query {
        id: id.into(),
        context,
        stream: response.into_body().into_data_stream(),
    }
}

impl Query {
    fn fact(&self, kind: &str) -> &Value {
        self.context["facts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|fact| fact["kind"] == kind)
            .unwrap_or_else(|| panic!("missing {kind} fact"))
    }

    async fn propose(&self, board: &mut Board, kind: &str, value: Value) {
        let target = self.fact(kind)["target"].as_str().unwrap();
        reply(
            board,
            json!({"type":"proposal", "id":self.id, "target":target, "value":value}),
        )
        .await;
    }

    async fn done(self, board: &mut Board) -> Vec<Value> {
        reply(board, json!({"type":"done", "id":self.id})).await;
        messages(self.stream).await
    }

    async fn expect_rejected_proposal(self, board: &mut Board, kind: &str, value: Value) {
        self.propose(board, kind, value).await;
        let lines = self.done(board).await;
        assert_eq!(lines.len(), 1);
        assert!(matches!(lines[0]["type"].as_str(), Some("error" | "done")));
        assert!(lines[0].get("proposal").is_none());
        no_dispatch(board).await;
    }
}

pub(super) async fn messages(stream: BodyDataStream) -> Vec<Value> {
    let bytes = timeout(
        WAIT,
        axum::body::to_bytes(Body::from_stream(stream), 32 * 1024),
    )
    .await
    .expect("Janitor failed to terminate the stream")
    .unwrap();
    assert!(bytes.ends_with(b"\n"));
    std::str::from_utf8(&bytes)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

async fn review(env: &TestEnv, session: &Session, board: &mut Board) -> Value {
    let query = ask(env, session, board, true).await;
    query.propose(board, "brightness", json!(55)).await;
    let lines = query.done(board).await;
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["type"], "proposal");
    assert_eq!(lines[1]["type"], "done");
    let proposal = &lines[0]["proposal"];
    let id = proposal["command_id"].as_str().unwrap();
    assert_eq!(env.get_command(session, id).await.0, StatusCode::FORBIDDEN);
    no_dispatch(board).await;
    proposal.clone()
}

async fn expect_invalid_review(env: &TestEnv, session: &Session, board: &mut Board, id: &str) {
    assert!(
        dispatch(env, confirm(session, id))
            .await
            .status()
            .is_client_error()
    );
    assert_eq!(env.get_command(session, id).await.0, StatusCode::FORBIDDEN);
    no_dispatch(board).await;
}

#[tokio::test]
async fn view_only_answer_streams_privately_alongside_weather_and_device_events() {
    let env = TestEnv::with_config(|config| config.remote_control_enabled = false).await;
    let session = env.login().await;
    let mut board = link(&env, &["1"]).await;
    install_snapshot(&env, &mut board).await;
    let (status, headers) = get_with_session(&env, "/v1/snapshot", Some(&session)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[HEADER], "1");
    let request = Request::get("/v1/events")
        .header("host", HOST)
        .header("cookie", &session.0)
        .header("last-event-id", &headers["x-home-event-id"])
        .header("x-home-weather", "1")
        .body(Body::empty())
        .unwrap();
    let mut events = dispatch(&env, request).await.into_body().into_data_stream();
    let mut query = ask(&env, &session, &mut board, false).await;
    let text = "40 %\n<turn on>";
    reply(
        &mut board,
        json!({"type":"delta", "id":query.id, "text":text}),
    )
    .await;
    // A real first line, not a buffered transcript delivered after `done`.
    let mut first = Vec::new();
    timeout(WAIT, async {
        while !first.ends_with(b"\n") {
            first.extend_from_slice(&query.stream.next().await.unwrap().unwrap());
        }
    })
    .await
    .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&first).unwrap(),
        json!({"type":"delta", "text":text})
    );
    let weather = json!({"city":"Lyon", "updated_utc_ms":null, "days":[]});
    board
        .send(Message::Binary(
            serde_json::to_vec(&weather).unwrap().into(),
        ))
        .await
        .unwrap();
    assert_eq!(next_event(&mut events, "weather").await, weather);
    let lines = query.done(&mut board).await;
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["type"], "done");
    send_frame(&mut board, &delta("boot-1", "2", LAMP, TypedValue::Int(41))).await;
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Ack(_)
    ));
    assert_eq!(next_delta(&mut events).await["event_id"], "evt-2");
}

#[tokio::test]
async fn remote_view_cannot_review_a_write_even_with_a_matching_board_grant() {
    let env = TestEnv::with_config(|config| config.remote_control_enabled = false).await;
    let (cookie, _) = env.login().await;
    let mut board = link(&env, &["1"]).await;
    install_snapshot(&env, &mut board).await;
    allow_lamp(&env, &mut board).await;
    let session = session_with_feature(&env, cookie, "remote_view").await;
    let query = ask(&env, &session, &mut board, false).await;
    query
        .expect_rejected_proposal(&mut board, "brightness", json!(55))
        .await;
}

#[tokio::test]
async fn only_the_reviewing_session_can_submit_once_through_the_normal_command_relay() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    let other = env.login().await;
    let mut board = link(&env, &["1"]).await;
    // Keep the exact per-target revision, not the snapshot cursor or a rounded number.
    let revision = "9007199254740993";
    let cursor = "9007199254740994";
    let (devices, descriptors, mut observations) = test_devices_and_descriptors();
    observations[0].revision = rev(revision);
    install_inventory(&mut board, cursor, (devices, descriptors, observations)).await;
    allow_lamp(&env, &mut board).await;
    let proposal = review(&env, &session, &mut board).await;
    let id = proposal["command_id"].as_str().unwrap();
    let expires = proposal["expires_utc_ms"].as_u64().unwrap();
    let now = env.clock.now_ms();
    assert!(expires > now && expires <= now + 30_000);
    assert_eq!(
        proposal,
        json!({
            "command_id":id, "target":LAMP, "name":"Living room lamp", "kind":"brightness",
            "unit":"percent", "old_value":40, "value":55, "expected_epoch":"boot-1",
            "expected_revision":revision, "expires_utc_ms":expires
        })
    );
    let mut no_csrf = confirm(&session, id);
    no_csrf.headers_mut().remove("x-csrf-token");
    assert_eq!(
        dispatch(&env, no_csrf).await.status(),
        StatusCode::FORBIDDEN
    );
    let tampered = json!({"command_id":id, "value":90});
    for request in [
        confirm(&other, id),
        post(&session, CONFIRM, tampered.to_string()),
    ] {
        assert!(dispatch(&env, request).await.status().is_client_error());
    }
    no_dispatch(&mut board).await;
    // A different session's question must not supersede this session's review.
    let unrelated = ask(&env, &other, &mut board, true).await;
    assert_eq!(unrelated.done(&mut board).await[0]["type"], "done");
    let (status, _, bytes) = env.send(confirm(&session, id)).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        json!({"command_id":id, "status":"submitted"})
    );
    let ReplicationBody::Command(command) = recv_frame(&mut board).await.body else {
        panic!("missing approved command");
    };
    assert_eq!(command.command_id, id);
    assert_eq!(command.target, LAMP);
    assert_eq!(command.value, TypedValue::Int(55));
    assert_eq!(command.expected_epoch, "boot-1");
    assert_eq!(command.expected_revision.as_str(), revision);
    assert_eq!(command.grant_id, "00000000000000000000000000000001");
    assert_eq!(command.freshness_token, "00000000000000000000000000000002");
    for status in ["submitted", "accepted", "confirmed"] {
        if status != "submitted" {
            send_frame(&mut board, &result(id, status)).await;
        }
        assert_eq!(
            env.get_command(&session, id).await,
            (StatusCode::OK, json!({"command_id":id, "status":status}))
        );
    }
    assert!(
        dispatch(&env, confirm(&session, id))
            .await
            .status()
            .is_client_error()
    );
    no_dispatch(&mut board).await;
}

#[tokio::test]
async fn expired_review_cannot_submit_under_a_still_authorized_grant() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    let mut board = link(&env, &["1"]).await;
    install_snapshot(&env, &mut board).await;
    let now = env.clock.now_ms();
    allow_lamp(&env, &mut board).await;
    let proposal = review(&env, &session, &mut board).await;
    let id = proposal["command_id"].as_str().unwrap();
    let expires = proposal["expires_utc_ms"].as_u64().unwrap();
    env.clock.advance(expires - now);

    // Rotate only the short-lived freshness token, keeping the grant and target intact.
    let refresh = grant_with_token(
        OWNER,
        vec![LAMP],
        now as i64 + 900_000,
        "00000000000000000000000000000003",
        expires as i64 + 10_000,
    );
    send_frame(&mut board, &refresh).await;
    expect_invalid_review(&env, &session, &mut board, id).await;

    let fresh = review(&env, &session, &mut board).await;
    let fresh_id = fresh["command_id"].as_str().unwrap();
    assert_ne!(fresh_id, id);
    assert_eq!(
        dispatch(&env, confirm(&session, fresh_id)).await.status(),
        StatusCode::ACCEPTED
    );
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Command(command) if command.command_id == fresh_id
    ));
}

#[tokio::test]
async fn next_question_supersedes_a_review_before_any_new_answer_arrives() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    let mut board = link(&env, &["1"]).await;
    install_snapshot(&env, &mut board).await;
    allow_lamp(&env, &mut board).await;
    let proposal = review(&env, &session, &mut board).await;
    let id = proposal["command_id"].as_str().unwrap();
    let next = ask(&env, &session, &mut board, true).await;
    expect_invalid_review(&env, &session, &mut board, id).await;
    assert_eq!(next.done(&mut board).await[0]["type"], "done");
    expect_invalid_review(&env, &session, &mut board, id).await;
}

#[tokio::test]
async fn offline_unready_legacy_or_ambiguous_offers_do_not_accept_questions() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    let unavailable = async || {
        assert_eq!(
            dispatch(&env, question(&session)).await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        let (_, headers) = get_with_session(&env, "/v1/snapshot", Some(&session)).await;
        assert!(!headers.contains_key(HEADER));
    };
    unavailable().await;
    for offers in [&[][..], &["0"], &["1, 1"], &["1", "1"]] {
        let mut board = link(&env, offers).await;
        install_snapshot(&env, &mut board).await;
        unavailable().await;
        no_dispatch(&mut board).await;
    }
    let mut board = link(&env, &["1"]).await;
    unavailable().await;
    no_dispatch(&mut board).await;
}

#[tokio::test]
async fn bad_auth_origin_csrf_and_question_bodies_never_reach_the_board() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    let mut board = link(&env, &["1"]).await;
    install_snapshot(&env, &mut board).await;
    for (header, expected) in [
        ("cookie", StatusCode::UNAUTHORIZED),
        ("x-csrf-token", StatusCode::FORBIDDEN),
        ("origin", StatusCode::FORBIDDEN),
    ] {
        let mut request = question(&session);
        request.headers_mut().remove(header);
        assert_eq!(dispatch(&env, request).await.status(), expected);
    }
    let mut cross_site = question(&session);
    cross_site
        .headers_mut()
        .insert("origin", HeaderValue::from_static("https://other.test"));
    assert_eq!(
        dispatch(&env, cross_site).await.status(),
        StatusCode::FORBIDDEN
    );
    for invalid in [
        r#"{"question":"   ","view":"lights"}"#.to_owned(),
        r#"{"question":" /admin","view":"lights"}"#.into(),
        r#"{"question":"a\u0000b","view":"lights"}"#.into(),
        r#"{"question":"why","view":"admin"}"#.into(),
        r#"{"question":"why","view":"lights","context":"{}"}"#.into(),
        r#"{"question":"why","question":"what","view":"lights"}"#.into(),
        json!({"question":"é".repeat(401),"view":"lights"}).to_string(),
        format!(
            "{}{}",
            " ".repeat(128 * 1024),
            json!({"question":"why","view":"lights"})
        ),
    ] {
        let status = dispatch(&env, post(&session, ASK, invalid)).await.status();
        assert!(matches!(
            status,
            StatusCode::BAD_REQUEST
                | StatusCode::UNPROCESSABLE_ENTITY
                | StatusCode::PAYLOAD_TOO_LARGE
        ));
    }
    no_dispatch(&mut board).await;
}

#[tokio::test]
async fn proposals_require_a_grant_and_typed_in_range_values() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    let mut board = link(&env, &["1"]).await;
    install_snapshot(&env, &mut board).await;
    for (writable, value) in [(false, json!(55)), (true, json!("55")), (true, json!(101))] {
        let query = ask(&env, &session, &mut board, writable).await;
        query
            .expect_rejected_proposal(&mut board, "brightness", value)
            .await;
        if !writable {
            allow_lamp(&env, &mut board).await;
        }
    }
}

#[tokio::test]
async fn mixed_inventory_keeps_ids_private_and_limits_proposals_to_safe_targets() {
    const FAN: &str = "climate-1/main/fan_mode";
    const SETPOINT: &str = "climate-1/main/target_temperature";
    const THERMOSTAT: &str = "dev-2/main/climate_mode";
    let env = TestEnv::with_config(|config| {
        config.remote_targets.insert(
            FAN.into(),
            RemoteTargetPolicy::exact(vec![
                TypedValue::Str("low".into()),
                TypedValue::Str("high".into()),
            ]),
        );
    })
    .await;
    let session = env.login().await;
    let mut board = link(&env, &["1"]).await;
    let (mut devices, mut descriptors, mut observations) = test_devices_and_descriptors();
    // A valid projected label can contain a stable ID next to punctuation.
    devices.push(Device {
        id: "dev-2".into(),
        name: format!("Thermostat ({THERMOSTAT})"),
        ..devices[1].clone()
    });
    descriptors.push(Descriptor {
        device_id: "dev-2".into(),
        target: THERMOSTAT.into(),
        ..descriptors[1].clone()
    });
    observations.push(Observation {
        device_id: "dev-2".into(),
        target: THERMOSTAT.into(),
        ..observations[1].clone()
    });
    descriptors[1] = descriptor(
        "climate-1",
        FAN,
        "fan_mode",
        "symbol",
        None,
        None,
        Some(vec!["low", "high"]),
    );
    observations[1].target = FAN.into();
    observations[1].value = TypedValue::Str("low".into());
    // The projected step of 1 accepts 222, but the controller requires steps of 5.
    observations[2].value = TypedValue::Int(222);
    install_inventory(&mut board, "1", (devices, descriptors, observations)).await;
    let now = env.clock.now_ms() as i64;
    send_frame(
        &mut board,
        &grant(OWNER, vec![LAMP, FAN, SETPOINT], now + 900_000, now + 5_000),
    )
    .await;
    no_dispatch(&mut board).await;

    let query = ask(&env, &session, &mut board, true).await;
    let fan = query.fact("fan_mode");
    assert_eq!(fan["value"], "low");
    assert_eq!(fan["quality"], "confirmed");
    assert_eq!(fan["writable"], false);
    assert!(
        !query.context["facts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|fact| fact["kind"] == "target_temperature")
    );
    assert!(!query.context.to_string().contains("dev-2"));
    query
        .expect_rejected_proposal(&mut board, "fan_mode", json!("high"))
        .await;
    let proposal = review(&env, &session, &mut board).await;
    assert_eq!(proposal["target"], LAMP);
    assert_eq!(proposal["value"], 55);
}

#[tokio::test]
async fn labels_hide_projected_identifiers_and_addresses_but_keep_room_names() {
    let env = TestEnv::with_config(|config| config.remote_control_enabled = false).await;
    let session = env.login().await;
    let mut board = link(&env, &["1"]).await;
    let (mut devices, mut descriptors, mut observations) = test_devices_and_descriptors();
    devices[1].name = "Thermostat [private-setpoint].".into();
    descriptors[2].target = "private-setpoint".into();
    observations[2].target = "private-setpoint".into();
    descriptors.push(Descriptor {
        target: "private-backup.probe".into(),
        ..descriptors[2].clone()
    });
    for (id, name) in [
        ("hall", "hallway (east)"),
        ("room-a", "Heating:room-a!"),
        ("room-b", "Heating (inst-1)"),
        ("room-c", "Heating:living-room,"),
        ("room-d", "Heating {aabbccdd-1234-5678-abcd-ef1234567890}"),
        ("room-e", "Heating (192.0.2.21:8080)"),
        ("room-f", "Heating [fe80::a%eth0]"),
        ("room-g", "Heating (00:11:22:33:44:55)"),
        ("room-h", "Heating (AA-BB-CC-DD-EE-FF)"),
        ("room-i", "Heating (private-setpoint)"),
        ("room-j", "Heating {room-a}"),
        ("room-k", "Heating [private-backup.probe]"),
        ("room-l", "Heating (room-c/main/climate_mode)"),
    ] {
        devices.push(Device {
            id: id.into(),
            name: name.into(),
            area_id: Some("living-room".into()),
            ..devices[1].clone()
        });
        descriptors.push(Descriptor {
            device_id: id.into(),
            target: format!("{id}/main/climate_mode"),
            ..descriptors[1].clone()
        });
        observations.push(Observation {
            device_id: id.into(),
            target: format!("{id}/main/climate_mode"),
            ..observations[1].clone()
        });
    }
    install_inventory(&mut board, "1", (devices, descriptors, observations)).await;
    let query = ask(&env, &session, &mut board, false).await;
    let facts = query.context["facts"].as_array().unwrap();
    assert_eq!(facts.len(), 2);
    assert_eq!(
        query.fact("climate_mode")["name"],
        "Living room · hallway (east)"
    );
    query.done(&mut board).await;
}

#[tokio::test]
async fn same_value_new_revision_invalidates_both_inflight_and_pending_reviews() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    let mut board = link(&env, &["1"]).await;
    install_snapshot(&env, &mut board).await;
    allow_lamp(&env, &mut board).await;
    let query = ask(&env, &session, &mut board, true).await;
    query.propose(&mut board, "brightness", json!(55)).await;
    send_frame(&mut board, &delta("boot-1", "2", LAMP, TypedValue::Int(40))).await;
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Ack(_)
    ));
    let lines = query.done(&mut board).await;
    assert!(!lines.iter().any(|line| line["type"] == "proposal"));
    let proposal = review(&env, &session, &mut board).await;
    assert_eq!(proposal["expected_revision"], "2");
    let id = proposal["command_id"].as_str().unwrap();
    send_frame(&mut board, &delta("boot-1", "3", LAMP, TypedValue::Int(40))).await;
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Ack(_)
    ));
    expect_invalid_review(&env, &session, &mut board, id).await;
}

#[tokio::test]
async fn live_meter_grounding_uses_the_authorized_snapshot_without_history_replay() {
    for enabled in [false, true] {
        let env = TestEnv::with_config(|config| {
            config.shelly_grid_channel = Some(ShellyGridChannel::Zero);
            config.meter_history = enabled;
            config.remote_control_enabled = false;
        })
        .await;
        let session = env.login().await;
        // This connector offers Janitor but no rolling history extension.
        let mut board = link(&env, &["1"]).await;
        let (devices, fields, readings) = meter_fixture(env.clock.now_ms() as i64);
        send_frame(&mut board, &hello("scope", "1")).await;
        send_frame(
            &mut board,
            &snapshot_part("meter", 1, "scope", "1", devices, fields, readings),
        )
        .await;
        send_frame(&mut board, &snapshot_end("meter", "scope", "1", 1)).await;
        assert!(matches!(
            recv_frame(&mut board).await.body,
            ReplicationBody::Ack(_)
        ));

        let response = dispatch(&env, question(&session)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let request = receive(&mut board).await;
        let context: Value = serde_json::from_str(request["context"].as_str().unwrap()).unwrap();
        let facts = context["facts"].as_array().unwrap();
        let load = facts.iter().find(|f| f["kind"] == "power_draw");
        assert_eq!(
            load.and_then(|f| f["value"].as_i64()),
            enabled.then_some(500)
        );
        assert!(facts.iter().all(|f| f["writable"] == false));
        reply(
            &mut board,
            json!({"type":"delta", "id":request["id"], "text":"ok"}),
        )
        .await;
        reply(&mut board, json!({"type":"done", "id":request["id"]})).await;
        let answer = messages(response.into_body().into_data_stream()).await;
        assert_eq!(answer[0]["text"], "ok");
    }
}

#[tokio::test]
async fn dropping_a_stream_cancels_only_its_query_and_late_replies_cannot_cross_over() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    let mut board = link(&env, &["1"]).await;
    install_snapshot(&env, &mut board).await;
    allow_lamp(&env, &mut board).await;
    let old = ask(&env, &session, &mut board, true).await;
    drop(old.stream);
    assert_eq!(
        receive(&mut board).await,
        json!({"type":"cancel", "id":old.id})
    );
    let current = ask(&env, &session, &mut board, true).await;
    assert_ne!(old.id, current.id);
    // Neither a truncated fragment nor an envelope missing a correlation ID
    // can speak for this new turn, even if it arrives after the new ask.
    board
        .send(Message::binary(b"HJ1\n{\"type\":".as_slice()))
        .await
        .unwrap();
    reply(&mut board, json!({"type":"error","code":"invalid"})).await;
    reply(
        &mut board,
        json!({"type":"delta", "id":old.id, "text":"private"}),
    )
    .await;
    let lamp = &current.fact("brightness")["target"];
    reply(
        &mut board,
        json!({"type":"proposal", "id":old.id, "target":lamp, "value":55}),
    )
    .await;
    reply(&mut board, json!({"type":"done", "id":old.id})).await;
    reply(
        &mut board,
        json!({"type":"delta", "id":current.id, "text":"current"}),
    )
    .await;
    let lines = current.done(&mut board).await;
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0], json!({"type":"delta", "text":"current"}));
    assert_eq!(lines[1]["type"], "done");
    no_dispatch(&mut board).await;
}

#[tokio::test]
async fn replacing_a_board_with_the_same_epoch_and_grant_cannot_reuse_a_review() {
    let env = TestEnv::new().await;
    let session = env.login().await;
    let mut board = link(&env, &["1"]).await;
    install_snapshot(&env, &mut board).await;
    allow_lamp(&env, &mut board).await;
    let proposal = review(&env, &session, &mut board).await;
    let id = proposal["command_id"].as_str().unwrap();
    let mut replacement = link(&env, &["1"]).await;
    install_snapshot(&env, &mut replacement).await;
    allow_lamp(&env, &mut replacement).await;
    expect_invalid_review(&env, &session, &mut replacement, id).await;
    let query = ask(&env, &session, &mut replacement, true).await;
    query
        .propose(&mut replacement, "brightness", json!(55))
        .await;
    drop(replacement);
    let lines = messages(query.stream).await;
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["type"], "error");
}

#[tokio::test]
async fn negotiated_control_keeps_session_features_and_uses_the_session_csrf_token() {
    let env = TestEnv::new().await;
    let (cookie, _) = env.login().await;
    let mut board = link(&env, &["1"]).await;
    install_snapshot(&env, &mut board).await;
    let session = session_with_feature(&env, cookie, "remote_control").await;
    let (_, private) = get_with_session(&env, "/v1/snapshot", Some(&session)).await;
    assert_eq!(private[HEADER], "1");
    let (_, anonymous) = get_with_session(&env, "/v1/snapshot", None).await;
    assert!(!anonymous.contains_key(HEADER));
    let query = ask(&env, &session, &mut board, false).await;
    assert_eq!(query.done(&mut board).await[0]["type"], "done");
}

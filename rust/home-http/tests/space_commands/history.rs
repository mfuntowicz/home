use super::*;
use home_http::connect::{self, ConnectConfig};
use std::os::unix::fs::PermissionsExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use serde_json::{Value, json};

type Board = WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>;
const MINUTE: i64 = 60_000;

fn enable_meter(config: &mut SpaceConfig) {
    config.remote_control_enabled = false;
    config.shelly_grid_channel = Some(ShellyGridChannel::Zero);
    config.meter_history = true;
}

async fn history_link(env: &TestEnv) -> (Board, HeaderMap) {
    history_link_with_credential(env, DEVICE_CREDENTIAL).await
}

async fn history_link_with_credential(env: &TestEnv, credential: &str) -> (Board, HeaderMap) {
    let (mut board, response) = env
        .connect_board(
            &[
                ("authorization", &format!("Bearer {HF_TOKEN}")),
                ("x-home-device-credential", credential),
                ("x-forwarded-user", "owner"),
                ("x-home-history", "1"),
                ("x-home-history-audience", "1"),
                ("x-home-shelly-grid-channel", "0"),
                ("x-home-dns-history", "1"),
                ("x-home-weather", "1"),
            ],
            "",
        )
        .await
        .unwrap();
    let ReplicationBody::Resync(resync) = recv_frame(&mut board).await.body else {
        unreachable!()
    };
    assert_eq!(
        resync.last_epoch, None,
        "a new collector cannot bind from only a cursor"
    );
    assert_eq!(resync.last_revision, None);
    (board, response.headers().clone())
}

#[tokio::test]
async fn history_reconnect_needs_a_full_filtered_inventory() {
    let env = TestEnv::with_config(enable_meter).await;
    let mut previous = env.connect_authorized_board().await;
    install_snapshot(&env, &mut previous).await;
    let (mut current, _) = history_link(&env).await;
    assert!(env.state.replica_snapshot().is_none());
    install_snapshot(&env, &mut current).await;
    assert!(env.state.replica_snapshot().is_some());
}

fn request(env: &TestEnv, cookie: &str, capability: &str, epoch: &str) -> Request<Body> {
    let now = env.clock.now_ms() as i64;
    let (header, resolution) = if capability == "dns.queries" {
        ("x-home-dns-history", "1m")
    } else {
        ("x-home-meter-history", "raw")
    };
    Request::builder()
        .uri(format!("/v1/history?capability={capability}&start_utc_ms={}&end_utc_ms={now}&resolution={resolution}", now - 86_400_000))
        .header("host", format!("localhost:{}", env.server.port))
        .header("cookie", cookie)
        .header(header, epoch)
        .body(Body::empty()).unwrap()
}

async fn query(env: &TestEnv, cookie: &str, capability: &str, epoch: &str) -> Value {
    let (status, headers, body) = env.send(request(env, cookie, capability, epoch)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["cache-control"], "no-store");
    serde_json::from_slice(&body).unwrap()
}

async fn send_history(board: &mut Board, data: &Value) {
    let mut bytes = b"history:1\n".to_vec();
    serde_json::to_writer(&mut bytes, data).unwrap();
    board.send(Message::binary(bytes)).await.unwrap();
    // No extension reply: a transport pong fences the preceding frame.
    board.send(Message::Ping(Default::default())).await.unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), board.next())
            .await
            .unwrap(),
        Some(Ok(Message::Pong(_)))
    ));
}

fn meter_snapshot(now: i64, scope: &str) -> [ReplicationFrame; 3] {
    let (devices, fields, readings) = meter_fixture(now);
    [
        hello(scope, "1"),
        snapshot_part("day", 1, scope, "1", devices, fields, readings),
        snapshot_end("day", scope, "1", 1),
    ]
}

const HOME: &str = "home-projection-v1-0123456789abcdef0123456789abcdef";
const OTHER: &str = "home-projection-v1-123456789abcdef0123456789abcdef0";

fn projected(now: i64, epoch: &str, projection: &str) -> [ReplicationFrame; 3] {
    let mut frames = meter_snapshot(now, epoch);
    let ReplicationBody::Hello(hello) = &mut frames[0].body else {
        unreachable!()
    };
    hello.instance_id = projection.into();
    frames
}

#[tokio::test]
async fn replacing_the_device_credential_discards_the_receiver_meter_even_with_the_same_epoch() {
    let env = TestEnv::with_config(enable_meter).await;
    let session = env.login().await;
    let target = format!("{:032x}", 2);
    let now = env.clock.now_ms() as i64;
    let (mut original, _) = history_link(&env).await;
    for frame in projected(now, "scope", HOME) {
        send_frame(&mut original, &frame).await;
    }
    assert!(matches!(
        recv_frame(&mut original).await.body,
        ReplicationBody::Ack(_)
    ));
    assert_eq!(
        query(&env, &session.0, &target, "scope").await["rows"][0]["ts_utc_ms"],
        now
    );
    let replacement = "replacement-device-credential";
    env.state.rotate_device_credential(replacement.into());
    env.clock.advance(MINUTE as u64);
    let (mut current, _) = history_link_with_credential(&env, replacement).await;
    for frame in projected(now + MINUTE, "scope", HOME) {
        send_frame(&mut current, &frame).await;
    }
    assert!(matches!(
        recv_frame(&mut current).await.body,
        ReplicationBody::Ack(_)
    ));
    assert_eq!(
        query(&env, &session.0, &target, "scope").await["rows"],
        json!([{"ts_utc_ms":now + MINUTE, "value":200, "quality":"confirmed"}])
    );
}

#[tokio::test]
async fn history_replays_only_into_the_active_binding_and_never_replaces_live_samples() {
    let env = TestEnv::with_config(enable_meter).await;
    let session = env.login().await;
    let now = env.clock.now_ms() as i64;
    let (mut board, headers) = history_link(&env).await;
    let target = format!("{:032x}", 2);
    let data = json!({
        "board":"home-board-1", "epoch":"scope", "revision":"1",
        "meter": {
            "binding": {"instance":"inst-1", "devices":["dev-1","climate-1"],
                        "targets":[target,format!("{:032x}", 5),format!("{:032x}", 3)]},
            "rows":[[now - MINUTE, 197, 490, 299], [now, 198, 493, 300]]
        }
    });
    send_history(&mut board, &data).await;
    for frame in meter_snapshot(now, "scope") {
        send_frame(&mut board, &frame).await;
    }
    assert!(matches!(
        recv_frame(&mut board).await.body,
        ReplicationBody::Ack(_)
    ));
    for (field, invalid) in [
        ("/board", json!("other")),
        ("/epoch", json!("other")),
        ("/revision", json!("9")),
        ("/meter/binding/instance", json!("other")),
        ("/meter/binding/devices/0", json!("other")),
        ("/meter/binding/targets/1", json!("other")),
        ("/meter/rows/0/0", json!(now + MINUTE)),
        ("/meter/rows/1/0", json!(now - MINUTE)),
        ("/meter/rows/1", json!([now, 0])),
        ("/meter/rows/1/2", json!(-1)),
    ] {
        let mut bad = data.clone();
        *bad.pointer_mut(field).unwrap() = invalid;
        send_history(&mut board, &bad).await;
    }
    assert_eq!(
        query(&env, &session.0, &target, "scope").await["rows"],
        json!([{"ts_utc_ms":now, "value":200, "quality":"confirmed"}])
    );
    let (_, snapshot) = get_with_session(&env, "/v1/snapshot", Some(&session)).await;
    let cursor = snapshot["x-home-event-id"].to_str().unwrap();
    let mut events = env
        .events(&session, cursor)
        .await
        .into_body()
        .into_data_stream();
    send_history(&mut board, &data).await;
    send_history(&mut board, &data).await;
    assert_eq!(
        query(&env, &session.0, &target, "scope").await["rows"],
        json!([
            {"ts_utc_ms":now - MINUTE, "value":197, "quality":"confirmed"},
            {"ts_utc_ms":now, "value":200, "quality":"confirmed"}
        ])
    );
    assert_eq!(headers["x-home-history"], "1");
    assert_eq!(headers["x-home-shelly-grid-channel"], "0");
    assert_eq!(headers["x-home-weather"], "1");
    assert!(!headers.contains_key("x-home-dns-history"));
    let resync = next_event(&mut events, "resync").await;
    let (_, snapshot) = get_with_session(&env, "/v1/snapshot", Some(&session)).await;
    assert_eq!(
        resync["event_id"],
        snapshot["x-home-event-id"].to_str().unwrap()
    );
}

#[tokio::test]
async fn dns_history_requires_both_opt_ins_a_live_scope_and_a_browser_session() {
    let env = TestEnv::with_config(|config| config.dns_history = true).await;
    let session = env.login().await;
    let now = env.clock.now_ms() as i64;
    let at = now / MINUTE * MINUTE;
    let (mut board, headers) = history_link(&env).await;
    install_snapshot(&env, &mut board).await;
    let (_, snapshot) = get_with_session(&env, "/v1/snapshot", Some(&session)).await;
    assert_eq!(
        snapshot
            .get("x-home-dns-history")
            .and_then(|v| v.to_str().ok()),
        Some("boot-1")
    );
    assert_eq!(headers["x-home-dns-history"], "1");
    assert!(!headers.contains_key("x-home-shelly-grid-channel"));
    assert!(!snapshot.contains_key("x-home-history-audience"));
    let (_, public) = get_with_session(&env, "/v1/snapshot", None).await;
    assert!(!public.contains_key("x-home-dns-history"));
    let req = || request(&env, &session.0, "dns.queries", "boot-1");
    let empty = json!({"capability":"dns.queries", "resolution":"1m", "cursor":null, "rows":[]});
    assert_eq!(
        query(&env, &session.0, "dns.queries", "boot-1").await,
        empty
    );
    for (cookie, epoch, status) in [
        ("", "boot-1", StatusCode::UNAUTHORIZED),
        (session.0.as_str(), "old", StatusCode::CONFLICT),
    ] {
        assert_eq!(
            env.send(request(&env, cookie, "dns.queries", epoch))
                .await
                .0,
            status
        );
    }
    let mut unscoped = req();
    unscoped.headers_mut().remove("x-home-dns-history");
    unscoped
        .headers_mut()
        .insert("x-home-meter-history", "boot-1".parse().unwrap());
    assert_eq!(env.send(unscoped).await.0, StatusCode::CONFLICT);
    let mut duplicate = req();
    duplicate
        .headers_mut()
        .append("x-home-dns-history", "boot-1".parse().unwrap());
    assert_eq!(env.send(duplicate).await.0, StatusCode::CONFLICT);
    for params in [
        "end_utc_ms=86400001&resolution=1m",
        "end_utc_ms=1&resolution=raw",
        "end_utc_ms=1&resolution=1m&cursor=a",
        "end_utc_ms=1&resolution=1m&end_utc_ms=1",
    ] {
        let mut bad = req();
        *bad.uri_mut() = format!("/v1/history?capability=dns.queries&start_utc_ms=0&{params}")
            .parse()
            .unwrap();
        assert_eq!(env.send(bad).await.0, StatusCode::BAD_REQUEST);
    }
    assert_eq!(
        env.send(request(&env, &session.0, "dns.records", "boot-1"))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let mut data = json!({"board":"home-board-1","epoch":"boot-1","revision":"1"});
    for rows in [
        json!([[at, 10, 9, 2]]),
        json!([[at + MINUTE, 0, 0, 0]]),
        json!([[at + 1, 0, 0, 0]]),
        json!([[at, 1, -1, 0]]),
        json!([[at, 9_007_199_254_740_992_i64, 0, 0]]),
        json!([[at, 4, 2, 1], [at, 2, 1, 1]]),
        json!([[at, 4, 2, 1], [at - MINUTE, 1, 0, 0]]),
    ] {
        data["dns"] = rows;
        send_history(&mut board, &data).await;
    }
    data["dns"] = json!([[at, 4, 2, 1]]);
    data["hostname"] = json!("redacted.test");
    send_history(&mut board, &data).await;
    assert_eq!(
        query(&env, &session.0, "dns.queries", "boot-1").await,
        empty
    );
    data.as_object_mut().unwrap().remove("hostname");
    data["dns"] = json!([[at - MINUTE, 0, 0, 0], [at, 4, 2, 1]]);
    send_history(&mut board, &data).await;
    data["dns"] = json!([[at, 7, 4, 2]]);
    send_history(&mut board, &data).await;
    send_history(&mut board, &data).await;
    data["dns"] = json!([[at, 5, 2, 1]]);
    send_history(&mut board, &data).await;
    assert_eq!(
        query(&env, &session.0, "dns.queries", "boot-1").await,
        json!({
            "capability":"dns.queries","resolution":"1m","cursor":null,
            "rows":[[at - MINUTE,0,0,0],[at,7,4,2]]
        })
    );
    let mut other = env.connect_authorized_board().await;
    install_snapshot(&env, &mut other).await;
    let (_, snapshot) = get_with_session(&env, "/v1/snapshot", Some(&session)).await;
    assert!(!snapshot.contains_key("x-home-dns-history"));
    assert_eq!(env.send(req()).await.0, StatusCode::NOT_FOUND);
    env.state.revoke_device_credential();
    assert_eq!(env.send(req()).await.0, StatusCode::SERVICE_UNAVAILABLE);
}

struct BoardFiles(PathBuf);

impl BoardFiles {
    fn new() -> Self {
        let dir = static_dir();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(dir)
    }

    fn seed(&self, rows: Value) {
        let targets = [2, 5, 3].map(|id| format!("{id:032x}"));
        let data = json!({"targets":targets, "rows":rows});
        std::fs::write(self.0.join("seed.json"), data.to_string()).unwrap();
    }

    fn counters(&self, at: i64, queries: u64, served: u64, blocked: u64) {
        let data = json!({"generation":"0123456789abcdef0123456789abcdef","at":at,
            "queries":queries,"served":served,"blocked":blocked});
        std::fs::write(self.0.join("counters.json"), data.to_string()).unwrap();
    }

    fn config(&self, env: &TestEnv) -> ConnectConfig {
        ConnectConfig {
            endpoint: format!("wss://localhost:{}/v1/connect", env.server.port)
                .parse()
                .unwrap(),
            board_socket: env.static_dir.join("board.sock"),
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
            weather: None,
            history_dir: Some(self.0.clone()),
            shelly_grid_channel: Some(ShellyGridChannel::Zero),
            dns_counters: Some(self.0.join("counters.json")),
            janitor_socket: None,
        }
    }
}

impl Drop for BoardFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn write_board(board: &mut UnixStream, frame: &ReplicationFrame) {
    let bytes = encode_frame(frame).unwrap();
    board.write_u32(bytes.len() as u32).await.unwrap();
    board.write_all(&bytes).await.unwrap();
}

async fn read_board(board: &mut UnixStream) -> ReplicationBody {
    tokio::time::timeout(Duration::from_secs(3), async {
        let len = board.read_u32().await.unwrap() as usize;
        let mut payload = vec![0; len];
        board.read_exact(&mut payload).await.unwrap();
        parse_frame(&payload).unwrap().body
    })
    .await
    .unwrap()
}

async fn open_relay(
    config: ConnectConfig,
    frames: [ReplicationFrame; 3],
) -> (
    UnixStream,
    tokio::task::JoinHandle<Result<(), connect::ConnectError>>,
) {
    let listener = UnixListener::bind(&config.board_socket).unwrap();
    let task = tokio::spawn(async move { connect::run_session(&config).await });
    let (mut board, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        read_board(&mut board).await,
        ReplicationBody::Resync(_)
    ));
    sync_board(&mut board, frames).await;
    (board, task)
}

async fn sync_board(board: &mut UnixStream, frames: [ReplicationFrame; 3]) {
    let ReplicationBody::Hello(greeting) = &frames[0].body else {
        unreachable!()
    };
    for frame in &frames {
        write_board(board, frame).await;
    }
    assert!(matches!(read_board(board).await, ReplicationBody::Ack(_)));
    // Fence the optional post-snapshot replay with a real, unrelated delta.
    write_board(
        board,
        &delta(&greeting.epoch, "2", LAMP, TypedValue::Int(10)),
    )
    .await;
    assert!(matches!(read_board(board).await, ReplicationBody::Ack(_)));
}

fn both(config: &mut SpaceConfig) {
    enable_meter(config);
    config.dns_history = true;
}

#[tokio::test]
async fn a_boot_with_the_clock_behind_cannot_erase_the_newest_durable_minute() {
    let files = BoardFiles::new();
    let issuer = TestOidcServer::start().await;
    let target = format!("{:032x}", 2);
    for (epoch, offset) in [("before", 0), ("behind", -10), ("caught-up", 1)] {
        let env = TestEnv::with_issuer(issuer.clone(), both, |_| {}).await;
        let original = env.clock.now_ms() as i64;
        let now = original + offset * MINUTE;
        env.clock.set(now as u64);
        if offset == 0 {
            files.seed(json!([[now - 60 * MINUTE, 100, 400, 20]]));
        }
        let (board, task) = open_relay(files.config(&env), projected(now, epoch, HOME)).await;
        let cookie = env.login().await.0;
        let page = query(&env, &cookie, &target, epoch).await;
        let rows = page["rows"].as_array().unwrap();
        assert_eq!(rows[0]["value"], 100);
        assert_eq!(
            rows.iter().any(|r| r["ts_utc_ms"] == original),
            offset >= 0,
            "{epoch}"
        );
        drop(board);
        task.await.unwrap().unwrap_err();
    }
}

#[tokio::test]
async fn owner_repair_survives_cold_restart_and_reaches_the_signed_in_history_route() {
    let files = BoardFiles::new();
    let issuer = TestOidcServer::start().await;
    let target = format!("{:032x}", 2);
    for (boot, epoch) in ["a", "b", "c"].into_iter().enumerate() {
        let env = TestEnv::with_issuer(issuer.clone(), both, |_| {}).await;
        env.clock.advance(boot as u64 * 60_000);
        let now = env.clock.now_ms() as i64;
        if boot == 0 {
            files.counters(now, 10, 6, 2);
        }
        let mut frames = projected(now, epoch, HOME);
        // Use the controller's actual lower-hex ID format in the shared file.
        let ReplicationBody::SnapshotPart(part) = &mut frames[1].body else {
            unreachable!()
        };
        for (i, device) in part.devices.iter_mut().enumerate() {
            let id = format!("{:032x}", 101 + i);
            for field in &mut part.descriptors {
                if field.device_id == device.id {
                    field.device_id.clone_from(&id);
                }
            }
            for reading in &mut part.observations {
                if reading.device_id == device.id {
                    reading.device_id.clone_from(&id);
                }
            }
            device.id = id;
            device.instance_id = format!("{:032x}", 10);
        }
        let (board, task) = open_relay(files.config(&env), frames).await;
        if boot == 0 {
            record_dns_minute(&files, &env, now).await;
        } else {
            let session = env.login().await;
            let page = query(&env, &session.0, &target, epoch).await;
            let rows = page["rows"].as_array().unwrap();
            assert_eq!(rows.len(), boot + 2);
            assert_eq!(rows[0]["ts_utc_ms"], now - (1380 + boot as i64) * MINUTE);
            assert_eq!(rows[0]["value"], 117);
            assert_eq!(rows[1]["value"], 200, "never replace an observed minute");
            let first = now - boot as i64 * MINUTE;
            assert_eq!(
                query(&env, &session.0, "dns.queries", epoch).await["rows"],
                json!([[(first + 5000) / MINUTE * MINUTE, 7, 2, 4]])
            );
        }
        drop(board);
        task.await.unwrap().unwrap_err();
        if boot == 0 {
            // Exercise the real offline merge against a Rust-produced checkpoint.
            let result = std::process::Command::new("python3")
                .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy"))
                .args([
                    "-IB",
                    "-c",
                    r#"
import sys
from pathlib import Path
sys.path.insert(0, str(Path.cwd()))
from recover_energy import inspect, merge
directory, now = Path(sys.argv[1]), int(sys.argv[2])
scope = inspect(directory, now + 5000)['scope']
merge(directory, scope, [[now-1380*60000,117,212,51], [now,1,1,1]], now + 5000, apply=True)
"#,
                ])
                .arg(&files.0)
                .arg(now.to_string())
                .status()
                .unwrap();
            assert!(result.success());
        }
    }
}

async fn record_dns_minute(files: &BoardFiles, env: &TestEnv, now: i64) {
    env.clock.advance(5000);
    files.counters(now + 5000, 17, 8, 6);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::time::resume();
    support::wait_until("sampled DNS interval", || {
        std::fs::read_to_string(files.0.join("history.json"))
            .is_ok_and(|s| s.contains(&(now + 5000).to_string()))
    })
    .await;
}

// Exercise the real connector and Space together. Only the two Unix peers are
// fixtures: a controller publishing the authorized projection and a model.
#[tokio::test]
async fn janitor_sees_scoped_dns_and_power_over_the_existing_history_link() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::time::timeout;

    let files = BoardFiles::new();
    let env = TestEnv::with_config(both).await;
    let session = env.login().await;
    let now = env.clock.now_ms() as i64;
    files.counters(now, 10, 6, 2);
    let socket = files.0.join("model.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o660)).unwrap();
    let mut config = files.config(&env);
    config.janitor_socket = Some(socket);
    let (mut board, task) = open_relay(config, projected(now, "start", HOME)).await;
    record_dns_minute(&files, &env, now).await;
    let next = now + 2 * MINUTE;
    env.clock.set(next as u64);
    sync_board(&mut board, projected(next, "current", HOME)).await;
    assert_eq!(
        query(&env, &session.0, "dns.queries", "current").await["rows"][0][3],
        4
    );

    let prompt = "How many requests were blocked?\nWhat is the current power?";
    let request = super::janitor::post(
        &session,
        "/v1/janitor",
        json!({"question":prompt, "view":"network"}).to_string(),
    );
    let response = env.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let wait = Duration::from_secs(3);
    let (stream, _) = timeout(wait, listener.accept()).await.unwrap().unwrap();
    let mut worker = BufReader::new(stream);
    let mut line = String::new();
    timeout(wait, worker.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    let request: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(request["messages"][1]["content"], prompt);
    let context = request["messages"][0]["content"].as_str().unwrap();
    assert!(!context.contains(HOME) && !context.contains("dev-1"));
    let context: Value = serde_json::from_str(context).unwrap();
    let facts = context["facts"].as_array().unwrap();
    assert!(facts.iter().all(|fact| fact["writable"] == false));
    assert!(
        facts
            .iter()
            .any(|fact| fact["unit"] == "W" && fact["value"] == 100)
    );
    assert!(facts.iter().any(|fact| {
        fact["value"] == 4
            && format!("{} {}", fact["kind"], fact["name"])
                .to_lowercase()
                .contains("block")
    }));

    // The projected history and the private response must not share a cursor.
    let answer = "4 blocked";
    for (delta, finish) in [(json!({"content":answer}), None), (json!({}), Some("stop"))] {
        let chunk = json!({"object":"chat.completion.chunk", "choices":[
            {"index":0, "delta":delta, "finish_reason":finish}
        ]});
        worker
            .write_all(format!("data: {chunk}\n\n").as_bytes())
            .await
            .unwrap();
    }
    worker.write_all(b"data: [DONE]\n\n").await.unwrap();
    let replies = super::janitor::messages(response.into_body().into_data_stream()).await;
    assert_eq!(replies.len(), 2);
    assert_eq!(replies[0], json!({"type":"delta","text":answer}));
    assert_eq!(replies[1]["type"], "done");
    assert_eq!(env.state.replica_snapshot().unwrap().revision.as_str(), "2");
    drop(board);
    task.await.unwrap().unwrap_err();
}

#[tokio::test]
async fn controller_restart_rebinds_live_history_only_after_an_authorized_snapshot() {
    let files = BoardFiles::new();
    let env = TestEnv::with_config(both).await;
    let now = env.clock.now_ms() as i64;
    let session = env.login().await;
    let target = format!("{:032x}", 2);
    files.counters(now, 10, 6, 2);
    let (mut board, task) = open_relay(files.config(&env), projected(now, "boot-a", HOME)).await;
    record_dns_minute(&files, &env, now).await;

    let next = now + 2 * MINUTE;
    env.clock.set(next as u64);
    // A boot may be interrupted before its first complete snapshot.
    write_board(&mut board, &projected(next, "boot-b", HOME)[0]).await;
    sync_board(&mut board, projected(next, "boot-c", HOME)).await;
    for capability in [&*target, "dns.queries"] {
        let stale = request(&env, &session.0, capability, "boot-a");
        assert_eq!(env.send(stale).await.0, StatusCode::CONFLICT);
    }
    let history = query(&env, &session.0, &target, "boot-c").await;
    assert_eq!(
        history["rows"],
        json!([
            {"ts_utc_ms":now, "value":200,"quality":"confirmed"},
            {"ts_utc_ms":next,"value":200,"quality":"confirmed"}
        ])
    );
    let dns = json!([[(now + 5000) / MINUTE * MINUTE, 7, 2, 4]]);
    assert_eq!(
        query(&env, &session.0, "dns.queries", "boot-c").await["rows"],
        dns
    );

    // Replacing a meter does not change the separately approved DNS source.
    let mut replacement = projected(next, "boot-d", HOME);
    let ReplicationBody::SnapshotPart(part) = &mut replacement[1].body else {
        unreachable!()
    };
    for device in &mut part.devices {
        device.instance_id = "replacement".into();
    }
    sync_board(&mut board, replacement).await;
    assert_eq!(
        query(&env, &session.0, &target, "boot-d").await["rows"],
        json!([{"ts_utc_ms":next,"value":200,"quality":"confirmed"}])
    );
    assert_eq!(
        query(&env, &session.0, "dns.queries", "boot-d").await["rows"],
        dns
    );
    env.clock.advance(MINUTE as u64);
    sync_board(&mut board, projected(next + MINUTE, "boot-e", OTHER)).await;
    assert_eq!(
        query(&env, &session.0, "dns.queries", "boot-e").await["rows"],
        json!([])
    );
    assert_eq!(
        query(&env, &session.0, &target, "boot-e").await["rows"],
        json!([{"ts_utc_ms":next + MINUTE,"value":200,"quality":"confirmed"}])
    );
    drop(board);
    task.await.unwrap().unwrap_err();
}

#[tokio::test]
async fn controller_restart_restores_cold_history_but_not_across_permissions_or_identities() {
    for mode in [
        "restart",
        "viewers",
        "issuer",
        "dns-source",
        "projection",
        "credential",
        "connector",
        "malformed",
    ] {
        let files = BoardFiles::new();
        let first = TestEnv::with_config(both).await;
        let now = first.clock.now_ms() as i64;
        let id = if mode == "malformed" {
            "home-projection-v1-bad"
        } else {
            HOME
        };
        files.seed(json!([[now - MINUTE, 197, 490, 299]]));
        files.counters(now, 10, 6, 2);
        let (board, task) = open_relay(files.config(&first), projected(now, "boot-a", id)).await;
        drop(board);
        task.await.unwrap().unwrap_err();
        let issuer = first.oidc_server.clone();
        drop(first);

        let credential = if mode == "credential" {
            "different-device-credential-for-history"
        } else {
            DEVICE_CREDENTIAL
        };
        let authority = if mode == "issuer" {
            TestOidcServer::start().await
        } else {
            issuer.clone()
        };
        let env = TestEnv::with_issuer(
            authority,
            |config| {
                both(config);
                config.device_credential = credential.to_owned();
            },
            |oidc| {
                if mode == "viewers" {
                    oidc.allowed_identities.push(AllowedIdentity::new(
                        &oidc.issuer,
                        "subject-3",
                        "viewer",
                    ));
                } else {
                    oidc.allowed_identities.reverse();
                }
            },
        )
        .await;
        let mut cfg = files.config(&env);
        cfg.device_credential = credential.to_owned();
        if mode == "connector" {
            cfg.instance_id = "other-connector".into();
        }
        let projection = if mode == "projection" { OTHER } else { id };
        let next = now + 15_000;
        env.clock.set(next as u64);
        files.counters(next, 18, 11, 4);
        if mode == "dns-source" {
            let other = files.0.join("other-counters.json");
            std::fs::rename(files.0.join("counters.json"), &other).unwrap();
            cfg.dns_counters = Some(other);
        }
        let (board, task) = open_relay(cfg, projected(next, "boot-b", projection)).await;
        let session = env.login().await;
        let meter = query(&env, &session.0, &format!("{:032x}", 2), "boot-b").await;
        let dns = query(&env, &session.0, "dns.queries", "boot-b").await;
        if matches!(mode, "restart" | "dns-source") {
            assert_eq!(
                meter["rows"],
                json!([
                    {"ts_utc_ms":now-MINUTE,"value":197,"quality":"confirmed"},
                    {"ts_utc_ms":next,"value":200,"quality":"confirmed"}
                ])
            );
            assert_eq!(
                dns["rows"],
                if mode == "restart" {
                    json!([[next / MINUTE * MINUTE, 8, 5, 2]])
                } else {
                    json!([])
                }
            );
        } else {
            assert_eq!(
                meter["rows"],
                json!([{"ts_utc_ms":next,"value":200,"quality":"confirmed"}]),
                "{mode}"
            );
            assert_eq!(dns["rows"], json!([]), "{mode}");
        }
        drop(board);
        task.await.unwrap().unwrap_err();
        drop(env);
        if mode != "restart" {
            continue;
        }
        // A resolver restart resets its counters. Retain the already counted
        // minutes, but never invent queries for the gap or new generation.
        let third = TestEnv::with_issuer(issuer, both, |_| {}).await;
        let later = next + 10 * MINUTE;
        third.clock.set(later as u64);
        let reset = json!({"generation":"abcd".repeat(8), "at":later,
            "queries":500, "served":300, "blocked":100});
        std::fs::write(files.0.join("counters.json"), reset.to_string()).unwrap();
        let (board, task) =
            open_relay(files.config(&third), projected(later, "boot-c", HOME)).await;
        let session = third.login().await;
        assert_eq!(
            query(&third, &session.0, "dns.queries", "boot-c").await["rows"],
            dns["rows"]
        );
        drop(board);
        task.await.unwrap().unwrap_err();
    }
}

#[tokio::test]
async fn withdrawing_then_restoring_history_consent_starts_an_empty_window() {
    let files = BoardFiles::new();
    let issuer = TestOidcServer::start().await;
    for i in 0..3 {
        let env = TestEnv::with_issuer(
            issuer.clone(),
            |config| {
                if i != 1 {
                    both(config);
                }
            },
            |_| {},
        )
        .await;
        env.clock.advance((i * MINUTE) as u64);
        let now = env.clock.now_ms() as i64;
        let (board, task) = open_relay(files.config(&env), projected(now, "scope", HOME)).await;
        if i == 2 {
            let session = env.login().await;
            let history = query(&env, &session.0, &format!("{:032x}", 2), "scope").await;
            assert_eq!(
                history["rows"],
                json!([{"ts_utc_ms":now,"value":200,"quality":"confirmed"}])
            );
        }
        drop(board);
        task.await.unwrap().unwrap_err();
    }
}

#[tokio::test]
async fn connector_history_survives_both_processes_restarting_and_stays_private() {
    let files = BoardFiles::new();
    let env = TestEnv::with_config(both).await;
    let now = env.clock.now_ms() as i64;
    files.seed(json!([
        [now - 2 * MINUTE, 195, 486, 295],
        [now - MINUTE, 197, 490, 299]
    ]));
    files.counters(now, 10, 6, 2);
    let (board, task) = open_relay(files.config(&env), meter_snapshot(now, "scope")).await;
    let session = env.login().await;
    let target = format!("{:032x}", 2);
    let first = query(&env, &session.0, &target, "scope").await;
    assert_eq!(first["rows"][0]["value"], 195);
    assert_eq!(first["rows"][2]["value"], 200);
    assert_eq!(
        query(&env, &session.0, "dns.queries", "scope").await["rows"],
        json!([])
    );
    drop(board);
    task.await.unwrap().unwrap_err();
    let issuer = env.oidc_server.clone();
    drop(env);
    assert!(!files.0.join("seed.json").exists());
    let path = files.0.join("history.json");
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let saved = std::fs::read_to_string(path).unwrap();
    for item in [
        HF_TOKEN,
        DEVICE_CREDENTIAL,
        "Living room",
        "power_flow",
        "Shelly Pro",
        "owner",
    ] {
        assert!(!saved.contains(item));
    }

    let env = TestEnv::with_issuer(issuer.clone(), both, |_| {}).await;
    env.clock.advance(15_000);
    files.counters(now + 15_000, 18, 11, 4);
    // An owner seed is never accepted again after durable initialization.
    files.seed(json!([[now - 3 * MINUTE, 1, 1, 1]]));
    let (board, task) = open_relay(files.config(&env), meter_snapshot(now + 15_000, "scope")).await;
    let session = env.login().await;
    assert_eq!(
        query(&env, &session.0, &target, "scope").await["rows"],
        json!([
            {"ts_utc_ms":now-2*MINUTE,"value":195,"quality":"confirmed"},
            {"ts_utc_ms":now-MINUTE,"value":197,"quality":"confirmed"},
            {"ts_utc_ms":now+15_000,"value":200,"quality":"confirmed"}
        ])
    );
    let at = (now + 15_000) / MINUTE * MINUTE;
    assert_eq!(
        query(&env, &session.0, "dns.queries", "scope").await["rows"],
        json!([[at, 8, 5, 2]])
    );
    drop(board);
    task.await.unwrap().unwrap_err();
    drop(env);

    let env = TestEnv::with_issuer(issuer, both, |_| {}).await;
    env.clock.advance(25_000);
    files.counters(now + 25_000, 19, 12, 4);
    let (board, task) = open_relay(files.config(&env), meter_snapshot(now + 25_000, "new")).await;
    let session = env.login().await;
    assert_eq!(
        query(&env, &session.0, &target, "new").await["rows"],
        json!([
            {"ts_utc_ms":now+25_000,"value":200,"quality":"confirmed"}
        ])
    );
    assert_eq!(
        query(&env, &session.0, "dns.queries", "new").await["rows"],
        json!([])
    );
    drop(board);
    task.await.unwrap().unwrap_err();
}

#[tokio::test]
async fn malformed_seed_cannot_be_consumed_or_overwrite_a_live_minute() {
    let files = BoardFiles::new();
    let env = TestEnv::with_config(both).await;
    let now = env.clock.now_ms() as i64;
    // Two entries for one minute invalidate the entire seed.
    files.seed(json!([[now - MINUTE, 1, 2, 3], [now - MINUTE, 4, 5, 6]]));
    let (board, task) = open_relay(files.config(&env), meter_snapshot(now, "scope")).await;
    let session = env.login().await;
    assert_eq!(
        query(&env, &session.0, &format!("{:032x}", 2), "scope").await["rows"],
        json!([
            {"ts_utc_ms":now, "value":200,"quality":"confirmed"}
        ])
    );
    drop(board);
    task.await.unwrap().unwrap_err();
    assert!(
        files.0.join("seed.json").exists(),
        "only a valid matched seed may be consumed"
    );
}

#[tokio::test]
async fn real_observations_survive_restart_but_wrong_bindings_and_damaged_caches_do_not() {
    for mode in [
        "same",
        "target",
        "instance",
        "board",
        "corrupt",
        "truncated",
        "unavailable",
    ] {
        let files = BoardFiles::new();
        let first = TestEnv::with_config(both).await;
        let now = first.clock.now_ms() as i64;
        let mut cfg = files.config(&first);
        if mode == "unavailable" {
            std::fs::set_permissions(&files.0, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        cfg.dns_counters = None;
        let (board, task) = open_relay(cfg, meter_snapshot(now, "scope")).await;
        drop(board);
        task.await.unwrap().unwrap_err();
        let issuer = first.oidc_server.clone();
        drop(first);
        let cache = files.0.join("history.json");
        if mode == "unavailable" {
            assert!(!cache.exists());
        } else if mode == "corrupt" {
            // A valid JSON number changed on disk is still damaged evidence.
            let saved = std::fs::read_to_string(&cache).unwrap();
            let damaged = saved.replace(",200,500,300]", ",207,500,300]");
            assert_ne!(saved, damaged);
            std::fs::write(&cache, damaged).unwrap();
        } else if mode == "truncated" {
            std::fs::write(&cache, "{").unwrap();
        }
        let damaged =
            matches!(mode, "corrupt" | "truncated").then(|| std::fs::read(&cache).unwrap());
        let env = TestEnv::with_issuer(issuer, both, |_| {}).await;
        env.clock.advance(MINUTE as u64);
        let mut frames = meter_snapshot(now + MINUTE, "scope");
        let ReplicationBody::SnapshotPart(part) = &mut frames[1].body else {
            unreachable!()
        };
        match mode {
            "target" => {
                let new_target = format!("{:032x}", 9);
                part.descriptors[4].target = new_target.clone();
                part.observations[4].target = new_target;
            }
            "instance" => {
                for device in &mut part.devices {
                    device.instance_id = "another".into()
                }
            }
            "board" => {
                let ReplicationBody::Hello(hello) = &mut frames[0].body else {
                    unreachable!()
                };
                hello.instance_id = "other-board".into();
            }
            _ => {}
        }
        let (board, task) = open_relay(files.config(&env), frames).await;
        let session = env.login().await;
        let history = query(&env, &session.0, &format!("{:032x}", 2), "scope").await;
        let expected = if mode == "same" {
            json!([
                {"ts_utc_ms":now, "value":200,"quality":"confirmed"},
                {"ts_utc_ms":now+MINUTE,"value":200,"quality":"confirmed"}
            ])
        } else {
            json!([
                {"ts_utc_ms":now+MINUTE,"value":200,"quality":"confirmed"}
            ])
        };
        assert_eq!(history["rows"], expected, "{mode}");
        drop(board);
        task.await.unwrap().unwrap_err();
        if let Some(original) = damaged {
            assert_eq!(std::fs::read(&cache).unwrap(), original);
        }
    }
}

#[tokio::test]
async fn dns_only_replay_stays_sparse_and_ticks_do_not_resync_the_browser() {
    let files = BoardFiles::new();
    let env = TestEnv::with_config(|config| config.dns_history = true).await;
    env.clock.set(env.clock.now_ms() / 60_000 * 60_000 + 45_000);
    let now = env.clock.now_ms() as i64;
    let mut cfg = files.config(&env);
    cfg.shelly_grid_channel = None;
    // Absence at startup is different from a measured zero.
    let (mut board, task) = open_relay(cfg, meter_snapshot(now, "scope")).await;
    let session = env.login().await;
    let (_, headers) = get_with_session(&env, "/v1/snapshot", Some(&session)).await;
    assert!(!headers.contains_key("x-home-meter-history"));
    let mut events = env
        .events(&session, headers["x-home-event-id"].to_str().unwrap())
        .await
        .into_body()
        .into_data_stream();
    let mut latest = json!([]);
    // Drive the five-second connector timer without waiting for wall time.
    for (tick, queries, served, blocked) in
        [(1, 10, 7, 2), (2, 10, 7, 2), (3, 15, 9, 3), (4, 17, 10, 4)]
    {
        env.clock.advance(5000);
        let at = now + tick * 5000;
        files.counters(at, queries, served, blocked);
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::time::resume();
        // Wait for this exact atomic checkpoint, never an arbitrary sleep.
        let path = files.0.join("history.json");
        support::wait_until("current checkpoint", || {
            std::fs::read_to_string(&path).is_ok_and(|s| s.contains(&at.to_string()))
        })
        .await;
        let fence = delta("scope", &(tick + 2).to_string(), LAMP, TypedValue::Int(10));
        write_board(&mut board, &fence).await;
        loop {
            match read_board(&mut board).await {
                ReplicationBody::Heartbeat(_) => continue,
                ReplicationBody::Ack(ack) => {
                    assert_eq!(ack.revision.as_u64(), (tick + 2) as u64);
                    break;
                }
                _ => panic!("unexpected board-bound frame"),
            }
        }
        latest = query(&env, &session.0, "dns.queries", "scope").await["rows"].clone();
        if tick == 1 {
            assert_eq!(latest, json!([]));
        }
        if tick == 2 {
            assert_eq!(latest, json!([[at / MINUTE * MINUTE, 0, 0, 0]]));
        }
    }
    let zero = (now + 10_000) / MINUTE * MINUTE;
    let current = (now + 20_000) / MINUTE * MINUTE;
    assert_eq!(latest, json!([[zero, 0, 0, 0], [current, 7, 3, 2]]));
    let resync = next_event(&mut events, "resync").await;
    let (_, headers) = get_with_session(&env, "/v1/snapshot", Some(&session)).await;
    assert_eq!(
        headers["x-home-event-id"],
        resync["event_id"].as_str().unwrap()
    );
    drop(board);
    task.await.unwrap().unwrap_err();
}

#[tokio::test]
async fn passive_reconnect_sampling_has_no_board_writes_and_no_gap_in_the_new_space() {
    let files = BoardFiles::new();
    let env = TestEnv::with_config(enable_meter).await;
    let mut cfg = files.config(&env);
    cfg.dns_counters = None;
    cfg.reconnect_min_ms = 10_000;
    cfg.reconnect_max_ms = 10_000;
    let listener = UnixListener::bind(&cfg.board_socket).unwrap();
    let task = tokio::spawn(connect::run_with_config(cfg));
    let accept = || tokio::time::timeout(Duration::from_secs(3), listener.accept());
    let (mut original, _) = accept().await.unwrap().unwrap();
    assert!(matches!(
        read_board(&mut original).await,
        ReplicationBody::Resync(_)
    ));
    let now = env.clock.now_ms() as i64;
    for frame in projected(now, "boot-a", HOME) {
        write_board(&mut original, &frame).await;
    }
    assert!(matches!(
        read_board(&mut original).await,
        ReplicationBody::Ack(_)
    ));

    // Supersede the authenticated link. The connector must drop its control
    // stream immediately, yet still collect from a fresh read-only socket.
    let _replacement = env.connect_authorized_board().await;
    let (mut offline, _) = accept().await.unwrap().unwrap();
    assert!(original.read_u32().await.is_err());
    env.clock.advance(MINUTE as u64);
    for frame in projected(now + MINUTE, "boot-b", HOME) {
        write_board(&mut offline, &frame).await;
    }
    let path = files.0.join("history.json");
    support::wait_until("offline sample", || {
        std::fs::read_to_string(&path).is_ok_and(|s| s.contains(&(now + MINUTE).to_string()))
    })
    .await;
    env.clock.advance(MINUTE as u64);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(10)).await;
    tokio::time::resume();
    let (mut active, _) = accept().await.unwrap().unwrap();
    assert!(offline.read_u32().await.is_err());
    let ReplicationBody::Resync(resync) = read_board(&mut active).await else {
        unreachable!()
    };
    assert!(resync.last_epoch.is_none());
    for frame in projected(now + 2 * MINUTE, "boot-c", HOME) {
        write_board(&mut active, &frame).await;
    }
    assert!(matches!(
        read_board(&mut active).await,
        ReplicationBody::Ack(_)
    ));
    write_board(
        &mut active,
        &delta("boot-c", "2", LAMP, TypedValue::Int(10)),
    )
    .await;
    assert!(matches!(
        read_board(&mut active).await,
        ReplicationBody::Ack(_)
    ));
    let session = env.login().await;
    let data = query(&env, &session.0, &format!("{:032x}", 2), "boot-c").await;
    assert_eq!(
        data["rows"],
        json!([
            {"ts_utc_ms":now, "value":200,"quality":"confirmed"},
            {"ts_utc_ms":now+MINUTE, "value":200,"quality":"confirmed"},
            {"ts_utc_ms":now+2*MINUTE, "value":200,"quality":"confirmed"}
        ])
    );
    task.abort();
}

#[tokio::test]
async fn legacy_space_receives_no_extension_and_seed_waits_for_durable_storage() {
    let files = BoardFiles::new();
    let legacy = TestEnv::new().await;
    let now = legacy.clock.now_ms() as i64;
    files.seed(json!([[now - MINUTE, 197, 490, 299]]));
    let temp = files.0.join("history.json.tmp");
    // Fail the write without relying on process UID or a full filesystem.
    std::fs::create_dir(&temp).unwrap();
    let (board, task) = open_relay(files.config(&legacy), meter_snapshot(now, "scope")).await;
    drop(board);
    task.await.unwrap().unwrap_err();
    assert!(files.0.join("seed.json").exists());
    assert!(!files.0.join("history.json").exists());
    std::fs::remove_dir(&temp).unwrap();
    drop(legacy);

    // This Space doesn't recognize either binary extension. An unsolicited
    // publication would close its socket before the post-snapshot delta ACK.
    let legacy = TestEnv::new().await;
    let (board, task) = open_relay(files.config(&legacy), meter_snapshot(now, "scope")).await;
    let session = legacy.login().await;
    let (_, headers) = get_with_session(&legacy, "/v1/snapshot", Some(&session)).await;
    assert!(!headers.contains_key("x-home-dns-history"));
    assert!(!headers.contains_key("x-home-meter-history"));
    drop(board);
    task.await.unwrap().unwrap_err();
    assert!(!files.0.join("seed.json").exists());
    drop(legacy);

    let upgraded = TestEnv::with_config(both).await;
    let (board, task) = open_relay(files.config(&upgraded), meter_snapshot(now, "scope")).await;
    let session = upgraded.login().await;
    let rows = query(&upgraded, &session.0, &format!("{:032x}", 2), "scope").await;
    assert_eq!(
        rows["rows"],
        json!([
            {"ts_utc_ms":now-MINUTE, "value":197,"quality":"confirmed"},
            {"ts_utc_ms":now, "value":200,"quality":"confirmed"}
        ])
    );
    drop(board);
    task.await.unwrap().unwrap_err();
}

#[tokio::test]
async fn incomplete_stale_future_or_unconfirmed_triples_cannot_be_restored() {
    let files = BoardFiles::new();
    let env = TestEnv::with_config(enable_meter).await;
    let now = env.clock.now_ms() as i64;
    let mut frames = meter_snapshot(now, "scope");
    let ReplicationBody::SnapshotPart(part) = &mut frames[1].body else {
        unreachable!()
    };
    part.observations[4].quality = "restored".into();
    let (mut board, task) = open_relay(files.config(&env), frames).await;
    for (revision, at, partial) in [
        (3, now - 6 * MINUTE, false),
        (4, now + MINUTE, false),
        (5, now, true),
    ] {
        let (_, _, mut observations) = meter_fixture(at);
        if partial {
            observations[4].observed_utc_ms -= 1;
        }
        let frame = ReplicationFrame::new(
            "meter",
            ReplicationBody::Delta(DeltaBody {
                epoch: "scope".into(),
                revision: rev(&revision.to_string()),
                changes: observations
                    .into_iter()
                    .map(DeltaChange::Observation)
                    .collect(),
            }),
        );
        write_board(&mut board, &frame).await;
        assert!(matches!(
            read_board(&mut board).await,
            ReplicationBody::Ack(_)
        ));
    }
    let session = env.login().await;
    let target = format!("{:032x}", 2);
    assert_eq!(
        query(&env, &session.0, &target, "scope").await["rows"],
        json!([])
    );
    drop(board);
    task.await.unwrap().unwrap_err();
    let issuer = env.oidc_server.clone();
    drop(env);
    let env = TestEnv::with_issuer(issuer, enable_meter, |_| {}).await;
    env.clock.advance((2 * MINUTE) as u64);
    let (board, task) = open_relay(
        files.config(&env),
        meter_snapshot(now + 2 * MINUTE, "scope"),
    )
    .await;
    let session = env.login().await;
    assert_eq!(
        query(&env, &session.0, &target, "scope").await["rows"],
        json!([
            {"ts_utc_ms":now+2*MINUTE,"value":200,"quality":"confirmed"}
        ])
    );
    drop(board);
    task.await.unwrap().unwrap_err();
}

async fn publish_projection(board: &mut Board, now: i64, epoch: &str, projection: &str) {
    for frame in projected(now, epoch, projection) {
        send_frame(board, &frame).await;
    }
    assert!(matches!(
        recv_frame(board).await.body,
        ReplicationBody::Ack(_)
    ));
}

async fn receiver(configure: fn(&mut SpaceConfig)) -> (TestEnv, String, Board, i64) {
    let env = TestEnv::with_config(configure).await;
    let cookie = env.login().await.0;
    let now = env.clock.now_ms() as i64;
    let (mut board, _) = history_link(&env).await;
    publish_projection(&mut board, now, "scope", HOME).await;
    (env, cookie, board, now)
}

async fn seed_dns(board: &mut Board, rows: &Value) {
    send_history(
        board,
        &json!({"board": HOME, "epoch": "scope", "revision": "1", "dns": rows}),
    )
    .await;
}

fn replay_batch(now: i64) -> Value {
    let targets = [2, 5, 3].map(|id| format!("{id:032x}"));
    json!({
        "board": HOME, "epoch": "scope", "revision": "1",
        "meter": {
            "binding": {
                "instance": "inst-1",
                "devices": ["dev-1", "climate-1"],
                "targets": targets
            },
            "rows": [[now - 2 * MINUTE, 197, 490, 299], [now - MINUTE, 198, 493, 300]]
        },
        "dns": [[now / MINUTE * MINUTE, 7, 4, 2]]
    })
}

fn live_meter(now: i64) -> Value {
    json!([{"ts_utc_ms": now, "value": 200, "quality": "confirmed"}])
}

fn restored_meter(now: i64) -> Value {
    json!([
        {"ts_utc_ms": now - 2 * MINUTE, "value": 197, "quality": "confirmed"},
        {"ts_utc_ms": now - MINUTE, "value": 198, "quality": "confirmed"},
        {"ts_utc_ms": now, "value": 200, "quality": "confirmed"}
    ])
}

#[tokio::test]
async fn same_authority_board_hello_preserves_dns_history_until_authority_changes() {
    for (projection, epoch, reconnect, keep) in [
        (HOME, "scope", false, true),
        (OTHER, "scope", false, false),
        (HOME, "epoch-b", false, false),
        (HOME, "scope", true, false),
    ] {
        let (env, cookie, mut board, now) = receiver(both).await;
        let dns = json!([[now / MINUTE * MINUTE, 4, 2, 1]]);
        seed_dns(&mut board, &dns).await;
        assert_eq!(
            query(&env, &cookie, "dns.queries", "scope").await["rows"],
            dns
        );
        if reconnect {
            board = history_link(&env).await.0;
        }
        publish_projection(&mut board, now, epoch, projection).await;
        assert_eq!(
            query(&env, &cookie, "dns.queries", epoch).await["rows"],
            if keep { dns } else { json!([]) },
            "{projection} {epoch} reconnect={reconnect}"
        );
    }
}

#[tokio::test]
async fn trailing_future_meter_poll_does_not_discard_eligible_history() {
    let (env, cookie, mut board, now) = receiver(both).await;
    let mut batch = replay_batch(now);
    batch.as_object_mut().unwrap().remove("dns");
    batch["meter"]["rows"]
        .as_array_mut()
        .unwrap()
        .push(json!([now + MINUTE, 199, 494, 301]));
    send_history(&mut board, &batch).await;
    let target = format!("{:032x}", 2);
    let expected = restored_meter(now);
    assert_eq!(
        query(&env, &cookie, &target, "scope").await["rows"],
        expected
    );
    env.clock.advance(MINUTE as u64);
    assert_eq!(
        query(&env, &cookie, &target, "scope").await["rows"],
        expected
    );
}

#[tokio::test]
async fn meter_history_survives_an_invalid_dns_series_and_preserves_valid_dns() {
    let (env, cookie, mut board, now) = receiver(both).await;
    let at = now / MINUTE * MINUTE;
    let dns = json!([[at, 4, 2, 1]]);
    seed_dns(&mut board, &dns).await;
    assert_eq!(
        query(&env, &cookie, "dns.queries", "scope").await["rows"],
        dns
    );
    let mut batch = replay_batch(now);
    batch["dns"] = json!([[at, 10, 9, 2]]);
    send_history(&mut board, &batch).await;
    assert_eq!(
        query(&env, &cookie, &format!("{:032x}", 2), "scope").await["rows"],
        restored_meter(now)
    );
    assert_eq!(
        query(&env, &cookie, "dns.queries", "scope").await["rows"],
        dns
    );
}

#[tokio::test]
async fn valid_dns_history_applies_independently_of_invalid_meter_rows() {
    let (env, cookie, mut board, now) = receiver(both).await;
    let at = now / MINUTE * MINUTE;
    let dns = json!([[at - MINUTE, 0, 0, 0]]);
    seed_dns(&mut board, &dns).await;
    assert_eq!(
        query(&env, &cookie, "dns.queries", "scope").await["rows"],
        dns
    );
    let mut batch = replay_batch(now);
    batch["meter"]["rows"][1][2] = json!(-1);
    send_history(&mut board, &batch).await;
    assert_eq!(
        query(&env, &cookie, "dns.queries", "scope").await["rows"],
        json!([[at - MINUTE, 0, 0, 0], [at, 7, 4, 2]])
    );
    assert_eq!(
        query(&env, &cookie, &format!("{:032x}", 2), "scope").await["rows"],
        live_meter(now)
    );
}

#[tokio::test]
async fn history_batch_scope_identity_and_permission_errors_are_rejected_whole() {
    let (env, cookie, mut board, now) = receiver(both).await;
    let dns = json!([[now / MINUTE * MINUTE - MINUTE, 0, 0, 0]]);
    seed_dns(&mut board, &dns).await;
    let target = format!("{:032x}", 2);
    for (pointer, value) in [
        ("/board", json!("other")),
        ("/epoch", json!("other")),
        ("/revision", json!("2")),
        ("/meter/binding/instance", json!("other")),
        ("/meter/binding/devices/0", json!("other")),
        ("/meter/binding/targets/1", json!("other")),
        ("/meter/rows/0", json!([now, 0])),
        ("/dns/0", json!([now, 0])),
        ("/hostname", json!("redacted.test")),
    ] {
        let mut bad = replay_batch(now);
        if pointer == "/hostname" {
            bad["hostname"] = value;
        } else {
            *bad.pointer_mut(pointer).unwrap() = value;
        }
        send_history(&mut board, &bad).await;
        assert_eq!(
            query(&env, &cookie, &target, "scope").await["rows"],
            live_meter(now),
            "{pointer}"
        );
        assert_eq!(
            query(&env, &cookie, "dns.queries", "scope").await["rows"],
            dns,
            "{pointer}"
        );
    }

    let (env, cookie, mut board, now) = receiver(enable_meter).await;
    let mut batch = replay_batch(now);
    for queries in [7, -1] {
        batch["dns"][0][1] = json!(queries);
        send_history(&mut board, &batch).await;
        assert_eq!(
            query(&env, &cookie, &target, "scope").await["rows"],
            live_meter(now)
        );
    }

    let (env, cookie, mut board, now) = receiver(|config| config.dns_history = true).await;
    let mut batch = replay_batch(now);
    for wh in [197, -1] {
        batch["meter"]["rows"][0][1] = json!(wh);
        send_history(&mut board, &batch).await;
        assert_eq!(
            query(&env, &cookie, "dns.queries", "scope").await["rows"],
            json!([])
        );
    }
}

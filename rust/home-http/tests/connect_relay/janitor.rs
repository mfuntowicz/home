use super::*;
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::time::timeout;

const FIRST: &str = "50600a68-2d53-4807-a482-69297b532185";
const SECOND: &str = "c1ae5706-bc7b-4c12-9752-e91dec70d305";
const QUESTION: &str = "What is the lamp set to?\nCould you set it to \"55%\" instead?";
const CONTEXT: &str = r#"{"view":"lights","facts":[{"target":"t0","name":"Entrée","kind":"brightness","unit":"percent","value":41,"quality":"confirmed","writable":true}]}"#;
const ACTION: &str = r#"{"target":"t0","value":55}"#;
const DONE: &str = "data: [DONE]\n\n";

fn worker_socket() -> RawBoard {
    let worker = RawBoard::new("janitor");
    std::fs::set_permissions(&worker.path, std::fs::Permissions::from_mode(0o660)).unwrap();
    worker
}

async fn link(
    worker: Option<&RawBoard>,
    versions: &'static [&'static str],
) -> (ServerWs, UnixStream) {
    let mut server = mock_wss_server_with_janitor(versions).await;
    let board = RawBoard::new("janitor-board");
    let mut config = make_config(server.port, board.path.clone(), Some(tls_root_store()));
    if let Some(worker) = worker {
        config.janitor_socket = Some(worker.path.clone());
    }
    let _session = tokio::spawn(async move { connect::run_session(&config).await });
    let MockWssConn { mut ws, headers } = server.next_conn().await;
    let mut offered = headers.get_all("x-home-janitor").iter();
    if worker.is_some() {
        assert_eq!(offered.next().unwrap(), "1");
    }
    assert!(offered.next().is_none());
    let mut peer = board.accept().await;
    greeting(&mut peer, &mut ws, "boot-1", "1").await;
    (ws, peer)
}

fn message(body: Value) -> Message {
    let mut bytes = b"HJ1\n".to_vec();
    serde_json::to_writer(&mut bytes, &body).unwrap();
    Message::binary(bytes)
}

fn ask(id: &str, question: &str) -> Message {
    message(json!({"type":"ask", "id":id, "question":question, "context":CONTEXT}))
}

async fn reply(ws: &mut ServerWs) -> Value {
    let Message::Binary(bytes) = recv_message(ws).await else {
        panic!("expected a binary Janitor frame");
    };
    assert!(bytes.len() <= 16 * 1024);
    serde_json::from_slice(bytes.strip_prefix(b"HJ1\n").unwrap()).unwrap()
}

async fn request(ws: &mut ServerWs, worker: &RawBoard, id: &str) -> UnixStream {
    ws.send(ask(id, QUESTION)).await.unwrap();
    let mut stream = worker.accept().await;
    let mut line = String::new();
    timeout(
        Duration::from_secs(3),
        BufReader::new(&mut stream).read_line(&mut line),
    )
    .await
    .expect("missing chat completions request")
    .unwrap();
    assert!(line.ends_with('\n') && line.len() <= 16 * 1024);
    assert_eq!(
        serde_json::from_str::<Value>(&line).unwrap(),
        json!({
            "model":"lfm3-omni", "stream":true,
            "messages":[{"role":"system", "content":CONTEXT}, {"role":"user", "content":QUESTION}]
        })
    );
    stream
}

fn chunk(delta: Value, finish: Option<&str>) -> String {
    let data = json!({"object":"chat.completion.chunk", "choices":[{
        "index":0, "delta":delta, "finish_reason":finish
    }]});
    format!("data: {data}\n\n")
}

fn tool(name: &str, arguments: &str) -> String {
    chunk(
        json!({"tool_calls":[{
            "index":0, "id":"call_0", "type":"function", "function":{"name":name, "arguments":arguments}
        }]}),
        None,
    )
}

// The ACK must be the next bytes on remote.sock, and only the board can
// originate the next heartbeat. Neither side gets a synthetic Janitor cursor.
async fn replication_round_trip(ws: &mut ServerWs, peer: &mut UnixStream) {
    let ack = fixture("ack");
    send_frame(ws, &ack).await;
    assert_eq!(recv_board(peer).await, ack);
    let heartbeat = fixture("heartbeat");
    send_board(peer, &heartbeat).await;
    assert_eq!(recv_frame(ws).await, heartbeat);
}

#[tokio::test]
async fn only_a_single_matching_version_on_both_sides_opens_the_worker() {
    let worker = worker_socket();
    for (enabled, versions) in [
        (false, &["1"][..]),
        (true, &[]),
        (true, &["2"]),
        (true, &["1, 1"]),
        (true, &["1", "1"]),
    ] {
        let (mut ws, mut peer) = link(enabled.then_some(&worker), versions).await;
        replication_round_trip(&mut ws, &mut peer).await;
        // An unnegotiated frame can be rejected by closing the link or
        // discarded. Fence it with a real ACK; never forward it as IPC.
        ws.feed(ask(FIRST, "Not negotiated")).await.unwrap();
        let ack = encode_frame(&fixture("ack")).unwrap();
        ws.send(Message::binary(ack.clone())).await.unwrap();
        let mut bytes = vec![0; ack.len() + 4];
        let count = timeout(Duration::from_secs(3), peer.read(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        if count != 0 {
            peer.read_exact(&mut bytes[count..]).await.unwrap();
            assert_eq!(bytes[..4], (ack.len() as u32).to_be_bytes());
            assert_eq!(bytes[4..], ack);
        }
    }
    // The first pending connection on this same listener must be for the
    // negotiated question, not any of the preceding denied requests.
    let (mut ws, mut peer) = link(Some(&worker), &["1"]).await;
    let mut stream = request(&mut ws, &worker, SECOND).await;
    let text = chunk(json!({"content":"Currently 41%."}), None);
    stream.write_all(text.as_bytes()).await.unwrap();
    assert_eq!(
        reply(&mut ws).await,
        json!({"type":"delta", "id":SECOND, "text":"Currently 41%."})
    );
    let call = tool("propose_action", ACTION);
    let finish = chunk(json!({}), Some("tool_calls"));
    stream
        .write_all(format!("{call}{finish}{DONE}").as_bytes())
        .await
        .unwrap();
    assert_eq!(
        reply(&mut ws).await,
        json!({"type":"proposal", "id":SECOND, "target":"t0", "value":55})
    );
    assert_eq!(reply(&mut ws).await, json!({"type":"done", "id":SECOND}));
    replication_round_trip(&mut ws, &mut peer).await;
}

#[tokio::test]
async fn stalled_worker_does_not_block_replication_or_let_a_stale_cancel_stop_the_next_ask() {
    let worker = worker_socket();
    let (mut ws, mut peer) = link(Some(&worker), &["1"]).await;
    let mut first = request(&mut ws, &worker, FIRST).await;
    replication_round_trip(&mut ws, &mut peer).await;
    let cancel = message(json!({"type":"cancel", "id":FIRST}));
    ws.send(cancel.clone()).await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(3), first.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    let mut second = request(&mut ws, &worker, SECOND).await;
    ws.send(cancel).await.unwrap();
    replication_round_trip(&mut ws, &mut peer).await;

    // Interleave assistant output with a length-prefixed board read. Neither
    // the prefix nor the first part of the payload may be consumed twice.
    let frame = fixture("delta");
    let bytes = encode_frame(&frame).unwrap();
    peer.write_u32(bytes.len() as u32).await.unwrap();
    peer.write_all(&bytes[..3]).await.unwrap();
    for text in ["Example: ", ACTION] {
        let data = chunk(json!({"content":text}), None);
        second.write_all(data.as_bytes()).await.unwrap();
        assert_eq!(
            reply(&mut ws).await,
            json!({"type":"delta", "id":SECOND, "text":text})
        );
    }
    peer.write_all(&bytes[3..]).await.unwrap();
    assert_eq!(recv_frame(&mut ws).await, frame);
    let stop = chunk(json!({}), Some("stop"));
    second
        .write_all(format!("{stop}{DONE}").as_bytes())
        .await
        .unwrap();
    assert_eq!(reply(&mut ws).await, json!({"type":"done", "id":SECOND}));
    replication_round_trip(&mut ws, &mut peer).await;
}

#[tokio::test]
async fn incomplete_or_malformed_worker_output_never_yields_an_action_or_breaks_the_link() {
    let worker = worker_socket();
    let (mut ws, mut peer) = link(Some(&worker), &["1"]).await;
    let call = tool("propose_action", ACTION);
    let finish = chunk(json!({}), Some("tool_calls"));
    let stop = chunk(json!({}), Some("stop"));
    let bad_value = tool("propose_action", r#"{"target":"t0","value":[55]}"#);
    let duplicate = tool("propose_action", r#"{"target":"t0","value":1,"value":55}"#);
    let extra = tool(
        "propose_action",
        r#"{"target":"t0","value":55,"approved":true}"#,
    );
    let raw_target = tool(
        "propose_action",
        r#"{"target":"dev-1/main/brightness","value":55}"#,
    );
    for (index, output) in [
        "data: {broken\n\n".to_owned(),
        format!("{call}{finish}"),
        format!("{call}{DONE}"),
        format!("{call}{stop}{DONE}"),
        format!("{call}{call}{finish}{DONE}"),
        format!("{}{finish}{DONE}", tool("apply_action", ACTION)),
        format!("{bad_value}{finish}{DONE}"),
        format!("{duplicate}{finish}{DONE}"),
        format!("{extra}{finish}{DONE}"),
        format!("{raw_target}{finish}{DONE}"),
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("1097a1bb-524f-4bb5-bdf7-{index:012x}");
        let mut stream = request(&mut ws, &worker, &id).await;
        stream.write_all(output.as_bytes()).await.unwrap();
        drop(stream);
        let error = reply(&mut ws).await;
        assert!(
            ["invalid", "unavailable"]
                .iter()
                .any(|code| { error == json!({"type":"error", "id":id, "code":code}) }),
            "unexpected terminal for malformed stream {index}: {error}"
        );
        replication_round_trip(&mut ws, &mut peer).await;
    }
}

#[tokio::test]
async fn overlapping_ask_is_rejected_not_queued_or_substituted() {
    let worker = worker_socket();
    let (mut ws, mut peer) = link(Some(&worker), &["1"]).await;
    let mut stream = request(&mut ws, &worker, FIRST).await;
    ws.send(ask(SECOND, "A different question")).await.unwrap();
    assert_eq!(
        reply(&mut ws).await,
        json!({"type":"error", "id":SECOND, "code":"busy"})
    );
    let text = chunk(json!({"content":"Still here."}), None);
    let stop = chunk(json!({}), Some("stop"));
    stream
        .write_all(format!("{text}{stop}{DONE}").as_bytes())
        .await
        .unwrap();
    assert_eq!(
        reply(&mut ws).await,
        json!({"type":"delta", "id":FIRST, "text":"Still here."})
    );
    assert_eq!(reply(&mut ws).await, json!({"type":"done", "id":FIRST}));
    replication_round_trip(&mut ws, &mut peer).await;
    let third = "dad69389-c024-4620-811e-c9c85d60f379";
    let _next = request(&mut ws, &worker, third).await;
}

#[test]
fn production_cannot_redirect_questions_to_another_local_socket() {
    let mut config = make_config(443, "/run/homed/remote.sock".into(), None);
    config.endpoint = url::Url::parse("wss://space.hf.space/v1/connect").unwrap();
    config.allow_test_endpoint = false;
    config.janitor_socket = Some("/run/home-janitor.sock".into());
    config.validate().expect("fixed Janitor socket");
    for path in [
        "/run/homed-assistant/agent.sock",
        "/run/homed/local.sock",
        "/run/homed/remote.sock",
    ] {
        config.janitor_socket = Some(path.into());
        assert!(config.validate().is_err(), "accepted {path}");
    }
}

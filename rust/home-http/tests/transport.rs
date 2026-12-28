#[path = "../src/tls.rs"]
mod tls;
#[path = "../src/transport.rs"]
pub mod transport;
#[path = "../src/transport_dtls.rs"]
mod transport_dtls;

use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rustls::RootCertStore;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

const WAIT: Duration = Duration::from_secs(3);
const KEY: &[u8] = include_bytes!("fixtures/localhost-key.pem");
// Offline test certificates use the existing fixture key. Only the first is
// ever installed in the simulator's ordinary WebPKI trust store.
const IP_CERT: &[u8] = b"-----BEGIN CERTIFICATE-----
MIIBhTCCAQqgAwIBAgICAv0wCgYIKoZIzj0EAwMwGjEYMBYGA1UEAwwPcHJpdmF0
ZS10ZXN0LWNhMCAXDTEwMDEwMTAwMDAwMFoYDzIwOTkwMTAxMDAwMDAwWjAaMRgw
FgYDVQQDDA9wcml2YXRlLXRlc3QtY2EwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAASZ
2yZO3qAI+n4PD2tZfPgP3gOVY6kfdRVm4OEJkEKmvgBgpMFIPUMJfOuJV+NKi/hw
vxZ4NGVHynRIC7DcwELZhjhKPb5oLV3soMSp/eI7aa4VAE2qtgcZHHLYAYoQruKj
ITAfMAwGA1UdEwEB/wQCMAAwDwYDVR0RBAgwBocEwKgBFzAKBggqhkjOPQQDAwNp
ADBmAjEAk4cw6JEHL8Lk0c2T165Qd9E6fMezVvT1lJxjSM+iJRETm59vvKbMGfCI
C58JbeBnAjEAmKpUzHe/Q84uAU7t6ePp9XsN0l4JQ6+uBxKzGt5KLuDannwe8yZ1
/PS7l4DEFqXt
-----END CERTIFICATE-----";
const SELF_SIGNED: &[u8] = b"-----BEGIN CERTIFICATE-----
MIIBfDCCAQKgAwIBAgIBKjAKBggqhkjOPQQDAzAUMRIwEAYDVQQDDAlicmlkZ2Ut
MDEwIBcNMTAwMTAxMDAwMDAwWhgPMjA5OTAxMDEwMDAwMDBaMBQxEjAQBgNVBAMM
CWJyaWRnZS0wMTB2MBAGByqGSM49AgEGBSuBBAAiA2IABJnbJk7eoAj6fg8Pa1l8
+A/eA5VjqR91FWbg4QmQQqa+AGCkwUg9Qwl864lX40qL+HC/Fng0ZUfKdEgLsNzA
QtmGOEo9vmgtXeygxKn94jtprhUATaq2BxkcctgBihCu4qMmMCQwDAYDVR0TAQH/
BAIwADAUBgNVHREEDTALgglicmlkZ2UtMDEwCgYIKoZIzj0EAwMDaAAwZQIxAPtN
5wmiUVjLieMq7xi9n0hsMheW3FDbwBTtQtlFGvSBfvC5FTLLlTvQLeEq1IypewIw
ZUJLqYaXcS4WpQ5aj8czrsyD4DRgGbwFJnFuJQRHa/04KTsROKjtiiLPFoAj7T7Y
-----END CERTIFICATE-----";
const CONFLICTING_SAN: &[u8] = b"-----BEGIN CERTIFICATE-----
MIIBezCCAQKgAwIBAgIBKjAKBggqhkjOPQQDAzAUMRIwEAYDVQQDDAlicmlkZ2Ut
MDEwIBcNMTAwMTAxMDAwMDAwWhgPMjA5OTAxMDEwMDAwMDBaMBQxEjAQBgNVBAMM
CWJyaWRnZS0wMTB2MBAGByqGSM49AgEGBSuBBAAiA2IABJnbJk7eoAj6fg8Pa1l8
+A/eA5VjqR91FWbg4QmQQqa+AGCkwUg9Qwl864lX40qL+HC/Fng0ZUfKdEgLsNzA
QtmGOEo9vmgtXeygxKn94jtprhUATaq2BxkcctgBihCu4qMmMCQwDAYDVR0TAQH/
BAIwADAUBgNVHREEDTALgglicmlkZ2UtMDIwCgYIKoZIzj0EAwMDZwAwZAIwKJ1z
ggpD0twj5Q0LMwfHnTpejL5SPlCYEyohoacZ7X2rcc1I0OXcq4mJD4T6FdM5AjBW
12VMVAwFvWnOOYzvgHDpcPPntpVs6SAFFFFg5FnqkU51ZuDvQrdjWBGEVJqxeO0=
-----END CERTIFICATE-----";
const EXPIRED: &[u8] = b"-----BEGIN CERTIFICATE-----
MIIBYjCB6qADAgECAgEqMAoGCCqGSM49BAMDMBQxEjAQBgNVBAMMCWJyaWRnZS0w
MTAeFw0xMDAxMDEwMDAwMDBaFw0xMTAxMDEwMDAwMDBaMBQxEjAQBgNVBAMMCWJy
aWRnZS0wMTB2MBAGByqGSM49AgEGBSuBBAAiA2IABJnbJk7eoAj6fg8Pa1l8+A/e
A5VjqR91FWbg4QmQQqa+AGCkwUg9Qwl864lX40qL+HC/Fng0ZUfKdEgLsNzAQtmG
OEo9vmgtXeygxKn94jtprhUATaq2BxkcctgBihCu4qMQMA4wDAYDVR0TAQH/BAIw
ADAKBggqhkjOPQQDAwNnADBkAjBzLPXPTHUDlixGC0XEoeLCVPqv+m4OHZxSin5U
qs/fLybCCxCk8a2/XurDMy94Zh4CMFipB6yPdDwmF9Ymc3+ACJX09yoyseh62PEm
ErQpLLTi9enVlMlwY0vMuP0dBTHG2Q==
-----END CERTIFICATE-----";
const VENDOR_LEAF: &[u8] = b"-----BEGIN CERTIFICATE-----
MIIBZzCB7qADAgECAgEqMAoGCCqGSM49BAMDMBYxFDASBgNVBAMMC3Jvb3QtYnJp
ZGdlMCAXDTEwMDEwMTAwMDAwMFoYDzIwOTkwMTAxMDAwMDAwWjAUMRIwEAYDVQQD
DAlicmlkZ2UtMDEwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAASZ2yZO3qAI+n4PD2tZ
fPgP3gOVY6kfdRVm4OEJkEKmvgBgpMFIPUMJfOuJV+NKi/hwvxZ4NGVHynRIC7Dc
wELZhjhKPb5oLV3soMSp/eI7aa4VAE2qtgcZHHLYAYoQruKjEDAOMAwGA1UdEwEB
/wQCMAAwCgYIKoZIzj0EAwMDaAAwZQIwIWwNiSdqOjfhXv1/eybNLAZeW2S5BEJb
TPZbhOYhI0UmCEHxDZJRe5YCqgwIgoO8AjEAlIILe2Zj5AlEFUN8Og1Gw/ud43WZ
Wf3jNKCizMvSs/NiyyDw0fSEKWejwDHc+hQJ
-----END CERTIFICATE-----";

fn request() -> Value {
    json!({
        "version": 1, "request_id": 42, "endpoint": "192.168.1.23", "port": 80,
        "method": "GET", "path": "/api/config", "headers": [], "body": "",
        "timeout_ms": 1500, "tls": false
    })
}

fn tls_request() -> Value {
    let mut req = request();
    req["tls"] = json!(true);
    req["port"] = json!(443);
    req["headers"] = json!([{"name":"Authorization", "value":"Bearer test-only"}]);
    req
}

fn pin_for(cert_pem: &[u8]) -> String {
    let cert = rustls_pemfile::certs(&mut &cert_pem[..])
        .next()
        .unwrap()
        .unwrap();
    let digest = Sha256::digest(cert.as_ref());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn pinned_request(cert_pem: &[u8]) -> Value {
    let pin = pin_for(cert_pem);
    let mut req = tls_request();
    req["port"] = json!(8443);
    req["tls_external_id"] = json!(format!("sha256:{pin}"));
    req["tls_certificate_sha256"] = json!(pin);
    req
}

fn uid() -> u32 {
    UnixStream::pair().unwrap().0.peer_cred().unwrap().uid()
}

struct Fixture {
    path: PathBuf,
    http: TcpListener,
    worker: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.worker.abort();
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_dir(self.path.parent().unwrap());
    }
}

impl Fixture {
    async fn start(allowed_uid: u32) -> Self {
        let dir = std::env::temp_dir().join(format!("home-{}", uuid::Uuid::new_v4()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let path = dir.join("transport.sock");
        let listener = transport::bind(&path).unwrap();
        let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut roots = RootCertStore::empty();
        roots
            .add(
                rustls_pemfile::certs(&mut &IP_CERT[..])
                    .next()
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
        let mut service = transport::Service::new(allowed_uid, roots).unwrap();
        service.simulator = Some(http.local_addr().unwrap());
        let worker = tokio::spawn(service.serve(listener));
        Self { path, http, worker }
    }

    async fn send(&self, bytes: &[u8]) -> UnixStream {
        let mut stream = UnixStream::connect(&self.path).await.unwrap();
        stream.write_u32(bytes.len() as u32).await.unwrap();
        stream.write_all(bytes).await.unwrap();
        stream
    }

    async fn call(&self, req: &Value) -> Value {
        timeout(WAIT, async {
            let stream = self.send(&serde_json::to_vec(req).unwrap()).await;
            read_response(stream).await
        })
        .await
        .expect("transport IPC deadline")
    }

    async fn accept(&self) -> TcpStream {
        timeout(WAIT, self.http.accept()).await.unwrap().unwrap().0
    }

    async fn exchange(&self, req: &Value, response: &[u8], cert: Option<&[u8]>) -> (Value, String) {
        let server = async {
            let tcp = self.accept().await;
            if let Some(cert) = cert {
                let tls = tls::server_config(cert, KEY).unwrap();
                let acceptor = TlsAcceptor::from(Arc::new(tls));
                match acceptor.accept(tcp).await {
                    Ok(tls) => respond(tls, response).await,
                    Err(_) => String::new(), // A rejected handshake must not expose any HTTP data.
                }
            } else {
                respond(tcp, response).await
            }
        };
        let (reply, wire) = tokio::join!(self.call(req), timeout(WAIT, server));
        (reply, wire.expect("HTTP simulator deadline"))
    }
}

async fn read_response(mut stream: UnixStream) -> Value {
    let size = stream.read_u32().await.unwrap() as usize;
    assert!((1..=24 * 1024 * 1024 + 1024).contains(&size));
    let mut frame = vec![0; size];
    stream.read_exact(&mut frame).await.unwrap();
    assert_eq!(
        stream.read(&mut [0]).await.unwrap(),
        0,
        "one reply per connection"
    );
    serde_json::from_slice(&frame).unwrap()
}

async fn respond<S: AsyncRead + AsyncWrite + Unpin>(stream: S, reply: &[u8]) -> String {
    let mut stream = BufReader::new(stream);
    let mut request = String::new();
    while !request.ends_with("\r\n\r\n") {
        match stream.read_line(&mut request).await {
            Ok(0) | Err(_) => return request,
            Ok(_) => assert!(request.len() < 128 * 1024),
        }
    }
    let len = request
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    let mut body = vec![0; len];
    stream.read_exact(&mut body).await.unwrap();
    request.push_str(std::str::from_utf8(&body).unwrap());
    stream.write_all(reply).await.unwrap();
    stream.flush().await.unwrap();
    request
}

#[test]
fn transport_mode_fails_closed_before_binding_without_a_numeric_peer() {
    for value in [
        None,
        Some(""),
        Some("+7"),
        Some("4294967295"),
        Some("untrusted"),
    ] {
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_home-http"));
        cmd.arg("transport")
            .env_remove("HOME_HTTP_TRANSPORT_PEER_UID")
            .env("HOME_HTTP_TRANSPORT_SOCKET", "/dev/null/not-a-socket");
        if let Some(value) = value {
            cmd.env("HOME_HTTP_TRANSPORT_PEER_UID", value);
        }
        let result = cmd.output().unwrap();
        assert_eq!(result.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&result.stdout).contains("HOME_HTTP_TRANSPORT_PEER_UID")
                || String::from_utf8_lossy(&result.stderr).contains("HOME_HTTP_TRANSPORT_PEER_UID")
        );
    }
}

#[tokio::test]
async fn rejects_wrong_uid_and_oversized_or_empty_frames_before_reading_payload() {
    let denied = Fixture::start(uid() ^ 1).await;
    let mut stream = UnixStream::connect(&denied.path).await.unwrap();
    assert_eq!(
        timeout(WAIT, stream.read(&mut [0])).await.unwrap().unwrap(),
        0
    );
    let f = Fixture::start(uid()).await;
    assert_eq!(
        std::fs::metadata(&f.path).unwrap().permissions().mode() & 0o777,
        0o660
    );
    for length in [0, 128 * 1024 + 1, u32::MAX] {
        let mut stream = UnixStream::connect(&f.path).await.unwrap();
        stream.write_u32(length).await.unwrap();
        assert_eq!(
            timeout(WAIT, stream.read(&mut [0])).await.unwrap().unwrap(),
            0
        );
    }
    for bytes in [&[0xff][..], b"{}", b"{\"request_id\":42,\"request_id\":43}"] {
        let reply = timeout(WAIT, read_response(f.send(bytes).await))
            .await
            .unwrap();
        assert_eq!(reply["error"], "invalid_config");
    }
}

#[tokio::test]
async fn rejects_ambiguous_destinations_or_http_injection_before_dialing() {
    let f = Fixture::start(uid()).await;
    for (field, value) in [
        ("version", json!(2)),
        ("port", json!(8080)),
        ("timeout_ms", json!(0)),
        ("timeout_ms", json!(60001)),
        ("tls_external_id", json!("bridge-01")),
        ("method", json!("CONNECT")),
        ("method", json!("GET\r\nInjected: yes")),
        ("path", json!("https://example.test/")),
        ("path", json!("//example.test/")),
        ("path", json!("/x\r\nInjected: yes")),
        ("endpoint", json!("a@b")),
        ("headers", json!([{"name":"Content-length", "value":"42"}])),
        ("headers", json!([{"name":"Host", "value":"evil"}])),
        ("headers", json!([{"name":"X\r\nBad", "value":"secret"}])),
        (
            "headers",
            json!([{"name":"Authorization", "value":"secret\r\nX: yes"}]),
        ),
        ("headers", json!(vec![json!({"name":"X", "value":"1"}); 33])),
    ] {
        let mut req = request();
        req[field] = value;
        let reply = f.call(&req).await;
        assert_eq!(reply["error"], "invalid_config", "{field}");
        assert!(!reply.to_string().contains("secret"));
    }
    for host in [
        "169.254.169.254",
        "169.254.170.2",
        "169.254.170.23",
        "100.100.100.200",
        "::ffff:169.254.169.254",
        "::ffff:a9fe:aa02",
        "::ffff:169.254.170.23",
        "::ffff:100.100.100.200",
        "fd00:ec2::254",
        "fd00:ec2::23",
        "fe80::a9fe:a9fe",
        "fe80::a9fe:a9fe%1",
        "fe80::a9fe:aa02%lo",
        "fe80::a9fe:aa17%1",
        "febf:1234::6464:64c8%1",
        "169.254.10.59",
        "::ffff:169.254.10.59",
        "127.0.0.1",
        "::1",
        "224.0.0.1",
    ] {
        let mut req = tls_request();
        req["endpoint"] = json!(host);
        let reply = f.call(&req).await;
        assert_eq!(reply["error"], "invalid_config", "{host}");
    }
    assert!(
        timeout(Duration::from_millis(20), f.http.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn lan_routes_match_discovery_ranges_without_authorizing_adjacent_public_peers() {
    let f = Fixture::start(uid()).await;
    for host in [
        "10.0.0.1",
        "172.16.0.1",
        "192.168.0.1",
        "100.64.0.1",
        "100.127.255.254",
        "::ffff:6440:1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.12",
        "198.18.0.1",
        "198.19.255.254",
        "fc00::1",
        "fd01::abc",
        "2001:db8::1",
    ] {
        let mut req = request();
        req["endpoint"] = json!(host);
        let (reply, _) = f
            .exchange(&req, b"HTTP/1.1 204 No Content\r\n\r\n", None)
            .await;
        assert_eq!(reply["status"], 204, "{host}");
    }
    for host in [
        "100.63.255.254",
        "100.128.0.1",
        "100.100.100.200",
        "169.254.10.59",
        "::ffff:a9fe:a3b",
        "192.0.3.1",
        "198.51.101.1",
        "203.0.114.1",
        "198.17.255.254",
        "198.20.0.1",
        "2001:db9::1",
        "8.8.8.8",
    ] {
        for mut req in [request(), tls_request()] {
            req["endpoint"] = json!(host);
            if req["tls"] == true {
                req["tls_external_id"] = json!("bridge-01");
            }
            assert_eq!(f.call(&req).await["error"], "invalid_config", "{host}");
        }
    }
    assert!(
        timeout(Duration::from_millis(20), f.http.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn accepts_only_valid_link_local_zones_and_keeps_them_out_of_http() {
    let f = Fixture::start(uid()).await;
    let mut req = request();
    for host in ["fe80::1%lo", "[fe80::1%1]"] {
        req["endpoint"] = json!(host);
        let (reply, wire) = f
            .exchange(&req, b"HTTP/1.1 204 No Content\r\n\r\n", None)
            .await;
        assert_eq!(reply["status"], 204);
        assert!(wire.contains("Host: [fe80::1]\r\n"));
    }
    for host in [
        "fe80::1",
        "fe80::1%",
        "fe80::1%0",
        "fe80::1%4294967296",
        "fe80::1%lo%1",
        "fe80::1%../lo",
        "fe80::1%..",
        "fe80::1%lo\n",
        "fe80::1%home-no-dev-xyz",
        "fe80::1%too-long-for-an-interface",
        "fd01::1%lo",
        "192.168.1.23%lo",
        "bridge.local%lo",
    ] {
        req["endpoint"] = json!(host);
        assert_eq!(f.call(&req).await["error"], "invalid_config", "{host}");
    }
    assert!(
        timeout(Duration::from_millis(20), f.http.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn preserves_http_method_path_body_and_status_without_following_redirects() {
    let f = Fixture::start(uid()).await;
    let mut req = request();
    req["method"] = json!("PUT");
    req["path"] = json!("/light?on=1");
    req["endpoint"] = json!("203.0.113.12");
    req["body"] = json!("{\"on\":true}");
    let (reply, wire) = f.exchange(&req, b"HTTP/1.1 302 Found\r\nLocation: http://192.168.1.23/next\r\nContent-Length: 2\r\n\r\n{}", None).await;
    assert!(wire.starts_with("PUT /light?on=1 HTTP/1.1\r\n"));
    assert!(wire.contains("Host: 203.0.113.12\r\n"));
    assert!(wire.ends_with("\r\n\r\n{\"on\":true}"));
    assert_eq!(
        reply,
        json!({"version":1,"request_id":42,"ok":true,"status":302,"body":"{}"})
    );
    assert!(
        timeout(Duration::from_millis(20), f.http.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn decodes_chunks_and_rejects_truncation_ambiguous_lengths_and_body_overflow() {
    let f = Fixture::start(uid()).await;
    let (reply, _) = f.exchange(&request(), b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;id=1\r\nabc\r\n2\r\nde\r\n0\r\nX-Trailer: yes\r\n\r\n", None).await;
    assert_eq!(reply["body"], "abcde");
    for head in [
        "Content-Length: 4194305\r\n\r\n",
        "Content-Length: 5\r\n\r\nabc",
        "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "Content-Length: 3\r\nContent-Length: 2\r\n\r\nabc",
        "Transfer-Encoding: chunked\r\n\r\n1\r\na\r\n400000\r\n",
        "Transfer-Encoding: chunked\r\n\r\n2\r\nabXX0\r\n\r\n",
    ] {
        let response = format!("HTTP/1.1 200 OK\r\n{head}");
        let (reply, _) = f.exchange(&request(), response.as_bytes(), None).await;
        assert_eq!(
            reply,
            json!({"version":1,"request_id":42,"ok":false,"status":0,"body":"","error":"invalid_response"})
        );
    }
}

#[tokio::test]
async fn applies_one_deadline_to_handshake_and_body_but_drains_complete_sse_events() {
    let f = Fixture::start(uid()).await;
    for (mut req, path, response) in [
        (tls_request(), "/api", ""),
        (
            request(),
            "/api",
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nx",
        ),
        (
            request(),
            "/eventstream/clip/v2",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\ndata: 1\n\n\r\n7\r\ndata: 2\r\n",
        ),
    ] {
        req["timeout_ms"] = json!(100);
        req["path"] = json!(path);
        let server = async {
            let mut socket = f.accept().await;
            if !response.is_empty() {
                let wire = respond(&mut socket, response.as_bytes()).await;
                if path.starts_with("/eventstream") {
                    assert!(wire.contains("Accept: text/event-stream"));
                }
            }
            // Hold the handshake or response open until the transport closes it.
            let mut drain = Vec::new();
            let _ = socket.read_to_end(&mut drain).await;
        };
        let (reply, ended) = tokio::join!(f.call(&req), timeout(WAIT, server));
        ended.unwrap();
        if path.starts_with("/eventstream") {
            assert_eq!(reply["status"], 200);
            assert_eq!(reply["body"], "data: 1\n\n");
        } else {
            assert_eq!(reply["error"], "timeout");
        }
    }
}

#[tokio::test]
async fn webpki_requires_both_trusted_issuer_and_matching_endpoint() {
    let f = Fixture::start(uid()).await;
    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
    let (reply, wire) = f.exchange(&tls_request(), ok, Some(IP_CERT)).await;
    assert_eq!(reply["status"], 200);
    assert!(reply.get("verified_peer_id").is_none());
    assert!(wire.contains("Bearer test-only"));
    for (host, cert) in [("192.168.1.24", IP_CERT), ("192.168.1.23", SELF_SIGNED)] {
        let mut req = tls_request();
        req["endpoint"] = json!(host);
        let (reply, wire) = f.exchange(&req, ok, Some(cert)).await;
        assert_eq!(reply["error"], "unauthorized");
        assert!(wire.is_empty());
    }
}

#[tokio::test]
async fn binds_lan_tls_to_exact_leaf_identity_before_exposing_credentials() {
    let f = Fixture::start(uid()).await;
    let mut req = tls_request();
    req["port"] = json!(8443);
    req["endpoint"] = json!("fd01::abc");
    req["tls_external_id"] = json!("bridge-01");
    let response = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 9\r\n\r\nbridge-02";
    for cert in [SELF_SIGNED, VENDOR_LEAF] {
        let (reply, wire) = f.exchange(&req, response, Some(cert)).await;
        assert_eq!(
            reply,
            json!({"version":1,"request_id":42,"ok":true,"status":401,"body":"bridge-02","verified_peer_id":"bridge-01"})
        );
        assert!(wire.contains("Bearer test-only"));
        assert!(wire.contains("Host: [fd01::abc]:8443\r\n"));
    }
    for (id, cert) in [
        ("bridge-02", SELF_SIGNED),
        ("BRIDGE-01", SELF_SIGNED),
        ("bridge-01", CONFLICTING_SAN),
        ("bridge-01", EXPIRED),
    ] {
        req["tls_external_id"] = json!(id);
        let (reply, wire) = f.exchange(&req, response, Some(cert)).await;
        assert_eq!(reply["error"], "unauthorized");
        assert!(reply.get("verified_peer_id").is_none());
        assert!(!reply.to_string().contains("test-only"));
        assert!(wire.is_empty());
    }
}

#[tokio::test]
async fn binds_pinned_tls_to_leaf_sha256_before_exposing_credentials() {
    let f = Fixture::start(uid()).await;
    let req = pinned_request(SELF_SIGNED);
    let (reply, wire) = f
        .exchange(
            &req,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
            Some(SELF_SIGNED),
        )
        .await;
    assert_eq!(reply["status"], 200);
    assert_eq!(reply["body"], "{}");
    assert_eq!(reply["verified_peer_id"], req["tls_external_id"]);
    assert!(wire.contains("Bearer test-only"));
    assert!(wire.contains("Host: 192.168.1.23:8443\r\n"));
}

#[tokio::test]
async fn pinned_lan_rejects_link_local_routes_before_dialing_even_with_a_zone() {
    let f = Fixture::start(uid()).await;
    let mut req = pinned_request(SELF_SIGNED);
    for host in [
        "fe80::1%lo",
        "[fe80::1%1]",
        "febf:1234::1%1",
        "fe80::a9fe:a9fe%1",
        "::ffff:169.254.10.59",
        "fd00:ec2::254",
        "2001:4860:4860::8888",
    ] {
        req["endpoint"] = json!(host);
        assert_eq!(f.call(&req).await["error"], "invalid_config", "{host}");
    }
    assert!(
        timeout(Duration::from_millis(20), f.http.accept())
            .await
            .is_err()
    );

    req["endpoint"] = json!("fd01::abc");
    let (reply, wire) = f
        .exchange(&req, b"HTTP/1.1 204 No Content\r\n\r\n", Some(SELF_SIGNED))
        .await;
    assert_eq!(reply["status"], 204);
    assert_eq!(reply["verified_peer_id"], req["tls_external_id"]);
    assert!(wire.contains("Host: [fd01::abc]:8443\r\n"));
}

#[tokio::test]
async fn rejects_wrong_pinned_certificate_without_sending_http_bytes() {
    let f = Fixture::start(uid()).await;
    let wrong_pin = pin_for(VENDOR_LEAF);
    let mut req = tls_request();
    req["port"] = json!(8443);
    req["tls_external_id"] = json!(format!("sha256:{wrong_pin}"));
    req["tls_certificate_sha256"] = json!(wrong_pin);
    let (reply, wire) = f
        .exchange(
            &req,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
            Some(SELF_SIGNED),
        )
        .await;
    assert_eq!(reply["error"], "unauthorized");
    assert!(reply.get("verified_peer_id").is_none());
    assert!(!reply.to_string().contains("test-only"));
    assert!(wire.is_empty());
}

#[tokio::test]
async fn rejects_expired_pinned_certificate_without_sending_http_bytes() {
    let f = Fixture::start(uid()).await;
    let req = pinned_request(EXPIRED);
    let (reply, wire) = f
        .exchange(
            &req,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
            Some(EXPIRED),
        )
        .await;
    assert_eq!(reply["error"], "unauthorized");
    assert!(reply.get("verified_peer_id").is_none());
    assert!(wire.is_empty());
}

#[tokio::test]
async fn rejects_malformed_certificate_pins_and_binding_before_dialing() {
    let f = Fixture::start(uid()).await;
    let pin = pin_for(SELF_SIGNED);
    let upper = pin.to_uppercase();
    for (field, value) in [
        ("tls_certificate_sha256", json!("")),
        ("tls_certificate_sha256", json!("a".repeat(63))),
        ("tls_certificate_sha256", json!("a".repeat(65))),
        ("tls_certificate_sha256", json!("g".repeat(64))),
        ("tls_certificate_sha256", json!(upper.clone())),
        ("tls_external_id", json!("bridge-01")),
        ("port", json!(80)),
        ("port", json!(8444)),
    ] {
        let mut req = pinned_request(SELF_SIGNED);
        req[field] = value;
        assert_eq!(f.call(&req).await["error"], "invalid_config", "{field}");
    }

    let mut missing_id = pinned_request(SELF_SIGNED);
    missing_id
        .as_object_mut()
        .unwrap()
        .remove("tls_external_id");
    assert_eq!(f.call(&missing_id).await["error"], "invalid_config");

    let mut uppercase = pinned_request(SELF_SIGNED);
    uppercase["tls_certificate_sha256"] = json!(upper.clone());
    uppercase["tls_external_id"] = json!(format!("sha256:{upper}"));
    assert_eq!(f.call(&uppercase).await["error"], "invalid_config");

    let mut no_tls = request();
    no_tls["tls_external_id"] = json!(format!("sha256:{pin}"));
    no_tls["tls_certificate_sha256"] = json!(pin);
    assert_eq!(f.call(&no_tls).await["error"], "invalid_config");
    assert!(
        timeout(Duration::from_millis(20), f.http.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn runs_requests_concurrently_but_never_queues_excess_work_after_admission() {
    let f = Fixture::start(uid()).await;
    let bytes = serde_json::to_vec(&request()).unwrap();
    let mut pending = Vec::new();
    for _ in 0..transport::MAX_CONNECTIONS {
        let stream = f.send(&bytes).await;
        pending.push((stream, f.accept().await));
    }
    let mut overflow = UnixStream::connect(&f.path).await.unwrap();
    assert_eq!(
        timeout(WAIT, overflow.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    for (stream, server) in pending {
        respond(server, b"HTTP/1.1 204 No Content\r\n\r\n").await;
        let reply = timeout(WAIT, read_response(stream)).await.unwrap();
        assert_eq!(reply["status"], 204);
    }
    let (reply, _) = f
        .exchange(
            &request(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            None,
        )
        .await;
    assert_eq!(reply["body"], "ok");
}

#[tokio::test]
async fn bound_lan_devices_can_negotiate_tls12_without_a_cloud_downgrade() {
    let f = Fixture::start(uid()).await;
    for (cert, bound) in [(VENDOR_LEAF, true), (IP_CERT, false)] {
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            rustls_pemfile::certs(&mut &cert[..])
                .collect::<Result<_, _>>()
                .unwrap(),
            rustls_pemfile::private_key(&mut &KEY[..]).unwrap().unwrap(),
        )
        .unwrap();
        let mut req = tls_request();
        if bound {
            req["tls_external_id"] = json!("bridge-01");
        }
        let server = async {
            let acceptor = TlsAcceptor::from(Arc::new(tls));
            let result = acceptor.accept(f.accept().await).await;
            if bound {
                respond(result.unwrap(), b"HTTP/1.1 204 No Content\r\n\r\n").await;
            } else {
                assert!(result.is_err());
            }
        };
        let (reply, completed) = tokio::join!(f.call(&req), timeout(WAIT, server));
        completed.unwrap();
        if bound {
            assert_eq!(reply["verified_peer_id"], "bridge-01");
        } else {
            assert_eq!(reply["ok"], false);
        }
    }
}

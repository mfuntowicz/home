#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::OwnedWriteHalf;
use tokio::net::UnixListener;
use tokio::sync::mpsc;

use crate::ipc_client::{self, Envelope, FrameError};

const B64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn b64url_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    let mut index = 0;
    while index + 3 <= bytes.len() {
        let chunk = ((bytes[index] as u32) << 16)
            | ((bytes[index + 1] as u32) << 8)
            | bytes[index + 2] as u32;
        out.push(B64_ALPHABET[(chunk >> 18) as usize & 63] as char);
        out.push(B64_ALPHABET[(chunk >> 12) as usize & 63] as char);
        out.push(B64_ALPHABET[(chunk >> 6) as usize & 63] as char);
        out.push(B64_ALPHABET[chunk as usize & 63] as char);
        index += 3;
    }
    let remaining = bytes.len() - index;
    if remaining == 1 {
        let chunk = (bytes[index] as u32) << 16;
        out.push(B64_ALPHABET[(chunk >> 18) as usize & 63] as char);
        out.push(B64_ALPHABET[(chunk >> 12) as usize & 63] as char);
    } else if remaining == 2 {
        let chunk = ((bytes[index] as u32) << 16) | ((bytes[index + 1] as u32) << 8);
        out.push(B64_ALPHABET[(chunk >> 18) as usize & 63] as char);
        out.push(B64_ALPHABET[(chunk >> 12) as usize & 63] as char);
        out.push(B64_ALPHABET[(chunk >> 6) as usize & 63] as char);
    }
    out
}

pub fn b64url_decode(text: &str) -> Result<Vec<u8>, String> {
    let bytes = text.trim_end_matches('=').as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in bytes {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err(format!("invalid base64url byte {byte}")),
        };
        buffer = (buffer << 6) | value as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
            if bits == 0 {
                buffer = 0;
            } else {
                buffer &= (1 << bits) - 1;
            }
        }
    }
    Ok(out)
}

fn random_bytes(length: usize) -> Vec<u8> {
    let mut buffer = vec![0u8; length];
    getrandom::fill(&mut buffer).expect("system entropy");
    buffer
}

// ---------------------------------------------------------------------------
// Minimal CBOR encoder for soft authenticator attestation data
// ---------------------------------------------------------------------------

fn cbor_type(major: u8, value: u64, out: &mut Vec<u8>) {
    let base = major << 5;
    if value < 24 {
        out.push(base | value as u8);
    } else if value <= u8::MAX as u64 {
        out.push(base | 24);
        out.push(value as u8);
    } else if value <= u16::MAX as u64 {
        out.push(base | 25);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value <= u32::MAX as u64 {
        out.push(base | 26);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push(base | 27);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn cbor_int(value: i64, out: &mut Vec<u8>) {
    if value >= 0 {
        cbor_type(0, value as u64, out);
    } else {
        cbor_type(1, (-1 - value) as u64, out);
    }
}

fn cbor_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    cbor_type(2, bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

fn cbor_text(text: &str, out: &mut Vec<u8>) {
    cbor_type(3, text.len() as u64, out);
    out.extend_from_slice(text.as_bytes());
}

fn cbor_map_len(length: usize, out: &mut Vec<u8>) {
    cbor_type(5, length as u64, out);
}

// ---------------------------------------------------------------------------
// Simulated WebAuthn authenticator (ES256, none attestation)
// ---------------------------------------------------------------------------
#[derive(Debug, Clone)]
pub struct SoftAuthenticator {
    key: p256::ecdsa::SigningKey,
    cred_id: Vec<u8>,
    rp_id: String,
    origin: String,
    counter: u32,
}

impl SoftAuthenticator {
    pub fn new(rp_id: &str, origin: &str) -> Self {
        let secret = random_bytes(32);
        let key = p256::ecdsa::SigningKey::from_slice(&secret).expect("valid P-256 scalar");
        Self {
            key,
            cred_id: random_bytes(16),
            rp_id: rp_id.to_string(),
            origin: origin.to_string(),
            counter: 0,
        }
    }

    pub fn credential_id(&self) -> &[u8] {
        &self.cred_id
    }

    pub fn set_origin(&mut self, origin: &str) {
        self.origin = origin.to_string();
    }

    pub fn set_rp_id(&mut self, rp_id: &str) {
        self.rp_id = rp_id.to_string();
    }

    fn challenge_bytes(start_response: &Value) -> Vec<u8> {
        let encoded = start_response["challenge"]["publicKey"]["challenge"]
            .as_str()
            .expect("challenge.publicKey.challenge");
        b64url_decode(encoded).expect("base64url challenge")
    }

    fn cose_key(&self) -> Vec<u8> {
        let verifying = self.key.verifying_key();
        let point = verifying.to_sec1_point(false);
        let encoded = point.as_bytes();
        assert_eq!(encoded.len(), 65, "uncompressed P-256 point");
        let mut out = Vec::new();
        cbor_map_len(5, &mut out);
        cbor_int(1, &mut out);
        cbor_int(2, &mut out); // EC2
        cbor_int(3, &mut out);
        cbor_int(-7, &mut out); // ES256
        cbor_int(-1, &mut out);
        cbor_int(1, &mut out); // P-256
        cbor_int(-2, &mut out);
        cbor_bytes(&encoded[1..33], &mut out);
        cbor_int(-3, &mut out);
        cbor_bytes(&encoded[33..65], &mut out);
        out
    }

    pub fn registration_response(&self, start_response: &Value) -> Value {
        let challenge = Self::challenge_bytes(start_response);
        let client_data = json!({
            "type": "webauthn.create",
            "challenge": b64url_encode(&challenge),
            "origin": self.origin,
            "crossOrigin": false,
        });
        let client_data_bytes = serde_json::to_vec(&client_data).expect("clientDataJSON");

        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(self.rp_id.as_bytes()));
        auth_data.push(0x45); // user present | user verified | attested credential data
        auth_data.extend_from_slice(&0u32.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
        auth_data.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&self.cred_id);
        auth_data.extend_from_slice(&self.cose_key());

        let mut attestation = Vec::new();
        cbor_map_len(3, &mut attestation);
        cbor_text("fmt", &mut attestation);
        cbor_text("none", &mut attestation);
        cbor_text("attStmt", &mut attestation);
        cbor_map_len(0, &mut attestation);
        cbor_text("authData", &mut attestation);
        cbor_bytes(&auth_data, &mut attestation);

        json!({
            "id": b64url_encode(&self.cred_id),
            "rawId": b64url_encode(&self.cred_id),
            "response": {
                "clientDataJSON": b64url_encode(&client_data_bytes),
                "attestationObject": b64url_encode(&attestation),
            },
            "type": "public-key",
        })
    }

    pub fn assertion_response(&mut self, start_response: &Value) -> Value {
        let challenge = Self::challenge_bytes(start_response);
        self.assertion_for_challenge(&challenge)
    }

    /// Builds a WebAuthn assertion for an explicit raw challenge, as returned
    /// by the board `/v1/remote/enroll/start` flow.
    pub fn assertion_for_challenge(&mut self, challenge: &[u8]) -> Value {
        self.assertion_for_challenge_with_uv(challenge, true)
    }

    pub fn assertion_for_challenge_with_uv(&mut self, challenge: &[u8], uv: bool) -> Value {
        let client_data = json!({
            "type": "webauthn.get",
            "challenge": b64url_encode(challenge),
            "origin": self.origin,
            "crossOrigin": false,
        });
        let client_data_bytes = serde_json::to_vec(&client_data).expect("clientDataJSON");
        self.counter = self.counter.wrapping_add(1).max(1);

        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(self.rp_id.as_bytes()));
        auth_data.push(if uv { 0x05 } else { 0x01 }); // UP | optional UV
        auth_data.extend_from_slice(&self.counter.to_be_bytes());

        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_data_bytes));
        use p256::ecdsa::signature::Signer;
        let signature: p256::ecdsa::Signature = self.key.sign(&signed);
        let der = signature.to_der().as_bytes().to_vec();

        json!({
            "id": b64url_encode(&self.cred_id),
            "rawId": b64url_encode(&self.cred_id),
            "response": {
                "clientDataJSON": b64url_encode(&client_data_bytes),
                "authenticatorData": b64url_encode(&auth_data),
                "signature": b64url_encode(&der),
            },
            "type": "public-key",
        })
    }
}

/// Builds the same WebAuthn configuration used by production for a separate
/// remote origin/RP ID (strict origin, no subdomains, no any-port).
pub fn webauthn_for(rp_id: &str, origin: &str) -> webauthn_rs::prelude::Webauthn {
    let url = url::Url::parse(origin).expect("valid origin URL");
    webauthn_rs::prelude::WebauthnBuilder::new(rp_id, &url)
        .expect("rp_id is effective domain of origin")
        .rp_name("Home")
        .allow_subdomains(false)
        .allow_any_port(false)
        .build()
        .expect("webauthn configuration")
}

/// Registers a deterministic P-256 credential for the given remote
/// origin/RP ID and returns the authenticator plus the stored passkey.
pub fn enroll_soft_passkey(
    webauthn: &webauthn_rs::prelude::Webauthn,
    authenticator: &SoftAuthenticator,
    user_id: uuid::Uuid,
) -> webauthn_rs::prelude::Passkey {
    let (challenge, state) = webauthn
        .start_passkey_registration(user_id, "remote-owner", "Remote owner", None)
        .expect("start registration");
    let start = json!({ "challenge": serde_json::to_value(challenge).expect("challenge JSON") });
    let response_json = authenticator.registration_response(&start);
    let response: webauthn_rs::prelude::RegisterPublicKeyCredential =
        serde_json::from_value(response_json).expect("registration response");
    webauthn
        .finish_passkey_registration(&response, &state)
        .expect("finish registration")
}

/// Decodes standard RFC 4648 base64 with required padding (board challenge encoding).
pub fn standard_b64_decode(text: &str) -> Result<Vec<u8>, String> {
    if text.is_empty() || text.len() % 4 != 0 {
        return Err("invalid base64 length".to_string());
    }
    let mut translated = String::with_capacity(text.len());
    for byte in text.trim_end_matches('=').bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => translated.push(byte as char),
            b'+' => translated.push('-'),
            b'/' => translated.push('_'),
            _ => return Err("invalid base64 byte".to_string()),
        }
    }
    let padding = text.len() - text.trim_end_matches('=').len();
    if padding > 2 {
        return Err("invalid base64 padding".to_string());
    }
    let decoded = b64url_decode(&translated)?;
    if (decoded.len() + padding) % 3 != 0 {
        return Err("invalid base64 padding".to_string());
    }
    Ok(decoded)
}

pub fn standard_b64_encode(bytes: &[u8]) -> String {
    let url = b64url_encode(bytes);
    let mut out = String::with_capacity((bytes.len() + 2) / 3 * 4);
    for byte in url.bytes() {
        out.push(match byte {
            b'-' => '+',
            b'_' => '/',
            other => other as char,
        });
    }
    while out.len() % 4 != 0 {
        out.push('=');
    }
    out
}

// ---------------------------------------------------------------------------
// Mock board IPC server over a temp Unix socket
// ---------------------------------------------------------------------------

static SOCKET_COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn unique_socket_path(name: &str) -> PathBuf {
    let counter = SOCKET_COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!(
        "home-http-test-{}-{}-{}.sock",
        std::process::id(),
        counter,
        name
    ));
    let _ = std::fs::remove_file(&path);
    path
}

pub async fn read_envelope<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Envelope>, FrameError> {
    let mut header = [0u8; 4];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(FrameError::Io(err.kind().to_string())),
    }
    let length = u32::from_be_bytes(header) as usize;
    ipc_client::check_frame_length(length)?;
    let mut payload = vec![0u8; length];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|err| FrameError::Io(err.kind().to_string()))?;
    Ok(Some(ipc_client::parse_frame(&payload)?))
}

enum Outbound {
    Bytes(Vec<u8>),
    Close,
}

#[derive(Clone)]
pub struct MockPeer {
    out: mpsc::UnboundedSender<Outbound>,
    pub connection: u64,
}

impl MockPeer {
    pub fn send(&self, envelope: &Envelope) {
        if let Ok(bytes) = ipc_client::encode_frame(envelope) {
            let _ = self.out.send(Outbound::Bytes(bytes));
        }
    }

    pub fn send_raw_frame(&self, frame: Vec<u8>) {
        let _ = self.out.send(Outbound::Bytes(frame));
    }

    pub fn send_payload(&self, payload: &[u8]) {
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(payload);
        self.send_raw_frame(frame);
    }

    pub fn send_header(&self, length: u32) {
        self.send_raw_frame(length.to_be_bytes().to_vec());
    }

    pub fn close(&self) {
        let _ = self.out.send(Outbound::Close);
    }
}

pub type FrameHandler = Arc<dyn Fn(Envelope, MockPeer) + Send + Sync>;

pub struct MockBoard {
    pub path: PathBuf,
    pub connections: Arc<AtomicU64>,
    task: tokio::task::JoinHandle<()>,
}

impl MockBoard {
    pub fn start(
        name: &str,
        handler: FrameHandler,
    ) -> (Self, mpsc::UnboundedReceiver<MockPeer>) {
        let path = unique_socket_path(name);
        let listener = UnixListener::bind(&path).expect("bind mock IPC socket");
        let connections = Arc::new(AtomicU64::new(0));
        let (peers_tx, peers_rx) = mpsc::unbounded_channel();
        let task_connections = connections.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let connection = task_connections.fetch_add(1, Ordering::SeqCst) + 1;
                let (read_half, write_half) = stream.into_split();
                let (out_tx, out_rx) = mpsc::unbounded_channel::<Outbound>();
                let peer = MockPeer {
                    out: out_tx,
                    connection,
                };
                let _ = peers_tx.send(peer.clone());
                tokio::spawn(writer_task(write_half, out_rx));
                let handler = handler.clone();
                let reader_peer = peer.clone();
                tokio::spawn(async move {
                    let mut read_half = read_half;
                    loop {
                        match read_envelope(&mut read_half).await {
                            Ok(Some(envelope)) => handler(envelope, reader_peer.clone()),
                            Ok(None) | Err(_) => break,
                        }
                    }
                });
            }
        });
        (
            Self {
                path,
                connections,
                task,
            },
            peers_rx,
        )
    }
}

async fn writer_task(
    mut write_half: OwnedWriteHalf,
    mut out_rx: mpsc::UnboundedReceiver<Outbound>,
) {
    while let Some(message) = out_rx.recv().await {
        match message {
            Outbound::Bytes(bytes) => {
                if write_half.write_all(&bytes).await.is_err() {
                    break;
                }
            }
            Outbound::Close => {
                let _ = write_half.shutdown().await;
                break;
            }
        }
    }
}

impl Drop for MockBoard {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.path);
    }
}

pub async fn wait_for_connections(board: &MockBoard, expected: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while board.connections.load(Ordering::SeqCst) < expected {
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "timed out waiting for {expected} mock connections, saw {}",
                board.connections.load(Ordering::SeqCst)
            );
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

pub async fn wait_until<F>(label: &str, mut predicate: F)
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if predicate() {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("timed out waiting for {label}");
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

// ---------------------------------------------------------------------------
// Protocol schema helpers
// ---------------------------------------------------------------------------

pub fn protocol_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../protocol/v1")
}

pub fn validate_with_schema(schema_name: &str, value: &Value) -> Result<(), String> {
    let path = protocol_dir().join("schemas").join(schema_name);
    let text = std::fs::read_to_string(&path)
        .map_err(|err| format!("read {}: {err}", path.display()))?;
    let schema: Value = serde_json::from_str(&text).map_err(|err| err.to_string())?;
    let validator = jsonschema::validator_for(&schema).map_err(|err| err.to_string())?;
    validator
        .validate(value)
        .map_err(|err| format!("{}: {err}", schema_name))
}

pub fn read_fixture(relative: &str) -> Vec<u8> {
    let path = protocol_dir().join(relative);
    std::fs::read(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

pub fn fixture_json(relative: &str) -> Value {
    serde_json::from_slice(&read_fixture(relative))
        .unwrap_or_else(|err| panic!("parse {relative}: {err}"))
}

pub fn fixture_names(dir: &str) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(protocol_dir().join(dir))
        .unwrap_or_else(|err| panic!("read_dir {dir}: {err}"))
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            name.ends_with(".json").then_some(name)
        })
        .collect();
    names.sort();
    names
}

pub mod space_http;

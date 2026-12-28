//! Deterministic offline OIDC/JWKS mock provider and TLS test listener support.
#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{RawQuery, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{Duration as ChronoDuration, Utc};
use openidconnect::core::{
    CoreIdToken, CoreIdTokenClaims, CoreJsonWebKeySet, CoreJwsSigningAlgorithm,
    CoreRsaPrivateSigningKey,
};
use openidconnect::{
    Audience, IssuerUrl, JsonWebKeyId, Nonce, PkceCodeChallenge, PkceCodeVerifier,
    PrivateSigningKey, StandardClaims, SubjectIdentifier,
};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_rustls::server::{TlsAcceptor, TlsStream};

const CERT_PEM: &[u8] = include_bytes!("../fixtures/localhost.pem");
const KEY_PEM: &[u8] = include_bytes!("../fixtures/localhost-key.pem");
const TEST_RSA_KEY: &str = r#"-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAyRE6rHuNR0QbHO3H3Kt2pOKGVhQqGZXInOduQNxXzuKlvQTL
UTv4l4sggh5/CYYi/cvI+SXVT9kPWSKXxJXBXd/4LkvcPuUakBoAkfh+eiFVMh2V
rUyWyj3MFl0HTVF9KwRXLAcwkREiS3npThHRyIxuy0ZMeZfxVL5arMhw1SRELB8H
oGfG/AtH89BIE9jDBHZ9dLelK9a184zAf8LwoPLxvJb3Il5nncqPcSfKDDodMFBI
Mc4lQzDKL5gvmiXLXB1AGLm8KBjfE8s3L5xqi+yUod+j8MtvIj812dkS4QMiRVN/
by2h3ZY8LYVGrqZXZTcgn2ujn8uKjXLZVD5TdQIDAQABAoIBAHREk0I0O9DvECKd
WUpAmF3mY7oY9PNQiu44Yaf+AoSuyRpRUGTMIgc3u3eivOE8ALX0BmYUO5JtuRNZ
Dpvt4SAwqCnVUinIf6C+eH/wSurCpapSM0BAHp4aOA7igptyOMgMPYBHNA1e9A7j
E0dCxKWMl3DSWNyjQTk4zeRGEAEfbNjHrq6YCtjHSZSLmWiG80hnfnYos9hOr5Jn
LnyS7ZmFE/5P3XVrxLc/tQ5zum0R4cbrgzHiQP5RgfxGJaEi7XcgherCCOgurJSS
bYH29Gz8u5fFbS+Yg8s+OiCss3cs1rSgJ9/eHZuzGEdUZVARH6hVMjSuwvqVTFaE
8AgtleECgYEA+uLMn4kNqHlJS2A5uAnCkj90ZxEtNm3E8hAxUrhssktY5XSOAPBl
xyf5RuRGIImGtUVIr4HuJSa5TX48n3Vdt9MYCprO/iYl6moNRSPt5qowIIOJmIjY
2mqPDfDt/zw+fcDD3lmCJrFlzcnh0uea1CohxEbQnL3cypeLt+WbU6kCgYEAzSp1
9m1ajieFkqgoB0YTpt/OroDx38vvI5unInJlEeOjQ+oIAQdN2wpxBvTrRorMU6P0
7mFUbt1j+Co6CbNiw+X8HcCaqYLR5clbJOOWNR36PuzOpQLkfK8woupBxzW9B8gZ
mY8rB1mbJ+/WTPrEJy6YGmIEBkWylQ2VpW8O4O0CgYEApdbvvfFBlwD9YxbrcGz7
MeNCFbMz+MucqQntIKoKJ91ImPxvtc0y6e/Rhnv0oyNlaUOwJVu0yNgNG117w0g4
t/+Q38mvVC5xV7/cn7x9UMFk6MkqVir3dYGEqIl/OP1grY2Tq9HtB5iyG9L8NIam
QOLMyUqqMUILxdthHyFmiGkCgYEAn9+PjpjGMPHxL0gj8Q8VbzsFtou6b1deIRRA
2CHmSltltR1gYVTMwXxQeUhPMmgkMqUXzs4/WijgpthY44hK1TaZEKIuoxrS70nJ
4WQLf5a9k1065fDsFZD6yGjdGxvwEmlGMZgTwqV7t1I4X0Ilqhav5hcs5apYL7gn
PYPeRz0CgYALHCj/Ji8XSsDoF/MhVhnGdIs2P99NNdmo3R2Pv0CuZbDKMU559LJH
UvrKS8WkuWRDuKrz1W/EQKApFjDGpdqToZqriUFQzwy7mR3ayIiogzNtHcvbDHx8
oFnGY0OFksX/ye0/XGpy2SFxYRwGU98HPYeBvAQQrVjdkzfy7BmXQQ==
-----END RSA PRIVATE KEY-----"#;
const TEST_KEY_ID: &str = "home-space-test-key";
const TEST_CLIENT_ID: &str = "home-space-test";

pub fn tls_root_store() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    let certs = rustls_pemfile::certs(&mut &CERT_PEM[..])
        .collect::<Result<Vec<_>, _>>()
        .expect("fixture certs");
    for cert in certs {
        roots.add(cert).expect("trusted fixture cert");
    }
    roots
}

pub fn test_server_config() -> rustls::ServerConfig {
    let cert_chain = rustls_pemfile::certs(&mut &CERT_PEM[..])
        .collect::<Result<Vec<_>, _>>()
        .expect("fixture certs");
    let key = rustls_pemfile::private_key(&mut &KEY_PEM[..])
        .expect("fixture key")
        .expect("fixture key present");
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("TLS 1.3")
    .with_no_client_auth()
    .with_single_cert(cert_chain, key)
    .expect("server cert");
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

struct TestTlsListener {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
    ready_tx: mpsc::Sender<(TlsStream<tokio::net::TcpStream>, SocketAddr)>,
    ready_rx: mpsc::Receiver<(TlsStream<tokio::net::TcpStream>, SocketAddr)>,
}

impl TestTlsListener {
    fn new(tcp: TcpListener, acceptor: TlsAcceptor) -> Self {
        let (ready_tx, ready_rx) = mpsc::channel(64);
        Self {
            tcp,
            acceptor,
            ready_tx,
            ready_rx,
        }
    }
}

impl axum::serve::Listener for TestTlsListener {
    type Io = TlsStream<tokio::net::TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            tokio::select! {
                ready = self.ready_rx.recv() => {
                    if let Some(connection) = ready {
                        return connection;
                    }
                }
                accepted = self.tcp.accept() => {
                    if let Ok((stream, addr)) = accepted {
                        let acceptor = self.acceptor.clone();
                        let ready_tx = self.ready_tx.clone();
                        tokio::spawn(async move {
                            if let Ok(tls) = tokio::time::timeout(Duration::from_secs(5), acceptor.accept(stream)).await.unwrap_or(Err(std::io::Error::other("timeout"))) {
                                let _ = ready_tx.send((tls, addr)).await;
                            }
                        });
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

pub struct TestServer {
    pub addr: SocketAddr,
    pub port: u16,
    task: JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn start_tls_router_on(tcp: TcpListener, router: Router) -> TestServer {
    let addr = tcp.local_addr().expect("local addr");
    let acceptor = TlsAcceptor::from(Arc::new(test_server_config()));
    let listener = TestTlsListener::new(tcp, acceptor);
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    TestServer {
        addr,
        port: addr.port(),
        task,
    }
}

pub async fn start_tls_router(router: Router) -> TestServer {
    let tcp = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test TLS");
    start_tls_router_on(tcp, router).await
}

#[derive(Clone, Debug)]
pub struct TokenSettings {
    pub subject: String,
    pub nonce_override: Option<Option<String>>,
    pub issuer_override: Option<String>,
    pub audience_override: Option<String>,
    pub expiry_offset_secs: i64,
    pub tamper_signature: bool,
    pub omit_id_token: bool,
}

impl Default for TokenSettings {
    fn default() -> Self {
        Self {
            subject: "subject-1".to_string(),
            nonce_override: None,
            issuer_override: None,
            audience_override: None,
            expiry_offset_secs: 3600,
            tamper_signature: false,
            omit_id_token: false,
        }
    }
}

struct PendingCode {
    nonce: String,
    redirect_uri: String,
    client_id: String,
    code_challenge: String,
}

struct OidcInner {
    issuer: String,
    client_id: String,
    redirect_uri: String,
    next_code: u64,
    pending: HashMap<String, PendingCode>,
    settings: TokenSettings,
    requests: Vec<RecordedRequest>,
}

#[derive(Clone, Debug)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub form: HashMap<String, String>,
}

#[derive(Clone)]
pub struct TestOidcServer {
    pub issuer: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    inner: Arc<Mutex<OidcInner>>,
    pub server: Arc<TestServer>,
}

impl TestOidcServer {
    pub async fn start() -> Self {
        let inner = Arc::new(Mutex::new(OidcInner {
            issuer: String::new(),
            client_id: TEST_CLIENT_ID.to_string(),
            redirect_uri: "https://space.test/v1/auth/callback".to_string(),
            next_code: 0,
            pending: HashMap::new(),
            settings: TokenSettings::default(),
            requests: Vec::new(),
        }));
        let state = inner.clone();
        let router = Router::new()
            .route("/authorize", get(authorize))
            .route("/token", post(token))
            .route("/jwks.json", get(jwks))
            .with_state(state);
        let server = Arc::new(start_tls_router(router).await);
        let issuer = format!("https://localhost:{}", server.port);
        {
            let mut guard = inner.lock().expect("oidc lock");
            guard.issuer = issuer.clone();
        }
        Self {
            issuer: issuer.clone(),
            client_id: TEST_CLIENT_ID.to_string(),
            redirect_uri: "https://space.test/v1/auth/callback".to_string(),
            authorization_endpoint: format!("{issuer}/authorize"),
            token_endpoint: format!("{issuer}/token"),
            jwks_uri: format!("{issuer}/jwks.json"),
            inner,
            server,
        }
    }

    pub fn update_settings(&self, update: impl FnOnce(&mut TokenSettings)) {
        let mut inner = self.inner.lock().expect("oidc lock");
        update(&mut inner.settings);
    }

    pub fn recorded_requests(&self) -> Vec<RecordedRequest> {
        self.inner.lock().expect("oidc lock").requests.clone()
    }

    pub fn last_token_request(&self) -> Option<RecordedRequest> {
        self.recorded_requests()
            .into_iter()
            .rev()
            .find(|request| request.path == "/token")
    }
}

async fn authorize(
    State(state): State<Arc<Mutex<OidcInner>>>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let query: HashMap<String, String> =
        url::form_urlencoded::parse(raw_query.as_deref().unwrap_or("").as_bytes())
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
    let mut inner = state.lock().expect("oidc lock");
    let client_id = query.get("client_id").cloned().unwrap_or_default();
    let redirect_uri = query.get("redirect_uri").cloned().unwrap_or_default();
    let response_type = query.get("response_type").cloned().unwrap_or_default();
    let state_param = query.get("state").cloned().unwrap_or_default();
    let nonce = query.get("nonce").cloned().unwrap_or_default();
    let challenge = query.get("code_challenge").cloned().unwrap_or_default();
    let method = query
        .get("code_challenge_method")
        .cloned()
        .unwrap_or_default();
    let scope = query.get("scope").cloned().unwrap_or_default();
    inner.requests.push(RecordedRequest {
        method: "GET".to_string(),
        path: "/authorize".to_string(),
        form: query,
    });
    if response_type != "code"
        || client_id != inner.client_id
        || redirect_uri != inner.redirect_uri
        || state_param.is_empty()
        || nonce.is_empty()
        || method != "S256"
        || challenge.is_empty()
        || !scope.split_whitespace().any(|item| item == "openid")
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_request"})),
        )
            .into_response();
    }
    inner.next_code += 1;
    let code = format!("code-{}", inner.next_code);
    inner.pending.insert(
        code.clone(),
        PendingCode {
            nonce,
            redirect_uri: redirect_uri.clone(),
            client_id,
            code_challenge: challenge,
        },
    );
    let separator = if redirect_uri.contains('?') { '&' } else { '?' };
    let location = format!(
        "{redirect_uri}{separator}code={}&state={}",
        urlencode(&code),
        urlencode(&state_param)
    );
    (StatusCode::FOUND, [(header::LOCATION, location)]).into_response()
}

fn urlencode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

async fn token(
    State(state): State<Arc<Mutex<OidcInner>>>,
    request: axum::extract::Request,
) -> Response {
    let body = match axum::body::to_bytes(request.into_body(), 16 * 1024).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "invalid_request"})),
            )
                .into_response();
        }
    };
    let form: HashMap<String, String> = url::form_urlencoded::parse(&body)
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect();
    let mut inner = state.lock().expect("oidc lock");
    inner.requests.push(RecordedRequest {
        method: "POST".to_string(),
        path: "/token".to_string(),
        form: form.clone(),
    });
    let code = form.get("code").cloned().unwrap_or_default();
    let grant_type = form.get("grant_type").cloned().unwrap_or_default();
    let client_id = form.get("client_id").cloned().unwrap_or_default();
    let redirect_uri = form.get("redirect_uri").cloned().unwrap_or_default();
    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
    let Some(pending) = inner.pending.remove(&code) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        )
            .into_response();
    };
    if grant_type != "authorization_code"
        || client_id != inner.client_id
        || client_id != pending.client_id
        || redirect_uri != pending.redirect_uri
        || verifier.is_empty()
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        )
            .into_response();
    }
    let computed = PkceCodeChallenge::from_code_verifier_sha256(&PkceCodeVerifier::new(verifier));
    if computed.as_str() != pending.code_challenge {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        )
            .into_response();
    }
    if inner.settings.omit_id_token {
        return Json(json!({"access_token": "test-access", "token_type": "Bearer"}))
            .into_response();
    }
    let issuer = inner
        .settings
        .issuer_override
        .clone()
        .unwrap_or_else(|| inner.issuer.clone());
    let audience = inner
        .settings
        .audience_override
        .clone()
        .unwrap_or_else(|| inner.client_id.clone());
    let now = Utc::now();
    let expiration = now + ChronoDuration::seconds(inner.settings.expiry_offset_secs);
    let nonce = match &inner.settings.nonce_override {
        Some(nonce) => nonce.clone().map(Nonce::new),
        None => Some(Nonce::new(pending.nonce.clone())),
    };
    let claims = CoreIdTokenClaims::new(
        IssuerUrl::new(issuer).expect("issuer"),
        vec![Audience::new(audience)],
        expiration,
        now,
        StandardClaims::new(SubjectIdentifier::new(inner.settings.subject.clone())),
        Default::default(),
    )
    .set_nonce(nonce);
    let signing_key = CoreRsaPrivateSigningKey::from_pem(
        TEST_RSA_KEY,
        Some(JsonWebKeyId::new(TEST_KEY_ID.to_string())),
    )
    .expect("test signing key");
    let id_token = match CoreIdToken::new(
        claims,
        &signing_key,
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
        None,
        None,
    ) {
        Ok(token) => token,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "signing"})),
            )
                .into_response();
        }
    };
    let mut token_text = id_token.to_string();
    if inner.settings.tamper_signature {
        let mut segments: Vec<String> = token_text.split('.').map(str::to_string).collect();
        if let Some(signature) = segments.get_mut(2) {
            let mut chars: Vec<char> = signature.chars().collect();
            if let Some(first) = chars.first_mut() {
                *first = if *first == 'A' { 'B' } else { 'A' };
            }
            *signature = chars.into_iter().collect();
        }
        token_text = segments.join(".");
    }
    Json(json!({
        "access_token": "test-access",
        "token_type": "Bearer",
        "expires_in": 3600,
        "id_token": token_text,
    }))
    .into_response()
}

async fn jwks(State(state): State<Arc<Mutex<OidcInner>>>) -> Response {
    let _ = state;
    let signing_key = CoreRsaPrivateSigningKey::from_pem(
        TEST_RSA_KEY,
        Some(JsonWebKeyId::new(TEST_KEY_ID.to_string())),
    )
    .expect("test signing key");
    let set = CoreJsonWebKeySet::new(vec![signing_key.as_verification_key()]);
    Json(serde_json::to_value(&set).expect("jwks json")).into_response()
}

/// Builds an axum request with the standard Host header expected by Space tests.
pub fn space_request(
    method: axum::http::Method,
    uri: &str,
    host: &str,
) -> axum::http::request::Builder {
    axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, host)
}

/// Return just the cookie pair a browser sends back on the OIDC redirect.
pub fn login_cookie(headers: &axum::http::HeaderMap) -> &str {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("__Host-home_space_login="))
        .expect("login binding cookie")
        .split(';')
        .next()
        .unwrap()
}

/// Minimal GET helper for the mock authorization endpoint, which intentionally returns a
/// redirect. Production HttpsClient rejects redirects; tests need the Location header once.
pub async fn raw_https_get_location(url: &str) -> Result<String, String> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let parsed = url::Url::parse(url).map_err(|err| err.to_string())?;
    if parsed.scheme() != "https" {
        return Err("https required".to_string());
    }
    let host = parsed.host_str().ok_or("host")?.to_string();
    let port = parsed.port_or_known_default().unwrap_or(443);
    let authority = parsed.authority().to_string();
    let path = match parsed.query() {
        Some(query) => format!("{}?{}", parsed.path(), query),
        None => parsed.path().to_string(),
    };
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|err| err.to_string())?
    .with_root_certificates(tls_root_store())
    .with_no_client_auth();
    config.enable_early_data = false;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::net::TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|err| err.to_string())?;
    let server_name =
        rustls::pki_types::ServerName::try_from(host).map_err(|err| err.to_string())?;
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(|err| err.to_string())?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n"
    );
    tls.write_all(request.as_bytes())
        .await
        .map_err(|err| err.to_string())?;
    tls.flush().await.map_err(|err| err.to_string())?;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        if buffer.len() > 32 * 1024 {
            return Err("headers too large".to_string());
        }
        let read = tls.read(&mut chunk).await.map_err(|err| err.to_string())?;
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    let text = String::from_utf8_lossy(&buffer);
    let mut lines = text.split("\r\n");
    let status = lines.next().unwrap_or("");
    if !status.contains(" 302 ") && !status.contains(" 303 ") && !status.contains(" 307 ") {
        return Err(format!("unexpected status line: {status}"));
    }
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("location") {
            return Ok(value.trim().to_string());
        }
    }
    Err("missing Location".to_string())
}

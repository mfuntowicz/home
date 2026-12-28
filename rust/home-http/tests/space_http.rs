use home_http::{ipc_client, oidc, replication, space};

mod support;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use oidc::{AllowedIdentity, HttpsClient, OidcConfig, OidcProvider};
use space::{
    HfAuthError, HfSpaceVerifier, HfTokenVerifier, RemoteTargetPolicy, SPACE_CSRF_COOKIE_NAME,
    SPACE_CSRF_HEADER_NAME, SPACE_SESSION_COOKIE_NAME, SpaceConfig, SpaceState, StaticHfVerifier,
    build_router,
};
use support::space_http::{
    TestOidcServer, login_cookie, raw_https_get_location, start_tls_router, tls_root_store,
};
use tower::ServiceExt as _;

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);
const HOST: &str = "space.test:8443";
const ORIGIN: &str = "https://space.test:8443";
const DEVICE_CREDENTIAL: &str = "test-device-credential-123456";
const HF_TOKEN: &str = "hf_test_space_token";
const STATIC_INDEX: &str = r#"<!doctype html><head><title>Home</title>
<meta http-equiv="content-security-policy" content="default-src 'self'; script-src 'self' 'sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0='; style-src 'self' 'unsafe-inline'">
</head><body><script>abc</script></body>"#;

fn static_dir() -> PathBuf {
    let counter = DIR_COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir =
        std::env::temp_dir().join(format!("home-space-http-{}-{counter}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("index.html"), STATIC_INDEX).unwrap();
    dir
}

struct TestEnv {
    state: SpaceState,
    app: Router,
    oidc_server: TestOidcServer,
    clock: Arc<replication::FixedClock>,
    static_dir: PathBuf,
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.static_dir);
    }
}

impl TestEnv {
    async fn new() -> Self {
        let oidc_server = TestOidcServer::start().await;
        let mut config = SpaceConfig::new(static_dir());
        config.allowed_hosts.push(HOST.to_string());
        config.allowed_origins.push(ORIGIN.to_string());
        config.device_credential = DEVICE_CREDENTIAL.to_string();
        config.login_ttl_ms = 60_000;
        let static_dir = config.static_dir.clone();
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
            "local-owner",
        ));
        let http = Arc::new(HttpsClient::with_roots(tls_root_store()).expect("https client"));
        let oidc = Arc::new(
            OidcProvider::new(oidc_config, http)
                .await
                .expect("OIDC provider"),
        );
        let clock = Arc::new(replication::FixedClock::new(1_760_000_000_000));
        let verifier = Arc::new(StaticHfVerifier::new(vec![HF_TOKEN.to_string()]));
        let state = SpaceState::new(config, oidc, verifier, clock.clone());
        let app = build_router(state.clone());
        Self {
            state,
            app,
            oidc_server,
            clock,
            static_dir,
        }
    }

    async fn send(&self, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
        let response = self
            .app
            .clone()
            .oneshot(request)
            .await
            .expect("router response");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap_or_default()
            .to_vec();
        (status, headers, bytes)
    }

    fn request(&self, method: Method, path: &str) -> axum::http::request::Builder {
        Request::builder()
            .method(method)
            .uri(path)
            .header("host", HOST)
    }

    async fn login(&self) -> (String, String) {
        let request = self
            .request(Method::GET, "/v1/auth/login")
            .body(Body::empty())
            .unwrap();
        let (status, headers, _) = self.send(request).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let location = headers
            .get("location")
            .and_then(|v| v.to_str().ok())
            .expect("login location")
            .to_string();
        let callback = raw_https_get_location(&location)
            .await
            .expect("mock authorize redirect");
        let callback_url = url::Url::parse(&callback).expect("callback url");
        let params: HashMap<String, String> = callback_url
            .query_pairs()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let path = format!(
            "/v1/auth/callback?code={}&state={}",
            params.get("code").unwrap(),
            params.get("state").unwrap()
        );
        let request = self
            .request(Method::GET, &path)
            .header("cookie", login_cookie(&headers))
            .body(Body::empty())
            .unwrap();
        let (status, headers, _) = self.send(request).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "callback should redirect");
        let set_cookies: Vec<String> = headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok().map(str::to_string))
            .collect();
        let session_cookie = set_cookies
            .iter()
            .find(|cookie| cookie.starts_with(&format!("{SPACE_SESSION_COOKIE_NAME}=")))
            .expect("session cookie")
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let csrf_cookie = set_cookies
            .iter()
            .find(|cookie| cookie.starts_with(&format!("{SPACE_CSRF_COOKIE_NAME}=")))
            .expect("csrf cookie")
            .to_string();
        assert!(csrf_cookie.contains("SameSite=Lax"));
        let csrf = headers
            .get(SPACE_CSRF_HEADER_NAME)
            .and_then(|v| v.to_str().ok())
            .expect("csrf header")
            .to_string();
        (session_cookie, csrf)
    }
}

#[tokio::test]
async fn oidc_login_sets_hardened_cookie_and_session_exposes_no_local_admin_features() {
    let env = TestEnv::new().await;
    // Start the flow, capture the redirect and verify PKCE parameters.
    let request = env
        .request(Method::GET, "/v1/auth/login")
        .body(Body::empty())
        .unwrap();
    let (status, headers, _) = env.send(request).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let location = headers
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_string();
    let url = url::Url::parse(&location).unwrap();
    let params: HashMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    assert_eq!(
        params.get("response_type").map(String::as_str),
        Some("code")
    );
    assert_eq!(
        params.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert!(params.get("state").map(|v| !v.is_empty()).unwrap_or(false));
    assert!(params.get("nonce").map(|v| !v.is_empty()).unwrap_or(false));
    assert_eq!(
        params.get("redirect_uri").map(String::as_str),
        Some("https://space.test/v1/auth/callback")
    );

    let set_binding = headers.get("set-cookie").unwrap().to_str().unwrap();
    for attribute in ["Secure", "HttpOnly", "SameSite=Lax", "Path=/", "Max-Age=60"] {
        assert!(set_binding.contains(attribute), "missing {attribute}");
    }
    assert!(!set_binding.contains("Domain="));
    let binding = login_cookie(&headers).to_string();
    assert!(!location.contains(binding.split_once('=').unwrap().1));
    let callback = raw_https_get_location(&location).await.expect("authorize");
    let callback_url = url::Url::parse(&callback).unwrap();
    let params: HashMap<String, String> = callback_url
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let path = format!(
        "/v1/auth/callback?code={}&state={}",
        params.get("code").unwrap(),
        params.get("state").unwrap()
    );
    let request = env
        .request(Method::GET, &path)
        .header("cookie", &binding)
        .header("sec-fetch-site", "cross-site")
        .header("sec-fetch-mode", "navigate")
        .header("sec-fetch-dest", "document")
        .body(Body::empty())
        .unwrap();
    let (status, headers, _) = env.send(request).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(login_cookie(&headers), "__Host-home_space_login=");
    assert!(headers.get_all("set-cookie").iter().any(|value| {
        let value = value.to_str().unwrap();
        value.starts_with("__Host-home_space_login=") && value.contains("Max-Age=0")
    }));
    let set_cookie = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|cookie| cookie.starts_with(&format!("{SPACE_SESSION_COOKIE_NAME}=")))
        .expect("session cookie");
    assert!(set_cookie.contains("Secure"));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    assert!(set_cookie.contains("Path=/"));
    assert!(!set_cookie.contains("Domain="));

    // Reusing the state/code fails closed.
    let reuse = env
        .request(Method::GET, &path)
        .header("cookie", &binding)
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = env.send(reuse).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (session_cookie, csrf) = env.login().await;
    assert!(!csrf.is_empty());
    let request = env
        .request(Method::GET, "/v1/session")
        .header("cookie", &session_cookie)
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = env.send(request).await;
    assert_eq!(status, StatusCode::OK);
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let features = value["features"].as_array().unwrap();
    assert!(features.iter().all(|feature| {
        !matches!(
            feature.as_str(),
            Some("local_ui" | "owner_setup" | "rules" | "history")
        )
    }));
    assert!(
        features
            .iter()
            .any(|feature| feature.as_str() == Some("remote_view"))
    );
}

#[tokio::test]
async fn cross_site_top_level_ui_navigation_is_allowed_but_api_fetches_are_not() {
    let env = TestEnv::new().await;

    // Browsers keep Sec-Fetch-Site: cross-site across the OIDC redirect back
    // to `/` and when the Space is opened from a Hugging Face page.
    let request = env
        .request(Method::GET, "/")
        .header("sec-fetch-site", "cross-site")
        .header("sec-fetch-mode", "navigate")
        .header("sec-fetch-dest", "document")
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = env.send(request).await;
    assert_eq!(status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&body).contains("Home"));

    for path in ["/v1/session", "/v1/snapshot"] {
        let request = env
            .request(Method::GET, path)
            .header("sec-fetch-site", "cross-site")
            .header("sec-fetch-mode", "navigate")
            .header("sec-fetch-dest", "document")
            .body(Body::empty())
            .unwrap();
        let (status, _, _) = env.send(request).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{path} must remain protected"
        );
    }
}

#[tokio::test]
async fn not_modified_static_document_keeps_the_html_csp() {
    let env = TestEnv::new().await;
    for path in ["/", "/index.html"] {
        let request = env.request(Method::GET, path).body(Body::empty()).unwrap();
        let (status, headers, _) = env.send(request).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        let csp = headers["content-security-policy"].to_str().unwrap();
        assert!(
            csp.contains("'sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0='"),
            "{path}: {csp}"
        );
        let etag = headers
            .get("etag")
            .expect("static ETag")
            .to_str()
            .unwrap()
            .to_string();

        let request = env
            .request(Method::GET, path)
            .header("if-none-match", etag)
            .body(Body::empty())
            .unwrap();
        let (status, headers, body) = env.send(request).await;
        assert_eq!(status, StatusCode::NOT_MODIFIED, "{path}");
        assert!(body.is_empty(), "{path}");
        let csp = headers["content-security-policy"].to_str().unwrap();
        assert!(
            csp.contains("'sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0='"),
            "{path} 304 must keep the HTML CSP, got {csp}"
        );
        assert!(
            csp.contains("style-src 'self' 'unsafe-inline'"),
            "{path}: {csp}"
        );
    }
}

#[tokio::test]
async fn callback_requires_the_initiating_browser_before_redeeming_the_code() {
    let env = TestEnv::new().await;
    let start = || {
        env.request(Method::GET, "/v1/auth/login")
            .body(Body::empty())
            .unwrap()
    };
    let (_, first, _) = env.send(start()).await;
    let (_, other, _) = env.send(start()).await;
    let binding = login_cookie(&first);
    let other_binding = login_cookie(&other);
    let callback = raw_https_get_location(first["location"].to_str().unwrap())
        .await
        .unwrap();
    let url = url::Url::parse(&callback).unwrap();
    let path = &url[url::Position::BeforePath..];
    for cookies in [
        None,
        Some(other_binding.to_string()),
        Some(format!("{binding}; {other_binding}")),
    ] {
        let mut builder = env.request(Method::GET, path);
        if let Some(cookie) = cookies {
            builder = builder.header("cookie", cookie);
        }
        let (status, headers, _) = env.send(builder.body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(!headers.contains_key(SPACE_CSRF_HEADER_NAME));
        assert!(headers.get_all("set-cookie").iter().all(|value| {
            !value
                .to_str()
                .unwrap()
                .starts_with(SPACE_SESSION_COOKIE_NAME)
        }));
    }
    assert!(env.oidc_server.last_token_request().is_none());
    // A forged callback must not consume another browser's pending login.
    let request = env
        .request(Method::GET, path)
        .header("cookie", binding)
        .body(Body::empty())
        .unwrap();
    assert_eq!(env.send(request).await.0, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn unauthenticated_csrf_origin_host_and_hidden_routes_are_rejected() {
    let env = TestEnv::new().await;
    let (session_cookie, csrf) = env.login().await;

    // Missing session.
    let request = env
        .request(Method::GET, "/v1/snapshot")
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = env.send(request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(error["code"], "unauthenticated");

    // Wrong Host and cross-origin requests.
    let request = env
        .request(Method::GET, "/v1/session")
        .header("host", "evil.example")
        .header("cookie", &session_cookie)
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = env.send(request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let request = env
        .request(Method::GET, "/v1/session")
        .header("origin", "https://evil.example")
        .header("cookie", &session_cookie)
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = env.send(request).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Command POST requires both Origin and CSRF header.
    let body = serde_json::to_vec(&serde_json::json!({
        "v": 1,
        "command_id": "cmd-1",
        "target": "dev-1/main/brightness",
        "value": 50,
        "expected_epoch": "boot-1",
        "expected_revision": "1"
    }))
    .unwrap();
    let request = env
        .request(Method::POST, "/v1/commands")
        .header("cookie", &session_cookie)
        .header("content-type", "application/json")
        .body(Body::from(body.clone()))
        .unwrap();
    let (status, _, _) = env.send(request).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "missing origin must fail");

    let request = env
        .request(Method::POST, "/v1/commands")
        .header("origin", ORIGIN)
        .header("cookie", &session_cookie)
        .header("content-type", "application/json")
        .body(Body::from(body.clone()))
        .unwrap();
    let (status, _, _) = env.send(request).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "missing csrf must fail");

    let request = env
        .request(Method::POST, "/v1/commands")
        .header("origin", ORIGIN)
        .header("cookie", &session_cookie)
        .header(SPACE_CSRF_HEADER_NAME, "wrong-csrf")
        .header("content-type", "application/json")
        .body(Body::from(body.clone()))
        .unwrap();
    let (status, _, _) = env.send(request).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "wrong csrf must fail");

    let request = env
        .request(Method::POST, "/v1/commands")
        .header("origin", ORIGIN)
        .header("cookie", &session_cookie)
        .header(SPACE_CSRF_HEADER_NAME, &csrf)
        .header("sec-fetch-site", "cross-site")
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    let (status, _, _) = env.send(request).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "cross-site fetch metadata must fail"
    );

    // Local admin and machine-browser routes are not mounted in the Space router.
    for path in [
        "/v1/discovery",
        "/v1/setup",
        "/v1/instances",
        "/v1/rules",
        "/v1/history",
        "/v1/machine/ping",
        "/v1/auth/enroll/start",
        "/v1/auth/recovery/start",
    ] {
        let request = env
            .request(Method::GET, path)
            .header("cookie", &session_cookie)
            .body(Body::empty())
            .unwrap();
        let (status, _, _) = env.send(request).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path} must be hidden");
    }

    // Static build is served at the top-level origin with security headers.
    let request = env.request(Method::GET, "/").body(Body::empty()).unwrap();
    let (status, headers, body) = env.send(request).await;
    assert_eq!(status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&body).contains("Home"));
    assert!(headers.contains_key("content-security-policy"));
    assert_eq!(
        headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    assert!(!env.static_dir.join("index.html").as_os_str().is_empty());
}

#[tokio::test]
async fn expired_login_state_and_auth_rate_limit_fail_closed() {
    let env = TestEnv::new().await;
    let request = env
        .request(Method::GET, "/v1/auth/login")
        .body(Body::empty())
        .unwrap();
    let (_, headers, _) = env.send(request).await;
    let location = headers
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let callback = raw_https_get_location(&location).await.expect("authorize");
    let callback_url = url::Url::parse(&callback).unwrap();
    let params: HashMap<String, String> = callback_url
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    env.clock.advance(120_000);
    let path = format!(
        "/v1/auth/callback?code={}&state={}",
        params.get("code").unwrap(),
        params.get("state").unwrap()
    );
    let request = env
        .request(Method::GET, &path)
        .header("cookie", login_cookie(&headers))
        .body(Body::empty())
        .unwrap();
    let (status, headers, _) = env.send(request).await;
    assert_eq!(login_cookie(&headers), "__Host-home_space_login=");
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Login starts are rate-limited.
    let mut last_status = StatusCode::OK;
    for _ in 0..40 {
        let request = env
            .request(Method::GET, "/v1/auth/login")
            .body(Body::empty())
            .unwrap();
        let (status, _, _) = env.send(request).await;
        last_status = status;
        if status == StatusCode::TOO_MANY_REQUESTS {
            break;
        }
        assert_eq!(status, StatusCode::SEE_OTHER);
    }
    assert_eq!(last_status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn snapshot_is_unavailable_while_board_is_disconnected() {
    let env = TestEnv::new().await;
    let (session_cookie, _) = env.login().await;
    let request = env
        .request(Method::GET, "/v1/snapshot")
        .header("cookie", &session_cookie)
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = env.send(request).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(error["code"], "unavailable");
    assert!(env.state.replica_snapshot().is_none());
    let _ = RemoteTargetPolicy::exact(vec![]);
}

#[tokio::test]
async fn oversized_and_malformed_framing_is_rejected_before_command_processing() {
    let env = TestEnv::new().await;
    let (session_cookie, csrf) = env.login().await;
    // Oversized Content-Length is rejected by the framing gate before body read.
    let request = env
        .request(Method::POST, "/v1/commands")
        .header("origin", ORIGIN)
        .header("cookie", &session_cookie)
        .header(SPACE_CSRF_HEADER_NAME, &csrf)
        .header("content-type", "application/json")
        .header("content-length", "99999999")
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = env.send(request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Transfer-Encoding is rejected on API routes.
    let request = env
        .request(Method::POST, "/v1/commands")
        .header("origin", ORIGIN)
        .header("cookie", &session_cookie)
        .header(SPACE_CSRF_HEADER_NAME, &csrf)
        .header("content-type", "application/json")
        .header("transfer-encoding", "chunked")
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = env.send(request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Valid framing but unknown command field is rejected by strict JSON validation.
    let body = serde_json::to_vec(&serde_json::json!({
        "v": 1,
        "command_id": "cmd-bad-field",
        "target": "dev-1/main/brightness",
        "value": 50,
        "expected_epoch": "boot-1",
        "expected_revision": "1",
        "extra": true
    }))
    .unwrap();
    let request = env
        .request(Method::POST, "/v1/commands")
        .header("origin", ORIGIN)
        .header("cookie", &session_cookie)
        .header(SPACE_CSRF_HEADER_NAME, &csrf)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    let (status, _, _) = env.send(request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn hf_space_verifier_requires_private_space_and_forwarded_identity() {
    use axum::routing::get;
    use axum::{Json, Router};
    use std::sync::atomic::AtomicBool;

    let private = Arc::new(AtomicBool::new(true));
    let server_private = private.clone();
    let router = Router::new().route(
        "/api/spaces/owner/home",
        get(move |headers: HeaderMap| {
            let private = server_private.clone();
            async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != "Bearer hf_space_token" {
                    return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({})));
                }
                (
                    StatusCode::OK,
                    Json(serde_json::json!({ "private": private.load(Ordering::SeqCst) })),
                )
            }
        }),
    );
    let server = start_tls_router(router).await;
    let http = Arc::new(HttpsClient::with_roots(tls_root_store()).expect("https"));
    let verifier = HfSpaceVerifier::new(
        http,
        format!("https://localhost:{}", server.port),
        "owner",
        "home",
        "x-forwarded-user",
    )
    .expect("verifier");
    let mut headers = HeaderMap::new();
    headers.insert("x-forwarded-user", "owner".parse().unwrap());
    let identity = verifier
        .verify("hf_space_token", &headers)
        .await
        .expect("private Space token accepted");
    assert_eq!(identity.forwarded_user, "owner");
    let error = verifier
        .verify("hf_space_token", &HeaderMap::new())
        .await
        .expect_err("missing forwarded identity");
    assert_eq!(error, HfAuthError::MissingForwardedIdentity);
    private.store(false, Ordering::SeqCst);
    let error = verifier
        .verify("hf_space_token", &headers)
        .await
        .expect_err("public Space must be rejected");
    assert_eq!(error, HfAuthError::NotPrivateSpace);
    let error = verifier
        .verify("wrong_token", &headers)
        .await
        .expect_err("wrong token");
    assert_eq!(error, HfAuthError::InvalidToken);
    drop(server);
}

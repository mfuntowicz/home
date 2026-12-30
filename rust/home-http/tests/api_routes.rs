mod http_support;
mod support;

use axum::body::Body;
use axum::http::{Method, StatusCode};
use home_http::{api, auth, ipc_client};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use http_support::{
    BrowserSession, TEST_HOST, TEST_ORIGIN, TestEnv, board_error, default_board_handler,
    enroll_owner, read_response, reply_body,
};
use support::{SoftAuthenticator, fixture_json, read_fixture, validate_with_schema};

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

#[tokio::test]
async fn host_origin_csrf_headers_and_static_serving_are_enforced() {
    let mut env = TestEnv::new("api-security", default_board_handler()).await;
    let _peer = env.connect_and_snapshot(None).await;
    let authenticator = SoftAuthenticator::new("home.test", TEST_ORIGIN);
    let session = enroll_owner(&env, &authenticator).await;

    // Invalid Host.
    let request = env
        .builder(Method::GET, "/v1/session")
        .header("host", "evil.example")
        .header("cookie", &session.cookie)
        .body(Body::empty())
        .unwrap();
    let (status, headers, body) = read_response(env.send(request).await).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_error_shape(&body, "invalid_request");
    assert!(headers.contains_key("content-security-policy"));
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // Missing Host.
    let request = axum::http::Request::builder()
        .method(Method::GET)
        .uri("/v1/session")
        .header("cookie", &session.cookie)
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = read_response(env.send(request).await).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_error_shape(&body, "invalid_request");

    // Cross-site Origin from Space is rejected.
    let request = env
        .builder(Method::GET, "/v1/session")
        .header("cookie", &session.cookie)
        .header("origin", "https://space.example")
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = read_response(env.send(request).await).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_error_shape(&body, "forbidden");

    // Cross-site fetch metadata is rejected.
    let request = env
        .builder(Method::GET, "/v1/session")
        .header("cookie", &session.cookie)
        .header("sec-fetch-site", "cross-site")
        .body(Body::empty())
        .unwrap();
    let response = env.send(request).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // Same-origin GET succeeds and carries hardening headers.
    let request = env
        .builder(Method::GET, "/v1/session")
        .header("cookie", &session.cookie)
        .header("origin", TEST_ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .body(Body::empty())
        .unwrap();
    let (status, headers, body) = read_response(env.send(request).await).await;
    assert_eq!(status, StatusCode::OK);
    validate_with_schema("api-responses.schema.json", &body).unwrap();
    let csp = headers
        .get("content-security-policy")
        .and_then(|value| value.to_str().ok())
        .expect("CSP header");
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("script-src 'self'"));
    assert!(!csp.contains("'unsafe-inline'"));
    assert!(!csp.contains("'sha256-"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert_eq!(
        headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers.get("referrer-policy").and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert!(headers.contains_key("strict-transport-security"));

    // State-changing CSRF checks.
    let command = read_fixture("api/valid/command-request.json");
    let request = env
        .builder(Method::POST, "/v1/commands")
        .header("origin", TEST_ORIGIN)
        .header("cookie", &session.cookie)
        .header("content-type", "application/json")
        .body(Body::from(command.clone()))
        .unwrap();
    let (status, _, body) = read_response(env.send(request).await).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_error_shape(&body, "forbidden");

    let request = env
        .builder(Method::POST, "/v1/commands")
        .header("origin", TEST_ORIGIN)
        .header("cookie", &session.cookie)
        .header("x-csrf-token", "wrong-csrf")
        .header("content-type", "application/json")
        .body(Body::from(command.clone()))
        .unwrap();
    let response = env.send(request).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let request = env
        .builder(Method::POST, "/v1/commands")
        .header("cookie", &session.cookie)
        .header("x-csrf-token", &session.csrf)
        .header("content-type", "application/json")
        .body(Body::from(command.clone()))
        .unwrap();
    let response = env.send(request).await;
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "missing Origin rejected"
    );

    let request = env
        .builder(Method::POST, "/v1/commands")
        .header("origin", "https://space.example")
        .header("cookie", &session.cookie)
        .header("x-csrf-token", &session.csrf)
        .header("content-type", "application/json")
        .body(Body::from(command))
        .unwrap();
    let response = env.send(request).await;
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "cross-site Origin rejected"
    );

    // Static Svelte build is served locally with hardening headers.
    let request = env.builder(Method::GET, "/").body(Body::empty()).unwrap();
    let (status, headers, body) = read_response(env.send(request).await).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.as_str().unwrap_or("").contains("Home"));
    http_support::assert_static_csp(&headers);
    assert!(headers.contains_key("cache-control"));
    let request = env
        .builder(Method::GET, "/index.html")
        .body(Body::empty())
        .unwrap();
    let response = env.send(request).await;
    assert_eq!(response.status(), StatusCode::OK);
    http_support::assert_static_csp(response.headers());

    let request = env
        .builder(Method::GET, "/assets/app.js")
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = read_response(env.send(request).await).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.as_str().unwrap_or("").contains("console.log"));

    // Unsupported API routes are hidden.
    let request = env
        .builder(Method::GET, "/v1/admin")
        .header("cookie", &session.cookie)
        .body(Body::empty())
        .unwrap();
    let response = env.send(request).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    // Liveness is unauthenticated and minimal.
    let request = env
        .builder(Method::GET, "/healthz")
        .body(Body::empty())
        .unwrap();
    let (status, headers, body) = read_response(env.send(request).await).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({ "status": "ok" }));
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // GET requests must not carry a body.
    let request = env
        .builder(Method::GET, "/v1/session")
        .header("cookie", &session.cookie)
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let response = env.send(request).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn not_modified_static_document_keeps_the_html_csp() {
    let env = TestEnv::new("api-static-304", default_board_handler()).await;
    for path in ["/", "/index.html"] {
        let request = env.builder(Method::GET, path).body(Body::empty()).unwrap();
        let (status, headers, _) = read_response(env.send(request).await).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        http_support::assert_static_csp(&headers);
        let etag = headers
            .get("etag")
            .expect("static ETag")
            .to_str()
            .unwrap()
            .to_string();

        let request = env
            .builder(Method::GET, path)
            .header("if-none-match", etag)
            .body(Body::empty())
            .unwrap();
        let (status, headers, body) = read_response(env.send(request).await).await;
        assert_eq!(status, StatusCode::NOT_MODIFIED, "{path}");
        assert_eq!(body, Value::Null, "{path}");
        http_support::assert_static_csp(&headers);
    }
}

#[tokio::test]
async fn static_policy_is_cached_per_router_and_missing_meta_keeps_the_strict_header() {
    let mut env = TestEnv::new("api-static-csp", default_board_handler()).await;
    std::fs::write(
        env.static_dir.join("index.html"),
        "<head><title>Home</title></head>",
    )
    .unwrap();
    let request = env
        .builder(Method::GET, "/index.html")
        .body(Body::empty())
        .unwrap();
    let cached = env.send(request).await;
    assert_eq!(cached.status(), StatusCode::OK);
    http_support::assert_static_csp(cached.headers());

    env.app = api::build_router(env.state.clone());
    let request = env.builder(Method::GET, "/").body(Body::empty()).unwrap();
    let strict = env.send(request).await;
    assert_eq!(strict.status(), StatusCode::OK);
    let policy = strict.headers()["content-security-policy"]
        .to_str()
        .unwrap();
    assert!(policy.contains("script-src 'self'; style-src 'self';"));
    assert!(policy.contains("frame-ancestors 'none'"));
    assert!(!policy.contains("unsafe-inline"));
    assert!(!policy.contains("sha256-"));
}

#[tokio::test]
async fn api_routes_match_protocol_fixtures_and_validation() {
    let mut env = TestEnv::new("api-routes", default_board_handler()).await;
    let peer = env.connect_and_snapshot(None).await;
    let authenticator = SoftAuthenticator::new("home.test", TEST_ORIGIN);
    let session = enroll_owner(&env, &authenticator).await;

    let (status, _, body) = env
        .send_json(Method::GET, "/v1/session", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, fixture_json("api/valid/session-response.json"));
    validate_with_schema("api-responses.schema.json", &body).unwrap();

    let (status, _, body) = env
        .send_json(Method::GET, "/v1/snapshot", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, fixture_json("api/valid/snapshot-response.json"));
    assert_eq!(
        body["descriptors"][0]["device_id"],
        body["devices"][0]["id"]
    );
    assert_eq!(
        body["observations"][0]["device_id"],
        body["devices"][0]["id"]
    );
    validate_with_schema("api-responses.schema.json", &body).unwrap();

    let (status, _, body) = env
        .send_json(Method::GET, "/v1/discovery", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, fixture_json("api/valid/discovery-response.json"));
    validate_with_schema("api-responses.schema.json", &body).unwrap();

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/discovery/scans",
            Some(&session),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(body, fixture_json("api/valid/discovery-scan-response.json"));
    validate_with_schema("api-responses.schema.json", &body).unwrap();

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/discovery/scans",
            Some(&session),
            Some(json!({ "extra": true })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_error_shape(&body, "invalid_request");

    let (status, _, body) = env
        .send_json(Method::POST, "/v1/discovery/scans", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_error_shape(&body, "invalid_request");

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/discovery/cand-hue-1/ignore",
            Some(&session),
            Some(fixture_json("api/valid/ignore-request.json")),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, fixture_json("api/valid/ignore-response.json"));
    validate_with_schema("api-responses.schema.json", &body).unwrap();

    let (status, _, body) = env
        .send_json(Method::GET, "/v1/discovery", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["candidates"].as_array().unwrap().len(), 0);
    let page = fixture_json("api/valid/discovery-response.json");
    assert_eq!(
        body["ignored"],
        json!([page["ignored"][0], page["candidates"][0]])
    );
    assert_eq!(body["pending_locators"], page["pending_locators"]);
    validate_with_schema("api-responses.schema.json", &body).unwrap();

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/discovery/cand-hue-1/ignore",
            Some(&session),
            Some(json!({ "ignored": false })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ignored"], false);

    let (status, _, body) = env
        .send_json(Method::GET, "/v1/discovery", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, fixture_json("api/valid/discovery-response.json"));

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/discovery/cand-hue-1/ignore",
            Some(&session),
            Some(json!({ "ignored": true, "extra": 1 })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_error_shape(&body, "invalid_request");

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/setup",
            Some(&session),
            Some(fixture_json("api/valid/setup-request.json")),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, fixture_json("api/valid/setup-response.json"));
    validate_with_schema("api-responses.schema.json", &body).unwrap();

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/setup/setup-1/steps",
            Some(&session),
            Some(fixture_json("api/valid/setup-step-request.json")),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["setup_id"], "setup-1");
    assert_eq!(body["step"]["type"], "completion");
    assert_eq!(body["step"]["instance_id"], "hue-bridge-1");
    validate_with_schema("api-responses.schema.json", &body).unwrap();

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/setup/setup-1/steps",
            Some(&session),
            Some(json!({ "step_token": "step-1" })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_error_shape(&body, "invalid_request");

    let (status, _, body) = env
        .send_json(Method::DELETE, "/v1/setup/setup-1", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, fixture_json("api/valid/setup-cancel-response.json"));
    validate_with_schema("api-responses.schema.json", &body).unwrap();

    // Change the snapshot: new revision, new observation and device availability.
    peer.send(&http_support::snapshot_envelope(
        "boot-6dd9",
        "35",
        vec![ipc_client::Device {
            id: "hue-bridge-1/bulb-3".to_string(),
            instance_id: "hue-bridge-1".to_string(),
            name: "Living room lamp".to_string(),
            area_id: Some("living-room".to_string()),
            available: false,
        }],
        vec![ipc_client::Descriptor {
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
        vec![ipc_client::Observation {
            target: "hue-bridge-1/bulb-3/main/brightness".to_string(),
            device_id: "hue-bridge-1/bulb-3".to_string(),
            value: ipc_client::TypedValue::Int(75),
            quality: "confirmed".to_string(),
            observed_utc_ms: 1_766_352_001_000,
            revision: http_support::revision("35"),
            desired: Some(ipc_client::TypedValue::Int(75)),
            pending_command_id: None,
        }],
    ));
    support::wait_until("snapshot rev 35", || {
        env.ipc
            .snapshot()
            .map(|snapshot| snapshot.revision.as_str() == "35")
            .unwrap_or(false)
    })
    .await;
    let (status, _, body) = env
        .send_json(Method::GET, "/v1/snapshot", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["revision"], "35");
    assert_eq!(body["devices"][0]["available"], false);
    assert_eq!(body["observations"][0]["value"], 75);
    validate_with_schema("api-responses.schema.json", &body).unwrap();
}

fn ipc_body(name: &str) -> Value {
    fixture_json(&format!("ipc/valid/{name}.json"))["body"].take()
}

// Serve the expected exchanges without a snapshot: administrative reads must
// work immediately after an HTTP service restart, before the next refresh.
async fn admin_session(
    name: &str,
    kind: &'static str,
    exchanges: Vec<(Value, Value)>,
) -> (TestEnv, BrowserSession) {
    let steps = std::sync::Mutex::new(exchanges.into_iter());
    let handler: support::FrameHandler = std::sync::Arc::new(move |request, peer| {
        if request.kind == ipc_client::EnvelopeKind::Snapshot {
            return;
        }
        assert_eq!(request.kind.as_str(), kind);
        let (expected, reply) = steps
            .lock()
            .unwrap()
            .next()
            .expect("unexpected IPC request");
        assert_eq!(serde_json::to_value(&request.body).unwrap(), expected);
        reply_body(&peer, &request, reply);
    });
    let env = TestEnv::new(name, handler).await;
    support::wait_until("connected", || env.ipc.is_connected()).await;
    let session = enroll_owner(&env, &SoftAuthenticator::new("home.test", TEST_ORIGIN)).await;
    (env, session)
}

#[tokio::test]
async fn rules_use_board_revisions_and_reference_validation() {
    let path = "/v1/rules/hall-evening";
    let mut list = ipc_body("rules-list-response");
    list["revisions"]["hall-evening"] = json!("3");
    let put = fixture_json("api/valid/rule-put-request.json");
    let mut put_ipc = ipc_body("rules-put");
    put_ipc["expected_revision"] = put["expected_revision"].clone();
    let mut updated = ipc_body("rules-put-response");
    updated["revision"] = json!("4");
    let delete = fixture_json("api/valid/rule-delete-request.json");
    let mut delete_ipc = ipc_body("rules-delete");
    delete_ipc["expected_revision"] = delete["expected_revision"].clone();
    let mut invalid = ipc_body("rules-put");
    invalid["rule"]["then"][0]["cap"] = json!("missing-target");
    let (env, session) = admin_session(
        "rules",
        "rules",
        vec![
            (ipc_body("rules-list"), list.clone()),
            (put_ipc.clone(), updated),
            (put_ipc, board_error("conflict")),
            (delete_ipc.clone(), ipc_body("rules-delete-response")),
            (delete_ipc, board_error("conflict")),
            (
                ipc_body("rules-list"),
                json!({"action":"list","rules":[],"revisions":{}}),
            ),
            (invalid.clone(), board_error("invalid_value")),
            (ipc_body("rules-put"), ipc_body("rules-put-response")),
        ],
    )
    .await;
    let (status, _, page) = env
        .send_json(Method::GET, "/v1/rules", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        page,
        json!({"rules":list["rules"],"revisions":list["revisions"]})
    );
    validate_with_schema("api-responses.schema.json", &page).unwrap();
    for (uri, request) in [
        ("/v1/rules/other-rule", put.clone()),
        (
            path,
            json!({"expected_revision":"3", "rule":fixture_json("rules/invalid/unknown-rule-field.json")}),
        ),
    ] {
        let (status, _, error) = env
            .send_json(Method::PUT, uri, Some(&session), Some(request))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_error_shape(&error, "invalid_request");
    }
    for (method, request, response) in [
        (Method::PUT, put, "rule-put-response"),
        (Method::DELETE, delete, "rule-delete-response"),
    ] {
        let (status, _, body) = env
            .send_json(method.clone(), path, Some(&session), Some(request.clone()))
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, fixture_json(&format!("api/valid/{response}.json")));
        validate_with_schema("api-responses.schema.json", &body).unwrap();
        let (status, _, error) = env
            .send_json(method, path, Some(&session), Some(request))
            .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_error_shape(&error, "conflict");
    }
    let (_, _, page) = env
        .send_json(Method::GET, "/v1/rules", Some(&session), None)
        .await;
    assert_eq!(page, json!({"rules":[],"revisions":{}}));
    let bad = json!({"expected_revision":"0","rule":invalid["rule"]});
    let (status, _, error) = env
        .send_json(Method::PUT, path, Some(&session), Some(bad))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_error_shape(&error, "invalid_value");
    assert!(!error.to_string().contains("private device detail"));
    let create = json!({"expected_revision":"0","rule":list["rules"][0]});
    let (status, _, body) = env
        .send_json(Method::PUT, path, Some(&session), Some(create))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["revision"], "1");
}

#[tokio::test]
async fn instances_use_board_metadata_and_distinguish_omitted_and_cleared_areas() {
    let path = "/v1/instances/0123456789abcdef0123456789abcdef";
    let list = ipc_body("instances-list-response");
    let disable = ipc_body("instances-patch-enabled");
    let disabled = ipc_body("instances-patched-disabled");
    let clear = ipc_body("instances-patch");
    let mut reauth = ipc_body("instances-patched");
    let mut assign = clear.clone();
    assign["patch"] = json!({"area_id":list["instances"][0]["area_id"],"enabled":true});
    let (env, session) = admin_session(
        "instances",
        "instances",
        vec![
            (ipc_body("instances-list"), list.clone()),
            (disable.clone(), disabled.clone()),
            (clear.clone(), reauth.clone()),
            (
                assign.clone(),
                json!({"action":"patched","instance":list["instances"][0]}),
            ),
            (disable.clone(), board_error("invalid_value")),
        ],
    )
    .await;
    let (status, _, page) = env
        .send_json(Method::GET, "/v1/instances", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page, json!({"instances":list["instances"]}));
    validate_with_schema("api-responses.schema.json", &page).unwrap();
    for (uri, patch) in [
        (path, json!({})),
        (path, json!({"area_id":"invalid"})),
        ("/v1/instances/missing", json!({"enabled":true})),
    ] {
        let (status, _, error) = env
            .send_json(Method::PATCH, uri, Some(&session), Some(patch))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_error_shape(&error, "invalid_request");
    }
    // IPC requires a nullable area; REST omits it when unset.
    reauth["instance"]
        .as_object_mut()
        .unwrap()
        .remove("area_id");
    for (patch, expected) in [
        (&disable["patch"], &disabled["instance"]),
        (&clear["patch"], &reauth["instance"]),
        (&assign["patch"], &list["instances"][0]),
    ] {
        let (status, _, body) = env
            .send_json(Method::PATCH, path, Some(&session), Some(patch.clone()))
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({"instance":expected}));
        validate_with_schema("api-responses.schema.json", &body).unwrap();
    }
    let (status, _, error) = env
        .send_json(
            Method::PATCH,
            path,
            Some(&session),
            Some(disable["patch"].clone()),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_error_shape(&error, "invalid_value");
}

#[tokio::test]
async fn board_limits_ignored_identities_but_allows_restore_and_returns_persisted_metadata() {
    let mut restore = ipc_body("discovery-set-ignore");
    restore["ignored"] = json!(false);
    let mut restored = ipc_body("discovery-ignore-result");
    restored["ignored"] = json!(false);
    let (env, session) = admin_session(
        "ignore",
        "discovery",
        vec![
            (
                ipc_body("discovery-candidates"),
                ipc_body("discovery-candidates-response"),
            ),
            (
                ipc_body("discovery-ignored"),
                ipc_body("discovery-ignored-response"),
            ),
            (
                ipc_body("discovery-pending-locators"),
                json!({"action":"pending_locators","locators":[]}),
            ),
            (
                ipc_body("discovery-set-ignore"),
                board_error("rate_limited"),
            ),
            (restore, restored),
        ],
    )
    .await;
    let (status, _, page) = env
        .send_json(Method::GET, "/v1/discovery", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        page,
        json!({
            "candidates":ipc_body("discovery-candidates-response")["candidates"],
            "ignored":ipc_body("discovery-ignored-response")["candidates"],
            "pending_locators":[],
        })
    );
    validate_with_schema("api-responses.schema.json", &page).unwrap();
    let path = "/v1/discovery/cand-hue-1/ignore";
    let (status, _, error) = env
        .send_json(
            Method::POST,
            path,
            Some(&session),
            Some(json!({"ignored":true})),
        )
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_error_shape(&error, "rate_limited");
    assert_eq!(error["retryable"], true);
    let (status, _, body) = env
        .send_json(
            Method::POST,
            path,
            Some(&session),
            Some(json!({"ignored":false})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"candidate_id":"cand-hue-1","ignored":false}));
}

#[tokio::test]
async fn locator_confirmation_requires_owner_csrf_and_the_exact_reviewed_tuple() {
    let path = "/v1/discovery/locators/confirm";
    let tuple = fixture_json("api/valid/locator-confirm-request.json");
    let mut stale = tuple.clone();
    stale["address"] = json!("192.0.2.12");
    let mut stale_ipc = ipc_body("discovery-confirm-locator");
    stale_ipc["address"] = stale["address"].clone();
    let (env, session) = admin_session(
        "confirm",
        "discovery",
        vec![
            (stale_ipc, board_error("conflict")),
            (
                ipc_body("discovery-confirm-locator"),
                board_error("invalid_value"),
            ),
            (
                ipc_body("discovery-confirm-locator"),
                ipc_body("discovery-locator-confirmed"),
            ),
        ],
    )
    .await;
    let (status, _, _) = env
        .send_json(Method::POST, path, None, Some(tuple.clone()))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let missing_csrf = env
        .builder(Method::POST, path)
        .header("origin", TEST_ORIGIN)
        .header("cookie", &session.cookie)
        .header("content-type", "application/json")
        .body(Body::from(tuple.to_string()))
        .unwrap();
    assert_eq!(env.send(missing_csrf).await.status(), StatusCode::FORBIDDEN);
    for (request, expected, code) in [
        (
            fixture_json("api/invalid/locator-confirm-control-key.json"),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            fixture_json("api/invalid/locator-confirm-unknown-field.json"),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            fixture_json("api/invalid/locator-confirm-bad-port.json"),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (stale, StatusCode::CONFLICT, "conflict"),
        (
            tuple.clone(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_value",
        ),
    ] {
        let (status, _, error) = env
            .send_json(Method::POST, path, Some(&session), Some(request))
            .await;
        assert_eq!(status, expected, "{error}");
        assert_error_shape(&error, code);
    }
    let (status, _, body) = env
        .send_json(Method::POST, path, Some(&session), Some(tuple))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        fixture_json("api/valid/locator-confirm-response.json")
    );
}

#[tokio::test]
async fn expired_gateway_form_has_specific_recovery_without_replaying_credentials() {
    let id = "setup-0123456789abcdef0123456789abcdef";
    let token = "a".repeat(32);
    let key = "test-only-network-key";
    let input =
        json!({"type":"fields","values":{"api_key":key,"certificate_sha256":"ab".repeat(32)}});
    let advance = json!({"action":"advance","setup_id":id,"step_token":token,"input":input});
    let cancel = json!({"action":"cancel","setup_id":id});
    let (env, session) = admin_session(
        "gateway-step",
        "setup",
        vec![(advance, board_error("conflict")), (cancel.clone(), cancel)],
    )
    .await;
    let path = format!("/v1/setup/{id}");
    let (status, _, body) = env
        .send_json(
            Method::POST,
            &format!("{path}/steps"),
            Some(&session),
            Some(json!({"step_token":token,"input":input})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_error_shape(&body, "conflict");
    let message = body["message"].as_str().unwrap();
    assert!(message.contains("setup") && message.contains("Cancel") && message.contains("scan"));
    assert!(!body.to_string().contains(key));
    assert!(!message.contains("private device detail"));
    let (status, _, body) = env
        .send_json(Method::DELETE, &path, Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"setup_id":id,"cancelled":true}));
}

#[tokio::test]
async fn setup_typed_form_preserves_display_labels_and_wire_values() {
    let form = ipc_client::parse_frame(&read_fixture("ipc/valid/setup-typed-form.json")).unwrap();
    let handler: support::FrameHandler = std::sync::Arc::new(move |request, peer| {
        if request.kind != ipc_client::EnvelopeKind::Setup {
            return;
        }
        let mut reply = form.clone();
        reply.request_id = request.request_id;
        peer.send(&reply);
    });
    let mut env = TestEnv::new("api-typed-form", handler).await;
    let _peer = env.connect_and_snapshot(None).await;
    let session = enroll_owner(&env, &SoftAuthenticator::new("home.test", TEST_ORIGIN)).await;
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/setup",
            Some(&session),
            Some(fixture_json("api/valid/setup-request.json")),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        fixture_json("api/valid/setup-typed-form-response.json")
    );
    validate_with_schema("api-responses.schema.json", &body).unwrap();
}

#[tokio::test]
async fn durable_history_pages_use_board_samples_and_forward_cursors_unchanged() {
    let capability = "aabbccddeeff00112233445566778899";
    let mut first = ipc_body("history-query");
    first["limit"] = json!(2000);
    let mut second = ipc_body("history-query-next");
    second["limit"] = json!(2000);
    let mut steps = vec![
        (first.clone(), ipc_body("history-rows")),
        (second, ipc_body("history-rows-next")),
    ];
    let resolutions = ["raw", "5m", "1h", "hourly", "daily"];
    for resolution in resolutions {
        first["resolution"] = json!(resolution);
        steps.push((
            first.clone(),
            json!({"action":"rows", "rows":[], "next_cursor":null}),
        ));
    }
    steps.push((first, board_error("invalid_request")));
    let (env, session) = admin_session("history", "history", steps).await;
    let uri = format!(
        "/v1/history?capability={capability}&start_utc_ms=1766352000000&end_utc_ms=1766352120000&resolution="
    );
    let mut suffix = String::new();
    for name in ["history-rows", "history-rows-next"] {
        let (status, _, body) = env
            .send_json(
                Method::GET,
                &format!("{uri}1m{suffix}"),
                Some(&session),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let expected = ipc_body(name);
        assert_eq!(
            body,
            json!({
                "capability":capability,"resolution":"1m",
                "cursor":expected["next_cursor"],"rows":expected["rows"]
            })
        );
        validate_with_schema("api-responses.schema.json", &body).unwrap();
        if let Some(cursor) = body["cursor"].as_str() {
            suffix = format!("&cursor={cursor}");
        }
    }
    for resolution in resolutions {
        let (status, _, body) = env
            .send_json(
                Method::GET,
                &format!("{uri}{resolution}"),
                Some(&session),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["resolution"], resolution);
        assert_eq!(body["rows"], json!([]));
    }
    for bad in [
        "/v1/history".to_string(),
        format!("/v1/history?capability={capability}"),
        format!("{uri}1m&extra=1"),
        format!("{uri}1m&capability={capability}"),
        format!("{uri}1m&cursor="),
        format!("{uri}0m"),
        format!("{uri}15m"),
        format!("{uri}1x"),
        format!("{uri}1m").replace(capability, "cap"),
        format!("{uri}1m").replace("1766352120000", "0"),
        format!("{uri}1m").replace("1766352000000", "-1"),
        format!("{uri}daily"), // syntactically valid, rejected by the board
    ] {
        let (status, _, error) = env.send_json(Method::GET, &bad, Some(&session), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {error}");
        assert_error_shape(&error, "invalid_request");
    }
}

#[tokio::test]
async fn api_capacity_and_payload_budgets_are_enforced() {
    let hanging_board: support::FrameHandler = std::sync::Arc::new(|_, _| {});
    let mut env = TestEnv::with_setup("api-budgets", hanging_board, |api_config, _, _| {
        api_config.request_timeout = std::time::Duration::from_millis(50);
    })
    .await;
    let _peer = env.connect_and_snapshot(None).await;
    let authenticator = SoftAuthenticator::new("home.test", TEST_ORIGIN);
    let session = enroll_owner(&env, &authenticator).await;

    // Command body over the 8 KiB budget.
    let oversized = vec![b' '; 9000];
    let (status, _, body) = env
        .send_raw_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            oversized,
            true,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_error_shape(&body, "invalid_request");

    // Nesting budget.
    let nested = format!(
        "{{\"v\":1,\"command_id\":\"c\",\"target\":\"t\",\"value\":{}1{},\"expected_epoch\":\"e\",\"expected_revision\":\"1\"}}",
        "[".repeat(20),
        "]".repeat(20)
    );
    let (status, _, body) = env
        .send_raw_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            nested.into_bytes(),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_error_shape(&body, "invalid_request");

    // Duplicate JSON keys.
    let duplicate = br#"{"v":1,"command_id":"c","target":"t","target":"u","value":1,"expected_epoch":"e","expected_revision":"1"}"#;
    let (status, _, body) = env
        .send_raw_json(
            Method::POST,
            "/v1/commands",
            Some(&session),
            duplicate.to_vec(),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_error_shape(&body, "invalid_request");

    // Wrong content type.
    let request = env
        .builder(Method::POST, "/v1/commands")
        .header("origin", TEST_ORIGIN)
        .header("cookie", &session.cookie)
        .header("x-csrf-token", &session.csrf)
        .header("content-type", "text/plain")
        .body(Body::from("{}"))
        .unwrap();
    let (status, _, _) = read_response(env.send(request).await).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Oversized declaration is rejected before reading the body.
    let request = env
        .builder(Method::POST, "/v1/commands")
        .header("origin", TEST_ORIGIN)
        .header("cookie", &session.cookie)
        .header("x-csrf-token", &session.csrf)
        .header("content-type", "application/json")
        .header("content-length", "70000")
        .body(Body::empty())
        .unwrap();
    let response = env.send(request).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Request timeout maps to 503 unavailable.
    let (status, _, body) = env
        .send_json(Method::GET, "/v1/discovery", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_error_shape(&body, "unavailable");
    assert_eq!(body["retryable"], true);
    assert_eq!(body["message"], "Request timed out.");
}

#[tokio::test]
async fn static_assets_traversal_is_not_served() {
    let env = TestEnv::new("api-static", default_board_handler()).await;
    let request = env
        .builder(Method::GET, "/../Cargo.toml")
        .body(Body::empty())
        .unwrap();
    let response = env.send(request).await;
    assert!(matches!(
        response.status(),
        StatusCode::NOT_FOUND | StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN
    ));
    let _ = TEST_HOST;
}

#[tokio::test]
async fn concurrent_request_budget_rejects_overload() {
    let hanging_board: support::FrameHandler = std::sync::Arc::new(|_, _| {});
    let mut env = TestEnv::with_setup("api-inflight", hanging_board, |api_config, _, ipc| {
        api_config.max_inflight_requests = 1;
        api_config.request_timeout = std::time::Duration::from_secs(2);
        ipc.request_timeout = std::time::Duration::from_millis(400);
    })
    .await;
    let _peer = env.connect_and_snapshot(None).await;
    let authenticator = SoftAuthenticator::new("home.test", TEST_ORIGIN);
    let session = enroll_owner(&env, &authenticator).await;

    let app = env.app.clone();
    let request = env
        .builder(Method::GET, "/v1/discovery")
        .header("cookie", &session.cookie)
        .body(Body::empty())
        .unwrap();
    let first = tokio::spawn(async move { app.oneshot(request).await.expect("first response") });
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;

    let started = tokio::time::Instant::now();
    let (status, _, body) = env
        .send_json(Method::GET, "/v1/discovery", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_error_shape(&body, "unavailable");
    assert!(
        started.elapsed() < std::time::Duration::from_millis(300),
        "overload should be rejected before waiting on the board"
    );

    let response = tokio::time::timeout(std::time::Duration::from_secs(2), first)
        .await
        .expect("first request completes")
        .expect("spawned request");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

mod http_support;
mod support;

use std::os::unix::fs::PermissionsExt as _;

use auth::{AuthConfig, AuthService, FixedClock};
use axum::body::Body;
use axum::http::{Method, StatusCode};
use home_http::{api, auth, ipc_client};
use serde_json::json;
use std::sync::Arc;

use http_support::{
    BrowserSession, TEST_HOST, TEST_MACHINE_TOKEN, TEST_ORIGIN, TestEnv, default_board_handler,
    enroll_owner, extract_session_cookie, login_owner,
};
use support::{SoftAuthenticator, validate_with_schema};

fn assert_error_shape(body: &serde_json::Value, code: &str) {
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
async fn enrollment_code_is_single_use_expiring_and_rate_limited() {
    let env = TestEnv::new("auth-code", default_board_handler()).await;

    let (status, headers, body) = env.send_json(Method::GET, "/v1/session", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_error_shape(&body, "unauthenticated");
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert!(
        headers
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .map(|value| value.contains("default-src 'self'"))
            .unwrap_or(false)
    );

    let (status, _, body) = env
        .send_json(Method::GET, "/v1/auth/session", None, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["authenticated"], false);
    assert_eq!(body["enrolled"], false);
    assert!(body.get("csrf_token").is_none());

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/auth/enroll/start",
            None,
            Some(json!({ "code": "wrong-code-123" })),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_error_shape(&body, "unauthenticated");
    assert!(!body["message"].as_str().unwrap().contains("wrong-code-123"));

    let expired_code = env.auth.issue_enrollment_code().expect("code");
    env.clock.advance(300_001);
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/auth/enroll/start",
            None,
            Some(json!({ "code": expired_code })),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_error_shape(&body, "unauthenticated");

    let code = env.auth.issue_enrollment_code().expect("code");
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/auth/enroll/start",
            None,
            Some(json!({ "code": code })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["ceremony_id"].as_str().unwrap().len() >= 16);
    assert!(body["challenge"]["publicKey"]["challenge"].is_string());

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/auth/enroll/start",
            None,
            Some(json!({ "code": code })),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "code must be single-use");
    assert_error_shape(&body, "unauthenticated");

    // Exhaust the enrollment rate limit with wrong codes.
    env.clock.advance(60_001);
    let mut saw_rate_limit = false;
    for _ in 0..8 {
        let (status, headers, body) = env
            .send_json(
                Method::POST,
                "/v1/auth/enroll/start",
                None,
                Some(json!({ "code": "still-wrong" })),
            )
            .await;
        if status == StatusCode::TOO_MANY_REQUESTS {
            assert_error_shape(&body, "rate_limited");
            assert_eq!(body["retryable"], true);
            assert!(headers.get("retry-after").is_some());
            saw_rate_limit = true;
            break;
        }
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    assert!(saw_rate_limit, "auth rate limit must trigger");

    env.clock.advance(60_001);
    let (status, _, _) = env
        .send_json(
            Method::POST,
            "/v1/auth/enroll/start",
            None,
            Some(json!({ "code": "still-wrong" })),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "limit window must expire");
}

#[tokio::test]
async fn enrollment_ceremony_expires() {
    let env = TestEnv::new("auth-ceremony-expiry", default_board_handler()).await;
    let authenticator = SoftAuthenticator::new("home.test", TEST_ORIGIN);
    let code = env.auth.issue_enrollment_code().expect("code");
    let (status, _, start) = env
        .send_json(
            Method::POST,
            "/v1/auth/enroll/start",
            None,
            Some(json!({ "code": code })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let ceremony_id = start["ceremony_id"].as_str().unwrap().to_string();
    let credential = authenticator.registration_response(&start);
    env.clock.advance(60_001);
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/auth/enroll/finish",
            None,
            Some(json!({ "ceremony_id": ceremony_id, "credential": credential })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_error_shape(&body, "invalid_request");
    assert!(!env.auth.is_enrolled());
}

#[tokio::test]
async fn enrollment_rejects_wrong_origin_and_rp_id() {
    let env = TestEnv::new("auth-origin", default_board_handler()).await;

    let code = env.auth.issue_enrollment_code().expect("code");
    let (status, _, start) = env
        .send_json(
            Method::POST,
            "/v1/auth/enroll/start",
            None,
            Some(json!({ "code": code })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let ceremony_id = start["ceremony_id"].as_str().unwrap().to_string();
    let wrong_origin = SoftAuthenticator::new("home.test", "https://space.example");
    let credential = wrong_origin.registration_response(&start);
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/auth/enroll/finish",
            None,
            Some(json!({ "ceremony_id": ceremony_id, "credential": credential })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_error_shape(&body, "invalid_request");
    assert!(!env.auth.is_enrolled());

    let code = env.auth.issue_enrollment_code().expect("code");
    let (status, _, start) = env
        .send_json(
            Method::POST,
            "/v1/auth/enroll/start",
            None,
            Some(json!({ "code": code })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let ceremony_id = start["ceremony_id"].as_str().unwrap().to_string();
    let wrong_rp = SoftAuthenticator::new("space.example", TEST_ORIGIN);
    let credential = wrong_rp.registration_response(&start);
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/auth/enroll/finish",
            None,
            Some(json!({ "ceremony_id": ceremony_id, "credential": credential })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_error_shape(&body, "invalid_request");
    assert!(!env.auth.is_enrolled());
}

#[tokio::test]
async fn passkey_enroll_login_logout_and_session_cookies() {
    let env = TestEnv::new("auth-flow", default_board_handler()).await;
    let mut authenticator = SoftAuthenticator::new("home.test", TEST_ORIGIN);

    let code = env.auth.issue_enrollment_code().expect("code");
    let (status, _, start) = env
        .send_json(
            Method::POST,
            "/v1/auth/enroll/start",
            None,
            Some(json!({ "code": code })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let ceremony_id = start["ceremony_id"].as_str().unwrap().to_string();
    let credential = authenticator.registration_response(&start);
    let (status, headers, body) = env
        .send_json(
            Method::POST,
            "/v1/auth/enroll/finish",
            None,
            Some(json!({ "ceremony_id": ceremony_id, "credential": credential })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["authenticated"], true);
    assert_eq!(body["principal"], "local-owner");
    let cookie_header = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("home_session="))
        .expect("session cookie header");
    assert!(cookie_header.contains("Secure"));
    assert!(cookie_header.contains("HttpOnly"));
    assert!(cookie_header.contains("SameSite=Strict"));
    assert!(cookie_header.contains("Path=/"));
    assert!(cookie_header.contains("Max-Age="));
    let session = BrowserSession {
        cookie: extract_session_cookie(&headers).expect("cookie"),
        csrf: body["csrf_token"].as_str().unwrap().to_string(),
    };

    let (status, headers, body) = env
        .send_json(Method::GET, "/v1/session", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["features"],
        json!(["local_ui", "owner_setup", "rules", "history"])
    );
    validate_with_schema("api-responses.schema.json", &body).unwrap();
    assert!(
        headers
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .map(|value| value == "no-store")
            .unwrap_or(false)
    );

    let (status, _, body) = env
        .send_json(Method::GET, "/v1/auth/session", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["authenticated"], true);
    assert_eq!(body["enrolled"], true);
    assert_eq!(body["principal"], "local-owner");
    assert_eq!(body["csrf_token"], session.csrf);

    // Wrong authenticator origin must not create a session.
    authenticator.set_origin("https://space.example");
    let (status, _, start) = env
        .send_json(Method::POST, "/v1/auth/login/start", None, Some(json!({})))
        .await;
    assert_eq!(status, StatusCode::OK);
    let login_id = start["login_id"].as_str().unwrap().to_string();
    let credential = authenticator.assertion_response(&start);
    let (status, headers, body) = env
        .send_json(
            Method::POST,
            "/v1/auth/login/finish",
            None,
            Some(json!({ "login_id": login_id, "credential": credential })),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_error_shape(&body, "unauthenticated");
    assert!(headers.get("set-cookie").is_none());

    authenticator.set_origin(TEST_ORIGIN);
    let second_session = login_owner(&env, &mut authenticator).await;
    assert_ne!(session.csrf, second_session.csrf);

    // A replayed login finish is rejected.
    let (status, _, start) = env
        .send_json(Method::POST, "/v1/auth/login/start", None, Some(json!({})))
        .await;
    assert_eq!(status, StatusCode::OK);
    let login_id = start["login_id"].as_str().unwrap().to_string();
    let credential = authenticator.assertion_response(&start);
    let replay_body = json!({ "login_id": login_id, "credential": credential });
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/auth/login/finish",
            None,
            Some(replay_body.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/auth/login/finish",
            None,
            Some(replay_body),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_error_shape(&body, "invalid_request");

    // Logout requires CSRF.
    let request = env
        .builder(Method::POST, "/v1/auth/logout")
        .header("origin", TEST_ORIGIN)
        .header("cookie", &session.cookie)
        .body(Body::empty())
        .unwrap();
    let response = env.send(request).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let error: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_error_shape(&error, "forbidden");

    let (status, headers, body) = env
        .send_json(Method::POST, "/v1/auth/logout", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["authenticated"], false);
    let cleared = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("home_session="))
        .expect("clear cookie");
    assert!(cleared.contains("Max-Age=0"));

    let (status, _, _) = env
        .send_json(Method::GET, "/v1/session", Some(&session), None)
        .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "logged out session must fail"
    );
    let (status, _, _) = env
        .send_json(Method::GET, "/v1/session", Some(&second_session), None)
        .await;
    assert_eq!(status, StatusCode::OK, "other session stays valid");

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/auth/revoke-sessions",
            Some(&second_session),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["authenticated"], false);
    assert!(body["revoked"].as_u64().unwrap_or(0) >= 1);
    let (status, _, _) = env
        .send_json(Method::GET, "/v1/session", Some(&second_session), None)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn sessions_idle_expire_and_logout_without_login_is_rejected() {
    let env = TestEnv::new("auth-expiry", default_board_handler()).await;

    let (status, _, body) = env
        .send_json(Method::POST, "/v1/auth/login/start", None, Some(json!({})))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_error_shape(&body, "conflict");

    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/auth/recovery/start",
            None,
            Some(json!({ "code": "anything" })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    let authenticator = SoftAuthenticator::new("home.test", TEST_ORIGIN);
    let session = enroll_owner(&env, &authenticator).await;
    env.clock.advance(30 * 60 * 1000 + 1);
    let (status, _, _) = env
        .send_json(Method::GET, "/v1/session", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "idle session must expire");
    let (status, _, body) = env
        .send_json(Method::GET, "/v1/auth/session", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["authenticated"], false);
}

#[tokio::test]
async fn recovery_replaces_passkey_and_revokes_sessions() {
    let env = TestEnv::new("auth-recovery", default_board_handler()).await;
    let authenticator_a = SoftAuthenticator::new("home.test", TEST_ORIGIN);
    let session_a = enroll_owner(&env, &authenticator_a).await;

    let code = env.auth.issue_enrollment_code().expect("recovery code");
    let (status, _, start) = env
        .send_json(
            Method::POST,
            "/v1/auth/recovery/start",
            None,
            Some(json!({ "code": code })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let ceremony_id = start["ceremony_id"].as_str().unwrap().to_string();
    let authenticator_b = SoftAuthenticator::new("home.test", TEST_ORIGIN);
    let credential = authenticator_b.registration_response(&start);
    let (status, headers, body) = env
        .send_json(
            Method::POST,
            "/v1/auth/recovery/finish",
            None,
            Some(json!({ "ceremony_id": ceremony_id, "credential": credential })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let session_b = BrowserSession {
        cookie: extract_session_cookie(&headers).expect("recovery cookie"),
        csrf: body["csrf_token"].as_str().unwrap().to_string(),
    };

    let (status, _, _) = env
        .send_json(Method::GET, "/v1/session", Some(&session_a), None)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "old sessions are revoked");

    let mut old_authenticator = authenticator_a;
    let (status, _, start) = env
        .send_json(Method::POST, "/v1/auth/login/start", None, Some(json!({})))
        .await;
    assert_eq!(status, StatusCode::OK);
    let login_id = start["login_id"].as_str().unwrap().to_string();
    let credential = old_authenticator.assertion_response(&start);
    let (status, _, body) = env
        .send_json(
            Method::POST,
            "/v1/auth/login/finish",
            None,
            Some(json!({ "login_id": login_id, "credential": credential })),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "old passkey must fail: {body}"
    );

    let mut new_authenticator = authenticator_b;
    let session = login_owner(&env, &mut new_authenticator).await;
    let (status, _, _) = env
        .send_json(Method::GET, "/v1/session", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let _ = session_b;
}

#[tokio::test]
async fn machine_routes_are_independent_of_browser_sessions() {
    let env = TestEnv::new("auth-machine", default_board_handler()).await;
    let authenticator = SoftAuthenticator::new("home.test", TEST_ORIGIN);
    let session = enroll_owner(&env, &authenticator).await;

    let request = env
        .builder(Method::GET, "/v1/machine/ping")
        .body(Body::empty())
        .unwrap();
    let response = env.send(request).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let request = env
        .builder(Method::GET, "/v1/machine/ping")
        .header("cookie", &session.cookie)
        .body(Body::empty())
        .unwrap();
    let response = env.send(request).await;
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "cookies must not authenticate machine routes"
    );

    let request = env
        .builder(Method::GET, "/v1/machine/ping")
        .header("authorization", "Bearer wrong-token")
        .body(Body::empty())
        .unwrap();
    let response = env.send(request).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let request = env
        .builder(Method::GET, "/v1/machine/ping")
        .header("authorization", format!("Bearer {TEST_MACHINE_TOKEN}"))
        .body(Body::empty())
        .unwrap();
    let response = env.send(request).await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
        json!({"status": "ok"})
    );

    let request = env
        .builder(Method::GET, "/v1/machine/ping")
        .header("authorization", format!("Bearer {TEST_MACHINE_TOKEN}"))
        .header("origin", TEST_ORIGIN)
        .body(Body::empty())
        .unwrap();
    let response = env.send(request).await;
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "machine routes reject browser origins"
    );

    let request = env
        .builder(Method::GET, "/v1/session")
        .header("authorization", format!("Bearer {TEST_MACHINE_TOKEN}"))
        .body(Body::empty())
        .unwrap();
    let response = env.send(request).await;
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "machine bearer is not a browser session"
    );

    let request = env
        .builder(Method::GET, "/v1/session")
        .header("cookie", &session.cookie)
        .body(Body::empty())
        .unwrap();
    let response = env.send(request).await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn passkey_state_file_persists_with_private_permissions() {
    let state_file = support::unique_socket_path("auth-state").with_extension("json");
    let run_enroll = |state_file: std::path::PathBuf| async move {
        let env = TestEnv::with_setup(
            "auth-persist-1",
            default_board_handler(),
            move |_api, auth_config, _ipc| {
                auth_config.state_file = Some(state_file);
            },
        )
        .await;
        let authenticator = SoftAuthenticator::new("home.test", TEST_ORIGIN);
        let _session = enroll_owner(&env, &authenticator).await;
        drop(env);
        authenticator
    };
    let mut authenticator = run_enroll(state_file.clone()).await;

    let metadata = std::fs::metadata(&state_file).expect("state file");
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

    let env2 = TestEnv::with_setup("auth-persist-2", default_board_handler(), {
        let state_file = state_file.clone();
        move |_api, auth_config, _ipc| {
            auth_config.state_file = Some(state_file);
        }
    })
    .await;
    assert!(
        env2.auth.is_enrolled(),
        "persisted passkey must load after restart"
    );
    let session = login_owner(&env2, &mut authenticator).await;
    let (status, _, _) = env2
        .send_json(Method::GET, "/v1/session", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let _ = std::fs::remove_file(&state_file);

    // Direct service construction with an invalid state file fails closed.
    let bad_file = support::unique_socket_path("auth-bad-state").with_extension("json");
    std::fs::write(&bad_file, b"not-json").unwrap();
    let config = AuthConfig {
        state_file: Some(bad_file.clone()),
        ..AuthConfig::new("home.test", TEST_ORIGIN)
    };
    let clock = Arc::new(FixedClock::new(1_760_000_000_000));
    assert!(AuthService::new(config.clone(), clock.clone()).is_err());
    let _ = std::fs::remove_file(&bad_file);

    // No configured state file keeps state in memory only.
    let env3 = TestEnv::new("auth-memory", default_board_handler()).await;
    assert!(!env3.auth.is_enrolled());
    let _ = TEST_HOST;
}

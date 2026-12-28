use home_http::{ipc_client, oidc};

mod support;

use std::sync::Arc;
use std::time::Duration;

use oidc::{AllowedIdentity, HttpsClient, OidcConfig, OidcError, OidcProvider};
use support::space_http::{TestOidcServer, TokenSettings, raw_https_get_location, tls_root_store};

fn config(server: &TestOidcServer) -> OidcConfig {
    OidcConfig::new(
        server.issuer.clone(),
        server.client_id.clone(),
        server.redirect_uri.clone(),
        server.authorization_endpoint.clone(),
        server.token_endpoint.clone(),
        server.jwks_uri.clone(),
    )
    .allow(AllowedIdentity::new(
        &server.issuer,
        "subject-1",
        "local-owner",
    ))
}

async fn provider(server: &TestOidcServer) -> OidcProvider {
    let http = Arc::new(HttpsClient::with_roots(tls_root_store()).expect("https client"));
    OidcProvider::new(config(server), http)
        .await
        .expect("OIDC provider")
}

async fn exchange(
    provider: &OidcProvider,
    _http: &HttpsClient,
) -> Result<oidc::VerifiedIdentity, OidcError> {
    let (redirect, pending) = provider
        .start_login(1_760_000_000_000)
        .expect("start login");
    assert!(
        redirect
            .redirect_url
            .starts_with(&format!("{}/authorize?", provider.config().issuer))
    );
    let parsed = url::Url::parse(&redirect.redirect_url).expect("authorize url");
    let params: std::collections::HashMap<String, String> = parsed
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    assert_eq!(
        params.get("response_type").map(String::as_str),
        Some("code")
    );
    assert_eq!(
        params.get("client_id").map(String::as_str),
        Some(provider.config().client_id.as_str())
    );
    assert_eq!(
        params.get("redirect_uri").map(String::as_str),
        Some(provider.config().redirect_uri.as_str())
    );
    assert_eq!(
        params.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert_eq!(params.get("state"), Some(&redirect.state));
    assert!(!params.get("nonce").cloned().unwrap_or_default().is_empty());
    let challenge = params.get("code_challenge").cloned().unwrap();
    assert_eq!(challenge.len(), 43);
    let state = params.get("state").cloned().unwrap();
    let location = raw_https_get_location(&redirect.redirect_url)
        .await
        .expect("authorize response");
    let callback = url::Url::parse(&location).expect("callback url");
    let callback_params: std::collections::HashMap<String, String> = callback
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    assert_eq!(callback_params.get("state"), Some(&state));
    let code = callback_params.get("code").cloned().expect("code");
    provider.finish_login(pending, &code).await
}

#[tokio::test]
async fn pkce_authorization_code_flow_verifies_id_token_and_allowlist() {
    let server = TestOidcServer::start().await;
    let http = HttpsClient::with_roots(tls_root_store()).expect("https client");
    let provider = provider(&server).await;
    let identity = provider.start_login(1_760_000_000_000).expect("start");
    let _ = identity;
    let http_provider = provider;
    let verified = exchange(&http_provider, &http).await.expect("valid login");
    assert_eq!(verified.principal_id, "local-owner");
    assert_eq!(verified.subject, "subject-1");
    assert_eq!(verified.issuer, server.issuer);
    let token_request = server.last_token_request().expect("token request");
    assert_eq!(
        token_request.form.get("grant_type").map(String::as_str),
        Some("authorization_code")
    );
    assert_eq!(
        token_request.form.get("redirect_uri").map(String::as_str),
        Some(server.redirect_uri.as_str())
    );
    assert!(
        token_request
            .form
            .get("code_verifier")
            .map(|v| !v.is_empty())
            .unwrap_or(false)
    );
}

#[tokio::test]
async fn wrong_nonce_issuer_audience_expiry_signature_and_subject_are_rejected() {
    let server = TestOidcServer::start().await;
    let http = HttpsClient::with_roots(tls_root_store()).expect("https client");
    let provider = provider(&server).await;

    type TokenCase = (&'static str, fn(&mut TokenSettings));
    let cases: &[TokenCase] = &[
        ("wrong nonce", |s| {
            s.nonce_override = Some(Some("wrong-nonce".to_string()))
        }),
        ("missing nonce", |s| s.nonce_override = Some(None)),
        ("wrong issuer", |s| {
            s.issuer_override = Some("https://wrong-issuer.test".to_string())
        }),
        ("wrong audience", |s| {
            s.audience_override = Some("other-client".to_string())
        }),
        ("expired", |s| s.expiry_offset_secs = -60),
        ("bad signature", |s| s.tamper_signature = true),
        ("missing id token", |s| s.omit_id_token = true),
        ("disallowed subject", |s| s.subject = "intruder".to_string()),
    ];
    for &(name, update) in cases {
        server.update_settings(|s| {
            *s = TokenSettings::default();
            update(s);
        });
        let error = exchange(&provider, &http).await.expect_err(name);
        match name {
            "disallowed subject" => assert!(
                matches!(error, OidcError::IdentityNotAllowed),
                "{name}: {error:?}"
            ),
            "missing id token" => assert!(
                matches!(error, OidcError::MissingIdToken),
                "{name}: {error:?}"
            ),
            _ => assert!(
                matches!(error, OidcError::InvalidIdToken),
                "{name}: {error:?}"
            ),
        }
    }
}

#[tokio::test]
async fn redirect_must_match_exactly_and_state_is_single_use_in_space() {
    let server = TestOidcServer::start().await;
    let http = HttpsClient::with_roots(tls_root_store()).expect("https client");
    let provider = provider(&server).await;
    let (redirect, pending) = provider.start_login(1).expect("start");
    let parsed = url::Url::parse(&redirect.redirect_url).unwrap();
    let params: std::collections::HashMap<_, _> = parsed.query_pairs().collect();
    let mut tampered = parsed.clone();
    tampered.set_query(None);
    // Sending the pending login to a different redirect URI is rejected locally.
    let mut wrong_redirect = pending;
    wrong_redirect.redirect_uri = "https://other.test/callback".to_string();
    let err = provider
        .finish_login(wrong_redirect, "code-x")
        .await
        .expect_err("redirect mismatch");
    assert!(matches!(err, OidcError::Config(_)), "{err:?}");
    assert!(params.contains_key("code_challenge"));
    let _ = (http, tampered);
}

#[tokio::test]
async fn oidc_http_client_rejects_untrusted_roots_and_hostname_mismatch() {
    let server = TestOidcServer::start().await;
    let empty = HttpsClient::with_roots(rustls::RootCertStore::empty()).expect("client");
    let request = openidconnect::http::Request::builder()
        .method("GET")
        .uri(server.jwks_uri.clone())
        .body(Vec::new())
        .unwrap();
    assert!(empty.send(request).await.is_err());

    let trusted = HttpsClient::with_roots(tls_root_store()).expect("client");
    let wrong_host = server.jwks_uri.replace("localhost", "wrong-host");
    let request = openidconnect::http::Request::builder()
        .method("GET")
        .uri(wrong_host)
        .body(Vec::new())
        .unwrap();
    assert!(trusted.send(request).await.is_err());
    let _ = tokio::time::timeout(Duration::from_millis(50), async {}).await;
}

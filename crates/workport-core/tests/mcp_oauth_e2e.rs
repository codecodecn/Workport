use std::sync::{Arc, RwLock};

use axum::{
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use url::Url;

use workport_core::{
    AppConfig, AuthManager, Database, InMemorySecretProvider, ProcessManager, RulesConfig,
    SecretProvider, ToolApprovalQueue, WorkportPaths, build_router,
};

struct TestHarness {
    router: axum::Router,
    auth: Arc<AuthManager>,
    config: Arc<RwLock<AppConfig>>,
    _tmp: tempfile::TempDir,
}

fn setup_harness() -> TestHarness {
    let tmp = tempfile::tempdir().unwrap();
    let paths = WorkportPaths::from_root(tmp.path().to_path_buf());
    paths.ensure_dirs().unwrap();

    let mut cfg = AppConfig::default();
    cfg.public_base_url = Some("https://dev.example.com".into());
    cfg.allowed_paths = vec![tmp.path().display().to_string()];

    let config = Arc::new(RwLock::new(cfg));
    let rules = Arc::new(RwLock::new(RulesConfig::default()));
    let db = Arc::new(Database::open_in_memory().unwrap());
    let key = InMemorySecretProvider::random()
        .get_or_create_hmac_key()
        .unwrap();
    let auth = Arc::new(AuthManager::new(db.clone(), key, config.clone()));
    let pm = Arc::new(ProcessManager::new());
    let queue = Arc::new(ToolApprovalQueue::new());
    let router = build_router(config.clone(), rules, paths, db, auth.clone(), pm, queue);

    TestHarness {
        router,
        auth,
        config,
        _tmp: tmp,
    }
}

async fn read_json(resp: axum::response::Response) -> Value {
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn unauthenticated_mcp_returns_401_with_resource_metadata_and_blocks_bad_host() {
    let h = setup_harness();

    // 1. Unauthenticated /mcp returns 401 + WWW-Authenticate
    let req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::HOST, "dev.example.com")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
        .unwrap();
    let resp = h.router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let www = resp
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(www.contains("https://dev.example.com/.well-known/oauth-protected-resource"));

    // 1b. Unauthenticated /mcp probe without Content-Type or JSON body must still return 401 (not 415)
    let bare_probe = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::HOST, "dev.example.com")
        .body(Body::empty())
        .unwrap();
    let resp = h.router.clone().oneshot(bare_probe).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let www = resp
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(www.contains("https://dev.example.com/.well-known/oauth-protected-resource"));

    // 1c. Path-prefixed / OIDC discovery aliases return 200 with valid metadata
    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
        "/mcp/.well-known/oauth-protected-resource",
    ] {
        let r = Request::builder()
            .uri(path)
            .header(header::HOST, "dev.example.com")
            .body(Body::empty())
            .unwrap();
        let resp = h.router.clone().oneshot(r).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "path={path}");
        let body = read_json(resp).await;
        assert_eq!(body["resource"], "https://dev.example.com/mcp");
    }
    for path in [
        "/.well-known/oauth-authorization-server",
        "/.well-known/oauth-authorization-server/mcp",
        "/mcp/.well-known/oauth-authorization-server",
        "/.well-known/openid-configuration",
        "/.well-known/openid-configuration/mcp",
        "/mcp/.well-known/openid-configuration",
    ] {
        let r = Request::builder()
            .uri(path)
            .header(header::HOST, "dev.example.com")
            .body(Body::empty())
            .unwrap();
        let resp = h.router.clone().oneshot(r).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "path={path}");
        let body = read_json(resp).await;
        assert_eq!(body["issuer"], "https://dev.example.com");
    }

    // 2. Invalid Host (DNS Rebinding) returns 403
    let bad_host = Request::builder()
        .method(Method::GET)
        .uri("/health")
        .header(header::HOST, "evil-rebinding.attacker.com")
        .body(Body::empty())
        .unwrap();
    let resp = h.router.clone().oneshot(bad_host).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 3. Invalid Origin returns 403
    let bad_origin = Request::builder()
        .method(Method::GET)
        .uri("/health")
        .header(header::HOST, "127.0.0.1:18765")
        .header(header::ORIGIN, "https://phishing.evil.com")
        .body(Body::empty())
        .unwrap();
    let resp = h.router.clone().oneshot(bad_origin).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn full_oauth_2_1_pkce_rfc8707_and_mcp_session_flow() {
    let h = setup_harness();

    // 1. Verify Protected Resource Metadata resource equals <base>/mcp
    let meta_req = Request::builder()
        .uri("/.well-known/oauth-protected-resource")
        .header(header::HOST, "dev.example.com")
        .body(Body::empty())
        .unwrap();
    let meta = read_json(h.router.clone().oneshot(meta_req).await.unwrap()).await;
    assert_eq!(meta["resource"], "https://dev.example.com/mcp");

    // 2. DCR rejects non-HTTPS external redirect_uri
    let bad_dcr = Request::builder()
        .method(Method::POST)
        .uri("/oauth/register")
        .header(header::HOST, "dev.example.com")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "client_name": "Evil",
                "redirect_uris": ["http://evil.com/cb"]
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        h.router.clone().oneshot(bad_dcr).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );

    // 3. DCR registers ChatGPT client
    let dcr_req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/register")
        .header(header::HOST, "dev.example.com")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "client_name": "ChatGPT",
                "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"]
            })
            .to_string(),
        ))
        .unwrap();
    let dcr_resp = h.router.clone().oneshot(dcr_req).await.unwrap();
    assert_eq!(dcr_resp.status(), StatusCode::CREATED);
    let dcr_json = read_json(dcr_resp).await;
    let client_id = dcr_json["client_id"].as_str().unwrap().to_string();

    // 4. Initiate /oauth/authorize (PKCE S256 + RFC 8707 resource)
    let verifier = "workport-super-secret-pkce-code-verifier-1234567890";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let auth_uri = format!(
        "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=tools:read%20memory:read&state=xyz&code_challenge={}&code_challenge_method=S256&resource={}",
        client_id,
        url::form_urlencoded::byte_serialize(
            b"https://chatgpt.com/connector_platform_oauth_redirect"
        )
        .collect::<String>(),
        challenge,
        url::form_urlencoded::byte_serialize(b"https://dev.example.com/mcp").collect::<String>(),
    );
    let auth_req = Request::builder()
        .uri(&auth_uri)
        .header(header::HOST, "dev.example.com")
        .body(Body::empty())
        .unwrap();
    let auth_resp = h.router.clone().oneshot(auth_req).await.unwrap();
    assert_eq!(auth_resp.status(), StatusCode::OK);
    assert_eq!(
        auth_resp.headers().get("x-frame-options").unwrap(),
        "DENY"
    );
    assert_eq!(
        auth_resp.headers().get(header::CONTENT_SECURITY_POLICY).unwrap(),
        "frame-ancestors 'none'"
    );
    let set_cookie = auth_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
    let html_bytes = to_bytes(auth_resp.into_body(), 1024 * 1024).await.unwrap();
    let html = String::from_utf8(html_bytes.to_vec()).unwrap();

    // Extract approval_id and csrf_token from HTML (pairing_code must NOT be rendered in browser HTML)
    let id_marker = "const approvalId = \"";
    let id_start = html.find(id_marker).unwrap() + id_marker.len();
    let id_end = html[id_start..].find('"').unwrap() + id_start;
    let approval_id = html[id_start..id_end].to_string();

    let csrf_marker = "const csrfToken = \"";
    let csrf_start = html.find(csrf_marker).unwrap() + csrf_marker.len();
    let csrf_end = html[csrf_start..].find('"').unwrap() + csrf_start;
    let csrf_token = html[csrf_start..csrf_end].to_string();

    // Retrieve the 6-digit pairing code shown in Workport Desktop
    let pending_list = h.auth.list_pending_oauth_approvals();
    assert_eq!(pending_list.len(), 1);
    let pairing_code = pending_list[0].pairing_code.clone();
    assert_eq!(pairing_code.len(), 6);
    assert!(pairing_code.chars().all(|c| c.is_ascii_digit()));
    assert!(!html.contains(&pairing_code));

    // 5. Wrong pairing code rejected with 401; wrong CSRF rejected with 403; valid code approves with narrowed scope (tools:read only)
    let bad_code = if pairing_code == "000000" { "111111" } else { "000000" };
    let bad_code_req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/authorize/approve")
        .header(header::HOST, "dev.example.com")
        .header(header::COOKIE, &cookie_pair)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "approval_id": approval_id,
                "csrf_token": csrf_token,
                "pairing_code": bad_code,
                "granted_scopes": ["tools:read"]
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        h.router.clone().oneshot(bad_code_req).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    let bad_csrf_req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/authorize/approve")
        .header(header::HOST, "dev.example.com")
        .header(header::COOKIE, &cookie_pair)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "approval_id": approval_id,
                "csrf_token": "wrong-csrf",
                "pairing_code": pairing_code,
                "granted_scopes": ["tools:read"]
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        h.router.clone().oneshot(bad_csrf_req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let approve_req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/authorize/approve")
        .header(header::HOST, "dev.example.com")
        .header(header::COOKIE, &cookie_pair)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "approval_id": approval_id,
                "csrf_token": csrf_token,
                "pairing_code": pairing_code,
                "granted_scopes": ["tools:read"]
            })
            .to_string(),
        ))
        .unwrap();
    let approve_resp = h.router.clone().oneshot(approve_req).await.unwrap();
    assert_eq!(approve_resp.status(), StatusCode::OK);
    let approve_json = read_json(approve_resp).await;
    assert_eq!(approve_json["status"], "approved");
    // Pending list is now empty after browser approval
    assert!(h.auth.list_pending_oauth_approvals().is_empty());

    let redirect_url = Url::parse(approve_json["redirect_url"].as_str().unwrap()).unwrap();
    let auth_code = redirect_url
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();

    // 7. Exchange code for tokens via POST /oauth/token (PKCE + RFC 8707)
    let form_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &auth_code)
        .append_pair(
            "redirect_uri",
            "https://chatgpt.com/connector_platform_oauth_redirect",
        )
        .append_pair("client_id", &client_id)
        .append_pair("code_verifier", verifier)
        .append_pair("resource", "https://dev.example.com/mcp")
        .finish();
    let token_req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/token")
        .header(header::HOST, "dev.example.com")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form_body.clone()))
        .unwrap();
    let token_resp = h.router.clone().oneshot(token_req).await.unwrap();
    assert_eq!(token_resp.status(), StatusCode::OK);
    let token_json = read_json(token_resp).await;
    let access_token = token_json["access_token"].as_str().unwrap().to_string();
    let refresh_token = token_json["refresh_token"].as_str().unwrap().to_string();

    // Single-use authorization code cannot be replayed
    let replay_req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/token")
        .header(header::HOST, "dev.example.com")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form_body))
        .unwrap();
    assert_eq!(
        h.router.clone().oneshot(replay_req).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );

    // 8. Refresh token supports idempotent reuse with sliding renewal (prevents distributed
    //    OAuth clients such as Google OpenAuth from breaking on concurrent/retried refreshes)
    let refresh_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "refresh_token")
        .append_pair("refresh_token", &refresh_token)
        .append_pair("client_id", &client_id)
        .finish();
    let refresh_req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/token")
        .header(header::HOST, "dev.example.com")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(refresh_body.clone()))
        .unwrap();
    let refresh_resp = h.router.clone().oneshot(refresh_req).await.unwrap();
    assert_eq!(refresh_resp.status(), StatusCode::OK);
    let refresh_json = read_json(refresh_resp).await;
    assert_eq!(refresh_json["refresh_token"].as_str(), Some(refresh_token.as_str()));
    assert_eq!(refresh_json["expires_in"].as_i64(), Some(86400));

    // Concurrent / retried refresh with the same refresh_token must still succeed
    let retry_refresh = Request::builder()
        .method(Method::POST)
        .uri("/oauth/token")
        .header(header::HOST, "dev.example.com")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(refresh_body.clone()))
        .unwrap();
    let retry_resp = h.router.clone().oneshot(retry_refresh).await.unwrap();
    assert_eq!(retry_resp.status(), StatusCode::OK);
    let retry_json = read_json(retry_resp).await;
    assert_eq!(retry_json["refresh_token"].as_str(), Some(refresh_token.as_str()));
    let refreshed_access_token = retry_json["access_token"].as_str().unwrap().to_string();
    assert_ne!(refreshed_access_token, access_token);

    // 9. Call MCP initialize -> tools/list -> tools/call(get_environment_info) with OAuth access token
    let init_req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::HOST, "dev.example.com")
        .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-06-18" }
            })
            .to_string(),
        ))
        .unwrap();
    let init_resp = h.router.clone().oneshot(init_req).await.unwrap();
    assert_eq!(init_resp.status(), StatusCode::OK);
    let session_id = init_resp
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    let call_req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::HOST, "dev.example.com")
        .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
        .header("mcp-session-id", &session_id)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "get_environment_info",
                    "arguments": {}
                }
            })
            .to_string(),
        ))
        .unwrap();
    let call_json = read_json(h.router.clone().oneshot(call_req).await.unwrap()).await;
    assert_eq!(call_json["result"]["isError"], false);
    let text = call_json["result"]["content"][0]["text"].as_str().unwrap();
    let env_payload: Value = serde_json::from_str(text).unwrap();
    // memory_index must be null since memory:read was narrowed out during desktop approval
    assert!(env_payload["memory_index"].is_null());

    // 10. Session hijacking attempt by another Bearer token must return 403
    let other_tok = h
        .auth
        .create_bearer_token("other", vec!["tools:read".into()])
        .unwrap();
    let hijack_req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::HOST, "dev.example.com")
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", other_tok.raw_token),
        )
        .header("mcp-session-id", &session_id)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "jsonrpc": "2.0", "id": 3, "method": "ping" }).to_string(),
        ))
        .unwrap();
    assert_eq!(
        h.router
            .clone()
            .oneshot(hijack_req)
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 11. Revoking the OAuth client immediately invalidates both refresh_token and access_token
    assert!(h.auth.revoke_oauth_client(&client_id).unwrap());
    let revoked_refresh = Request::builder()
        .method(Method::POST)
        .uri("/oauth/token")
        .header(header::HOST, "dev.example.com")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(refresh_body))
        .unwrap();
    assert_eq!(
        h.router
            .clone()
            .oneshot(revoked_refresh)
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    let revoked_access = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::HOST, "dev.example.com")
        .header(
            header::AUTHORIZATION,
            format!("Bearer {refreshed_access_token}"),
        )
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "jsonrpc": "2.0", "id": 4, "method": "ping" }).to_string(),
        ))
        .unwrap();
    assert_eq!(
        h.router
            .clone()
            .oneshot(revoked_access)
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn desktop_reject_and_pairing_code_attempt_limit_block_approval() {
    let h = setup_harness();
    let client = h
        .auth
        .register_client(Some("Test".into()), vec!["https://claude.ai/cb".into()])
        .unwrap();

    // 1. Desktop reject invalidates the request immediately
    let (pending, cookie, csrf) = h
        .auth
        .start_authorization(
            &client.client_id,
            "https://claude.ai/cb",
            Some("tools:read"),
            Some("state-123".into()),
            "abcdefghijklmnopqrstuvwxyz1234567890",
            "S256",
            None,
        )
        .unwrap();

    h.auth
        .reject_oauth_by_desktop(&pending.approval_id)
        .unwrap();

    let err = h
        .auth
        .approve_oauth_by_web(&pending.approval_id, &cookie, &csrf, &pending.pairing_code, None)
        .unwrap_err();
    assert_eq!(err.0, 409);

    // 2. 5 wrong pairing code attempts invalidate the request
    let (pending2, cookie2, csrf2) = h
        .auth
        .start_authorization(
            &client.client_id,
            "https://claude.ai/cb",
            Some("tools:read"),
            None,
            "abcdefghijklmnopqrstuvwxyz1234567890",
            "S256",
            None,
        )
        .unwrap();
    let wrong_code = if pending2.pairing_code == "999999" {
        "888888"
    } else {
        "999999"
    };
    for attempt in 1..=5 {
        let e = h
            .auth
            .approve_oauth_by_web(&pending2.approval_id, &cookie2, &csrf2, wrong_code, None)
            .unwrap_err();
        if attempt < 5 {
            assert_eq!(e.0, 401);
        } else {
            assert_eq!(e.0, 403);
        }
    }
    // Even the real code now fails with 409
    let after_lock = h
        .auth
        .approve_oauth_by_web(
            &pending2.approval_id,
            &cookie2,
            &csrf2,
            &pending2.pairing_code,
            None,
        )
        .unwrap_err();
    assert_eq!(after_lock.0, 409);
}

#[tokio::test]
async fn oauth_pairing_switch_blocks_new_requests_and_passphrase_route_removed() {
    let h = setup_harness();

    // Enabled by default
    assert!(h.config.read().unwrap().oauth_pairing_enabled);
    let client = h
        .auth
        .register_client(Some("Existing".into()), vec!["https://claude.ai/cb".into()])
        .unwrap();

    // Removed passphrase route must return 404
    let passphrase_req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/authorize/passphrase")
        .header(header::HOST, "dev.example.com")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    assert_eq!(
        h.router
            .clone()
            .oneshot(passphrase_req)
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // Disable new pairing requests
    {
        let mut cfg = h.config.write().unwrap();
        cfg.oauth_pairing_enabled = false;
    }

    // DCR registration rejected with 403
    let dcr_req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/register")
        .header(header::HOST, "dev.example.com")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "client_name": "New Client",
                "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"]
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        h.router.clone().oneshot(dcr_req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // New /oauth/authorize rejected with 403 even for an existing client_id
    let auth_req = Request::builder()
        .uri(format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&code_challenge=abcdefghijklmnopqrstuvwxyz1234567890&code_challenge_method=S256",
            client.client_id,
            url::form_urlencoded::byte_serialize(b"https://claude.ai/cb").collect::<String>()
        ))
        .header(header::HOST, "dev.example.com")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        h.router.clone().oneshot(auth_req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn sse_tools_call_returns_404_for_unknown_session_and_persists_across_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = WorkportPaths::from_root(tmp.path().to_path_buf());
    paths.ensure_dirs().unwrap();

    let mut cfg = AppConfig::default();
    cfg.public_base_url = Some("https://dev.example.com".into());
    cfg.allowed_paths = vec![tmp.path().display().to_string()];

    let config = Arc::new(RwLock::new(cfg));
    let rules = Arc::new(RwLock::new(RulesConfig::default()));
    let db = Arc::new(Database::open(&paths.db_file).unwrap());
    let key = InMemorySecretProvider::random()
        .get_or_create_hmac_key()
        .unwrap();
    let auth = Arc::new(AuthManager::new(db.clone(), key, config.clone()));
    let tok = auth
        .create_bearer_token("gemini-test", vec!["tools:read".into()])
        .unwrap();
    let other_tok = auth
        .create_bearer_token("other-test", vec!["tools:read".into()])
        .unwrap();

    // 1. Unknown session on SSE tools/call must return 404 directly (not 200 empty stream)
    let router1 = build_router(
        config.clone(),
        rules.clone(),
        paths.clone(),
        db.clone(),
        auth.clone(),
        Arc::new(ProcessManager::new()),
        Arc::new(ToolApprovalQueue::new()),
    );
    let unknown_sse_req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::HOST, "dev.example.com")
        .header(header::AUTHORIZATION, format!("Bearer {}", tok.raw_token))
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header("mcp-session-id", "wp_sess_nonexistent_after_restart")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "get_environment_info", "arguments": {} }
            })
            .to_string(),
        ))
        .unwrap();
    let resp = router1.clone().oneshot(unknown_sse_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // 2. Establish session via initialize
    let init_req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::HOST, "dev.example.com")
        .header(header::AUTHORIZATION, format!("Bearer {}", tok.raw_token))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "initialize",
                "params": { "protocolVersion": "2025-06-18" }
            })
            .to_string(),
        ))
        .unwrap();
    let init_resp = router1.clone().oneshot(init_req).await.unwrap();
    assert_eq!(init_resp.status(), StatusCode::OK);
    let session_id = init_resp
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    // 3. Simulate Workport restart by reopening SQLite and rebuilding Router
    drop(router1);
    drop(db);
    let db2 = Arc::new(Database::open(&paths.db_file).unwrap());
    let auth2 = Arc::new(AuthManager::new(db2.clone(), key, config.clone()));
    let router2 = build_router(
        config.clone(),
        rules.clone(),
        paths.clone(),
        db2,
        auth2,
        Arc::new(ProcessManager::new()),
        Arc::new(ToolApprovalQueue::new()),
    );

    // 4. Reusing persisted session_id after restart succeeds with 200 and valid JSON-RPC SSE event
    let resumed_sse_req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::HOST, "dev.example.com")
        .header(header::AUTHORIZATION, format!("Bearer {}", tok.raw_token))
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header("mcp-session-id", &session_id)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "get_environment_info", "arguments": {} }
            })
            .to_string(),
        ))
        .unwrap();
    let resumed_resp = router2.clone().oneshot(resumed_sse_req).await.unwrap();
    assert_eq!(resumed_resp.status(), StatusCode::OK);
    let sse_bytes = to_bytes(resumed_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let sse_text = String::from_utf8(sse_bytes.to_vec()).unwrap();
    assert!(
        sse_text.contains("\"isError\":false"),
        "SSE response should contain tool result, got: {sse_text}"
    );

    // 5. Reusing persisted session with a different identity must still return 403
    let hijack_sse_req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::HOST, "dev.example.com")
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", other_tok.raw_token),
        )
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header("mcp-session-id", &session_id)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "get_environment_info", "arguments": {} }
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        router2
            .clone()
            .oneshot(hijack_sse_req)
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 6. After DELETE /mcp removes persisted session, subsequent SSE tools/call must return 404
    let del_req = Request::builder()
        .method(Method::DELETE)
        .uri("/mcp")
        .header(header::HOST, "dev.example.com")
        .header(header::AUTHORIZATION, format!("Bearer {}", tok.raw_token))
        .header("mcp-session-id", &session_id)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        router2.clone().oneshot(del_req).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );

    let after_del_sse_req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::HOST, "dev.example.com")
        .header(header::AUTHORIZATION, format!("Bearer {}", tok.raw_token))
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header("mcp-session-id", &session_id)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "get_environment_info", "arguments": {} }
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        router2
            .clone()
            .oneshot(after_del_sse_req)
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
}

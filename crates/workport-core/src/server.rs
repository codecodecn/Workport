use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration as StdDuration;

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response, Sse, sse::Event},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_stream::wrappers::ReceiverStream;
use tracing::{error, info};
use url::Url;

use crate::auth::{ALL_SCOPES, AuthIdentity, AuthManager, KNOWN_CLIENT_HOSTS};
use crate::config::{AppConfig, RulesConfig, WorkportPaths};
use crate::db::Database;
use crate::mcp::{
    JsonRpcRequest, JsonRpcResponse, LATEST_PROTOCOL_VERSION, McpDispatchOutcome, McpRouter,
};
use crate::process::ProcessManager;
use crate::security::ToolApprovalQueue;

const OAUTH_COOKIE_NAME: &str = "wp_oauth_sid";

#[derive(Clone)]
pub struct HttpServerState {
    pub config: Arc<RwLock<AppConfig>>,
    pub auth: Arc<AuthManager>,
    pub mcp: Arc<McpRouter>,
}

/// Running HTTP server handle for graceful shutdown.
pub struct McpServerHandle {
    pub bound_addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl McpServerHandle {
    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for McpServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Build the Axum Router (used by both live server and tower::ServiceExt integration tests).
pub fn build_router(
    config: Arc<RwLock<AppConfig>>,
    rules: Arc<RwLock<RulesConfig>>,
    paths: WorkportPaths,
    db: Arc<Database>,
    auth: Arc<AuthManager>,
    process_manager: Arc<ProcessManager>,
    approval_queue: Arc<ToolApprovalQueue>,
) -> Router {
    let mcp = Arc::new(McpRouter::new(
        config.clone(),
        rules,
        paths,
        db,
        process_manager,
        approval_queue,
    ));
    let state = HttpServerState { config, auth, mcp };

    Router::new()
        .route("/health", get(health_handler))
        .route(
            "/.well-known/oauth-protected-resource",
            get(oauth_protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(oauth_protected_resource_metadata),
        )
        .route(
            "/mcp/.well-known/oauth-protected-resource",
            get(oauth_protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth_authorization_server_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server/mcp",
            get(oauth_authorization_server_metadata),
        )
        .route(
            "/mcp/.well-known/oauth-authorization-server",
            get(oauth_authorization_server_metadata),
        )
        .route(
            "/.well-known/openid-configuration",
            get(oauth_authorization_server_metadata),
        )
        .route(
            "/.well-known/openid-configuration/mcp",
            get(oauth_authorization_server_metadata),
        )
        .route(
            "/mcp/.well-known/openid-configuration",
            get(oauth_authorization_server_metadata),
        )
        .route("/oauth/register", post(oauth_register_handler))
        .route("/oauth/authorize", get(oauth_authorize_handler))
        .route(
            "/oauth/authorize/approve",
            post(oauth_authorize_approve_handler),
        )
        .route(
            "/oauth/authorize/deny",
            post(oauth_authorize_deny_handler),
        )
        .route(
            "/oauth/authorize/passphrase",
            post(oauth_authorize_passphrase_handler),
        )
        .route("/oauth/token", post(oauth_token_handler))
        .route(
            "/mcp",
            post(mcp_post_handler)
                .get(mcp_get_handler)
                .delete(mcp_delete_handler),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            host_and_origin_guard,
        ))
        .with_state(state)
}

/// Start the local Axum MCP HTTP server.
pub async fn start_http_server(
    config: Arc<RwLock<AppConfig>>,
    rules: Arc<RwLock<RulesConfig>>,
    paths: WorkportPaths,
    db: Arc<Database>,
    auth: Arc<AuthManager>,
    process_manager: Arc<ProcessManager>,
    approval_queue: Arc<ToolApprovalQueue>,
) -> std::io::Result<McpServerHandle> {
    let (host, port) = {
        let cfg = config.read().expect("config poisoned");
        (cfg.listen_host.clone(), cfg.listen_port)
    };
    let bind_addr = format!("{host}:{port}");
    let listener = TcpListener::bind(&bind_addr).await?;
    let bound_addr = listener.local_addr()?;
    let router = build_router(config, rules, paths, db, auth, process_manager, approval_queue);

    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        info!("Workport MCP HTTP server listening on http://{bound_addr}");
        let server = axum::serve(listener, router).with_graceful_shutdown(async move {
            let _ = rx.await;
            info!("Workport MCP HTTP server shutting down...");
        });
        if let Err(err) = server.await {
            error!("Workport MCP HTTP server exited with error: {err}");
        }
    });

    Ok(McpServerHandle {
        bound_addr,
        shutdown_tx: Some(tx),
    })
}

/// Host and Origin security middleware (prevents DNS rebinding and cross-site attacks).
async fn host_and_origin_guard(
    State(state): State<HttpServerState>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let (listen_host, listen_port, public_base_url, trust_forwarded_host) = {
        let cfg = state.config.read().expect("config poisoned");
        (
            cfg.listen_host.clone(),
            cfg.listen_port,
            cfg.public_base_url.clone(),
            cfg.trust_forwarded_host,
        )
    };

    let public_host = public_base_url
        .as_deref()
        .and_then(|u| Url::parse(u).ok())
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()));

    // 1. Validate Host header
    let raw_host = if trust_forwarded_host {
        req.headers()
            .get("x-forwarded-host")
            .or_else(|| req.headers().get(header::HOST))
            .and_then(|v| v.to_str().ok())
    } else {
        req.headers().get(header::HOST).and_then(|v| v.to_str().ok())
    };

    if let Some(host_val) = raw_host {
        let host_only = strip_port(host_val).to_ascii_lowercase();
        let allowed_local =
            host_only == "localhost" || host_only == "127.0.0.1" || host_only == "::1";
        let allowed_public = public_host.as_deref() == Some(host_only.as_str());
        let allowed_listen_ip = host_only == listen_host.to_ascii_lowercase()
            || ((listen_host == "0.0.0.0" || listen_host == "::")
                && host_only.parse::<std::net::IpAddr>().is_ok());
        if !allowed_local && !allowed_public && !allowed_listen_ip {
            return (
                StatusCode::FORBIDDEN,
                format!(
                    "Rejected invalid Host header: {host_val} (only localhost:{listen_port}, listen IP, or configured Public Base URL allowed)"
                ),
            )
                .into_response();
        }
    }

    // 2. Validate Origin header (if present)
    if let Some(origin_val) = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
    {
        if let Ok(parsed_origin) = Url::parse(origin_val) {
            let origin_host = parsed_origin
                .host_str()
                .unwrap_or("")
                .to_ascii_lowercase();
            let origin_ok = origin_host == "localhost"
                || origin_host == "127.0.0.1"
                || public_host.as_deref() == Some(origin_host.as_str())
                || KNOWN_CLIENT_HOSTS.iter().any(|&h| h == origin_host);
            if !origin_ok {
                return (
                    StatusCode::FORBIDDEN,
                    format!("Rejected unauthorized Origin: {origin_val}"),
                )
                    .into_response();
            }
        } else {
            return (StatusCode::FORBIDDEN, "Invalid Origin header").into_response();
        }
    }

    next.run(req).await
}

fn strip_port(host_header: &str) -> &str {
    let trimmed = host_header.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        // IPv6 [::1]:18765
        rest.split(']').next().unwrap_or(trimmed)
    } else {
        trimmed.split(':').next().unwrap_or(trimmed)
    }
}

async fn health_handler() -> impl IntoResponse {
    Json(json!({ "status": "ok", "service": "workport" }))
}

// ---- OAuth 2.1 Metadata & Endpoints ----

async fn oauth_protected_resource_metadata(State(state): State<HttpServerState>) -> impl IntoResponse {
    let base = state.auth.effective_base_url();
    let resource = state.auth.expected_mcp_resource();
    Json(json!({
        "resource": resource,
        "authorization_servers": [base],
        "scopes_supported": ALL_SCOPES,
        "bearer_methods_supported": ["header"],
    }))
}

async fn oauth_authorization_server_metadata(
    State(state): State<HttpServerState>,
) -> impl IntoResponse {
    let base = state.auth.effective_base_url();
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "registration_endpoint": format!("{base}/oauth/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": ALL_SCOPES,
    }))
}

#[derive(Debug, Deserialize)]
struct DcrRequest {
    client_name: Option<String>,
    redirect_uris: Vec<String>,
}

async fn oauth_register_handler(
    State(state): State<HttpServerState>,
    Json(body): Json<DcrRequest>,
) -> Response {
    match state
        .auth
        .register_client(body.client_name, body.redirect_uris)
    {
        Ok(rec) => (
            StatusCode::CREATED,
            Json(json!({
                "client_id": rec.client_id,
                "client_name": rec.client_name,
                "redirect_uris": rec.redirect_uris,
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
            })),
        )
            .into_response(),
        Err((code, msg)) => (
            StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST),
            Json(json!({ "error": "invalid_client_metadata", "error_description": msg })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct AuthorizeQuery {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    resource: Option<String>,
}

async fn oauth_authorize_handler(
    State(state): State<HttpServerState>,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    if q.response_type.as_deref() != Some("code") {
        return (StatusCode::BAD_REQUEST, "Only response_type=code is supported").into_response();
    }
    let Some(client_id) = q.client_id.as_deref() else {
        return (StatusCode::BAD_REQUEST, "Missing client_id").into_response();
    };
    let Some(redirect_uri) = q.redirect_uri.as_deref() else {
        return (StatusCode::BAD_REQUEST, "Missing redirect_uri").into_response();
    };
    let Some(code_challenge) = q.code_challenge.as_deref() else {
        return (StatusCode::BAD_REQUEST, "Missing PKCE code_challenge").into_response();
    };
    let method = q.code_challenge_method.as_deref().unwrap_or("");

    let started = state.auth.start_authorization(
        client_id,
        redirect_uri,
        q.scope.as_deref(),
        q.state,
        code_challenge,
        method,
        q.resource.as_deref(),
    );

    let (pending, browser_cookie, csrf_token) = match started {
        Ok(tuple) => tuple,
        Err((code, msg)) => {
            return (
                StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST),
                msg,
            )
                .into_response();
        }
    };

    let passphrase_enabled = state
        .config
        .read()
        .map(|c| c.passphrase_channel_enabled && c.passphrase_hash.is_some())
        .unwrap_or(false);

    let base_path = Url::parse(&state.auth.effective_base_url())
        .ok()
        .map(|u| u.path().trim_end_matches('/').to_string())
        .unwrap_or_default();

    let html = render_authorize_html(
        &base_path,
        &pending.approval_id,
        &pending.client_name,
        &pending.resource,
        &pending.redirect_host,
        &pending.redirect_uri,
        &pending.requested_scopes,
        &csrf_token,
        passphrase_enabled,
    );

    let mut resp = Html(html).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("frame-ancestors 'none'"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    let cookie_path = format!("{base_path}/oauth/authorize");
    let cookie_header =
        format!("{OAUTH_COOKIE_NAME}={browser_cookie}; HttpOnly; SameSite=Lax; Path={cookie_path}");
    if let Ok(val) = HeaderValue::from_str(&cookie_header) {
        headers.insert(header::SET_COOKIE, val);
    }
    resp
}

#[derive(Debug, Deserialize)]
struct WebApproveSubmit {
    approval_id: String,
    csrf_token: String,
    granted_scopes: Option<Vec<String>>,
}

async fn oauth_authorize_approve_handler(
    State(state): State<HttpServerState>,
    headers: HeaderMap,
    Json(body): Json<WebApproveSubmit>,
) -> Response {
    let Some(cookie_val) = extract_cookie(&headers, OAUTH_COOKIE_NAME) else {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Missing browser authorization session cookie" })),
        )
            .into_response();
    };
    match state.auth.approve_oauth_by_web(
        &body.approval_id,
        &cookie_val,
        &body.csrf_token,
        body.granted_scopes,
    ) {
        Ok(redirect_url) => Json(json!({ "status": "approved", "redirect_url": redirect_url }))
            .into_response(),
        Err((code, msg)) => (
            StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST),
            Json(json!({ "error": msg })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct WebDenySubmit {
    approval_id: String,
    csrf_token: String,
}

async fn oauth_authorize_deny_handler(
    State(state): State<HttpServerState>,
    headers: HeaderMap,
    Json(body): Json<WebDenySubmit>,
) -> Response {
    let Some(cookie_val) = extract_cookie(&headers, OAUTH_COOKIE_NAME) else {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Missing browser authorization session cookie" })),
        )
            .into_response();
    };
    match state
        .auth
        .reject_oauth_by_web(&body.approval_id, &cookie_val, &body.csrf_token)
    {
        Ok(redirect_url) => Json(json!({ "status": "denied", "redirect_url": redirect_url }))
            .into_response(),
        Err((code, msg)) => (
            StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST),
            Json(json!({ "error": msg })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct PassphraseSubmit {
    approval_id: String,
    csrf_token: String,
    passphrase: String,
    granted_scopes: Option<Vec<String>>,
}

async fn oauth_authorize_passphrase_handler(
    State(state): State<HttpServerState>,
    headers: HeaderMap,
    Json(body): Json<PassphraseSubmit>,
) -> Response {
    let Some(cookie_val) = extract_cookie(&headers, OAUTH_COOKIE_NAME) else {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Missing browser authorization session cookie" })),
        )
            .into_response();
    };
    match state.auth.approve_oauth_by_passphrase(
        &body.approval_id,
        &cookie_val,
        &body.csrf_token,
        &body.passphrase,
        body.granted_scopes,
    ) {
        Ok(redirect_url) => Json(json!({ "status": "approved", "redirect_url": redirect_url }))
            .into_response(),
        Err((code, msg)) => (
            StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST),
            Json(json!({ "error": msg })),
        )
            .into_response(),
    }
}

async fn oauth_token_handler(
    State(state): State<HttpServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let params: HashMap<String, String> = if content_type.contains("application/json") {
        match serde_json::from_slice::<HashMap<String, Value>>(&body) {
            Ok(map) => map
                .into_iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k, s.to_string())))
                .collect(),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "invalid_request", "error_description": "Invalid JSON request body" })),
                )
                    .into_response();
            }
        }
    } else {
        url::form_urlencoded::parse(&body)
            .into_owned()
            .collect()
    };

    let grant_type = params.get("grant_type").map(String::as_str).unwrap_or("");
    match state.auth.exchange_token(
        grant_type,
        params.get("code").map(String::as_str),
        params.get("redirect_uri").map(String::as_str),
        params.get("client_id").map(String::as_str),
        params.get("code_verifier").map(String::as_str),
        params.get("resource").map(String::as_str),
        params.get("refresh_token").map(String::as_str),
    ) {
        Ok(payload) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(payload),
        )
            .into_response(),
        Err((code, err, desc)) => (
            StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST),
            Json(json!({ "error": err, "error_description": desc })),
        )
            .into_response(),
    }
}

// ---- MCP Streamable HTTP Endpoint ----

fn authenticate_request(
    state: &HttpServerState,
    headers: &HeaderMap,
) -> std::result::Result<AuthIdentity, Response> {
    let raw_token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .map(str::trim);

    if let Some(tok) = raw_token {
        if let Some(identity) = state.auth.authenticate_bearer(tok) {
            return Ok(identity);
        }
    }

    let metadata_url = state.auth.protected_resource_metadata_url();
    let www_auth = format!("Bearer resource_metadata=\"{metadata_url}\"");
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": "unauthorized",
            "message": "Valid Bearer token or OAuth 2.1 access token required"
        })),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&www_auth) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, val);
    }
    Err(resp)
}

async fn mcp_post_handler(
    State(state): State<HttpServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let identity = match authenticate_request(&state, &headers) {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let content_type_ok = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            let mime = v.split(';').next().unwrap_or("").trim();
            mime.eq_ignore_ascii_case("application/json")
        })
        .unwrap_or(false);
    if !content_type_ok {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Expected request with `Content-Type: application/json`",
        )
            .into_response();
    }

    let req: JsonRpcRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Invalid JSON-RPC request: {err}") })),
            )
                .into_response();
        }
    };

    let session_id = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let wants_sse = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.contains("text/event-stream"))
        .unwrap_or(false);

    // Use SSE stream with keep-alive for tools/call when client accepts text/event-stream
    if wants_sse && req.method == "tools/call" {
        if req.jsonrpc != "2.0" {
            return Json(JsonRpcResponse::err(req.id, -32600, "Invalid jsonrpc version"))
                .into_response();
        }
        // Validate session before returning 200 SSE so 404/403 triggers client re-initialization
        let protocol_version = if let Some(ref sid) = session_id {
            match state.mcp.validate_session(sid, &identity) {
                Ok(sess) => sess.protocol_version,
                Err((status, message)) => {
                    return (
                        StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
                        Json(json!({ "error": message })),
                    )
                        .into_response();
                }
            }
        } else {
            LATEST_PROTOCOL_VERSION.to_string()
        };

        let progress_token = req
            .params
            .get("_meta")
            .and_then(|m| m.get("progressToken"))
            .cloned();
        let req_id = req.id.clone();

        let mcp = state.mcp.clone();
        let (tx, rx) = tokio::sync::mpsc::channel::<std::result::Result<Event, Infallible>>(16);

        tokio::spawn(async move {
            let mut work = tokio::spawn(async move {
                mcp.dispatch(req, session_id.as_deref(), &identity).await
            });

            let mut tick = tokio::time::interval(StdDuration::from_secs(10));
            tick.tick().await; // Skip immediate first tick
            let mut step: u64 = 0;

            let outcome = loop {
                tokio::select! {
                    res = &mut work => {
                        break res.ok();
                    }
                    _ = tick.tick() => {
                        step += 1;
                        let ev = if let Some(ref pt) = progress_token {
                            let notif = json!({
                                "jsonrpc": "2.0",
                                "method": "notifications/progress",
                                "params": {
                                    "progressToken": pt,
                                    "progress": step,
                                    "message": "Running..."
                                }
                            });
                            Event::default().event("message").data(notif.to_string())
                        } else {
                            Event::default().comment("ping")
                        };
                        if tx.send(Ok(ev)).await.is_err() {
                            return;
                        }
                    }
                }
            };

            match outcome {
                Some(McpDispatchOutcome::Response { body, .. }) => {
                    if let Ok(json_str) = serde_json::to_string(&body) {
                        let _ = tx
                            .send(Ok(Event::default().event("message").data(json_str)))
                            .await;
                    }
                }
                Some(McpDispatchOutcome::HttpError { status, message }) => {
                    let err_body = JsonRpcResponse::err(
                        req_id,
                        -32000,
                        format!("HTTP {status}: {message}"),
                    );
                    if let Ok(json_str) = serde_json::to_string(&err_body) {
                        let _ = tx
                            .send(Ok(Event::default().event("message").data(json_str)))
                            .await;
                    }
                }
                _ => {}
            }
        });

        let stream = ReceiverStream::new(rx);
        let mut resp = Sse::new(stream).into_response();
        if let Ok(v) = HeaderValue::from_str(&protocol_version) {
            resp.headers_mut()
                .insert(header::HeaderName::from_static("mcp-protocol-version"), v);
        }
        return resp;
    }

    match state
        .mcp
        .dispatch(req, session_id.as_deref(), &identity)
        .await
    {
        McpDispatchOutcome::Accepted => StatusCode::ACCEPTED.into_response(),
        McpDispatchOutcome::HttpError { status, message } => (
            StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
            Json(json!({ "error": message })),
        )
            .into_response(),
        McpDispatchOutcome::Response {
            body,
            new_session_id,
            protocol_version,
        } => {
            let mut resp = Json(body).into_response();
            if let Ok(v) = HeaderValue::from_str(&protocol_version) {
                resp.headers_mut()
                    .insert(header::HeaderName::from_static("mcp-protocol-version"), v);
            }
            if let Some(sid) = new_session_id {
                if let Ok(v) = HeaderValue::from_str(&sid) {
                    resp.headers_mut()
                        .insert(header::HeaderName::from_static("mcp-session-id"), v);
                }
            }
            resp
        }
    }
}

async fn mcp_get_handler(State(state): State<HttpServerState>, headers: HeaderMap) -> Response {
    if let Err(resp) = authenticate_request(&state, &headers) {
        return resp;
    }
    // Standalone server-initiated GET SSE stream is not enabled; return 405 per Streamable HTTP spec
    StatusCode::METHOD_NOT_ALLOWED.into_response()
}

async fn mcp_delete_handler(State(state): State<HttpServerState>, headers: HeaderMap) -> Response {
    let identity = match authenticate_request(&state, &headers) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let Some(sid) = headers.get("mcp-session-id").and_then(|v| v.to_str().ok()) else {
        return (StatusCode::BAD_REQUEST, "Missing Mcp-Session-Id").into_response();
    };
    if state.mcp.delete_session(sid, &identity) {
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for pair in raw.split(';') {
        let mut parts = pair.trim().splitn(2, '=');
        let k = parts.next()?.trim();
        let v = parts.next()?.trim();
        if k == name {
            return Some(v.to_string());
        }
    }
    None
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

#[allow(clippy::too_many_arguments)]
fn render_authorize_html(
    base_path: &str,
    approval_id: &str,
    client_name: &str,
    resource: &str,
    redirect_host: &str,
    redirect_uri: &str,
    scopes: &[String],
    csrf_token: &str,
    passphrase_enabled: bool,
) -> String {
    let esc_base_path = html_escape(base_path);
    let esc_client = html_escape(client_name);
    let esc_resource = html_escape(resource);
    let esc_host = html_escape(redirect_host);
    let esc_uri = html_escape(redirect_uri);
    let esc_id = html_escape(approval_id);
    let esc_csrf = html_escape(csrf_token);

    let host_badge = format!(
        r#"<div style="padding:10px 12px;border-radius:8px;background:#020617;border:1px solid #1e293b;color:#cbd5e1;font-size:13px;">Redirect host: <strong style="color:#f1f5f9;">{esc_host}</strong><div style="font-size:11px;color:#94a3b8;margin-top:4px;word-break:break-all;">{esc_uri}</div></div>"#
    );

    let scopes_html: String = scopes
        .iter()
        .map(|s| {
            let esc_s = html_escape(s);
            format!(
                r#"<label style="display:flex;align-items:center;gap:8px;padding:8px 10px;border-radius:8px;background:#020617;border:1px solid #1e293b;cursor:pointer;font-size:12px;font-family:ui-monospace,SFMono-Regular,monospace;color:#e2e8f0;"><input type="checkbox" name="scope" value="{esc_s}" checked style="accent-color:#3b82f6;margin:0;" /><span>{esc_s}</span></label>"#
            )
        })
        .collect::<Vec<_>>()
        .join("\n");

    let passphrase_input_html = if passphrase_enabled {
        r#"
      <div style="margin-top:16px;">
        <label for="passphrase-input" style="display:block;font-size:12px;color:#94a3b8;margin-bottom:6px;">Master Passphrase</label>
        <input id="passphrase-input" type="password" placeholder="Enter Workport master passphrase" autocomplete="current-password" style="width:100%;box-sizing:border-box;padding:9px 12px;border-radius:8px;border:1px solid #334155;background:#020617;color:#f8fafc;font-size:13px;" />
      </div>"#
    } else {
        ""
    };

    let passphrase_flag = if passphrase_enabled { "true" } else { "false" };

    format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Workport OAuth Authorization</title>
</head>
<body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#020617;color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;padding:16px;box-sizing:border-box;">
  <div style="width:100%;max-width:440px;background:#0f172a;border:1px solid #1e293b;border-radius:16px;padding:24px;box-sizing:border-box;">
    <h1 style="margin:0 0 6px;font-size:18px;">Workport MCP Authorization</h1>
    <p style="margin:0 0 14px;font-size:13px;color:#94a3b8;">Client <strong style="color:#e2e8f0;">{esc_client}</strong> is requesting access to <code style="color:#cbd5e1;font-size:12px;">{esc_resource}</code>.</p>
    {host_badge}
    <form id="authorize-form" style="margin-top:16px;">
      <div style="font-size:12px;color:#94a3b8;margin-bottom:8px;">Requested Permissions</div>
      <div style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;">
        {scopes_html}
      </div>
      {passphrase_input_html}
      <div id="status-text" style="margin-top:12px;font-size:12px;color:#94a3b8;min-height:18px;"></div>
      <div style="margin-top:16px;display:flex;gap:10px;justify-content:flex-end;">
        <button id="deny-btn" type="button" style="padding:9px 16px;border-radius:8px;border:1px solid #334155;background:transparent;color:#cbd5e1;font-size:13px;font-weight:500;cursor:pointer;">Deny</button>
        <button id="approve-btn" type="submit" style="padding:9px 18px;border-radius:8px;border:none;background:#2563eb;color:#fff;font-size:13px;font-weight:600;cursor:pointer;">Approve</button>
      </div>
    </form>
  </div>
  <script>
    const basePath = "{esc_base_path}";
    const approvalId = "{esc_id}";
    const csrfToken = "{esc_csrf}";
    const passphraseRequired = {passphrase_flag};
    const form = document.getElementById('authorize-form');
    const approveBtn = document.getElementById('approve-btn');
    const denyBtn = document.getElementById('deny-btn');
    const statusEl = document.getElementById('status-text');

    function setBusy(busy) {{
      approveBtn.disabled = busy;
      denyBtn.disabled = busy;
      approveBtn.style.opacity = busy ? '0.6' : '1';
      denyBtn.style.opacity = busy ? '0.6' : '1';
    }}

    function setStatus(msg, isError) {{
      statusEl.textContent = msg;
      statusEl.style.color = isError ? '#fda4af' : '#94a3b8';
    }}

    function selectedScopes() {{
      return Array.from(document.querySelectorAll('input[name="scope"]:checked')).map((el) => el.value);
    }}

    form.addEventListener('submit', async (ev) => {{
      ev.preventDefault();
      const scopes = selectedScopes();
      if (scopes.length === 0) {{
        setStatus('Please select at least one permission scope.', true);
        return;
      }}
      let endpoint = basePath + '/oauth/authorize/approve';
      const payload = {{ approval_id: approvalId, csrf_token: csrfToken, granted_scopes: scopes }};
      if (passphraseRequired) {{
        const pwdEl = document.getElementById('passphrase-input');
        const pwd = pwdEl ? pwdEl.value : '';
        if (!pwd) {{
          setStatus('Please enter your master passphrase.', true);
          return;
        }}
        endpoint = basePath + '/oauth/authorize/passphrase';
        payload.passphrase = pwd;
      }}
      setBusy(true);
      setStatus('Authorizing...', false);
      try {{
        const res = await fetch(endpoint, {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify(payload)
        }});
        const data = await res.json();
        if (res.ok && data.redirect_url) {{
          setStatus('Approved, redirecting back to client...', false);
          window.location.href = data.redirect_url;
        }} else {{
          setBusy(false);
          setStatus(data.error || 'Authorization failed', true);
        }}
      }} catch (e) {{
        setBusy(false);
        setStatus('Network error, please try again.', true);
      }}
    }});

    denyBtn.addEventListener('click', async () => {{
      setBusy(true);
      setStatus('Denying authorization...', false);
      try {{
        const res = await fetch(basePath + '/oauth/authorize/deny', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{ approval_id: approvalId, csrf_token: csrfToken }})
        }});
        const data = await res.json();
        if (res.ok && data.redirect_url) {{
          setStatus('Authorization denied, redirecting back to client...', false);
          window.location.href = data.redirect_url;
        }} else {{
          setBusy(false);
          setStatus(data.error || 'Failed to deny authorization', true);
        }}
      }} catch (e) {{
        setBusy(false);
        setStatus('Network error, please try again.', true);
      }}
    }});
  </script>
</body>
</html>"#
    )
}

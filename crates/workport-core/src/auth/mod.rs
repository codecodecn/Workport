use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, RwLock};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, Utc};
use rand::{Rng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;

use crate::config::AppConfig;
use crate::db::{BearerTokenRecord, Database, OAuthClientRecord};
use crate::error::{Result, WorkportError};
use crate::secret::hmac_sha256_hex;

/// Unified scope definitions.
pub const SCOPE_TOOLS_READ: &str = "tools:read";
pub const SCOPE_TOOLS_WRITE: &str = "tools:write";
pub const SCOPE_TOOLS_EXEC: &str = "tools:exec";
pub const SCOPE_TOOLS_NETWORK: &str = "tools:network";
pub const SCOPE_MEMORY_READ: &str = "memory:read";
pub const SCOPE_MEMORY_WRITE: &str = "memory:write";

pub const ALL_SCOPES: &[&str] = &[
    SCOPE_TOOLS_READ,
    SCOPE_TOOLS_WRITE,
    SCOPE_TOOLS_EXEC,
    SCOPE_TOOLS_NETWORK,
    SCOPE_MEMORY_READ,
    SCOPE_MEMORY_WRITE,
];

/// Known major remote MCP client redirect hosts (unlisted hosts are flagged in approval UI).
pub const KNOWN_CLIENT_HOSTS: &[&str] = &[
    "chatgpt.com",
    "chat.openai.com",
    "platform.openai.com",
    "claude.ai",
    "gemini.google.com",
    "localhost",
    "127.0.0.1",
];

/// Authenticated caller identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthIdentity {
    pub actor_type: String, // "bearer" | "oauth"
    pub actor_id: String,   // token_id or client_id
    pub actor_name: String,
    pub scopes: Vec<String>,
}

impl AuthIdentity {
    pub fn has_scope(&self, required: &str) -> bool {
        self.scopes.iter().any(|s| s == required)
    }
}

/// One-time plaintext result returned to the UI when creating a Bearer token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatedBearerToken {
    pub record: BearerTokenRecord,
    pub raw_token: String,
}

/// Pending OAuth authorization request pushed to the desktop UI (includes 6-digit pairing code for the user to enter in the browser).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingOAuthApproval {
    pub approval_id: String,
    pub client_id: String,
    pub client_name: String,
    pub redirect_uri: String,
    pub redirect_host: String,
    pub pairing_code: String,
    pub requested_scopes: Vec<String>,
    pub resource: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Internal pending OAuth record (holds browser cookie, CSRF token, and failed attempt counter).
#[derive(Debug, Clone)]
pub(crate) struct InternalPendingApproval {
    pub public: PendingOAuthApproval,
    pub browser_cookie: String,
    pub csrf_token: String,
    pub failed_attempts: u32,
    pub state: Option<String>,
    pub code_challenge: String,
    pub decision: ApprovalOutcome,
}

#[derive(Debug, Clone)]
pub(crate) enum ApprovalOutcome {
    Pending,
    Approved,
    Denied,
}

/// Single-use authorization code (TTL <= 60s).
#[derive(Debug, Clone)]
struct IssuedAuthCode {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    resource: String,
    scopes: Vec<String>,
    expires_at: DateTime<Utc>,
}

/// Sliding-window global rate limiter.
struct SlidingWindowLimiter {
    window: Duration,
    max_requests: usize,
    hits: VecDeque<DateTime<Utc>>,
}

impl SlidingWindowLimiter {
    fn new(window: Duration, max_requests: usize) -> Self {
        Self {
            window,
            max_requests,
            hits: VecDeque::new(),
        }
    }

    fn allow(&mut self) -> bool {
        let now = Utc::now();
        let cutoff = now - self.window;
        while let Some(&front) = self.hits.front() {
            if front < cutoff {
                self.hits.pop_front();
            } else {
                break;
            }
        }
        if self.hits.len() >= self.max_requests {
            return false;
        }
        self.hits.push_back(now);
        true
    }
}

/// Desktop notification callback triggered when a new OAuth request is queued.
pub type OAuthPendingCallback = Arc<dyn Fn(PendingOAuthApproval) + Send + Sync>;

/// Desktop notification callback triggered when a pending OAuth request is resolved (approved, denied, or invalidated).
pub type OAuthResolvedCallback = Arc<dyn Fn(String) + Send + Sync>;

/// Authentication and OAuth 2.1 state manager.
pub struct AuthManager {
    db: Arc<Database>,
    hmac_key: [u8; 32],
    config: Arc<RwLock<AppConfig>>,
    pending_approvals: Mutex<HashMap<String, InternalPendingApproval>>,
    auth_codes: Mutex<HashMap<String, IssuedAuthCode>>,
    register_limiter: Mutex<SlidingWindowLimiter>,
    authorize_limiter: Mutex<SlidingWindowLimiter>,
    on_pending: RwLock<Option<OAuthPendingCallback>>,
    on_resolved: RwLock<Option<OAuthResolvedCallback>>,
}

impl AuthManager {
    const MAX_PAIRING_ATTEMPTS: u32 = 5;
    const ACCESS_TOKEN_TTL_HOURS: i64 = 24;
    const REFRESH_TOKEN_TTL_DAYS: i64 = 365;

    pub fn new(db: Arc<Database>, hmac_key: [u8; 32], config: Arc<RwLock<AppConfig>>) -> Self {
        Self {
            db,
            hmac_key,
            config,
            pending_approvals: Mutex::new(HashMap::new()),
            auth_codes: Mutex::new(HashMap::new()),
            register_limiter: Mutex::new(SlidingWindowLimiter::new(Duration::minutes(1), 20)),
            authorize_limiter: Mutex::new(SlidingWindowLimiter::new(Duration::minutes(1), 15)),
            on_pending: RwLock::new(None),
            on_resolved: RwLock::new(None),
        }
    }

    pub fn set_on_pending_callback(&self, cb: OAuthPendingCallback) {
        *self.on_pending.write().expect("on_pending lock poisoned") = Some(cb);
    }

    pub fn set_on_resolved_callback(&self, cb: OAuthResolvedCallback) {
        *self.on_resolved.write().expect("on_resolved lock poisoned") = Some(cb);
    }

    fn notify_resolved(&self, approval_id: &str) {
        if let Some(cb) = self.on_resolved.read().expect("on_resolved poisoned").as_ref() {
            cb(approval_id.to_string());
        }
    }

    /// Return the active external Base URL (falls back to local address if Public Base URL is unset).
    pub fn effective_base_url(&self) -> String {
        let cfg = self.config.read().expect("config lock poisoned");
        if let Some(ref public) = cfg.public_base_url {
            let trimmed = public.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        let host = if cfg.listen_host == "0.0.0.0" || cfg.listen_host == "::" {
            "127.0.0.1"
        } else {
            cfg.listen_host.as_str()
        };
        format!("http://{host}:{}", cfg.listen_port)
    }

    /// RFC 8707 resource identifier, strictly `<base_url>/mcp`.
    pub fn expected_mcp_resource(&self) -> String {
        format!("{}/mcp", self.effective_base_url())
    }

    pub fn protected_resource_metadata_url(&self) -> String {
        format!(
            "{}/.well-known/oauth-protected-resource",
            self.effective_base_url()
        )
    }

    // ---- Bearer Token Management ----

    pub fn create_bearer_token(
        &self,
        name: &str,
        scopes: Vec<String>,
    ) -> Result<CreatedBearerToken> {
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err(WorkportError::InvalidConfig("Token name cannot be empty".into()));
        }
        let valid_scopes = sanitize_scopes(&scopes);
        if valid_scopes.is_empty() {
            return Err(WorkportError::InvalidConfig("Select at least one valid scope".into()));
        }

        let mut random_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut random_bytes);
        let raw_token = format!("wp_live_{}", hex::encode(random_bytes));
        let token_prefix = format!("{}...", &raw_token[..16]);
        let token_hmac = hmac_sha256_hex(&self.hmac_key, raw_token.as_bytes());
        let id = Uuid::new_v4().to_string();

        self.db.insert_bearer_token(
            &id,
            clean_name,
            &token_prefix,
            &token_hmac,
            &valid_scopes,
        )?;

        let record = BearerTokenRecord {
            id,
            name: clean_name.to_string(),
            token_prefix,
            scopes: valid_scopes,
            created_at: Utc::now(),
            last_used_at: None,
            revoked: false,
        };

        Ok(CreatedBearerToken { record, raw_token })
    }

    pub fn list_bearer_tokens(&self) -> Result<Vec<BearerTokenRecord>> {
        self.db.list_bearer_tokens()
    }

    pub fn revoke_bearer_token(&self, id: &str) -> Result<bool> {
        self.db.revoke_bearer_token(id)
    }

    pub fn list_oauth_clients(&self) -> Result<Vec<OAuthClientRecord>> {
        self.db.list_oauth_clients()
    }

    pub fn revoke_oauth_client(&self, client_id: &str) -> Result<bool> {
        self.db.delete_oauth_client(client_id)
    }

    /// Verify a Bearer or OAuth access token.
    pub fn authenticate_bearer(&self, raw_token: &str) -> Option<AuthIdentity> {
        let token_hmac = hmac_sha256_hex(&self.hmac_key, raw_token.as_bytes());

        // 1. Match static Bearer token first
        if let Ok(Some(record)) = self.db.find_active_bearer_by_hmac(&token_hmac) {
            let _ = self.db.touch_bearer_last_used(&record.id);
            return Some(AuthIdentity {
                actor_type: "bearer".to_string(),
                actor_id: record.id,
                actor_name: record.name,
                scopes: record.scopes,
            });
        }

        // 2. Match OAuth access token and enforce RFC 8707 resource / aud binding
        if let Ok(Some(token_rec)) = self.db.find_active_oauth_token_by_hmac("access", &token_hmac)
        {
            if token_rec.resource != self.expected_mcp_resource() {
                return None;
            }
            let client_name = self
                .db
                .find_oauth_client(&token_rec.client_id)
                .ok()
                .flatten()
                .map(|c| c.client_name)
                .unwrap_or_else(|| token_rec.client_id.clone());
            let _ = self.db.touch_oauth_client_last_used(&token_rec.client_id);
            return Some(AuthIdentity {
                actor_type: "oauth".to_string(),
                actor_id: token_rec.client_id,
                actor_name: client_name,
                scopes: token_rec.scopes,
            });
        }

        None
    }

    // ---- OAuth 2.1 DCR & Authorization Flow ----

    pub fn register_client(
        &self,
        client_name: Option<String>,
        redirect_uris: Vec<String>,
    ) -> std::result::Result<OAuthClientRecord, (u16, String)> {
        if !self.config.read().expect("config poisoned").oauth_pairing_enabled {
            return Err((
                403,
                "OAuth pairing requests are currently disabled in Workport Desktop".into(),
            ));
        }

        if !self
            .register_limiter
            .lock()
            .expect("limiter poisoned")
            .allow()
        {
            return Err((429, "Too many registration requests; please try again later".into()));
        }

        // Opportunistically prune orphan clients unused for 24 hours
        let _ = self.db.prune_unused_oauth_clients(24);

        if redirect_uris.is_empty() || redirect_uris.len() > 10 {
            return Err((400, "redirect_uris must contain 1 to 10 valid URIs".into()));
        }

        for uri in &redirect_uris {
            validate_redirect_uri(uri).map_err(|msg| (400, msg))?;
        }

        let name = client_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Unnamed MCP Client".to_string());

        let client_id = format!("wp_cli_{}", Uuid::new_v4().simple());
        self.db
            .insert_oauth_client(&client_id, &name, &redirect_uris)
            .map_err(|e| (500, format!("Failed to save client: {e}")))
    }

    pub fn start_authorization(
        &self,
        client_id: &str,
        redirect_uri: &str,
        scope_param: Option<&str>,
        state: Option<String>,
        code_challenge: &str,
        code_challenge_method: &str,
        resource_param: Option<&str>,
    ) -> std::result::Result<(PendingOAuthApproval, String, String), (u16, String)> {
        if !self.config.read().expect("config poisoned").oauth_pairing_enabled {
            return Err((
                403,
                "OAuth pairing requests are currently disabled in Workport Desktop".into(),
            ));
        }

        if !self
            .authorize_limiter
            .lock()
            .expect("limiter poisoned")
            .allow()
        {
            return Err((429, "Too many authorization requests; please try again later".into()));
        }

        if code_challenge_method != "S256" || code_challenge.len() < 32 {
            return Err((400, "PKCE S256 with a valid code_challenge is required".into()));
        }

        let client = self
            .db
            .find_oauth_client(client_id)
            .map_err(|e| (500, e.to_string()))?
            .ok_or_else(|| (400, "Unknown client_id".to_string()))?;

        // Require exact match against registered redirect_uris
        if !client.redirect_uris.iter().any(|u| u == redirect_uri) {
            return Err((400, "redirect_uri does not match any registered URI".into()));
        }

        let expected_resource = self.expected_mcp_resource();
        let resource = match resource_param.map(str::trim).filter(|s| !s.is_empty()) {
            Some(r) if r == expected_resource => r.to_string(),
            Some(_) => {
                return Err((
                    400,
                    format!("Invalid resource parameter; expected {expected_resource}"),
                ));
            }
            None => expected_resource,
        };

        let requested_scopes = match scope_param {
            Some(raw) if !raw.trim().is_empty() => {
                let parsed: Vec<String> = raw
                    .split_whitespace()
                    .map(|s| s.to_string())
                    .collect();
                let valid = sanitize_scopes(&parsed);
                if valid.is_empty() {
                    vec![SCOPE_TOOLS_READ.to_string()]
                } else {
                    valid
                }
            }
            _ => vec![SCOPE_TOOLS_READ.to_string()],
        };

        let parsed_url = Url::parse(redirect_uri).map_err(|_| (400, "Invalid redirect_uri".into()))?;
        let redirect_host = parsed_url
            .host_str()
            .unwrap_or("unknown")
            .to_ascii_lowercase();

        let now = Utc::now();
        let approval_id = Uuid::new_v4().to_string();
        let pairing_code = format!("{:06}", rand::thread_rng().gen_range(0..1_000_000u32));
        let browser_cookie = random_hex(24);
        let csrf_token = random_hex(24);

        let public = PendingOAuthApproval {
            approval_id: approval_id.clone(),
            client_id: client.client_id,
            client_name: client.client_name,
            redirect_uri: redirect_uri.to_string(),
            redirect_host,
            pairing_code,
            requested_scopes,
            resource,
            created_at: now,
            expires_at: now + Duration::minutes(5),
        };

        let internal = InternalPendingApproval {
            public: public.clone(),
            browser_cookie: browser_cookie.clone(),
            csrf_token: csrf_token.clone(),
            failed_attempts: 0,
            state,
            code_challenge: code_challenge.to_string(),
            decision: ApprovalOutcome::Pending,
        };

        {
            let mut map = self
                .pending_approvals
                .lock()
                .expect("pending_approvals poisoned");
            map.retain(|_, v| v.public.expires_at > now);
            map.insert(approval_id, internal);
        }

        if let Some(cb) = self.on_pending.read().expect("on_pending poisoned").as_ref() {
            cb(public.clone());
        }

        Ok((public, browser_cookie, csrf_token))
    }

    pub fn list_pending_oauth_approvals(&self) -> Vec<PendingOAuthApproval> {
        let now = Utc::now();
        let mut map = self
            .pending_approvals
            .lock()
            .expect("pending_approvals poisoned");
        map.retain(|_, v| v.public.expires_at > now);
        map.values()
            .filter(|v| matches!(v.decision, ApprovalOutcome::Pending))
            .map(|v| v.public.clone())
            .collect()
    }

    /// Approve OAuth authorization from the browser page using the 6-digit pairing code displayed in Workport Desktop.
    pub fn approve_oauth_by_web(
        &self,
        approval_id: &str,
        cookie_value: &str,
        csrf_token: &str,
        pairing_code_input: &str,
        granted_scopes: Option<Vec<String>>,
    ) -> std::result::Result<String, (u16, String)> {
        let result = {
            let mut map = self
                .pending_approvals
                .lock()
                .expect("pending_approvals poisoned");
            let entry = map
                .get_mut(approval_id)
                .ok_or_else(|| (404, "Authorization request not found or expired".to_string()))?;

            let cookie_ok: bool = cookie_value
                .as_bytes()
                .ct_eq(entry.browser_cookie.as_bytes())
                .into();
            let csrf_ok: bool = csrf_token
                .as_bytes()
                .ct_eq(entry.csrf_token.as_bytes())
                .into();
            if !cookie_ok || !csrf_ok {
                return Err((403, "Session or CSRF validation failed".into()));
            }
            if entry.public.expires_at <= Utc::now() {
                map.remove(approval_id);
                return Err((410, "Authorization request expired".into()));
            }
            if !matches!(entry.decision, ApprovalOutcome::Pending) {
                return Err((409, "Authorization request already resolved".into()));
            }

            let trimmed = pairing_code_input.trim();
            let code_matches: bool = trimmed
                .as_bytes()
                .ct_eq(entry.public.pairing_code.as_bytes())
                .into();
            if !code_matches {
                entry.failed_attempts += 1;
                if entry.failed_attempts >= Self::MAX_PAIRING_ATTEMPTS {
                    entry.decision = ApprovalOutcome::Denied;
                    Err((
                        403,
                        "Too many incorrect pairing code attempts; request invalidated. Please start again."
                            .into(),
                        true,
                    ))
                } else {
                    let remaining = Self::MAX_PAIRING_ATTEMPTS - entry.failed_attempts;
                    Err((
                        401,
                        format!(
                            "Incorrect pairing code ({remaining} attempts remaining)"
                        ),
                        false,
                    ))
                }
            } else {
                let final_scopes =
                    resolve_granted_scopes(&entry.public.requested_scopes, granted_scopes)?;
                let redirect_url = self
                    .issue_auth_code_for_entry(entry, final_scopes)
                    .map_err(|e| (500, e))?;
                entry.decision = ApprovalOutcome::Approved;
                Ok(redirect_url)
            }
        };

        match result {
            Ok(redirect_url) => {
                self.notify_resolved(approval_id);
                Ok(redirect_url)
            }
            Err((code, msg, resolved)) => {
                if resolved {
                    self.notify_resolved(approval_id);
                }
                Err((code, msg))
            }
        }
    }

    /// Reject OAuth authorization directly from the browser page.
    pub fn reject_oauth_by_web(
        &self,
        approval_id: &str,
        cookie_value: &str,
        csrf_token: &str,
    ) -> std::result::Result<String, (u16, String)> {
        let redirect_url = {
            let mut map = self
                .pending_approvals
                .lock()
                .expect("pending_approvals poisoned");
            let entry = map
                .get_mut(approval_id)
                .ok_or_else(|| (404, "Authorization request not found or expired".to_string()))?;

            let cookie_ok: bool = cookie_value
                .as_bytes()
                .ct_eq(entry.browser_cookie.as_bytes())
                .into();
            let csrf_ok: bool = csrf_token
                .as_bytes()
                .ct_eq(entry.csrf_token.as_bytes())
                .into();
            if !cookie_ok || !csrf_ok {
                return Err((403, "Session or CSRF validation failed".into()));
            }
            if entry.public.expires_at <= Utc::now() {
                map.remove(approval_id);
                return Err((410, "Authorization request expired".into()));
            }
            if !matches!(entry.decision, ApprovalOutcome::Pending) {
                return Err((409, "Authorization request already resolved".into()));
            }

            entry.decision = ApprovalOutcome::Denied;

            let mut url = Url::parse(&entry.public.redirect_uri)
                .map_err(|e| (500, format!("Failed to construct redirect URL: {e}")))?;
            {
                let mut qp = url.query_pairs_mut();
                qp.append_pair("error", "access_denied");
                qp.append_pair("error_description", "User denied authorization");
                if let Some(ref st) = entry.state {
                    qp.append_pair("state", st);
                }
            }
            url.to_string()
        };

        self.notify_resolved(approval_id);
        Ok(redirect_url)
    }

    /// Reject / cancel a pending OAuth authorization from Workport Desktop.
    pub fn reject_oauth_by_desktop(&self, approval_id: &str) -> std::result::Result<(), String> {
        {
            let mut map = self
                .pending_approvals
                .lock()
                .expect("pending_approvals poisoned");
            let entry = map
                .get_mut(approval_id)
                .ok_or_else(|| "Authorization request not found or expired".to_string())?;
            entry.decision = ApprovalOutcome::Denied;
        }
        self.notify_resolved(approval_id);
        Ok(())
    }

    fn issue_auth_code_for_entry(
        &self,
        entry: &InternalPendingApproval,
        granted_scopes: Vec<String>,
    ) -> std::result::Result<String, String> {
        let code = format!("wp_code_{}", random_hex(24));
        let now = Utc::now();
        {
            let mut codes = self.auth_codes.lock().expect("auth_codes poisoned");
            codes.retain(|_, v| v.expires_at > now);
            codes.insert(
                code.clone(),
                IssuedAuthCode {
                    client_id: entry.public.client_id.clone(),
                    redirect_uri: entry.public.redirect_uri.clone(),
                    code_challenge: entry.code_challenge.clone(),
                    resource: entry.public.resource.clone(),
                    scopes: granted_scopes,
                    expires_at: now + Duration::seconds(60),
                },
            );
        }

        let mut url =
            Url::parse(&entry.public.redirect_uri).map_err(|e| format!("Failed to construct redirect URL: {e}"))?;
        {
            let mut qp = url.query_pairs_mut();
            qp.append_pair("code", &code);
            if let Some(ref st) = entry.state {
                qp.append_pair("state", st);
            }
        }
        Ok(url.to_string())
    }

    /// OAuth 2.1 token endpoint supporting `authorization_code` (PKCE S256 + RFC 8707) and sliding-renewal `refresh_token`.
    pub fn exchange_token(
        &self,
        grant_type: &str,
        code: Option<&str>,
        redirect_uri: Option<&str>,
        client_id: Option<&str>,
        code_verifier: Option<&str>,
        resource: Option<&str>,
        refresh_token: Option<&str>,
    ) -> std::result::Result<serde_json::Value, (u16, String, String)> {
        match grant_type {
            "authorization_code" => {
                let raw_code = code.ok_or_else(|| {
                    (400, "invalid_request".into(), "Missing code parameter".into())
                })?;
                let req_redirect = redirect_uri.ok_or_else(|| {
                    (400, "invalid_request".into(), "Missing redirect_uri parameter".into())
                })?;
                let req_client_id = client_id.ok_or_else(|| {
                    (400, "invalid_request".into(), "Missing client_id parameter".into())
                })?;
                let verifier = code_verifier.ok_or_else(|| {
                    (
                        400,
                        "invalid_request".into(),
                        "Missing code_verifier parameter (PKCE)".into(),
                    )
                })?;

                // Consume single-use authorization code
                let issued = {
                    let mut codes = self.auth_codes.lock().expect("auth_codes poisoned");
                    codes.remove(raw_code)
                }
                .ok_or_else(|| {
                    (400, "invalid_grant".into(), "Authorization code invalid or already used".into())
                })?;

                if issued.expires_at <= Utc::now() {
                    return Err((400, "invalid_grant".into(), "Authorization code expired".into()));
                }
                if issued.client_id != req_client_id || issued.redirect_uri != req_redirect {
                    return Err((
                        400,
                        "invalid_grant".into(),
                        "client_id or redirect_uri mismatch".into(),
                    ));
                }
                if let Some(res) = resource.map(str::trim).filter(|s| !s.is_empty()) {
                    if res != issued.resource {
                        return Err((
                            400,
                            "invalid_target".into(),
                            "resource parameter does not match authorization request".into(),
                        ));
                    }
                }
                if !verify_pkce_s256(verifier, &issued.code_challenge) {
                    return Err((400, "invalid_grant".into(), "PKCE verification failed".into()));
                }

                self.mint_token_pair(&issued.client_id, &issued.scopes, &issued.resource)
            }
            "refresh_token" => {
                let raw_refresh = refresh_token.ok_or_else(|| {
                    (
                        400,
                        "invalid_request".into(),
                        "Missing refresh_token parameter".into(),
                    )
                })?;
                let token_hmac = hmac_sha256_hex(&self.hmac_key, raw_refresh.as_bytes());
                let old_rec = self
                    .db
                    .find_active_oauth_token_by_hmac("refresh", &token_hmac)
                    .map_err(|e| (500, "server_error".into(), e.to_string()))?
                    .ok_or_else(|| {
                        (
                            400,
                            "invalid_grant".into(),
                            "refresh_token invalid, expired, or revoked".into(),
                        )
                    })?;

                if let Some(cid) = client_id {
                    if cid != old_rec.client_id {
                        return Err((400, "invalid_grant".into(), "client_id mismatch".into()));
                    }
                }
                if old_rec.resource != self.expected_mcp_resource() {
                    return Err((
                        400,
                        "invalid_grant".into(),
                        "Public Base URL has changed; please re-authorize".into(),
                    ));
                }

                // Keep the refresh token reusable (with sliding expiry renewal) so concurrent
                // or retried refreshes from distributed OAuth clients (e.g. Google OpenAuth)
                // never trigger spurious `invalid_grant` disconnects.
                let new_refresh_expiry = Utc::now() + Duration::days(Self::REFRESH_TOKEN_TTL_DAYS);
                let _ = self
                    .db
                    .extend_oauth_token_expiry(&old_rec.id, new_refresh_expiry);

                self.mint_access_token_with_existing_refresh(
                    &old_rec.client_id,
                    &old_rec.scopes,
                    &old_rec.resource,
                    raw_refresh,
                )
            }
            _ => Err((
                400,
                "unsupported_grant_type".into(),
                format!("Unsupported grant_type: {grant_type}"),
            )),
        }
    }

    fn mint_token_pair(
        &self,
        client_id: &str,
        scopes: &[String],
        resource: &str,
    ) -> std::result::Result<serde_json::Value, (u16, String, String)> {
        let now = Utc::now();
        let access_raw = format!("wp_at_{}", random_hex(32));
        let refresh_raw = format!("wp_rt_{}", random_hex(32));

        let access_hmac = hmac_sha256_hex(&self.hmac_key, access_raw.as_bytes());
        let refresh_hmac = hmac_sha256_hex(&self.hmac_key, refresh_raw.as_bytes());

        self.db
            .insert_oauth_token(
                &Uuid::new_v4().to_string(),
                client_id,
                "access",
                &access_hmac,
                scopes,
                resource,
                now + Duration::hours(Self::ACCESS_TOKEN_TTL_HOURS),
            )
            .map_err(|e| (500, "server_error".into(), e.to_string()))?;

        self.db
            .insert_oauth_token(
                &Uuid::new_v4().to_string(),
                client_id,
                "refresh",
                &refresh_hmac,
                scopes,
                resource,
                now + Duration::days(Self::REFRESH_TOKEN_TTL_DAYS),
            )
            .map_err(|e| (500, "server_error".into(), e.to_string()))?;

        let _ = self.db.touch_oauth_client_last_used(client_id);
        let _ = self.db.prune_expired_oauth_tokens();

        Ok(serde_json::json!({
            "access_token": access_raw,
            "token_type": "Bearer",
            "expires_in": Self::ACCESS_TOKEN_TTL_HOURS * 3600,
            "refresh_token": refresh_raw,
            "scope": scopes.join(" "),
        }))
    }

    fn mint_access_token_with_existing_refresh(
        &self,
        client_id: &str,
        scopes: &[String],
        resource: &str,
        existing_refresh_token: &str,
    ) -> std::result::Result<serde_json::Value, (u16, String, String)> {
        let now = Utc::now();
        let access_raw = format!("wp_at_{}", random_hex(32));
        let access_hmac = hmac_sha256_hex(&self.hmac_key, access_raw.as_bytes());

        self.db
            .insert_oauth_token(
                &Uuid::new_v4().to_string(),
                client_id,
                "access",
                &access_hmac,
                scopes,
                resource,
                now + Duration::hours(Self::ACCESS_TOKEN_TTL_HOURS),
            )
            .map_err(|e| (500, "server_error".into(), e.to_string()))?;

        let _ = self.db.touch_oauth_client_last_used(client_id);
        let _ = self.db.prune_expired_oauth_tokens();

        Ok(serde_json::json!({
            "access_token": access_raw,
            "token_type": "Bearer",
            "expires_in": Self::ACCESS_TOKEN_TTL_HOURS * 3600,
            "refresh_token": existing_refresh_token,
            "scope": scopes.join(" "),
        }))
    }
}

pub fn sanitize_scopes(input: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for s in input {
        if ALL_SCOPES.contains(&s.as_str()) && !out.contains(s) {
            out.push(s.clone());
        }
    }
    out
}

fn resolve_granted_scopes(
    requested_scopes: &[String],
    granted_scopes: Option<Vec<String>>,
) -> std::result::Result<Vec<String>, (u16, String)> {
    let scopes = match granted_scopes {
        Some(raw) => {
            let valid = sanitize_scopes(&raw);
            valid
                .into_iter()
                .filter(|s| requested_scopes.contains(s))
                .collect::<Vec<_>>()
        }
        None => requested_scopes.to_vec(),
    };
    if scopes.is_empty() {
        return Err((400, "At least one valid scope must be granted".into()));
    }
    Ok(scopes)
}

pub fn validate_redirect_uri(uri: &str) -> std::result::Result<(), String> {
    let parsed = Url::parse(uri).map_err(|_| format!("Invalid redirect_uri: {uri}"))?;
    match parsed.scheme() {
        "https" => Ok(()),
        "http" => {
            let host = parsed.host_str().unwrap_or("");
            if host == "localhost" || host == "127.0.0.1" || host == "::1" {
                Ok(())
            } else {
                Err(format!("Non-local redirect_uri must use https://: {uri}"))
            }
        }
        _ => Err(format!("Unsupported redirect_uri scheme: {uri}")),
    }
}

pub fn verify_pkce_s256(verifier: &str, expected_challenge: &str) -> bool {
    let digest = Sha256::digest(verifier.as_bytes());
    let computed = URL_SAFE_NO_PAD.encode(digest);
    computed
        .as_bytes()
        .ct_eq(expected_challenge.as_bytes())
        .into()
}

fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

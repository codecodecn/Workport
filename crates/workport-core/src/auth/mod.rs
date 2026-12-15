pub mod passphrase;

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

/// Pending OAuth authorization request pushed to the desktop UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingOAuthApproval {
    pub approval_id: String,
    pub client_id: String,
    pub client_name: String,
    pub redirect_uri: String,
    pub redirect_host: String,
    pub is_known_host: bool,
    pub requested_scopes: Vec<String>,
    pub resource: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Internal pending OAuth record (holds pairing code, browser cookie, and CSRF token; pairing code is never sent to desktop UI).
#[derive(Debug, Clone)]
pub(crate) struct InternalPendingApproval {
    pub public: PendingOAuthApproval,
    pub pairing_code: String,
    pub browser_cookie: String,
    pub csrf_token: String,
    pub state: Option<String>,
    pub code_challenge: String,
    pub decision: ApprovalOutcome,
}

#[derive(Debug, Clone)]
pub(crate) enum ApprovalOutcome {
    Pending,
    Approved { redirect_url: String },
    Denied { reason: String },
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

/// Global brute-force guard for master passphrase (IP-independent).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassphraseGuardStatus {
    pub failed_attempts: u32,
    pub locked: bool,
    pub next_retry_at: Option<DateTime<Utc>>,
}

struct PassphraseGuard {
    failed_attempts: u32,
    locked: bool,
    next_retry_at: Option<DateTime<Utc>>,
}

impl PassphraseGuard {
    const MAX_ATTEMPTS: u32 = 5;

    fn new() -> Self {
        Self {
            failed_attempts: 0,
            locked: false,
            next_retry_at: None,
        }
    }

    fn status(&self) -> PassphraseGuardStatus {
        PassphraseGuardStatus {
            failed_attempts: self.failed_attempts,
            locked: self.locked,
            next_retry_at: self.next_retry_at,
        }
    }

    fn check_allowed(&self) -> std::result::Result<(), String> {
        if self.locked {
            return Err("Master passphrase locked after too many failed attempts; unlock in Workport Desktop".into());
        }
        if let Some(retry_at) = self.next_retry_at {
            let now = Utc::now();
            if now < retry_at {
                let wait = (retry_at - now).num_seconds().max(1);
                return Err(format!("Please wait {wait} seconds before retrying"));
            }
        }
        Ok(())
    }

    fn record_failure(&mut self) {
        self.failed_attempts += 1;
        if self.failed_attempts >= Self::MAX_ATTEMPTS {
            self.locked = true;
            self.next_retry_at = None;
        } else {
            // Exponential backoff: 2s, 4s, 8s, 16s
            let backoff_secs = 1i64 << self.failed_attempts.min(5);
            self.next_retry_at = Some(Utc::now() + Duration::seconds(backoff_secs));
        }
    }

    fn reset(&mut self) {
        self.failed_attempts = 0;
        self.locked = false;
        self.next_retry_at = None;
    }
}

/// Desktop notification callback triggered when a new OAuth request is queued.
pub type OAuthPendingCallback = Arc<dyn Fn(PendingOAuthApproval) + Send + Sync>;

/// Authentication and OAuth 2.1 state manager.
pub struct AuthManager {
    db: Arc<Database>,
    hmac_key: [u8; 32],
    config: Arc<RwLock<AppConfig>>,
    pending_approvals: Mutex<HashMap<String, InternalPendingApproval>>,
    auth_codes: Mutex<HashMap<String, IssuedAuthCode>>,
    register_limiter: Mutex<SlidingWindowLimiter>,
    authorize_limiter: Mutex<SlidingWindowLimiter>,
    passphrase_guard: Mutex<PassphraseGuard>,
    on_pending: RwLock<Option<OAuthPendingCallback>>,
}

impl AuthManager {
    pub fn new(db: Arc<Database>, hmac_key: [u8; 32], config: Arc<RwLock<AppConfig>>) -> Self {
        Self {
            db,
            hmac_key,
            config,
            pending_approvals: Mutex::new(HashMap::new()),
            auth_codes: Mutex::new(HashMap::new()),
            register_limiter: Mutex::new(SlidingWindowLimiter::new(Duration::minutes(1), 20)),
            authorize_limiter: Mutex::new(SlidingWindowLimiter::new(Duration::minutes(1), 15)),
            passphrase_guard: Mutex::new(PassphraseGuard::new()),
            on_pending: RwLock::new(None),
        }
    }

    pub fn set_on_pending_callback(&self, cb: OAuthPendingCallback) {
        *self.on_pending.write().expect("on_pending lock poisoned") = Some(cb);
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
    ) -> std::result::Result<(PendingOAuthApproval, String, String, String), (u16, String)> {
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
        let is_known_host = KNOWN_CLIENT_HOSTS.iter().any(|&h| h == redirect_host);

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
            is_known_host,
            requested_scopes,
            resource,
            created_at: now,
            expires_at: now + Duration::minutes(5),
        };

        let internal = InternalPendingApproval {
            public: public.clone(),
            pairing_code: pairing_code.clone(),
            browser_cookie: browser_cookie.clone(),
            csrf_token: csrf_token.clone(),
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

        Ok((public, pairing_code, browser_cookie, csrf_token))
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

    /// Approve OAuth authorization from desktop using the 6-digit pairing code (supports scope narrowing).
    pub fn approve_oauth_by_desktop(
        &self,
        approval_id: &str,
        pairing_code_input: &str,
        granted_scopes: Vec<String>,
    ) -> std::result::Result<(), String> {
        let now = Utc::now();
        let mut map = self
            .pending_approvals
            .lock()
            .expect("pending_approvals poisoned");
        let entry = map
            .get_mut(approval_id)
            .ok_or_else(|| "Authorization request not found or expired".to_string())?;

        if entry.public.expires_at <= now {
            map.remove(approval_id);
            return Err("Authorization request expired".into());
        }
        if !matches!(entry.decision, ApprovalOutcome::Pending) {
            return Err("Authorization request already resolved".into());
        }

        let trimmed = pairing_code_input.trim();
        let code_matches: bool = trimmed
            .as_bytes()
            .ct_eq(entry.pairing_code.as_bytes())
            .into();
        if !code_matches {
            return Err("Pairing code mismatch; check the 6-digit code in your browser".into());
        }

        let final_scopes = sanitize_scopes(&granted_scopes);
        if final_scopes.is_empty() {
            return Err("At least one scope must be granted".into());
        }

        let redirect_url = self.issue_auth_code_for_entry(entry, final_scopes)?;
        entry.decision = ApprovalOutcome::Approved { redirect_url };
        Ok(())
    }

    /// Reject OAuth authorization from desktop.
    pub fn reject_oauth_by_desktop(&self, approval_id: &str) -> std::result::Result<(), String> {
        let mut map = self
            .pending_approvals
            .lock()
            .expect("pending_approvals poisoned");
        let entry = map
            .get_mut(approval_id)
            .ok_or_else(|| "Authorization request not found or expired".to_string())?;
        entry.decision = ApprovalOutcome::Denied {
            reason: "User rejected authorization on desktop".into(),
        };
        Ok(())
    }

    /// Browser status polling (strictly validates HttpOnly cookie).
    pub fn poll_authorization_status(
        &self,
        approval_id: &str,
        cookie_value: &str,
    ) -> std::result::Result<serde_json::Value, (u16, String)> {
        let now = Utc::now();
        let map = self
            .pending_approvals
            .lock()
            .expect("pending_approvals poisoned");
        let entry = map
            .get(approval_id)
            .ok_or_else(|| (404, "Authorization session not found or expired".to_string()))?;

        let cookie_ok: bool = cookie_value
            .as_bytes()
            .ct_eq(entry.browser_cookie.as_bytes())
            .into();
        if !cookie_ok {
            return Err((403, "Browser session validation failed".into()));
        }

        if entry.public.expires_at <= now {
            return Ok(serde_json::json!({ "status": "expired" }));
        }

        match &entry.decision {
            ApprovalOutcome::Pending => Ok(serde_json::json!({ "status": "pending" })),
            ApprovalOutcome::Approved { redirect_url } => Ok(serde_json::json!({
                "status": "approved",
                "redirect_url": redirect_url,
            })),
            ApprovalOutcome::Denied { reason } => Ok(serde_json::json!({
                "status": "denied",
                "reason": reason,
            })),
        }
    }

    /// Optional master passphrase fallback (off by default, locks globally after 5 failures).
    pub fn approve_oauth_by_passphrase(
        &self,
        approval_id: &str,
        cookie_value: &str,
        csrf_token: &str,
        passphrase_input: &str,
    ) -> std::result::Result<String, (u16, String)> {
        let (enabled, hash_opt) = {
            let cfg = self.config.read().expect("config poisoned");
            (cfg.passphrase_channel_enabled, cfg.passphrase_hash.clone())
        };
        if !enabled {
            return Err((403, "Passphrase fallback is disabled; confirm using the pairing code in Workport Desktop".into()));
        }
        let Some(encoded_hash) = hash_opt else {
            return Err((403, "Master passphrase is not configured".into()));
        };

        // Check global brute-force lock first
        {
            let guard = self.passphrase_guard.lock().expect("guard poisoned");
            guard.check_allowed().map_err(|msg| (429, msg))?;
        }

        // Verify browser session cookie and CSRF token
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
            return Err((410, "Authorization request expired".into()));
        }
        if !matches!(entry.decision, ApprovalOutcome::Pending) {
            return Err((409, "Authorization request already resolved".into()));
        }

        // Verify Argon2id master passphrase
        if !passphrase::verify_passphrase(passphrase_input, &encoded_hash) {
            let mut guard = self.passphrase_guard.lock().expect("guard poisoned");
            guard.record_failure();
            let remaining = PassphraseGuard::MAX_ATTEMPTS.saturating_sub(guard.failed_attempts);
            let msg = if guard.locked {
                "Locked after 5 failed passphrase attempts; unlock in Workport Desktop".to_string()
            } else {
                format!("Incorrect passphrase ({remaining} attempts remaining)")
            };
            return Err((401, msg));
        }

        // Passphrase valid: reset failure counter and issue authorization code
        {
            let mut guard = self.passphrase_guard.lock().expect("guard poisoned");
            guard.reset();
        }
        let scopes = entry.public.requested_scopes.clone();
        let redirect_url = self
            .issue_auth_code_for_entry(entry, scopes)
            .map_err(|e| (500, e))?;
        entry.decision = ApprovalOutcome::Approved {
            redirect_url: redirect_url.clone(),
        };
        Ok(redirect_url)
    }

    pub fn passphrase_guard_status(&self) -> PassphraseGuardStatus {
        self.passphrase_guard
            .lock()
            .expect("guard poisoned")
            .status()
    }

    pub fn unlock_passphrase_guard(&self) {
        self.passphrase_guard
            .lock()
            .expect("guard poisoned")
            .reset();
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

    /// OAuth 2.1 token endpoint supporting `authorization_code` (PKCE S256 + RFC 8707) and `refresh_token` rotation.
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
                            "refresh_token invalid, expired, or already rotated".into(),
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

                // Mandatory rotation: immediately revoke previous refresh_token
                let _ = self.db.revoke_oauth_token(&old_rec.id);

                self.mint_token_pair(&old_rec.client_id, &old_rec.scopes, &old_rec.resource)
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
                now + Duration::hours(1),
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
                now + Duration::days(30),
            )
            .map_err(|e| (500, "server_error".into(), e.to_string()))?;

        let _ = self.db.touch_oauth_client_last_used(client_id);

        Ok(serde_json::json!({
            "access_token": access_raw,
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": refresh_raw,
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

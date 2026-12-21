use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::auth::AuthIdentity;
use crate::config::{AppConfig, RulesConfig, WorkportPaths};
use crate::db::Database;
use crate::process::ProcessManager;
use crate::security::{ToolApprovalQueue, sanitize_args_for_audit};
use crate::tools::{execute_tool_with_policy, list_tool_definitions};

pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
pub const LATEST_PROTOCOL_VERSION: &str = "2025-06-18";

#[derive(Debug, Clone, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
}

impl JsonRpcResponse {
    pub fn ok(id: Option<Value>, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Option<Value>, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

/// MCP session bound to an authenticated identity (Token ID / OAuth Client ID).
#[derive(Debug, Clone)]
pub struct McpSession {
    pub session_id: String,
    pub actor_type: String,
    pub actor_id: String,
    pub protocol_version: String,
    pub last_active_at: DateTime<Utc>,
}

pub enum McpDispatchOutcome {
    Accepted,
    Response {
        body: JsonRpcResponse,
        new_session_id: Option<String>,
        protocol_version: String,
    },
    HttpError { status: u16, message: String },
}

pub struct McpRouter {
    config: Arc<RwLock<AppConfig>>,
    rules: Arc<RwLock<RulesConfig>>,
    paths: WorkportPaths,
    db: Arc<Database>,
    process_manager: Arc<ProcessManager>,
    approval_queue: Arc<ToolApprovalQueue>,
    sessions: Mutex<HashMap<String, McpSession>>,
}

impl McpRouter {
    const SESSION_TTL_HOURS: i64 = 24 * 30;

    pub fn new(
        config: Arc<RwLock<AppConfig>>,
        rules: Arc<RwLock<RulesConfig>>,
        paths: WorkportPaths,
        db: Arc<Database>,
        process_manager: Arc<ProcessManager>,
        approval_queue: Arc<ToolApprovalQueue>,
    ) -> Self {
        let mut initial_sessions = HashMap::new();
        if let Ok(records) = db.load_active_mcp_sessions(Self::SESSION_TTL_HOURS) {
            for rec in records {
                initial_sessions.insert(
                    rec.session_id.clone(),
                    McpSession {
                        session_id: rec.session_id,
                        actor_type: rec.actor_type,
                        actor_id: rec.actor_id,
                        protocol_version: rec.protocol_version,
                        last_active_at: rec.last_active_at,
                    },
                );
            }
        }
        Self {
            config,
            rules,
            paths,
            db,
            process_manager,
            approval_queue,
            sessions: Mutex::new(initial_sessions),
        }
    }

    pub fn validate_session(
        &self,
        session_id: &str,
        identity: &AuthIdentity,
    ) -> Result<McpSession, (u16, String)> {
        let now = Utc::now();
        let ttl = Duration::hours(Self::SESSION_TTL_HOURS);
        let (validated, expired_any) = {
            let mut map = self.sessions.lock().expect("sessions poisoned");
            let before = map.len();
            map.retain(|_, s| now - s.last_active_at < ttl);
            let expired_any = map.len() < before;

            let Some(sess) = map.get_mut(session_id) else {
                drop(map);
                if expired_any {
                    let _ = self.db.prune_expired_mcp_sessions(Self::SESSION_TTL_HOURS);
                }
                return Err((404, "Mcp-Session-Id not found or expired; please re-initialize".into()));
            };

            if sess.actor_type != identity.actor_type || sess.actor_id != identity.actor_id {
                return Err((403, "Mcp-Session-Id does not match the current authenticated identity".into()));
            }

            sess.last_active_at = now;
            (sess.clone(), expired_any)
        };

        if expired_any {
            let _ = self.db.prune_expired_mcp_sessions(Self::SESSION_TTL_HOURS);
        }
        let _ = self.db.touch_mcp_session(session_id, now);
        Ok(validated)
    }

    pub fn delete_session(&self, session_id: &str, identity: &AuthIdentity) -> bool {
        let removed = {
            let mut map = self.sessions.lock().expect("sessions poisoned");
            if let Some(sess) = map.get(session_id) {
                if sess.actor_type == identity.actor_type && sess.actor_id == identity.actor_id {
                    map.remove(session_id);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if removed {
            self.approval_queue.clear_session_grants(session_id);
            let _ = self.db.delete_mcp_session(session_id);
        }
        removed
    }

    pub async fn dispatch(
        &self,
        req: JsonRpcRequest,
        session_id_header: Option<&str>,
        identity: &AuthIdentity,
    ) -> McpDispatchOutcome {
        if req.jsonrpc != "2.0" {
            return McpDispatchOutcome::Response {
                body: JsonRpcResponse::err(req.id, -32600, "Invalid jsonrpc version"),
                new_session_id: None,
                protocol_version: LATEST_PROTOCOL_VERSION.to_string(),
            };
        }

        if req.method == "initialize" {
            let requested_version = req
                .params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(LATEST_PROTOCOL_VERSION);
            let negotiated = if SUPPORTED_PROTOCOL_VERSIONS.contains(&requested_version) {
                requested_version.to_string()
            } else {
                LATEST_PROTOCOL_VERSION.to_string()
            };

            let new_sid = format!("wp_sess_{}", Uuid::new_v4().simple());
            let now = Utc::now();
            {
                let mut map = self.sessions.lock().expect("sessions poisoned");
                map.insert(
                    new_sid.clone(),
                    McpSession {
                        session_id: new_sid.clone(),
                        actor_type: identity.actor_type.clone(),
                        actor_id: identity.actor_id.clone(),
                        protocol_version: negotiated.clone(),
                        last_active_at: now,
                    },
                );
            }
            let _ = self.db.upsert_mcp_session(
                &new_sid,
                &identity.actor_type,
                &identity.actor_id,
                &negotiated,
                now,
            );

            let result = json!({
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {
                        "listChanged": false
                    }
                },
                "serverInfo": {
                    "name": "workport",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "instructions": "You are connected to the local development environment via Workport. Follow these core rules:\n1. On the first turn involving a local project, call get_environment_info to get allowed paths, toolchains, Git status, memory index, and the scope-filtered playbook (pass include_playbook: true for full details).\n2. For memory, use kebab-case buckets (pref-global / env-local / project-<name>), load selectively, keep notes concise (point to repo docs like AGENTS.md rather than copying them), merge before creating, and never store secrets or temporary TODOs; source: user overrides source: agent.\n3. Use list_directory for tree structure, find_files to locate files by name/glob, and search_code (Rust regex, no lookaround) before reading line ranges with read_file; prefer edit_file for changes, use start_background_process for long-running tasks, and avoid sleep-polling loops in run_command.\n4. Writes, commands, and memory edits may be blocked by policy or trigger desktop approval. If denied by policy, rejected, or timed out, explain what was blocked and wait for the user instead of silently rewriting commands to bypass it."
            });

            return McpDispatchOutcome::Response {
                body: JsonRpcResponse::ok(req.id, result),
                new_session_id: Some(new_sid),
                protocol_version: negotiated,
            };
        }

        let protocol_version = if let Some(sid) = session_id_header {
            match self.validate_session(sid, identity) {
                Ok(sess) => sess.protocol_version,
                Err((status, message)) => {
                    return McpDispatchOutcome::HttpError { status, message };
                }
            }
        } else {
            LATEST_PROTOCOL_VERSION.to_string()
        };

        if req.method.starts_with("notifications/") {
            return McpDispatchOutcome::Accepted;
        }

        match req.method.as_str() {
            "ping" => McpDispatchOutcome::Response {
                body: JsonRpcResponse::ok(req.id, json!({})),
                new_session_id: None,
                protocol_version,
            },
            "tools/list" => {
                let tools = list_tool_definitions();
                McpDispatchOutcome::Response {
                    body: JsonRpcResponse::ok(req.id, json!({ "tools": tools })),
                    new_session_id: None,
                    protocol_version,
                }
            }
            "tools/call" => {
                let started = std::time::Instant::now();
                let tool_name = req
                    .params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let arguments = req
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                let cfg_snapshot = self.config.read().expect("config poisoned").clone();
                let rules_snapshot = self.rules.read().expect("rules poisoned").clone();

                let outcome = execute_tool_with_policy(
                    tool_name,
                    &arguments,
                    identity,
                    session_id_header,
                    &cfg_snapshot,
                    &rules_snapshot,
                    &self.paths,
                    &self.process_manager,
                    &self.approval_queue,
                )
                .await;

                let elapsed_ms = started.elapsed().as_millis() as i64;
                let sanitized_args = sanitize_args_for_audit(&arguments);
                let _ = self.db.append_audit_log(
                    &identity.actor_type,
                    &identity.actor_id,
                    session_id_header,
                    tool_name,
                    &sanitized_args,
                    &outcome.decision_label,
                    if outcome.is_error { "error" } else { "ok" },
                    Some(elapsed_ms),
                    outcome.error_summary.as_deref(),
                );
                let _ = self.db.prune_audit_logs(5000);

                McpDispatchOutcome::Response {
                    body: JsonRpcResponse::ok(req.id, outcome.mcp_result),
                    new_session_id: None,
                    protocol_version,
                }
            }
            other => McpDispatchOutcome::Response {
                body: JsonRpcResponse::err(req.id, -32601, format!("Unsupported method: {other}")),
                new_session_id: None,
                protocol_version,
            },
        }
    }
}

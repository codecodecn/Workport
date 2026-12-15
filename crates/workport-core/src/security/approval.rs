use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;
use uuid::Uuid;

/// Pending tool call approval request pushed to the desktop UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingToolApproval {
    pub approval_id: String,
    pub tool_name: String,
    pub actor_type: String,
    pub actor_id: String,
    pub session_id: Option<String>,
    pub summary: String,
    pub sanitized_args: String,
    pub reason: String,
    pub allow_session_grant: bool,
    pub allow_permanent_grant: bool,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// User approval decision submitted from the desktop UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Reject,
    AllowOnce,
    AllowSession,
    AllowPermanent,
}

pub type ToolApprovalCallback = Arc<dyn Fn(PendingToolApproval) + Send + Sync>;

struct WaitingApproval {
    public: PendingToolApproval,
    session_grant_key: Option<String>,
    tx: oneshot::Sender<ApprovalDecision>,
}

/// Async tool approval queue with timeout, session-scoped grants, and Kill Switch rejection.
pub struct ToolApprovalQueue {
    waiting: Mutex<HashMap<String, WaitingApproval>>,
    /// Session-scoped grants bound to Mcp-Session-Id (session_id -> set of grant_key).
    session_grants: Mutex<HashMap<String, HashSet<String>>>,
    on_pending: RwLock<Option<ToolApprovalCallback>>,
}

impl Default for ToolApprovalQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl ToolApprovalQueue {
    pub fn new() -> Self {
        Self {
            waiting: Mutex::new(HashMap::new()),
            session_grants: Mutex::new(HashMap::new()),
            on_pending: RwLock::new(None),
        }
    }

    pub fn set_on_pending_callback(&self, cb: ToolApprovalCallback) {
        *self.on_pending.write().expect("on_pending poisoned") = Some(cb);
    }

    /// Check whether the current Mcp-Session-Id already has a session-level grant.
    pub fn has_session_grant(&self, session_id: Option<&str>, grant_key: &str) -> bool {
        let Some(sid) = session_id else {
            return false;
        };
        self.session_grants
            .lock()
            .expect("session_grants poisoned")
            .get(sid)
            .map(|set| set.contains(grant_key))
            .unwrap_or(false)
    }

    /// Clear session-level grants when a session is terminated.
    pub fn clear_session_grants(&self, session_id: &str) {
        self.session_grants
            .lock()
            .expect("session_grants poisoned")
            .remove(session_id);
    }

    pub fn list_pending(&self) -> Vec<PendingToolApproval> {
        let now = Utc::now();
        let map = self.waiting.lock().expect("waiting poisoned");
        map.values()
            .filter(|w| w.public.expires_at > now)
            .map(|w| w.public.clone())
            .collect()
    }

    /// Wait for desktop user approval; automatically rejects on timeout.
    #[allow(clippy::too_many_arguments)]
    pub async fn request_approval(
        &self,
        tool_name: &str,
        actor_type: &str,
        actor_id: &str,
        session_id: Option<String>,
        summary: String,
        sanitized_args: String,
        reason: String,
        allow_session_grant: bool,
        allow_permanent_grant: bool,
        session_grant_key: Option<String>,
        timeout_secs: u64,
    ) -> ApprovalDecision {
        // Check for an existing session-level grant first
        if allow_session_grant {
            if let Some(ref key) = session_grant_key {
                if self.has_session_grant(session_id.as_deref(), key) {
                    return ApprovalDecision::AllowSession;
                }
            }
        }

        let approval_id = Uuid::new_v4().to_string();
        let now = Utc::now();
        let public = PendingToolApproval {
            approval_id: approval_id.clone(),
            tool_name: tool_name.to_string(),
            actor_type: actor_type.to_string(),
            actor_id: actor_id.to_string(),
            session_id,
            summary,
            sanitized_args,
            reason,
            allow_session_grant,
            allow_permanent_grant,
            created_at: now,
            expires_at: now + Duration::seconds(timeout_secs as i64),
        };

        let (tx, rx) = oneshot::channel();
        {
            let mut map = self.waiting.lock().expect("waiting poisoned");
            map.insert(
                approval_id.clone(),
                WaitingApproval {
                    public: public.clone(),
                    session_grant_key,
                    tx,
                },
            );
        }

        if let Some(cb) = self.on_pending.read().expect("on_pending poisoned").as_ref() {
            cb(public);
        }

        match tokio::time::timeout(StdDuration::from_secs(timeout_secs), rx).await {
            Ok(Ok(decision)) => decision,
            _ => {
                self.waiting
                    .lock()
                    .expect("waiting poisoned")
                    .remove(&approval_id);
                ApprovalDecision::Reject
            }
        }
    }

    /// Submit an approval decision from the desktop UI.
    pub fn resolve_approval(
        &self,
        approval_id: &str,
        decision: ApprovalDecision,
    ) -> Result<PendingToolApproval, String> {
        let entry = self
            .waiting
            .lock()
            .expect("waiting poisoned")
            .remove(approval_id)
            .ok_or_else(|| "Approval request not found, already resolved, or expired".to_string())?;

        let final_decision = match decision {
            ApprovalDecision::AllowSession if !entry.public.allow_session_grant => {
                ApprovalDecision::AllowOnce
            }
            ApprovalDecision::AllowPermanent if !entry.public.allow_permanent_grant => {
                ApprovalDecision::AllowOnce
            }
            other => other,
        };

        if final_decision == ApprovalDecision::AllowSession {
            if let (Some(sid), Some(grant_key)) = (
                entry.public.session_id.as_ref(),
                entry.session_grant_key.as_ref(),
            ) {
                self.session_grants
                    .lock()
                    .expect("session_grants poisoned")
                    .entry(sid.clone())
                    .or_default()
                    .insert(grant_key.clone());
            }
        }

        let public = entry.public.clone();
        let _ = entry.tx.send(final_decision);
        Ok(public)
    }

    /// Kill Switch triggered: immediately reject all queued approval requests.
    pub fn reject_all_pending(&self) -> usize {
        let mut map = self.waiting.lock().expect("waiting poisoned");
        let count = map.len();
        for (_, item) in map.drain() {
            let _ = item.tx.send(ApprovalDecision::Reject);
        }
        count
    }
}

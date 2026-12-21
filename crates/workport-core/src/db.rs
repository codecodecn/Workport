use std::path::Path;
use std::sync::Mutex;

use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

use crate::error::Result;

/// Bearer token metadata record (never returns raw tokens or hashes).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BearerTokenRecord {
    pub id: String,
    pub name: String,
    pub token_prefix: String,
    pub scopes: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked: bool,
}

/// Registered OAuth 2.1 client record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClientRecord {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

/// OAuth 2.1 Access/Refresh token record (only HMAC-SHA256 stored locally).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthTokenRecord {
    pub id: String,
    pub client_id: String,
    pub token_type: String, // "access" | "refresh"
    pub scopes: Vec<String>,
    pub resource: String,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub revoked: bool,
}

/// Audit log entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub id: i64,
    pub timestamp: DateTime<Utc>,
    pub actor_type: String,
    pub actor_id: String,
    pub session_id: Option<String>,
    pub tool_name: String,
    pub sanitized_args: String,
    pub decision: String,
    pub status: String,
    pub duration_ms: Option<i64>,
    pub error_summary: Option<String>,
}

/// Persisted MCP session record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpSessionRecord {
    pub session_id: String,
    pub actor_type: String,
    pub actor_id: String,
    pub protocol_version: String,
    pub last_active_at: DateTime<Utc>,
}

/// SQLite (WAL mode) store for Bearer tokens, OAuth clients/tokens, and audit logs.
pub struct Database {
    conn: Mutex<Connection>,
}

impl Database {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        let db = Self {
            conn: Mutex::new(conn),
        };
        db.init_schema()?;
        Ok(db)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let db = Self {
            conn: Mutex::new(conn),
        };
        db.init_schema()?;
        Ok(db)
    }

    fn init_schema(&self) -> Result<()> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS bearer_tokens (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                token_prefix TEXT NOT NULL,
                token_hmac TEXT NOT NULL UNIQUE,
                scopes_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_used_at TEXT,
                revoked INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS oauth_clients (
                client_id TEXT PRIMARY KEY,
                client_name TEXT NOT NULL,
                redirect_uris_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_used_at TEXT
            );

            CREATE TABLE IF NOT EXISTS oauth_tokens (
                id TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                token_type TEXT NOT NULL,
                token_hmac TEXT NOT NULL UNIQUE,
                scopes_json TEXT NOT NULL,
                resource TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY(client_id) REFERENCES oauth_clients(client_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                actor_type TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                session_id TEXT,
                tool_name TEXT NOT NULL,
                sanitized_args TEXT NOT NULL,
                decision TEXT NOT NULL,
                status TEXT NOT NULL,
                duration_ms INTEGER,
                error_summary TEXT
            );

            CREATE TABLE IF NOT EXISTS mcp_sessions (
                session_id TEXT PRIMARY KEY,
                actor_type TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                protocol_version TEXT NOT NULL,
                last_active_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_audit_logs_tool ON audit_logs(tool_name);
            CREATE INDEX IF NOT EXISTS idx_oauth_tokens_client ON oauth_tokens(client_id);
            CREATE INDEX IF NOT EXISTS idx_mcp_sessions_last_active ON mcp_sessions(last_active_at);
            ",
        )?;

        // Idempotent migration for existing databases created before error_summary was added.
        let has_error_summary: bool = {
            let mut stmt = conn.prepare("PRAGMA table_info(audit_logs)")?;
            let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
            cols.filter_map(|c| c.ok()).any(|name| name == "error_summary")
        };
        if !has_error_summary {
            conn.execute("ALTER TABLE audit_logs ADD COLUMN error_summary TEXT", [])?;
        }

        Ok(())
    }

    // ---- Bearer Tokens ----

    pub fn insert_bearer_token(
        &self,
        id: &str,
        name: &str,
        token_prefix: &str,
        token_hmac: &str,
        scopes: &[String],
    ) -> Result<()> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let now = Utc::now().to_rfc3339();
        let scopes_json = serde_json::to_string(scopes)?;
        conn.execute(
            "INSERT INTO bearer_tokens (id, name, token_prefix, token_hmac, scopes_json, created_at, revoked)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)",
            params![id, name, token_prefix, token_hmac, scopes_json, now],
        )?;
        Ok(())
    }

    pub fn list_bearer_tokens(&self) -> Result<Vec<BearerTokenRecord>> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, name, token_prefix, scopes_json, created_at, last_used_at, revoked
             FROM bearer_tokens ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], map_bearer_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn find_active_bearer_by_hmac(&self, token_hmac: &str) -> Result<Option<BearerTokenRecord>> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, name, token_prefix, scopes_json, created_at, last_used_at, revoked
             FROM bearer_tokens WHERE token_hmac = ?1 AND revoked = 0",
        )?;
        let mut rows = stmt.query_map(params![token_hmac], map_bearer_row)?;
        if let Some(record) = rows.next() {
            return Ok(Some(record?));
        }
        Ok(None)
    }

    pub fn touch_bearer_last_used(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE bearer_tokens SET last_used_at = ?1 WHERE id = ?2",
            params![now, id],
        )?;
        Ok(())
    }

    pub fn revoke_bearer_token(&self, id: &str) -> Result<bool> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let affected = conn.execute(
            "UPDATE bearer_tokens SET revoked = 1 WHERE id = ?1",
            params![id],
        )?;
        Ok(affected > 0)
    }

    // ---- OAuth 2.1 Clients & Tokens ----

    pub fn insert_oauth_client(
        &self,
        client_id: &str,
        client_name: &str,
        redirect_uris: &[String],
    ) -> Result<OAuthClientRecord> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let uris_json = serde_json::to_string(redirect_uris)?;
        conn.execute(
            "INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![client_id, client_name, uris_json, now_str],
        )?;
        Ok(OAuthClientRecord {
            client_id: client_id.to_string(),
            client_name: client_name.to_string(),
            redirect_uris: redirect_uris.to_vec(),
            created_at: now,
            last_used_at: None,
        })
    }

    pub fn find_oauth_client(&self, client_id: &str) -> Result<Option<OAuthClientRecord>> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT client_id, client_name, redirect_uris_json, created_at, last_used_at
             FROM oauth_clients WHERE client_id = ?1",
        )?;
        let mut rows = stmt.query_map(params![client_id], map_oauth_client_row)?;
        if let Some(rec) = rows.next() {
            return Ok(Some(rec?));
        }
        Ok(None)
    }

    pub fn list_oauth_clients(&self) -> Result<Vec<OAuthClientRecord>> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT client_id, client_name, redirect_uris_json, created_at, last_used_at
             FROM oauth_clients ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], map_oauth_client_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn touch_oauth_client_last_used(&self, client_id: &str) -> Result<()> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE oauth_clients SET last_used_at = ?1 WHERE client_id = ?2",
            params![now, client_id],
        )?;
        Ok(())
    }

    /// Revoke and delete an OAuth client (ON DELETE CASCADE removes associated tokens).
    pub fn delete_oauth_client(&self, client_id: &str) -> Result<bool> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let affected = conn.execute(
            "DELETE FROM oauth_clients WHERE client_id = ?1",
            params![client_id],
        )?;
        Ok(affected > 0)
    }

    /// Prune orphan DCR clients that were never authorized within the given hours.
    pub fn prune_unused_oauth_clients(&self, older_than_hours: i64) -> Result<usize> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let cutoff = (Utc::now() - Duration::hours(older_than_hours)).to_rfc3339();
        let deleted = conn.execute(
            "DELETE FROM oauth_clients WHERE last_used_at IS NULL AND created_at < ?1",
            params![cutoff],
        )?;
        Ok(deleted)
    }

    pub fn insert_oauth_token(
        &self,
        id: &str,
        client_id: &str,
        token_type: &str,
        token_hmac: &str,
        scopes: &[String],
        resource: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<()> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let now = Utc::now().to_rfc3339();
        let scopes_json = serde_json::to_string(scopes)?;
        conn.execute(
            "INSERT INTO oauth_tokens
             (id, client_id, token_type, token_hmac, scopes_json, resource, expires_at, created_at, revoked)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)",
            params![
                id,
                client_id,
                token_type,
                token_hmac,
                scopes_json,
                resource,
                expires_at.to_rfc3339(),
                now
            ],
        )?;
        Ok(())
    }

    pub fn find_active_oauth_token_by_hmac(
        &self,
        token_type: &str,
        token_hmac: &str,
    ) -> Result<Option<OAuthTokenRecord>> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, client_id, token_type, scopes_json, resource, expires_at, created_at, revoked
             FROM oauth_tokens WHERE token_type = ?1 AND token_hmac = ?2 AND revoked = 0",
        )?;
        let mut rows = stmt.query_map(params![token_type, token_hmac], map_oauth_token_row)?;
        if let Some(rec) = rows.next() {
            let rec = rec?;
            if rec.expires_at > Utc::now() {
                return Ok(Some(rec));
            }
        }
        Ok(None)
    }

    pub fn revoke_oauth_token(&self, id: &str) -> Result<bool> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let affected = conn.execute(
            "UPDATE oauth_tokens SET revoked = 1 WHERE id = ?1",
            params![id],
        )?;
        Ok(affected > 0)
    }

    /// Extend an active OAuth token's expiration (sliding renewal for refresh tokens).
    pub fn extend_oauth_token_expiry(&self, id: &str, expires_at: DateTime<Utc>) -> Result<bool> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let affected = conn.execute(
            "UPDATE oauth_tokens SET expires_at = ?1 WHERE id = ?2 AND revoked = 0",
            params![expires_at.to_rfc3339(), id],
        )?;
        Ok(affected > 0)
    }

    /// Prune expired or revoked OAuth tokens to prevent unbounded table growth.
    pub fn prune_expired_oauth_tokens(&self) -> Result<usize> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let now = Utc::now().to_rfc3339();
        let deleted = conn.execute(
            "DELETE FROM oauth_tokens WHERE revoked = 1 OR expires_at < ?1",
            params![now],
        )?;
        Ok(deleted)
    }

    // ---- Audit Logs ----

    pub fn append_audit_log(
        &self,
        actor_type: &str,
        actor_id: &str,
        session_id: Option<&str>,
        tool_name: &str,
        sanitized_args: &str,
        decision: &str,
        status: &str,
        duration_ms: Option<i64>,
        error_summary: Option<&str>,
    ) -> Result<i64> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO audit_logs
             (timestamp, actor_type, actor_id, session_id, tool_name, sanitized_args, decision, status, duration_ms, error_summary)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                now,
                actor_type,
                actor_id,
                session_id,
                tool_name,
                sanitized_args,
                decision,
                status,
                duration_ms,
                error_summary
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_recent_audit_logs(&self, limit: i64) -> Result<Vec<AuditLogEntry>> {
        self.list_audit_logs_page(limit, None)
    }

    pub fn list_audit_logs_page(
        &self,
        limit: i64,
        before_id: Option<i64>,
    ) -> Result<Vec<AuditLogEntry>> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<AuditLogEntry> {
            let ts: String = row.get(1)?;
            Ok(AuditLogEntry {
                id: row.get(0)?,
                timestamp: parse_utc(&ts),
                actor_type: row.get(2)?,
                actor_id: row.get(3)?,
                session_id: row.get(4)?,
                tool_name: row.get(5)?,
                sanitized_args: row.get(6)?,
                decision: row.get(7)?,
                status: row.get(8)?,
                duration_ms: row.get(9)?,
                error_summary: row.get(10)?,
            })
        };

        let mut out = Vec::new();
        if let Some(cursor) = before_id {
            let mut stmt = conn.prepare(
                "SELECT id, timestamp, actor_type, actor_id, session_id, tool_name, sanitized_args, decision, status, duration_ms, error_summary
                 FROM audit_logs WHERE id < ?1 ORDER BY id DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![cursor, limit], map_row)?;
            for item in rows {
                out.push(item?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, timestamp, actor_type, actor_id, session_id, tool_name, sanitized_args, decision, status, duration_ms, error_summary
                 FROM audit_logs ORDER BY id DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit], map_row)?;
            for item in rows {
                out.push(item?);
            }
        }
        Ok(out)
    }

    /// Retain the most recent max_rows audit logs and prune older entries.
    pub fn prune_audit_logs(&self, max_rows: i64) -> Result<usize> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let deleted = conn.execute(
            "DELETE FROM audit_logs WHERE id NOT IN (
                SELECT id FROM audit_logs ORDER BY id DESC LIMIT ?1
            )",
            params![max_rows],
        )?;
        Ok(deleted)
    }

    // ---- MCP Sessions ----

    pub fn upsert_mcp_session(
        &self,
        session_id: &str,
        actor_type: &str,
        actor_id: &str,
        protocol_version: &str,
        last_active_at: DateTime<Utc>,
    ) -> Result<()> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        conn.execute(
            "INSERT INTO mcp_sessions (session_id, actor_type, actor_id, protocol_version, last_active_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(session_id) DO UPDATE SET
                actor_type = excluded.actor_type,
                actor_id = excluded.actor_id,
                protocol_version = excluded.protocol_version,
                last_active_at = excluded.last_active_at",
            params![
                session_id,
                actor_type,
                actor_id,
                protocol_version,
                last_active_at.to_rfc3339()
            ],
        )?;
        Ok(())
    }

    pub fn load_active_mcp_sessions(&self, ttl_hours: i64) -> Result<Vec<McpSessionRecord>> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let cutoff = (Utc::now() - Duration::hours(ttl_hours)).to_rfc3339();
        let _ = conn.execute(
            "DELETE FROM mcp_sessions WHERE last_active_at < ?1",
            params![cutoff],
        );
        let mut stmt = conn.prepare(
            "SELECT session_id, actor_type, actor_id, protocol_version, last_active_at
             FROM mcp_sessions",
        )?;
        let rows = stmt.query_map([], |row| {
            let last_active_str: String = row.get(4)?;
            Ok(McpSessionRecord {
                session_id: row.get(0)?,
                actor_type: row.get(1)?,
                actor_id: row.get(2)?,
                protocol_version: row.get(3)?,
                last_active_at: parse_utc(&last_active_str),
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn touch_mcp_session(&self, session_id: &str, last_active_at: DateTime<Utc>) -> Result<()> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        conn.execute(
            "UPDATE mcp_sessions SET last_active_at = ?1 WHERE session_id = ?2",
            params![last_active_at.to_rfc3339(), session_id],
        )?;
        Ok(())
    }

    pub fn delete_mcp_session(&self, session_id: &str) -> Result<bool> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let affected = conn.execute(
            "DELETE FROM mcp_sessions WHERE session_id = ?1",
            params![session_id],
        )?;
        Ok(affected > 0)
    }

    pub fn prune_expired_mcp_sessions(&self, ttl_hours: i64) -> Result<usize> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let cutoff = (Utc::now() - Duration::hours(ttl_hours)).to_rfc3339();
        let deleted = conn.execute(
            "DELETE FROM mcp_sessions WHERE last_active_at < ?1",
            params![cutoff],
        )?;
        Ok(deleted)
    }
}

fn parse_utc(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

fn map_bearer_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BearerTokenRecord> {
    let scopes_json: String = row.get(3)?;
    let created_str: String = row.get(4)?;
    let last_used_str: Option<String> = row.get(5)?;
    let revoked_int: i64 = row.get(6)?;
    Ok(BearerTokenRecord {
        id: row.get(0)?,
        name: row.get(1)?,
        token_prefix: row.get(2)?,
        scopes: serde_json::from_str(&scopes_json).unwrap_or_default(),
        created_at: parse_utc(&created_str),
        last_used_at: last_used_str.map(|s| parse_utc(&s)),
        revoked: revoked_int != 0,
    })
}

fn map_oauth_client_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<OAuthClientRecord> {
    let uris_json: String = row.get(2)?;
    let created_str: String = row.get(3)?;
    let last_used_str: Option<String> = row.get(4)?;
    Ok(OAuthClientRecord {
        client_id: row.get(0)?,
        client_name: row.get(1)?,
        redirect_uris: serde_json::from_str(&uris_json).unwrap_or_default(),
        created_at: parse_utc(&created_str),
        last_used_at: last_used_str.map(|s| parse_utc(&s)),
    })
}

fn map_oauth_token_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<OAuthTokenRecord> {
    let scopes_json: String = row.get(3)?;
    let expires_str: String = row.get(5)?;
    let created_str: String = row.get(6)?;
    let revoked_int: i64 = row.get(7)?;
    Ok(OAuthTokenRecord {
        id: row.get(0)?,
        client_id: row.get(1)?,
        token_type: row.get(2)?,
        scopes: serde_json::from_str(&scopes_json).unwrap_or_default(),
        resource: row.get(4)?,
        expires_at: parse_utc(&expires_str),
        created_at: parse_utc(&created_str),
        revoked: revoked_int != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::{InMemorySecretProvider, SecretProvider, hmac_sha256_hex};

    #[test]
    fn bearer_token_hmac_and_audit_prune() {
        let db = Database::open_in_memory().unwrap();
        let key = InMemorySecretProvider::random()
            .get_or_create_hmac_key()
            .unwrap();
        let raw_token = "wp_live_test_secret_value";
        let token_hmac = hmac_sha256_hex(&key, raw_token.as_bytes());

        db.insert_bearer_token(
            "tok-1",
            "Local Test",
            "wp_live_test",
            &token_hmac,
            &["tools:read".into()],
        )
        .unwrap();

        let found = db.find_active_bearer_by_hmac(&token_hmac).unwrap();
        assert!(found.is_some());
        assert_eq!(found.unwrap().name, "Local Test");

        assert!(db.revoke_bearer_token("tok-1").unwrap());
        assert!(db.find_active_bearer_by_hmac(&token_hmac).unwrap().is_none());

        for i in 0..5 {
            db.append_audit_log(
                "bearer",
                "tok-1",
                Some("sess-1"),
                "read_file",
                &format!("{{\"idx\":{i}}}"),
                "allow",
                "ok",
                Some(12),
                None,
            )
            .unwrap();
        }
        let deleted = db.prune_audit_logs(2).unwrap();
        assert_eq!(deleted, 3);
    }

    #[test]
    fn oauth_client_cascade_deletes_tokens() {
        let db = Database::open_in_memory().unwrap();
        db.insert_oauth_client("cli-1", "ChatGPT", &["https://chatgpt.com/cb".into()])
            .unwrap();
        db.insert_oauth_token(
            "ot-1",
            "cli-1",
            "access",
            "hmac-abc",
            &["tools:read".into()],
            "https://dev.example.com/mcp",
            Utc::now() + Duration::hours(1),
        )
        .unwrap();

        assert!(
            db.find_active_oauth_token_by_hmac("access", "hmac-abc")
                .unwrap()
                .is_some()
        );
        assert!(db.delete_oauth_client("cli-1").unwrap());
        assert!(
            db.find_active_oauth_token_by_hmac("access", "hmac-abc")
                .unwrap()
                .is_none()
        );
    }
}

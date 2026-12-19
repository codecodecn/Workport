pub mod fs_tools;
pub mod http_tool;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::auth::{
    AuthIdentity, SCOPE_MEMORY_READ, SCOPE_MEMORY_WRITE, SCOPE_TOOLS_EXEC, SCOPE_TOOLS_NETWORK,
    SCOPE_TOOLS_READ, SCOPE_TOOLS_WRITE,
};
use crate::config::{AppConfig, RulesConfig, WorkportPaths};
use crate::memory;
use crate::process::{DEFAULT_CMD_TIMEOUT_SECS, ProcessManager};
use crate::security::{
    ApprovalDecision, PathGuard, PolicyContext, PolicyDecision, ToolApprovalQueue,
    evaluate_policy, sanitize_args_for_audit, sanitize_error_for_audit,
};

/// Explicitly declare all 4 MCP Tool Annotation hints instead of relying on protocol defaults.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolAnnotations {
    pub read_only_hint: bool,
    pub destructive_hint: bool,
    pub idempotent_hint: bool,
    pub open_world_hint: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    pub annotations: ToolAnnotations,
}

pub struct ToolExecutionOutcome {
    pub mcp_result: Value,
    pub decision_label: String,
    pub is_error: bool,
    pub error_summary: Option<String>,
}

/// Schemas and explicit 4-field annotations for all 18 MCP tools.
pub fn list_tool_definitions() -> Vec<ToolDefinition> {
    vec![
        // ---- Core 8 Tools ----
        ToolDefinition {
            name: "list_directory".into(),
            description: "Browse directory tree structure under a path with depth limits (automatically filtering .git, node_modules, build artifacts, and blocked paths). Use find_files instead when locating specific files by name or extension.".into(),
            input_schema: json!({
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": { "type": "string", "description": "Directory path" },
                    "max_depth": { "type": "integer", "minimum": 1, "maximum": 10, "default": 3 },
                    "max_entries": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 200 },
                    "include_hidden": { "type": "boolean", "default": false }
                }
            }),
            annotations: ToolAnnotations {
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: false,
            },
        },
        ToolDefinition {
            name: "search_code".into(),
            description: "Full-text search by keyword or regex across a directory, returning file paths, line numbers, and context while skipping binaries and blocked paths. When is_regex is true, uses Rust regex syntax (lookaround like (?=...) / (?!...) is not supported).".into(),
            input_schema: json!({
                "type": "object",
                "required": ["path", "query"],
                "properties": {
                    "path": { "type": "string" },
                    "query": { "type": "string" },
                    "is_regex": { "type": "boolean", "default": false },
                    "glob": { "type": "string" },
                    "context_lines": { "type": "integer", "minimum": 0, "maximum": 10, "default": 2 },
                    "max_results": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 }
                }
            }),
            annotations: ToolAnnotations {
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: false,
            },
        },
        ToolDefinition {
            name: "find_files".into(),
            description: "Find files matching a filename or glob pattern (e.g., **/*.test.ts, *config*). Prefer over list_directory when locating specific files.".into(),
            input_schema: json!({
                "type": "object",
                "required": ["path", "pattern"],
                "properties": {
                    "path": { "type": "string" },
                    "pattern": { "type": "string" },
                    "max_results": { "type": "integer", "minimum": 1, "maximum": 500, "default": 200 }
                }
            }),
            annotations: ToolAnnotations {
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: false,
            },
        },
        ToolDefinition {
            name: "read_file".into(),
            description: "Read a text file in line ranges; rejects binary files and caps response size.".into(),
            input_schema: json!({
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": { "type": "string" },
                    "start_line": { "type": "integer", "minimum": 1 },
                    "end_line": { "type": "integer", "minimum": 1 }
                }
            }),
            annotations: ToolAnnotations {
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: false,
            },
        },
        ToolDefinition {
            name: "edit_file".into(),
            description: "Apply targeted search/replace edits to a file (unique old_text match required by default) and return a unified diff.".into(),
            input_schema: json!({
                "type": "object",
                "required": ["path", "edits"],
                "properties": {
                    "path": { "type": "string" },
                    "edits": {
                        "type": "array",
                        "minItems": 1,
                        "items": {
                            "type": "object",
                            "required": ["old_text", "new_text"],
                            "properties": {
                                "old_text": { "type": "string" },
                                "new_text": { "type": "string" },
                                "replace_all": { "type": "boolean", "default": false }
                            }
                        }
                    }
                }
            }),
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: true,
                idempotent_hint: false,
                open_world_hint: false,
            },
        },
        ToolDefinition {
            name: "write_file".into(),
            description: "Create a new file (creating parent directories automatically) or overwrite an existing file (requires overwrite: true).".into(),
            input_schema: json!({
                "type": "object",
                "required": ["path", "content"],
                "properties": {
                    "path": { "type": "string" },
                    "content": { "type": "string" },
                    "overwrite": { "type": "boolean", "default": false }
                }
            }),
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: true,
                idempotent_hint: true,
                open_world_hint: false,
            },
        },
        ToolDefinition {
            name: "manage_file".into(),
            description: "Move, rename, or delete (moves to OS trash by default) files or directories inside allowed paths.".into(),
            input_schema: json!({
                "type": "object",
                "required": ["action", "source_path"],
                "properties": {
                    "action": { "type": "string", "enum": ["move", "rename", "delete"] },
                    "source_path": { "type": "string" },
                    "destination_path": { "type": "string" },
                    "recursive": { "type": "boolean", "default": false }
                }
            }),
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: true,
                idempotent_hint: false,
                open_world_hint: false,
            },
        },
        ToolDefinition {
            name: "run_command".into(),
            description: "Run a short-lived shell command (up to 120s) for builds, tests, lint, or Git. Avoid long sleep-polling loops here; use start_background_process + read_process_logs for long-running tasks or services.".into(),
            input_schema: json!({
                "type": "object",
                "required": ["command"],
                "properties": {
                    "command": { "type": "string" },
                    "cwd": { "type": "string" },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 120, "default": 30 }
                }
            }),
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: true,
                idempotent_hint: false,
                open_world_hint: true,
            },
        },
        // ---- Productivity & Diagnostics (6) ----
        ToolDefinition {
            name: "start_background_process".into(),
            description: "Start a long-running background process (e.g., dev server or watcher) and return its process_id immediately.".into(),
            input_schema: json!({
                "type": "object",
                "required": ["command"],
                "properties": {
                    "command": { "type": "string" },
                    "cwd": { "type": "string" },
                    "label": { "type": "string" }
                }
            }),
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: true,
                idempotent_hint: false,
                open_world_hint: true,
            },
        },
        ToolDefinition {
            name: "list_processes".into(),
            description: "List all Workport-managed background processes with status, exit code, and command.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {}
            }),
            annotations: ToolAnnotations {
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: false,
            },
        },
        ToolDefinition {
            name: "read_process_logs".into(),
            description: "Read recent stdout and stderr logs for a background process (requires tools:exec).".into(),
            input_schema: json!({
                "type": "object",
                "required": ["process_id"],
                "properties": {
                    "process_id": { "type": "string" },
                    "tail_lines": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 200 },
                    "since_seq": { "type": "integer", "minimum": 0 }
                }
            }),
            annotations: ToolAnnotations {
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: false,
            },
        },
        ToolDefinition {
            name: "stop_process".into(),
            description: "Gracefully stop a background process group to free ports or restart a service.".into(),
            input_schema: json!({
                "type": "object",
                "required": ["process_id"],
                "properties": {
                    "process_id": { "type": "string" }
                }
            }),
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: true,
                idempotent_hint: true,
                open_world_hint: false,
            },
        },
        ToolDefinition {
            name: "get_environment_info".into(),
            description: "Recommended first tool for a new session: returns OS/arch, allowed paths, toolchain versions, Git status, running process count, memory index (if memory:read granted), and a scope-filtered playbook (pass include_playbook: true for full details).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "cwd": { "type": "string", "description": "Optional working directory for probing Git branch and status" },
                    "include_playbook": { "type": "boolean", "default": false, "description": "Include the full operational and memory playbook (compact by default)" }
                }
            }),
            annotations: ToolAnnotations {
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: false,
            },
        },
        ToolDefinition {
            name: "http_request".into(),
            description: "Send an HTTP request to a local dev port (e.g., localhost:3000) or external URL (blocks Workport own port and cloud metadata IPs).".into(),
            input_schema: json!({
                "type": "object",
                "required": ["url"],
                "properties": {
                    "method": { "type": "string", "default": "GET" },
                    "url": { "type": "string" },
                    "headers": { "type": "object" },
                    "body": {},
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 60, "default": 15 }
                }
            }),
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: true,
                idempotent_hint: false,
                open_world_hint: true,
            },
        },
        // ---- Development Memory (4) ----
        ToolDefinition {
            name: "memory_list".into(),
            description: "List the memory index in ~/.workport/memory/ (title, tags, source, updated_at). Load selectively (pref-global and project-<name>) instead of reading all entries.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "tag": { "type": "string" }
                }
            }),
            annotations: ToolAnnotations {
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: false,
            },
        },
        ToolDefinition {
            name: "memory_read".into(),
            description: "Read the full Markdown content of a memory entry. Note that source: user overrides source: agent; always read before merging updates.".into(),
            input_schema: json!({
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "description": "Memory name without .md suffix (e.g., pref-global, env-local, project-workport)" }
                }
            }),
            annotations: ToolAnnotations {
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: false,
            },
        },
        ToolDefinition {
            name: "memory_write".into(),
            description: "Create or update a memory entry (tagged source: agent). Use kebab-case (pref-global / env-local / project-<name>), store only durable cross-session facts, merge via memory_read before updating, never store secrets or TODOs, and inform the user before editing source: user entries.".into(),
            input_schema: json!({
                "type": "object",
                "required": ["name", "title", "content"],
                "properties": {
                    "name": { "type": "string", "description": "kebab-case name (e.g., pref-global, env-local, project-<repo>)" },
                    "title": { "type": "string" },
                    "content": { "type": "string" },
                    "tags": { "type": "array", "items": { "type": "string" } }
                }
            }),
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: true,
                idempotent_hint: true,
                open_world_hint: false,
            },
        },
        ToolDefinition {
            name: "memory_delete".into(),
            description: "Delete a stale or merged memory entry. Explain the reason to the user before deleting.".into(),
            input_schema: json!({
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string" }
                }
            }),
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: true,
                idempotent_hint: true,
                open_world_hint: false,
            },
        },
    ]
}

pub fn required_scope_for_tool(tool_name: &str) -> Option<&'static str> {
    match tool_name {
        "list_directory"
        | "search_code"
        | "find_files"
        | "read_file"
        | "get_environment_info"
        | "list_processes" => Some(SCOPE_TOOLS_READ),
        "edit_file" | "write_file" | "manage_file" => Some(SCOPE_TOOLS_WRITE),
        "run_command"
        | "start_background_process"
        | "read_process_logs"
        | "stop_process" => Some(SCOPE_TOOLS_EXEC),
        "http_request" => Some(SCOPE_TOOLS_NETWORK),
        "memory_list" | "memory_read" => Some(SCOPE_MEMORY_READ),
        "memory_write" | "memory_delete" => Some(SCOPE_MEMORY_WRITE),
        _ => None,
    }
}

/// Unified tool execution pipeline: scope check -> policy evaluation -> async approval -> execution.
#[allow(clippy::too_many_arguments)]
pub async fn execute_tool_with_policy(
    tool_name: &str,
    args: &Value,
    identity: &AuthIdentity,
    session_id: Option<&str>,
    config: &AppConfig,
    rules: &RulesConfig,
    paths: &WorkportPaths,
    process_manager: &Arc<ProcessManager>,
    approval_queue: &Arc<ToolApprovalQueue>,
) -> ToolExecutionOutcome {
    let Some(required_scope) = required_scope_for_tool(tool_name) else {
        return error_outcome("deny", format!("Unknown tool: {tool_name}"));
    };
    if !identity.has_scope(required_scope) {
        return error_outcome(
            "deny",
            format!("Insufficient scope: `{tool_name}` requires `{required_scope}`"),
        );
    }

    let path_guard = PathGuard::new(config, rules, paths);
    let env_map = process_manager.cached_env_snapshot();

    // Pre-resolve policy context (path, protected status, command, target host)
    let (policy_ctx, session_grant_key, summary) =
        match build_policy_context(tool_name, args, config, &path_guard) {
            Ok(v) => v,
            Err(err_msg) => return error_outcome("deny", err_msg),
        };

    let decision = evaluate_policy(&policy_ctx, config, rules, &path_guard, &env_map);

    let (decision_label, direct_exec_argv) = match decision {
        PolicyDecision::Deny { reason } => return error_outcome("deny", reason),
        PolicyDecision::Allow { direct_exec_argv } => ("allow".to_string(), direct_exec_argv),
        PolicyDecision::Ask {
            reason,
            allow_session_grant,
            allow_permanent_grant,
            direct_exec_argv,
        } => {
            let sanitized = sanitize_args_for_audit(args);
            let user_decision = approval_queue
                .request_approval(
                    tool_name,
                    &identity.actor_type,
                    &identity.actor_id,
                    session_id.map(str::to_string),
                    summary,
                    sanitized,
                    reason,
                    allow_session_grant,
                    allow_permanent_grant,
                    session_grant_key,
                    config.approval_timeout_secs,
                )
                .await;

            match user_decision {
                ApprovalDecision::Reject => {
                    return error_outcome("rejected", "Operation rejected by desktop user or approval timed out");
                }
                ApprovalDecision::AllowOnce => ("approved_once".to_string(), direct_exec_argv),
                ApprovalDecision::AllowSession => {
                    ("approved_session".to_string(), direct_exec_argv)
                }
                ApprovalDecision::AllowPermanent => {
                    ("approved_permanent".to_string(), direct_exec_argv)
                }
            }
        }
    };

    // Execute tool
    let result: Result<Value, String> = match tool_name {
        "list_directory" => fs_tools::execute_list_directory(args, &path_guard),
        "search_code" => fs_tools::execute_search_code(args, &path_guard),
        "find_files" => fs_tools::execute_find_files(args, &path_guard),
        "read_file" => fs_tools::execute_read_file(args, &path_guard),
        "edit_file" => fs_tools::execute_edit_file(args, &path_guard),
        "write_file" => fs_tools::execute_write_file(args, &path_guard),
        "manage_file" => fs_tools::execute_manage_file(args, &path_guard),
        "run_command" => {
            let cmd = args
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let timeout = args
                .get("timeout_secs")
                .and_then(Value::as_u64)
                .unwrap_or(DEFAULT_CMD_TIMEOUT_SECS);
            let cwd = policy_ctx.target_path.as_deref().unwrap_or(Path::new("."));
            process_manager
                .run_command(cmd, direct_exec_argv.as_deref(), cwd, timeout)
                .await
                .and_then(|out| serde_json::to_value(out).map_err(|e| e.to_string()))
        }
        "start_background_process" => {
            let cmd = args
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let label = args.get("label").and_then(Value::as_str).map(str::to_string);
            let cwd = policy_ctx.target_path.as_deref().unwrap_or(Path::new("."));
            process_manager
                .start_background(
                    cmd,
                    direct_exec_argv.as_deref(),
                    cwd,
                    label,
                    config.max_background_processes,
                )
                .await
                .and_then(|info| serde_json::to_value(info).map_err(|e| e.to_string()))
        }
        "list_processes" => {
            let list = process_manager.list_processes();
            Ok(json!({ "processes": list }))
        }
        "read_process_logs" => {
            let pid = args
                .get("process_id")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let tail = args
                .get("tail_lines")
                .and_then(Value::as_u64)
                .map(|v| v as usize);
            let since = args.get("since_seq").and_then(Value::as_u64);
            process_manager
                .read_logs(pid, tail, since)
                .and_then(|r| serde_json::to_value(r).map_err(|e| e.to_string()))
        }
        "stop_process" => {
            let pid = args
                .get("process_id")
                .and_then(Value::as_str)
                .unwrap_or_default();
            process_manager
                .stop_process(pid)
                .await
                .and_then(|info| serde_json::to_value(info).map_err(|e| e.to_string()))
        }
        "get_environment_info" => Ok(run_get_environment_info(
            args,
            identity,
            config,
            paths,
            &path_guard,
            process_manager,
        )),
        "http_request" => http_tool::execute_http_request(args, config).await,
        "memory_list" => {
            let tag = args.get("tag").and_then(Value::as_str);
            let items = memory::list_memories(&paths.memory_dir, tag);
            let guidance = if identity.has_scope(SCOPE_MEMORY_WRITE) {
                "Load pref-global and project-<name> selectively; call memory_read before merging updates, and never store secrets, tokens, or temporary TODOs."
            } else {
                "Load pref-global and project-<name> selectively; source: user takes precedence over source: agent."
            };
            Ok(json!({
                "memories": items,
                "guidance": guidance,
            }))
        }
        "memory_read" => {
            let name = args.get("name").and_then(Value::as_str).unwrap_or_default();
            memory::read_memory(&paths.memory_dir, name)
                .and_then(|doc| serde_json::to_value(doc).map_err(|e| e.to_string()))
        }
        "memory_write" => {
            let name = args.get("name").and_then(Value::as_str).unwrap_or_default();
            let title = args.get("title").and_then(Value::as_str).unwrap_or_default();
            let content = args
                .get("content")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let tags: Vec<String> = args
                .get("tags")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            memory::write_memory(&paths.memory_dir, name, title, content, &tags, "agent")
                .and_then(|doc| serde_json::to_value(doc).map_err(|e| e.to_string()))
        }
        "memory_delete" => {
            let name = args.get("name").and_then(Value::as_str).unwrap_or_default();
            memory::delete_memory(&paths.memory_dir, name)
                .map(|_| json!({ "deleted": name }))
        }
        _ => Err(format!("Unknown tool: {tool_name}")),
    };

    match result {
        Ok(payload) => {
            let pretty =
                serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string());
            ToolExecutionOutcome {
                mcp_result: json!({
                    "content": [{ "type": "text", "text": pretty }],
                    "isError": false
                }),
                decision_label,
                is_error: false,
                error_summary: None,
            }
        }
        Err(err_msg) => error_outcome(&decision_label, err_msg),
    }
}

fn error_outcome(decision_label: &str, err_msg: impl Into<String>) -> ToolExecutionOutcome {
    let msg = err_msg.into();
    let summary = sanitize_error_for_audit(&msg);
    ToolExecutionOutcome {
        mcp_result: json!({
            "content": [{ "type": "text", "text": msg }],
            "isError": true
        }),
        decision_label: decision_label.to_string(),
        is_error: true,
        error_summary: Some(summary),
    }
}

fn build_policy_context(
    tool_name: &str,
    args: &Value,
    config: &AppConfig,
    guard: &PathGuard,
) -> Result<(PolicyContext, Option<String>, String), String> {
    let mut target_path: Option<PathBuf> = None;
    let mut is_protected_write = false;
    let mut command: Option<String> = None;
    let mut http_host: Option<String> = None;
    let mut session_grant_key: Option<String> = None;
    let mut summary = format!("Call tool {tool_name}");

    match tool_name {
        "list_directory" | "search_code" | "find_files" | "read_file" => {
            let raw = args
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing path parameter".to_string())?;
            let resolved = guard.resolve_and_check(raw, false)?;
            summary = format!("{tool_name}: {}", resolved.canonical.display());
            target_path = Some(resolved.canonical);
        }
        "edit_file" | "write_file" => {
            let raw = args
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing path parameter".to_string())?;
            let allow_nonexistent = tool_name == "write_file";
            let resolved = guard.resolve_and_check(raw, allow_nonexistent)?;
            is_protected_write = resolved.is_protected_write;
            let parent_key = resolved
                .canonical
                .parent()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            session_grant_key = Some(format!("{tool_name}:dir:{parent_key}"));
            summary = format!("{tool_name}: {}", resolved.canonical.display());
            target_path = Some(resolved.canonical);
        }
        "manage_file" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing action parameter".to_string())?;
            let src_raw = args
                .get("source_path")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing source_path parameter".to_string())?;
            let src = guard.resolve_and_check(src_raw, false)?;
            is_protected_write = src.is_protected_write;

            if matches!(action, "move" | "rename") {
                let dst_raw = args
                    .get("destination_path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "destination_path is required for move/rename".to_string())?;
                let dst = guard.resolve_and_check(dst_raw, true)?;
                // Also check whether move/rename destination hits a protected path (e.g., .git/config)
                if dst.is_protected_write {
                    is_protected_write = true;
                }
                summary = format!(
                    "manage_file({action}): {} -> {}",
                    src.canonical.display(),
                    dst.canonical.display()
                );
            } else {
                // Recursive directory deletion always requires one-time approval
                if src.canonical.is_dir() {
                    is_protected_write = true;
                }
                summary = format!("manage_file(delete): {}", src.canonical.display());
            }

            let parent_key = src
                .canonical
                .parent()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            session_grant_key = Some(format!("manage_file:{action}:{parent_key}"));
            target_path = Some(src.canonical);
        }
        "run_command" | "start_background_process" => {
            let cmd_str = args
                .get("command")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing command parameter".to_string())?;
            let cwd_raw = args
                .get("cwd")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .or_else(|| config.default_working_dir.clone())
                .or_else(|| config.allowed_paths.first().cloned())
                .ok_or_else(|| "Running a command requires an allowed cwd or a configured default working directory".to_string())?;
            let resolved_cwd = guard.resolve_and_check(&cwd_raw, false)?;
            if !resolved_cwd.canonical.is_dir() {
                return Err(format!("cwd is not a valid directory: {}", resolved_cwd.canonical.display()));
            }
            command = Some(cmd_str.to_string());
            summary = format!(
                "{tool_name} [{}]: {}",
                resolved_cwd.canonical.display(),
                cmd_str
            );
            session_grant_key = Some(format!("{tool_name}:cmd:{cmd_str}"));
            target_path = Some(resolved_cwd.canonical);
        }
        "http_request" => {
            let url_str = args
                .get("url")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing url parameter".to_string())?;
            let parsed = Url::parse(url_str).map_err(|e| format!("Invalid URL: {e}"))?;
            let host = parsed.host_str().unwrap_or("unknown").to_string();
            let method = args.get("method").and_then(Value::as_str).unwrap_or("GET");
            http_host = Some(host);
            // Broad session grants are disallowed for http_request
            session_grant_key = None;
            summary = format!("http_request {method} {url_str}");
        }
        _ => {}
    }

    Ok((
        PolicyContext {
            tool_name: tool_name.to_string(),
            target_path,
            is_protected_write,
            command,
            http_host,
        },
        session_grant_key,
        summary,
    ))
}

fn run_get_environment_info(
    args: &Value,
    identity: &AuthIdentity,
    config: &AppConfig,
    paths: &WorkportPaths,
    guard: &PathGuard,
    process_manager: &ProcessManager,
) -> Value {
    let runtimes = cached_runtime_versions();

    let requested_cwd = args
        .get("cwd")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| config.default_working_dir.clone())
        .or_else(|| config.allowed_paths.first().cloned());

    let git_status = requested_cwd.as_deref().and_then(|cwd_str| {
        guard
            .resolve_and_check(cwd_str, false)
            .ok()
            .and_then(|r| probe_git_info(&r.canonical))
    });

    let running_bg = process_manager
        .list_processes()
        .into_iter()
        .filter(|p| p.running)
        .count();

    let memory_index = if identity.has_scope(SCOPE_MEMORY_READ) {
        Some(memory::list_memories(&paths.memory_dir, None))
    } else {
        None
    };

    let include_playbook = args
        .get("include_playbook")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let playbook = build_dynamic_playbook(identity, include_playbook);

    json!({
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "allowed_paths": config.allowed_paths,
        "default_working_dir": config.default_working_dir,
        "security_mode": config.security_mode,
        "runtimes": runtimes,
        "git": git_status,
        "background_processes_running": running_bg,
        "memory_index": memory_index,
        "playbook": playbook,
        "actor": {
            "type": identity.actor_type,
            "name": identity.actor_name,
            "scopes": identity.scopes,
        }
    })
}

/// Build a scope-filtered operational and memory playbook so ungranted tools are omitted.
fn build_dynamic_playbook(identity: &AuthIdentity, detailed: bool) -> Value {
    let can_read = identity.has_scope(SCOPE_TOOLS_READ);
    let can_write = identity.has_scope(SCOPE_TOOLS_WRITE);
    let can_exec = identity.has_scope(SCOPE_TOOLS_EXEC);
    let can_mem_read = identity.has_scope(SCOPE_MEMORY_READ);
    let can_mem_write = identity.has_scope(SCOPE_MEMORY_WRITE);

    let mut workflow = Vec::new();
    if can_read {
        workflow.push("Use list_directory for tree overview, find_files to locate files by name/glob, and search_code (Rust regex, no lookaround) to pinpoint line numbers before reading ranges with read_file.");
    }
    if can_write {
        workflow.push("Prefer targeted edit_file over full-file write_file; overwrites and protected paths trigger desktop approval.");
    }
    if can_exec {
        workflow.push("Use run_command for short builds/tests and start_background_process + read_process_logs for long-running services or tasks; avoid blocking run_command with sleep-polling loops.");
    }
    workflow.push("If a call is denied by policy, rejected, or timed out, explain what was blocked and wait for the user instead of silently rewriting or splitting commands to bypass it.");

    let memory_protocol = if can_mem_read || can_mem_write {
        let mut rules = Vec::new();
        if can_mem_read {
            rules.push("Load selectively: read pref-global and the relevant project-<name> instead of dumping all entries.");
            rules.push("Authority: source: user entries take precedence over source: agent.");
        }
        if can_mem_write {
            rules.push("Use kebab-case buckets (pref-global / env-local / project-<name>); do not create dated or single-task files.");
            rules.push("Record only durable cross-session facts; keep each note concise (~60-80 lines) and point to repo docs (e.g. AGENTS.md) instead of copying them verbatim.");
            rules.push("Merge via memory_read before updating; never store secrets, tokens, or temporary TODOs; explain the reason before editing a source: user entry or calling memory_delete.");
        }
        Some(json!({
            "naming_buckets": ["pref-global", "env-local", "project-<name>"],
            "can_read": can_mem_read,
            "can_write": can_mem_write,
            "rules": rules,
        }))
    } else {
        None
    };

    if detailed {
        json!({
            "mode": "detailed",
            "workflow": workflow,
            "memory_protocol": memory_protocol,
            "approval_etiquette": [
                "File writes, commands, HTTP requests, and memory writes trigger desktop approval (Ask) by default in Rule mode.",
                "If rejected or timed out after 60s, summarize what was blocked and ask the user instead of trying workarounds."
            ]
        })
    } else {
        json!({
            "mode": "compact",
            "workflow": workflow,
            "memory_protocol": memory_protocol,
            "tip": "Call get_environment_info(include_playbook: true) for the full operational and approval playbook."
        })
    }
}

fn cached_runtime_versions() -> Value {
    const CACHE_TTL: Duration = Duration::from_secs(300);
    static RUNTIME_CACHE: OnceLock<Mutex<Option<(Instant, Value)>>> = OnceLock::new();
    let cache = RUNTIME_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((captured_at, ref val)) = *guard {
            if captured_at.elapsed() < CACHE_TTL {
                return val.clone();
            }
        }
    }
    let probed = json!({
        "node": probe_version("node", &["--version"]),
        "pnpm": probe_version("pnpm", &["--version"]),
        "python3": probe_version("python3", &["--version"]),
        "rustc": probe_version("rustc", &["--version"]),
        "cargo": probe_version("cargo", &["--version"]),
        "go": probe_version("go", &["version"]),
        "git": probe_version("git", &["--version"]),
        "docker": probe_version("docker", &["--version"]),
    });
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((Instant::now(), probed.clone()));
    }
    probed
}

fn probe_version(program: &str, args: &[&str]) -> Option<String> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let first = text.lines().next()?.trim();
    if first.is_empty() {
        None
    } else {
        Some(first.to_string())
    }
}

fn probe_git_info(dir: &Path) -> Option<Value> {
    let mut branch_cmd = Command::new("git");
    branch_cmd
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "--abbrev-ref", "HEAD"]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        branch_cmd.creation_flags(0x0800_0000);
    }
    let branch_out = branch_cmd.output().ok()?;
    if !branch_out.status.success() {
        return None;
    }
    let branch = String::from_utf8_lossy(&branch_out.stdout)
        .trim()
        .to_string();
    let mut status_cmd = Command::new("git");
    status_cmd
        .arg("-C")
        .arg(dir)
        .args(["status", "--porcelain"]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        status_cmd.creation_flags(0x0800_0000);
    }
    let status_out = status_cmd.output().ok()?;
    let dirty_files = if status_out.status.success() {
        String::from_utf8_lossy(&status_out.stdout).lines().count()
    } else {
        0
    };
    Some(json!({
        "cwd": dir.display().to_string(),
        "branch": branch,
        "dirty_files": dirty_files,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_identity(scopes: &[&str]) -> AuthIdentity {
        AuthIdentity {
            actor_type: "bearer".into(),
            actor_id: "tok_test".into(),
            actor_name: "test".into(),
            scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    #[test]
    fn dynamic_playbook_hides_memory_and_write_when_scope_missing() {
        let id = mock_identity(&[SCOPE_TOOLS_READ]);
        let pb = build_dynamic_playbook(&id, false);
        assert_eq!(pb["mode"], "compact");
        assert!(pb["memory_protocol"].is_null());
        let workflow = pb["workflow"].as_array().unwrap();
        assert!(!workflow.iter().any(|v| v.as_str().unwrap_or("").contains("edit_file")));
        assert!(!workflow.iter().any(|v| v.as_str().unwrap_or("").contains("run_command")));
    }

    #[test]
    fn dynamic_playbook_includes_detailed_memory_protocol_when_granted() {
        let id = mock_identity(&[SCOPE_TOOLS_READ, SCOPE_MEMORY_READ, SCOPE_MEMORY_WRITE]);
        let pb = build_dynamic_playbook(&id, true);
        assert_eq!(pb["mode"], "detailed");
        assert_eq!(pb["memory_protocol"]["can_read"], true);
        assert_eq!(pb["memory_protocol"]["can_write"], true);
        assert!(pb["approval_etiquette"].is_array());
    }
}

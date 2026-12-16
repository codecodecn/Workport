use std::collections::HashMap;
use std::path::{Path, PathBuf};

use globset::GlobBuilder;

use crate::config::{AppConfig, CommandMatchMode, RuleAction, RulesConfig, SecurityMode};
use crate::security::path::PathGuard;

/// Shell metacharacters: any command containing these is downgraded to Ask and never auto-allowed.
const SHELL_METACHARS: &[char] = &[
    ';', '&', '|', '$', '`', '>', '<', '(', ')', '{', '}', '!', '#', '~', '*', '?', '[', ']',
    '\n', '\r',
];

#[derive(Debug, Clone)]
pub struct CommandExecutionPlan {
    /// true if safe to exec(argv) directly without a shell; false if shell execution is required.
    pub direct_exec_argv: Option<Vec<String>>,
    /// Downgrade reason shown in the approval modal when metacharacters or PATH hijacking are detected.
    pub downgrade_reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PolicyContext {
    pub tool_name: String,
    pub target_path: Option<PathBuf>,
    pub is_protected_write: bool,
    pub command: Option<String>,
    pub http_host: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow {
        /// Direct exec argv for simple allowed commands to guarantee parse/execution consistency.
        direct_exec_argv: Option<Vec<String>>,
    },
    Ask {
        reason: String,
        allow_session_grant: bool,
        allow_permanent_grant: bool,
        direct_exec_argv: Option<Vec<String>>,
    },
    Deny {
        reason: String,
    },
}

pub fn contains_shell_metachars(cmd: &str) -> bool {
    cmd.chars().any(|c| SHELL_METACHARS.contains(&c))
}

/// Parse command and check whether it satisfies direct-exec conditions (no metacharacters or PATH hijack).
pub fn analyze_command_for_direct_exec(
    cmd: &str,
    env_map: &HashMap<String, String>,
    path_guard: &PathGuard,
) -> CommandExecutionPlan {
    if contains_shell_metachars(cmd) {
        return CommandExecutionPlan {
            direct_exec_argv: None,
            downgrade_reason: Some("Command contains shell metacharacters; downgraded to manual approval".into()),
        };
    }

    let Ok(argv) = shell_words::split(cmd) else {
        return CommandExecutionPlan {
            direct_exec_argv: None,
            downgrade_reason: Some("Failed to parse command tokens; downgraded to manual approval".into()),
        };
    };
    if argv.is_empty() {
        return CommandExecutionPlan {
            direct_exec_argv: None,
            downgrade_reason: Some("Empty command".into()),
        };
    }

    let prog = &argv[0];
    // Verify resolved executable path to prevent PATH hijacking
    match resolve_executable_in_path(prog, env_map) {
        Some((resolved_exe, from_relative_path_entry)) => {
            if from_relative_path_entry {
                return CommandExecutionPlan {
                    direct_exec_argv: None,
                    downgrade_reason: Some(format!(
                        "Executable `{prog}` resolves from a relative PATH entry (PATH hijack risk); downgraded to manual approval"
                    )),
                };
            }
            if path_guard.is_inside_writable_whitelist(&resolved_exe) {
                return CommandExecutionPlan {
                    direct_exec_argv: None,
                    downgrade_reason: Some(format!(
                        "Executable `{}` is inside an agent-writable allowed directory (PATH hijack risk); downgraded to manual approval",
                        resolved_exe.display()
                    )),
                };
            }
            CommandExecutionPlan {
                direct_exec_argv: Some(argv),
                downgrade_reason: None,
            }
        }
        None => CommandExecutionPlan {
            direct_exec_argv: None,
            downgrade_reason: Some(format!(
                "Could not resolve `{prog}` in trusted PATH; downgraded to manual approval"
            )),
        },
    }
}

/// Resolve executable in cached PATH, returning (absolute_path, from_relative_path_entry).
fn resolve_executable_in_path(
    program: &str,
    env_map: &HashMap<String, String>,
) -> Option<(PathBuf, bool)> {
    let prog_path = Path::new(program);
    if prog_path.components().count() > 1 {
        let is_rel = !prog_path.is_absolute();
        if let Some(found) = find_executable_candidate(prog_path, env_map) {
            return Some((found, is_rel));
        }
        return None;
    }

    let path_var = lookup_env_var(env_map, "PATH")?;

    for entry in std::env::split_paths(&path_var) {
        let is_rel = entry.as_os_str().is_empty() || !entry.is_absolute();
        let candidate = entry.join(program);
        if let Some(found) = find_executable_candidate(&candidate, env_map) {
            return Some((found, is_rel));
        }
    }
    None
}

fn lookup_env_var(env_map: &HashMap<String, String>, key: &str) -> Option<String> {
    if let Some(v) = env_map.get(key) {
        return Some(v.clone());
    }
    #[cfg(windows)]
    if let Some((_, v)) = env_map.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)) {
        return Some(v.clone());
    }
    std::env::var(key).ok()
}

fn find_executable_candidate(
    candidate: &Path,
    #[allow(unused_variables)] env_map: &HashMap<String, String>,
) -> Option<PathBuf> {
    if candidate.is_file() {
        return Some(candidate.to_path_buf());
    }
    #[cfg(windows)]
    {
        if candidate.extension().is_none() {
            let pathext = lookup_env_var(env_map, "PATHEXT")
                .unwrap_or_else(|| ".COM;.EXE;.BAT;.CMD".to_string());
            let base = candidate.as_os_str().to_string_lossy();
            for ext in pathext.split(';').map(str::trim).filter(|e| !e.is_empty()) {
                let with_ext = PathBuf::from(format!("{base}{ext}"));
                if with_ext.is_file() {
                    return Some(with_ext);
                }
            }
        }
    }
    None
}

pub fn tool_matches_selector(tool_name: &str, selector: &str) -> bool {
    if selector == "*" || selector == tool_name {
        return true;
    }
    match selector {
        "group:read_only" => matches!(
            tool_name,
            "list_directory"
                | "search_code"
                | "find_files"
                | "read_file"
                | "get_environment_info"
                | "list_processes"
                | "memory_list"
                | "memory_read"
        ),
        "group:file_write" => matches!(tool_name, "edit_file" | "write_file" | "manage_file"),
        "group:exec" => matches!(
            tool_name,
            "run_command" | "start_background_process" | "read_process_logs" | "stop_process"
        ),
        "group:memory_write" => matches!(tool_name, "memory_write" | "memory_delete"),
        _ => false,
    }
}

/// Core policy evaluation: Deny > Ask > Allow, breaking ties by rule specificity.
pub fn evaluate_policy(
    ctx: &PolicyContext,
    config: &AppConfig,
    rules: &RulesConfig,
    path_guard: &PathGuard,
    env_map: &HashMap<String, String>,
) -> PolicyDecision {
    if config.kill_switch_active {
        return PolicyDecision::Deny {
            reason: "Workport Kill Switch is active; all tool calls are blocked".into(),
        };
    }

    // 1. Fallback Deny for dangerous command patterns
    if let Some(ref cmd) = ctx.command {
        let lower_cmd = cmd.to_ascii_lowercase();
        for pat in &rules.dangerous_command_patterns {
            if !pat.trim().is_empty() && lower_cmd.contains(&pat.to_ascii_lowercase()) {
                return PolicyDecision::Deny {
                    reason: format!("Matched dangerous command blocklist pattern: `{pat}`"),
                };
            }
        }
    }

    // 2. Protected persistence/auto-exec paths: force one-time Ask (cannot be bypassed by AutoApprove/session/permanent rules)
    if ctx.is_protected_write {
        let path_disp = ctx
            .target_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        return PolicyDecision::Ask {
            reason: format!(
                "Target path `{path_disp}` is a protected persistence/auto-exec path; one-time manual approval required"
            ),
            allow_session_grant: false,
            allow_permanent_grant: false,
            direct_exec_argv: None,
        };
    }

    // 3. Analyze commands for direct-exec eligibility (no metacharacters or PATH hijacking)
    let cmd_plan = ctx
        .command
        .as_deref()
        .map(|cmd| analyze_command_for_direct_exec(cmd, env_map, path_guard));

    // 4. Rule matching (Deny > Ask > Allow, highest specificity wins ties)
    let mut best_deny: Option<(u8, String)> = None;
    let mut best_ask: Option<(u8, String)> = None;
    let mut best_allow: Option<(u8, String)> = None;

    for rule in &rules.rules {
        if !rule.enabled {
            continue;
        }
        if !tool_matches_selector(&ctx.tool_name, &rule.tool) {
            continue;
        }

        let mut specificity: u8 = if rule.tool == ctx.tool_name {
            30
        } else if rule.tool.starts_with("group:") {
            20
        } else {
            10
        };

        // Match path_glob (target path for file tools, cwd for command tools)
        if let Some(ref glob_str) = rule.path_glob {
            let Some(ref target) = ctx.target_path else {
                continue;
            };
            let norm_glob = glob_str.replace('\\', "/");
            let norm_target = crate::security::path::strip_verbatim_prefix(target)
                .to_string_lossy()
                .replace('\\', "/");
            let matched = GlobBuilder::new(&norm_glob)
                .case_insensitive(cfg!(any(target_os = "macos", target_os = "windows")))
                .build()
                .map(|g| g.compile_matcher().is_match(&norm_target))
                .unwrap_or(false);
            if !matched {
                continue;
            }
            specificity += 10;
        }

        // Match command_pattern (only applies to safely parsed simple commands)
        if let Some(ref expected_argv) = rule.command_pattern {
            if expected_argv.is_empty() {
                continue;
            }
            let Some(ref plan) = cmd_plan else {
                continue;
            };
            let Some(ref actual_argv) = plan.direct_exec_argv else {
                // Commands with metacharacters or PATH hijack risk never match Allow command_pattern rules
                continue;
            };
            let mode = rule.command_match_mode.unwrap_or(CommandMatchMode::ExactArgv);
            let matched = match mode {
                CommandMatchMode::ExactArgv => actual_argv == expected_argv,
                CommandMatchMode::PrefixArgv => {
                    actual_argv.len() >= expected_argv.len()
                        && actual_argv[..expected_argv.len()] == expected_argv[..]
                }
            };
            if !matched {
                continue;
            }
            specificity += match mode {
                CommandMatchMode::ExactArgv => 20,
                CommandMatchMode::PrefixArgv => 15,
            };
        }

        let desc = if rule.description.is_empty() {
            rule.id.clone()
        } else {
            rule.description.clone()
        };

        match rule.action {
            RuleAction::Deny => {
                if best_deny.as_ref().map(|(s, _)| specificity >= *s).unwrap_or(true) {
                    best_deny = Some((specificity, desc));
                }
            }
            RuleAction::Ask => {
                if best_ask.as_ref().map(|(s, _)| specificity >= *s).unwrap_or(true) {
                    best_ask = Some((specificity, desc));
                }
            }
            RuleAction::Allow => {
                if best_allow.as_ref().map(|(s, _)| specificity >= *s).unwrap_or(true) {
                    best_allow = Some((specificity, desc));
                }
            }
        }
    }

    // Evaluate strictly by Deny > Ask > Allow precedence
    if let Some((_, reason)) = best_deny {
        return PolicyDecision::Deny {
            reason: format!("Denied by rule: {reason}"),
        };
    }

    // Downgrade to Ask if command has metacharacters or PATH hijack risk, regardless of Allow rules
    if let Some(ref plan) = cmd_plan {
        if let Some(ref downgrade) = plan.downgrade_reason {
            if config.security_mode == SecurityMode::AutoApprove {
                return PolicyDecision::Allow {
                    direct_exec_argv: None,
                };
            }
            return PolicyDecision::Ask {
                reason: downgrade.clone(),
                allow_session_grant: false,
                allow_permanent_grant: false,
                direct_exec_argv: None,
            };
        }
    }

    let direct_argv = cmd_plan.and_then(|p| p.direct_exec_argv);
    let allow_session = ctx.tool_name != "http_request";

    if let Some((_, reason)) = best_ask {
        if config.security_mode == SecurityMode::AutoApprove {
            return PolicyDecision::Allow {
                direct_exec_argv: direct_argv,
            };
        }
        return PolicyDecision::Ask {
            reason,
            allow_session_grant: allow_session,
            allow_permanent_grant: true,
            direct_exec_argv: direct_argv,
        };
    }

    if best_allow.is_some() {
        return PolicyDecision::Allow {
            direct_exec_argv: direct_argv,
        };
    }

    // Default fallback is Ask when no rule matches (allowed in AutoApprove mode)
    if config.security_mode == SecurityMode::AutoApprove {
        PolicyDecision::Allow {
            direct_exec_argv: direct_argv,
        }
    } else {
        PolicyDecision::Ask {
            reason: format!("Tool `{}` requires manual approval", ctx.tool_name),
            allow_session_grant: allow_session,
            allow_permanent_grant: true,
            direct_exec_argv: direct_argv,
        }
    }
}

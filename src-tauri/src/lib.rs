use std::sync::{Arc, RwLock};

use serde::Serialize;
use tauri::{
    AppHandle, Emitter, Manager, State, WindowEvent, Wry,
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem},
    tray::TrayIconBuilder,
};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt as AutostartManagerExt};
use tokio::sync::Mutex as AsyncMutex;
use tracing::{error, info, warn};

const AUTOSTART_ARG: &str = "--autostart";

fn is_silent_autostart_launch() -> bool {
    std::env::args().any(|arg| arg == AUTOSTART_ARG)
}

fn is_autostart_enabled(app: &AppHandle) -> bool {
    app.autolaunch().is_enabled().unwrap_or(false)
}
use workport_core::{
    AppConfig, ApprovalDecision, AuditLogEntry, AuthManager, BackgroundProcessInfo,
    BearerTokenRecord, CreatedBearerToken, Database, FileSecretProvider, InMemorySecretProvider,
    KeyringSecretProvider, McpServerHandle, MemoryDocument, MemoryMeta, OAuthClientRecord,
    PendingOAuthApproval, PendingToolApproval, ProcessLogsResult, ProcessManager, RulesConfig,
    SecretProvider, SecurityMode, ToolApprovalQueue, WorkportPaths, WorkportStorage, memory,
    start_http_server,
};

/// Shared desktop application state (in-memory source of truth; no disk hot-reloading).
pub struct DesktopState {
    pub storage: WorkportStorage,
    pub db: Arc<Database>,
    pub config: Arc<RwLock<AppConfig>>,
    pub rules: Arc<RwLock<RulesConfig>>,
    pub auth: Arc<AuthManager>,
    pub process_manager: Arc<ProcessManager>,
    pub approval_queue: Arc<ToolApprovalQueue>,
    pub integrity_warning: RwLock<Option<String>>,
    pub server_handle: AsyncMutex<Option<McpServerHandle>>,
    pub mcp_running: RwLock<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppSnapshot {
    pub config: AppConfig,
    pub rules_count: usize,
    pub data_dir: String,
    pub mcp_running: bool,
    pub autostart_enabled: bool,
    pub integrity_warning: Option<String>,
    pub pending_oauth_count: usize,
    pub pending_tool_count: usize,
    pub running_process_count: usize,
}

impl DesktopState {
    fn initialize() -> Result<Self, String> {
        let paths = WorkportPaths::default_home().map_err(|e| e.to_string())?;
        paths.ensure_dirs().map_err(|e| e.to_string())?;

        let mut warnings: Vec<String> = Vec::new();
        let (provider, hmac_key): (Arc<dyn SecretProvider>, [u8; 32]) = {
            // Default to a 0600 file-backed HMAC key (~/.workport/master.key) so unsigned / ad-hoc
            // and recompiled binaries do not trigger repeated macOS Keychain ACL prompts.
            // Opt in to OS Keychain explicitly via WORKPORT_USE_KEYCHAIN=1.
            let use_keychain =
                std::env::var("WORKPORT_USE_KEYCHAIN").as_deref() == Ok("1");

            let resolved: Result<(Arc<dyn SecretProvider>, [u8; 32]), _> = if use_keychain {
                let keyring = Arc::new(KeyringSecretProvider::default());
                keyring
                    .get_or_create_hmac_key()
                    .map(|key| (keyring as Arc<dyn SecretProvider>, key))
            } else {
                let file_provider = Arc::new(FileSecretProvider::new(&paths.master_key_file));
                let legacy_dev_key = paths.root.join("dev-hmac.key");
                let has_existing_state = paths.has_existing_state();
                file_provider
                    .load_or_migrate_hmac_key(
                        Some(&legacy_dev_key),
                        has_existing_state,
                        || {
                            info!(
                                "Migrating legacy HMAC master key from OS Keychain to {}",
                                paths.master_key_file.display()
                            );
                            KeyringSecretProvider::default().try_get_existing_key()
                        },
                    )
                    .map(|key| (file_provider as Arc<dyn SecretProvider>, key))
            };

            match resolved {
                Ok(pair) => pair,
                Err(err) => {
                    warn!("Secret provider unavailable; falling back to ephemeral in-memory key: {err}");
                    warnings.push(format!(
                        "Master key unavailable; using ephemeral in-memory key for config and tokens: {err}"
                    ));
                    let fallback = InMemorySecretProvider::random();
                    let key = fallback
                        .get_or_create_hmac_key()
                        .expect("in-memory secret provider never fails");
                    (Arc::new(fallback), key)
                }
            }
        };

        let storage = WorkportStorage::new(paths.clone(), provider).map_err(|e| e.to_string())?;
        let db = Arc::new(Database::open(&paths.db_file).map_err(|e| e.to_string())?);

        let config_val = match storage.load_or_init_config() {
            Ok(c) => c,
            Err(err) => {
                error!("Failed to load config.json: {err}");
                warnings.push(format!(
                    "config.json integrity check failed; fell back to safe defaults: {err}"
                ));
                AppConfig::default()
            }
        };

        let rules_val = match storage.load_or_init_rules() {
            Ok(r) => r,
            Err(err) => {
                error!("Failed to load rules.json: {err}");
                warnings.push(format!(
                    "rules.json integrity check failed; fell back to safe default rules: {err}"
                ));
                RulesConfig::default()
            }
        };

        let warning = if warnings.is_empty() {
            None
        } else {
            Some(warnings.join("；"))
        };

        let config = Arc::new(RwLock::new(config_val));
        let rules = Arc::new(RwLock::new(rules_val));
        let auth = Arc::new(AuthManager::new(db.clone(), hmac_key, config.clone()));
        let process_manager = Arc::new(ProcessManager::new());
        let approval_queue = Arc::new(ToolApprovalQueue::new());

        Ok(Self {
            storage,
            db,
            config,
            rules,
            auth,
            process_manager,
            approval_queue,
            integrity_warning: RwLock::new(warning),
            server_handle: AsyncMutex::new(None),
            mcp_running: RwLock::new(false),
        })
    }

    fn snapshot(&self, app: &AppHandle) -> AppSnapshot {
        let config = self.config.read().expect("config lock poisoned").clone();
        let rules_count = self.rules.read().expect("rules lock poisoned").rules.len();
        let mcp_running = *self.mcp_running.read().expect("mcp_running lock poisoned");
        let autostart_enabled = is_autostart_enabled(app);
        let integrity_warning = self
            .integrity_warning
            .read()
            .expect("integrity_warning lock poisoned")
            .clone();
        let running_process_count = self
            .process_manager
            .list_processes()
            .into_iter()
            .filter(|p| p.running)
            .count();

        AppSnapshot {
            config,
            rules_count,
            data_dir: self.storage.paths().root.display().to_string(),
            mcp_running,
            autostart_enabled,
            integrity_warning,
            pending_oauth_count: self.auth.list_pending_oauth_approvals().len(),
            pending_tool_count: self.approval_queue.list_pending().len(),
            running_process_count,
        }
    }
}

#[tauri::command]
fn get_app_snapshot(app: AppHandle, state: State<'_, DesktopState>) -> AppSnapshot {
    state.snapshot(&app)
}

async fn start_mcp_server_inner(
    app: &AppHandle,
    state: &DesktopState,
    persist_state: bool,
) -> Result<AppSnapshot, String> {
    let mut guard = state.server_handle.lock().await;
    if guard.is_none() {
        let handle = start_http_server(
            state.config.clone(),
            state.rules.clone(),
            state.storage.paths().clone(),
            state.db.clone(),
            state.auth.clone(),
            state.process_manager.clone(),
            state.approval_queue.clone(),
        )
        .await
        .map_err(|e| format!("Failed to start MCP HTTP server: {e}"))?;

        *guard = Some(handle);
        *state.mcp_running.write().map_err(|e| e.to_string())? = true;
    }

    if persist_state {
        let updated = {
            let mut cfg = state.config.write().map_err(|e| e.to_string())?;
            if !cfg.auto_start_server {
                cfg.auto_start_server = true;
                Some(cfg.clone())
            } else {
                None
            }
        };
        if let Some(updated) = updated {
            state
                .storage
                .save_config(&updated)
                .map_err(|e| e.to_string())?;
        }
    }

    let snap = state.snapshot(app);
    sync_tray_menu(app, &snap);
    let _ = app.emit("workport://state-changed", &snap);
    Ok(snap)
}

async fn stop_mcp_server_inner(
    app: &AppHandle,
    state: &DesktopState,
) -> Result<AppSnapshot, String> {
    let mut guard = state.server_handle.lock().await;
    if let Some(mut handle) = guard.take() {
        handle.shutdown();
    }
    *state.mcp_running.write().map_err(|e| e.to_string())? = false;

    let updated = {
        let mut cfg = state.config.write().map_err(|e| e.to_string())?;
        if cfg.auto_start_server {
            cfg.auto_start_server = false;
            Some(cfg.clone())
        } else {
            None
        }
    };
    if let Some(updated) = updated {
        state
            .storage
            .save_config(&updated)
            .map_err(|e| e.to_string())?;
    }

    let snap = state.snapshot(app);
    sync_tray_menu(app, &snap);
    let _ = app.emit("workport://state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
async fn start_mcp_server(
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<AppSnapshot, String> {
    start_mcp_server_inner(&app, &state, true).await
}

#[tauri::command]
async fn stop_mcp_server(
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<AppSnapshot, String> {
    stop_mcp_server_inner(&app, &state).await
}

#[tauri::command]
fn update_security_mode(
    app: AppHandle,
    state: State<'_, DesktopState>,
    mode: SecurityMode,
) -> Result<AppSnapshot, String> {
    let updated = {
        let mut cfg = state.config.write().map_err(|e| e.to_string())?;
        cfg.security_mode = mode;
        cfg.clone()
    };
    state
        .storage
        .save_config(&updated)
        .map_err(|e| e.to_string())?;
    let snap = state.snapshot(&app);
    sync_tray_menu(&app, &snap);
    let _ = app.emit("workport://state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
async fn toggle_kill_switch(
    app: AppHandle,
    state: State<'_, DesktopState>,
    active: bool,
) -> Result<AppSnapshot, String> {
    let updated = {
        let mut cfg = state.config.write().map_err(|e| e.to_string())?;
        cfg.kill_switch_active = active;
        cfg.clone()
    };
    state
        .storage
        .save_config(&updated)
        .map_err(|e| e.to_string())?;

    if active {
        // Kill Switch immediately rejects pending approvals and terminates active command process groups
        state.approval_queue.reject_all_pending();
        state.process_manager.kill_all_active_commands().await;
        hide_approval_window_if_empty(&app, &state);
    }

    let snap = state.snapshot(&app);
    sync_tray_menu(&app, &snap);
    let _ = app.emit("workport://state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
fn update_allowed_paths(
    app: AppHandle,
    state: State<'_, DesktopState>,
    paths: Vec<String>,
) -> Result<AppSnapshot, String> {
    let updated = {
        let mut cfg = state.config.write().map_err(|e| e.to_string())?;
        cfg.allowed_paths = paths;
        cfg.clone()
    };
    state
        .storage
        .save_config(&updated)
        .map_err(|e| e.to_string())?;
    let snap = state.snapshot(&app);
    let _ = app.emit("workport://state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
fn update_network_settings(
    app: AppHandle,
    state: State<'_, DesktopState>,
    listen_host: String,
    listen_port: u16,
    public_base_url: Option<String>,
    trust_forwarded_host: bool,
) -> Result<AppSnapshot, String> {
    let clean_host = listen_host.trim().to_string();
    if clean_host.is_empty() || clean_host.parse::<std::net::IpAddr>().is_err() {
        return Err("Listen host must be a valid IP address (e.g., 127.0.0.1, 0.0.0.0, or Tailscale IP)".into());
    }
    if listen_port < 1024 {
        return Err("Listen port must be >= 1024".into());
    }
    let cleaned_url = public_base_url
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty());

    let updated = {
        let mut cfg = state.config.write().map_err(|e| e.to_string())?;
        cfg.listen_host = clean_host;
        cfg.listen_port = listen_port;
        cfg.public_base_url = cleaned_url;
        cfg.trust_forwarded_host = trust_forwarded_host;
        cfg.clone()
    };
    state
        .storage
        .save_config(&updated)
        .map_err(|e| e.to_string())?;
    let snap = state.snapshot(&app);
    sync_tray_menu(&app, &snap);
    let _ = app.emit("workport://state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
fn update_oauth_pairing_enabled(
    app: AppHandle,
    state: State<'_, DesktopState>,
    enabled: bool,
) -> Result<AppSnapshot, String> {
    let updated = {
        let mut cfg = state.config.write().map_err(|e| e.to_string())?;
        cfg.oauth_pairing_enabled = enabled;
        cfg.clone()
    };
    state
        .storage
        .save_config(&updated)
        .map_err(|e| e.to_string())?;
    let snap = state.snapshot(&app);
    let _ = app.emit("workport://state-changed", &snap);
    Ok(snap)
}

fn set_autostart_enabled_inner(
    app: &AppHandle,
    state: &DesktopState,
    enabled: bool,
) -> Result<AppSnapshot, String> {
    let autolaunch = app.autolaunch();
    let res = if enabled {
        autolaunch.enable()
    } else {
        autolaunch.disable()
    };
    if let Err(err) = res {
        let snap = state.snapshot(app);
        sync_tray_menu(app, &snap);
        return Err(format!("Failed to update launch at login setting: {err}"));
    }

    let snap = state.snapshot(app);
    sync_tray_menu(app, &snap);
    let _ = app.emit("workport://state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
fn set_autostart_enabled(
    app: AppHandle,
    state: State<'_, DesktopState>,
    enabled: bool,
) -> Result<AppSnapshot, String> {
    set_autostart_enabled_inner(&app, &state, enabled)
}

#[tauri::command]
fn get_rules_config(state: State<'_, DesktopState>) -> RulesConfig {
    state.rules.read().expect("rules lock poisoned").clone()
}

#[tauri::command]
fn save_rules_config(
    app: AppHandle,
    state: State<'_, DesktopState>,
    rules: RulesConfig,
) -> Result<AppSnapshot, String> {
    state
        .storage
        .save_rules(&rules)
        .map_err(|e| e.to_string())?;
    *state.rules.write().map_err(|e| e.to_string())? = rules;
    let snap = state.snapshot(&app);
    let _ = app.emit("workport://state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
fn create_bearer_token(
    state: State<'_, DesktopState>,
    name: String,
    scopes: Vec<String>,
) -> Result<CreatedBearerToken, String> {
    state
        .auth
        .create_bearer_token(&name, scopes)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_bearer_tokens(state: State<'_, DesktopState>) -> Result<Vec<BearerTokenRecord>, String> {
    state.auth.list_bearer_tokens().map_err(|e| e.to_string())
}

#[tauri::command]
fn revoke_bearer_token(state: State<'_, DesktopState>, id: String) -> Result<bool, String> {
    state
        .auth
        .revoke_bearer_token(&id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_oauth_clients(state: State<'_, DesktopState>) -> Result<Vec<OAuthClientRecord>, String> {
    state.auth.list_oauth_clients().map_err(|e| e.to_string())
}

#[tauri::command]
fn revoke_oauth_client(state: State<'_, DesktopState>, client_id: String) -> Result<bool, String> {
    state
        .auth
        .revoke_oauth_client(&client_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_pending_oauth_approvals(state: State<'_, DesktopState>) -> Vec<PendingOAuthApproval> {
    state.auth.list_pending_oauth_approvals()
}

#[tauri::command]
fn reject_oauth_request(
    app: AppHandle,
    state: State<'_, DesktopState>,
    approval_id: String,
) -> Result<AppSnapshot, String> {
    state.auth.reject_oauth_by_desktop(&approval_id)?;
    hide_approval_window_if_empty(&app, &state);
    let snap = state.snapshot(&app);
    let _ = app.emit("workport://state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
fn list_pending_tool_approvals(state: State<'_, DesktopState>) -> Vec<PendingToolApproval> {
    state.approval_queue.list_pending()
}

#[tauri::command]
fn resolve_tool_approval(
    app: AppHandle,
    state: State<'_, DesktopState>,
    approval_id: String,
    decision: ApprovalDecision,
) -> Result<AppSnapshot, String> {
    state.approval_queue.resolve_approval(&approval_id, decision)?;
    hide_approval_window_if_empty(&app, &state);
    let snap = state.snapshot(&app);
    let _ = app.emit("workport://state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
fn open_approval_window(app: AppHandle) {
    show_approval_window(&app);
}

#[tauri::command]
fn close_approval_window(app: AppHandle) {
    hide_approval_window(&app);
}

#[tauri::command]
fn list_bg_processes(state: State<'_, DesktopState>) -> Vec<BackgroundProcessInfo> {
    state.process_manager.list_processes()
}

#[tauri::command]
fn read_bg_process_logs(
    state: State<'_, DesktopState>,
    process_id: String,
    tail_lines: Option<usize>,
) -> Result<ProcessLogsResult, String> {
    state
        .process_manager
        .read_logs(&process_id, tail_lines, None)
}

#[tauri::command]
async fn stop_bg_process(
    app: AppHandle,
    state: State<'_, DesktopState>,
    process_id: String,
) -> Result<BackgroundProcessInfo, String> {
    let info = state.process_manager.stop_process(&process_id).await?;
    let _ = app.emit("workport://state-changed", &state.snapshot(&app));
    Ok(info)
}

#[tauri::command]
async fn stop_all_bg_processes(
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<usize, String> {
    let count = state.process_manager.stop_all_processes().await;
    let _ = app.emit("workport://state-changed", &state.snapshot(&app));
    Ok(count)
}

#[tauri::command]
fn list_memories(state: State<'_, DesktopState>) -> Vec<MemoryMeta> {
    memory::list_memories(&state.storage.paths().memory_dir, None)
}

#[tauri::command]
fn read_memory(state: State<'_, DesktopState>, name: String) -> Result<MemoryDocument, String> {
    memory::read_memory(&state.storage.paths().memory_dir, &name)
}

#[tauri::command]
fn write_memory(
    state: State<'_, DesktopState>,
    name: String,
    title: String,
    content: String,
    tags: Vec<String>,
) -> Result<MemoryDocument, String> {
    memory::write_memory(
        &state.storage.paths().memory_dir,
        &name,
        &title,
        &content,
        &tags,
        "user",
    )
}

#[tauri::command]
fn delete_memory(state: State<'_, DesktopState>, name: String) -> Result<(), String> {
    memory::delete_memory(&state.storage.paths().memory_dir, &name)
}

#[tauri::command]
fn list_recent_audit_logs(
    state: State<'_, DesktopState>,
    limit: Option<i64>,
    before_id: Option<i64>,
) -> Result<Vec<AuditLogEntry>, String> {
    state
        .db
        .list_audit_logs_page(limit.unwrap_or(50), before_id)
        .map_err(|e| e.to_string())
}

fn show_main_window(app: &AppHandle) {
    #[cfg(target_os = "macos")]
    {
        let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
    }
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn show_approval_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("approval") {
        let _ = window.center();
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    } else {
        show_main_window(app);
    }
}

fn hide_approval_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("approval") {
        let _ = window.hide();
    }
}

fn hide_approval_window_if_empty(app: &AppHandle, state: &DesktopState) {
    let has_oauth = !state.auth.list_pending_oauth_approvals().is_empty();
    let has_tool = !state.approval_queue.list_pending().is_empty();
    if !has_oauth && !has_tool {
        hide_approval_window(app);
    }
}

struct TrayMenuHandles {
    status_item: MenuItem<Wry>,
    toggle_server_item: MenuItem<Wry>,
    copy_endpoint_item: MenuItem<Wry>,
    mode_rule_item: CheckMenuItem<Wry>,
    mode_auto_item: CheckMenuItem<Wry>,
    autostart_item: CheckMenuItem<Wry>,
}

fn format_tray_status(snap: &AppSnapshot) -> String {
    if snap.config.kill_switch_active {
        "⊘  Lockdown Active — Remote Blocked".to_string()
    } else if snap.mcp_running {
        format!(
            "●  Running  ·  {}:{}",
            snap.config.listen_host, snap.config.listen_port
        )
    } else {
        format!(
            "○  Stopped  ·  {}:{}",
            snap.config.listen_host, snap.config.listen_port
        )
    }
}

fn mcp_endpoint_for_copy(cfg: &AppConfig) -> String {
    if let Some(base) = cfg
        .public_base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        format!("{}/mcp", base.trim_end_matches('/'))
    } else {
        let host = if cfg.listen_host == "0.0.0.0" {
            "127.0.0.1"
        } else {
            cfg.listen_host.as_str()
        };
        format!("http://{}:{}/mcp", host, cfg.listen_port)
    }
}

fn copy_text_to_clipboard(text: &str) {
    use std::io::Write;
    use std::process::{Command, Stdio};

    #[cfg(target_os = "macos")]
    {
        if let Ok(mut child) = Command::new("pbcopy").stdin(Stdio::piped()).spawn() {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            let _ = child.wait();
        }
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if let Ok(mut child) = Command::new("clip")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            let _ = child.wait();
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let candidates: &[(&str, &[&str])] = &[
            ("wl-copy", &[]),
            ("xclip", &["-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--input"]),
        ];
        for (prog, args) in candidates {
            if let Ok(mut child) = Command::new(prog)
                .args(*args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(text.as_bytes());
                }
                if child.wait().map(|s| s.success()).unwrap_or(false) {
                    break;
                }
            }
        }
    }
}

fn sync_tray_menu(app: &AppHandle, snap: &AppSnapshot) {
    if let Some(handles) = app.try_state::<TrayMenuHandles>() {
        let locked = snap.config.kill_switch_active;
        let running = snap.mcp_running && !locked;

        let _ = handles.status_item.set_text(format_tray_status(snap));

        let server_label = if locked {
            "Server Locked"
        } else if running {
            "Stop MCP Server"
        } else {
            "Start MCP Server"
        };
        let _ = handles.toggle_server_item.set_text(server_label);
        let _ = handles.toggle_server_item.set_enabled(!locked);

        let has_public = snap
            .config
            .public_base_url
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        let _ = handles.copy_endpoint_item.set_text(if has_public {
            "Copy Public MCP Endpoint"
        } else {
            "Copy Local MCP Endpoint"
        });

        let is_rule = matches!(snap.config.security_mode, SecurityMode::RuleBased);
        let _ = handles.mode_rule_item.set_checked(is_rule);
        let _ = handles.mode_auto_item.set_checked(!is_rule);
        let _ = handles.autostart_item.set_checked(snap.autostart_enabled);
    }

    if let Some(tray) = app.tray_by_id("workport-tray") {
        let tooltip = if snap.config.kill_switch_active {
            "Workport — Lockdown Active".to_string()
        } else if snap.mcp_running {
            format!(
                "Workport — Running ({}:{})",
                snap.config.listen_host, snap.config.listen_port
            )
        } else {
            "Workport — Stopped".to_string()
        };
        let _ = tray.set_tooltip(Some(tooltip));
    }
}

fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let initial_snap = app
        .try_state::<DesktopState>()
        .map(|s| s.snapshot(app));

    let (status_text, locked, running, has_public, is_rule, autostart_enabled) = match &initial_snap
    {
        Some(snap) => {
            let locked = snap.config.kill_switch_active;
            let running = snap.mcp_running && !locked;
            let has_public = snap
                .config
                .public_base_url
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
            let is_rule = matches!(snap.config.security_mode, SecurityMode::RuleBased);
            (
                format_tray_status(snap),
                locked,
                running,
                has_public,
                is_rule,
                snap.autostart_enabled,
            )
        }
        None => ("○  Stopped".to_string(), false, false, false, true, false),
    };

    let status_item = MenuItem::with_id(app, "status", status_text, false, None::<&str>)?;
    let toggle_server_item = MenuItem::with_id(
        app,
        "toggle_server",
        if locked {
            "Server Locked"
        } else if running {
            "Stop MCP Server"
        } else {
            "Start MCP Server"
        },
        !locked,
        None::<&str>,
    )?;
    let copy_endpoint_item = MenuItem::with_id(
        app,
        "copy_endpoint",
        if has_public {
            "Copy Public MCP Endpoint"
        } else {
            "Copy Local MCP Endpoint"
        },
        true,
        None::<&str>,
    )?;

    let sep1 = PredefinedMenuItem::separator(app)?;
    let mode_header = MenuItem::with_id(app, "mode_header", "Security Mode", false, None::<&str>)?;
    let mode_rule_item = CheckMenuItem::with_id(
        app,
        "mode_rule",
        "Rule-Based",
        true,
        is_rule,
        None::<&str>,
    )?;
    let mode_auto_item = CheckMenuItem::with_id(
        app,
        "mode_auto",
        "Auto-Approve",
        true,
        !is_rule,
        None::<&str>,
    )?;

    let sep2 = PredefinedMenuItem::separator(app)?;
    let autostart_item = CheckMenuItem::with_id(
        app,
        "autostart",
        "Launch at Login",
        true,
        autostart_enabled,
        None::<&str>,
    )?;
    let sep3 = PredefinedMenuItem::separator(app)?;
    let open_item = MenuItem::with_id(app, "open", "Open Workport", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", "Quit Workport", true, Some("CmdOrCtrl+Q"))?;

    let menu = Menu::with_items(
        app,
        &[
            &status_item,
            &toggle_server_item,
            &copy_endpoint_item,
            &sep1,
            &mode_header,
            &mode_rule_item,
            &mode_auto_item,
            &sep2,
            &autostart_item,
            &sep3,
            &open_item,
            &quit_item,
        ],
    )?;

    app.manage(TrayMenuHandles {
        status_item,
        toggle_server_item,
        copy_endpoint_item,
        mode_rule_item,
        mode_auto_item,
        autostart_item,
    });

    let mut builder = TrayIconBuilder::with_id("workport-tray")
        .menu(&menu)
        .tooltip("Workport — Local MCP Server")
        .show_menu_on_left_click(true)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "open" => show_main_window(app),
            "toggle_server" => {
                let app_clone = app.clone();
                tauri::async_runtime::spawn(async move {
                    if let Some(state) = app_clone.try_state::<DesktopState>() {
                        let is_running = state.mcp_running.read().map(|r| *r).unwrap_or(false);
                        let res = if is_running {
                            stop_mcp_server_inner(&app_clone, &state).await
                        } else {
                            start_mcp_server_inner(&app_clone, &state, true).await
                        };
                        if let Err(err) = res {
                            warn!("Failed to toggle MCP server from tray: {err}");
                        }
                    }
                });
            }
            "copy_endpoint" => {
                if let Some(state) = app.try_state::<DesktopState>() {
                    if let Ok(cfg) = state.config.read() {
                        let endpoint = mcp_endpoint_for_copy(&cfg);
                        copy_text_to_clipboard(&endpoint);
                    }
                }
            }
            "mode_rule" => {
                if let Some(state) = app.try_state::<DesktopState>() {
                    let _ = update_security_mode(app.clone(), state, SecurityMode::RuleBased);
                }
            }
            "mode_auto" => {
                if let Some(state) = app.try_state::<DesktopState>() {
                    let _ = update_security_mode(app.clone(), state, SecurityMode::AutoApprove);
                }
            }
            "autostart" => {
                if let Some(state) = app.try_state::<DesktopState>() {
                    let next = !is_autostart_enabled(app);
                    if let Err(err) = set_autostart_enabled_inner(app, &state, next) {
                        warn!("Failed to toggle launch at login from tray: {err}");
                    }
                }
            }
            "quit" => {
                info!("Exiting Workport via tray menu; cleaning up background processes...");
                let app_clone = app.clone();
                tauri::async_runtime::spawn(async move {
                    if let Some(state) = app_clone.try_state::<DesktopState>() {
                        state.approval_queue.reject_all_pending();
                        state.process_manager.kill_all_active_commands().await;
                        state.process_manager.stop_all_processes().await;
                    }
                    app_clone.exit(0);
                });
            }
            _ => {}
        });

    #[cfg(target_os = "macos")]
    {
        let tray_icon = tauri::include_image!("icons/tray-icon.png");
        builder = builder.icon(tray_icon).icon_as_template(true);
    }
    #[cfg(not(target_os = "macos"))]
    {
        let tray_icon = tauri::include_image!("icons/32x32.png");
        builder = builder.icon(tray_icon);
    }

    builder.build(app)?;
    if let Some(snap) = initial_snap {
        sync_tray_menu(app, &snap);
    }
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "workport_core=info,workport_desktop_lib=info".into()),
        )
        .init();

    let state = DesktopState::initialize().expect("Failed to initialize Workport state");

    tauri::Builder::default()
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            Some(vec![AUTOSTART_ARG]),
        ))
        .plugin(tauri_plugin_dialog::init())
        .manage(state)
        .setup(|app| {
            setup_tray(app.handle())?;

            if is_silent_autostart_launch() {
                info!("Workport started silently at login; keeping main window hidden.");
                #[cfg(target_os = "macos")]
                {
                    let _ = app.set_activation_policy(tauri::ActivationPolicy::Accessory);
                }
            } else {
                show_main_window(app.handle());
            }

            let app_handle = app.handle().clone();
            if let Some(st) = app.try_state::<DesktopState>() {
                let h1 = app_handle.clone();
                st.auth.set_on_pending_callback(Arc::new(move |pending| {
                    show_approval_window(&h1);
                    let _ = h1.emit("workport://oauth-pending", &pending);
                    if let Some(state_ref) = h1.try_state::<DesktopState>() {
                        let _ = h1.emit("workport://state-changed", &state_ref.snapshot(&h1));
                    }
                }));

                let h_resolved = app_handle.clone();
                st.auth.set_on_resolved_callback(Arc::new(move |approval_id| {
                    let _ = h_resolved.emit("workport://oauth-resolved", &approval_id);
                    if let Some(state_ref) = h_resolved.try_state::<DesktopState>() {
                        hide_approval_window_if_empty(&h_resolved, &state_ref);
                        let _ = h_resolved
                            .emit("workport://state-changed", &state_ref.snapshot(&h_resolved));
                    }
                }));

                let h2 = app_handle.clone();
                st.approval_queue
                    .set_on_pending_callback(Arc::new(move |pending| {
                        show_approval_window(&h2);
                        let _ = h2.emit("workport://tool-approval-pending", &pending);
                        if let Some(state_ref) = h2.try_state::<DesktopState>() {
                            let _ = h2.emit("workport://state-changed", &state_ref.snapshot(&h2));
                        }
                    }));

                let should_auto_start = st
                    .config
                    .read()
                    .map(|c| c.auto_start_server && !c.kill_switch_active)
                    .unwrap_or(false);
                if should_auto_start {
                    let auto_start_app = app_handle.clone();
                    tauri::async_runtime::spawn(async move {
                        if let Some(state_ref) = auto_start_app.try_state::<DesktopState>() {
                            info!("Auto-starting MCP HTTP server from remembered state...");
                            if let Err(err) =
                                start_mcp_server_inner(&auto_start_app, &state_ref, false).await
                            {
                                warn!("Failed to auto-start MCP HTTP server on launch: {err}");
                            }
                        }
                    });
                }
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
                #[cfg(target_os = "macos")]
                if window.label() == "main" {
                    let _ = window
                        .app_handle()
                        .set_activation_policy(tauri::ActivationPolicy::Accessory);
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_app_snapshot,
            start_mcp_server,
            stop_mcp_server,
            update_security_mode,
            toggle_kill_switch,
            update_allowed_paths,
            update_network_settings,
            update_oauth_pairing_enabled,
            set_autostart_enabled,
            get_rules_config,
            save_rules_config,
            create_bearer_token,
            list_bearer_tokens,
            revoke_bearer_token,
            list_oauth_clients,
            revoke_oauth_client,
            list_pending_oauth_approvals,
            reject_oauth_request,
            list_pending_tool_approvals,
            resolve_tool_approval,
            open_approval_window,
            close_approval_window,
            list_bg_processes,
            read_bg_process_logs,
            stop_bg_process,
            stop_all_bg_processes,
            list_memories,
            read_memory,
            write_memory,
            delete_memory,
            list_recent_audit_logs,
        ])
        .build(tauri::generate_context!())
        .expect("Failed to build Workport Tauri application")
        .run(|app, event| {
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen {
                has_visible_windows: false,
                ..
            } = event
            {
                show_main_window(app);
            }
            #[cfg(not(target_os = "macos"))]
            let _ = (app, event);
        });
}

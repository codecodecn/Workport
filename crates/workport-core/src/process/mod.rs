use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration as StdDuration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::Command;
use uuid::Uuid;

pub const DEFAULT_CMD_TIMEOUT_SECS: u64 = 30;
pub const MAX_CMD_TIMEOUT_SECS: u64 = 120;
pub const HEAD_TRUNCATE_BYTES: usize = 4 * 1024;
pub const TAIL_TRUNCATE_BYTES: usize = 12 * 1024;
pub const RING_BUFFER_MAX_LINES: usize = 2000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandOutput {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackgroundProcessInfo {
    pub process_id: String,
    pub label: String,
    pub command: String,
    pub cwd: String,
    pub running: bool,
    pub exit_code: Option<i32>,
    pub started_at: DateTime<Utc>,
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessLogLine {
    pub seq: u64,
    pub stream: String, // "stdout" | "stderr"
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessLogsResult {
    pub info: BackgroundProcessInfo,
    pub lines: Vec<ProcessLogLine>,
    pub last_seq: u64,
}

struct ManagedBgProcess {
    info: BackgroundProcessInfo,
    logs: Arc<Mutex<RingLogBuffer>>,
    pid: Option<u32>,
}

struct RingLogBuffer {
    next_seq: u64,
    lines: VecDeque<ProcessLogLine>,
}

impl RingLogBuffer {
    fn new() -> Self {
        Self {
            next_seq: 1,
            lines: VecDeque::with_capacity(256),
        }
    }

    fn push(&mut self, stream: &str, text: String) {
        let seq = self.next_seq;
        self.next_seq += 1;
        if self.lines.len() >= RING_BUFFER_MAX_LINES {
            self.lines.pop_front();
        }
        self.lines.push_back(ProcessLogLine {
            seq,
            stream: stream.to_string(),
            text,
        });
    }
}

/// Process manager: caches login shell env, runs short commands in isolated process groups, and manages background processes.
pub struct ProcessManager {
    cached_env: RwLock<HashMap<String, String>>,
    active_command_pids: Mutex<Vec<u32>>,
    bg_processes: Arc<Mutex<HashMap<String, ManagedBgProcess>>>,
}

impl Default for ProcessManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessManager {
    pub fn new() -> Self {
        let env_map = load_login_shell_env();
        Self {
            cached_env: RwLock::new(env_map),
            active_command_pids: Mutex::new(Vec::new()),
            bg_processes: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn cached_env_snapshot(&self) -> HashMap<String, String> {
        self.cached_env.read().expect("env lock poisoned").clone()
    }

    pub fn refresh_env(&self) {
        let fresh = load_login_shell_env();
        *self.cached_env.write().expect("env lock poisoned") = fresh;
    }

    /// Run a short-lived command in an isolated process group with timeout/Kill Switch termination and head/tail truncation.
    pub async fn run_command(
        &self,
        command_str: &str,
        direct_exec_argv: Option<&[String]>,
        cwd: &Path,
        timeout_secs: u64,
    ) -> Result<CommandOutput, String> {
        let clamped_timeout = timeout_secs.clamp(1, MAX_CMD_TIMEOUT_SECS);
        let env_map = self.cached_env_snapshot();
        let mut cmd = build_tokio_command(command_str, direct_exec_argv, cwd, &env_map)?;
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(unix)]
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }

        let started = std::time::Instant::now();
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to start command: {e}"))?;

        let child_pid = child.id();
        if let Some(pid) = child_pid {
            self.active_command_pids
                .lock()
                .expect("active_command_pids poisoned")
                .push(pid);
        }

        let mut stdout_pipe = child.stdout.take();
        let mut stderr_pipe = child.stderr.take();

        let stdout_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            if let Some(ref mut r) = stdout_pipe {
                let _ = r.read_to_end(&mut buf).await;
            }
            buf
        });

        let stderr_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            if let Some(ref mut r) = stderr_pipe {
                let _ = r.read_to_end(&mut buf).await;
            }
            buf
        });

        let wait_res =
            tokio::time::timeout(StdDuration::from_secs(clamped_timeout), child.wait()).await;

        let (exit_code, timed_out) = match wait_res {
            Ok(Ok(status)) => (status.code(), false),
            Ok(Err(e)) => {
                if let Some(pid) = child_pid {
                    self.remove_active_pid(pid);
                }
                return Err(format!("Failed while waiting for command: {e}"));
            }
            Err(_) => {
                // Timed out: terminate the entire process group
                if let Some(pid) = child_pid {
                    terminate_process_group(pid).await;
                } else {
                    let _ = child.kill().await;
                }
                let _ = child.wait().await;
                (None, true)
            }
        };

        if let Some(pid) = child_pid {
            self.remove_active_pid(pid);
        }

        let stdout_bytes = stdout_task.await.unwrap_or_default();
        let stderr_bytes = stderr_task.await.unwrap_or_default();

        Ok(CommandOutput {
            exit_code,
            timed_out,
            stdout: truncate_head_tail(&stdout_bytes, HEAD_TRUNCATE_BYTES, TAIL_TRUNCATE_BYTES),
            stderr: truncate_head_tail(&stderr_bytes, HEAD_TRUNCATE_BYTES, TAIL_TRUNCATE_BYTES),
            duration_ms: started.elapsed().as_millis() as u64,
        })
    }

    /// Immediately terminate all active short-lived run_command process groups on Kill Switch.
    pub async fn kill_all_active_commands(&self) {
        let pids: Vec<u32> = {
            let mut guard = self
                .active_command_pids
                .lock()
                .expect("active_command_pids poisoned");
            std::mem::take(&mut *guard)
        };
        for pid in pids {
            terminate_process_group(pid).await;
        }
    }

    /// Start a long-running background process with an isolated process group and ring-buffered logs.
    pub async fn start_background(
        &self,
        command_str: &str,
        direct_exec_argv: Option<&[String]>,
        cwd: &Path,
        label: Option<String>,
        max_processes: usize,
    ) -> Result<BackgroundProcessInfo, String> {
        {
            let map = self.bg_processes.lock().expect("bg_processes poisoned");
            let running_count = map.values().filter(|p| p.info.running).count();
            if running_count >= max_processes {
                return Err(format!(
                    "Background process limit reached ({max_processes}); stop an existing process first"
                ));
            }
        }

        let env_map = self.cached_env_snapshot();
        let mut cmd = build_tokio_command(command_str, direct_exec_argv, cwd, &env_map)?;
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(unix)]
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to start background process: {e}"))?;
        let pid = child.id();
        let process_id = format!("proc_{}", &Uuid::new_v4().simple().to_string()[..10]);
        let clean_label = label
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| command_str.chars().take(40).collect());

        let info = BackgroundProcessInfo {
            process_id: process_id.clone(),
            label: clean_label,
            command: command_str.to_string(),
            cwd: cwd.display().to_string(),
            running: true,
            exit_code: None,
            started_at: Utc::now(),
            pid,
        };

        let logs = Arc::new(Mutex::new(RingLogBuffer::new()));

        if let Some(stdout) = child.stdout.take() {
            let logs_clone = logs.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    logs_clone.lock().expect("logs poisoned").push("stdout", line);
                }
            });
        }

        if let Some(stderr) = child.stderr.take() {
            let logs_clone = logs.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    logs_clone.lock().expect("logs poisoned").push("stderr", line);
                }
            });
        }

        {
            let mut map = self.bg_processes.lock().expect("bg_processes poisoned");
            map.insert(
                process_id.clone(),
                ManagedBgProcess {
                    info: info.clone(),
                    logs,
                    pid,
                },
            );
        }

        // Monitor exit status in background
        let bg_map = self.bg_processes.clone();
        let pid_key = process_id.clone();
        tokio::spawn(async move {
            let exit_code = child.wait().await.ok().and_then(|s| s.code());
            if let Some(entry) = bg_map.lock().expect("bg_processes poisoned").get_mut(&pid_key) {
                entry.info.running = false;
                entry.info.exit_code = exit_code;
            }
        });

        Ok(info)
    }

    pub fn list_processes(&self) -> Vec<BackgroundProcessInfo> {
        let map = self.bg_processes.lock().expect("bg_processes poisoned");
        let mut list: Vec<BackgroundProcessInfo> = map.values().map(|p| p.info.clone()).collect();
        list.sort_by(|a, b| b.started_at.cmp(&a.started_at));
        list
    }

    pub fn read_logs(
        &self,
        process_id: &str,
        tail_lines: Option<usize>,
        since_seq: Option<u64>,
    ) -> Result<ProcessLogsResult, String> {
        let map = self.bg_processes.lock().expect("bg_processes poisoned");
        let entry = map
            .get(process_id)
            .ok_or_else(|| format!("Background process not found: {process_id}"))?;

        let buf = entry.logs.lock().expect("logs poisoned");
        let last_seq = buf.next_seq.saturating_sub(1);
        let mut lines: Vec<ProcessLogLine> = if let Some(seq) = since_seq {
            buf.lines.iter().filter(|l| l.seq > seq).cloned().collect()
        } else {
            buf.lines.iter().cloned().collect()
        };

        let limit = tail_lines.unwrap_or(200).min(1000);
        if lines.len() > limit {
            lines = lines.split_off(lines.len() - limit);
        }

        Ok(ProcessLogsResult {
            info: entry.info.clone(),
            lines,
            last_seq,
        })
    }

    pub async fn stop_process(&self, process_id: &str) -> Result<BackgroundProcessInfo, String> {
        let pid_opt = {
            let map = self.bg_processes.lock().expect("bg_processes poisoned");
            let entry = map
                .get(process_id)
                .ok_or_else(|| format!("Background process not found: {process_id}"))?;
            entry.pid
        };

        if let Some(pid) = pid_opt {
            terminate_process_group(pid).await;
        }

        let mut map = self.bg_processes.lock().expect("bg_processes poisoned");
        let entry = map
            .get_mut(process_id)
            .ok_or_else(|| format!("Background process not found: {process_id}"))?;
        entry.info.running = false;
        Ok(entry.info.clone())
    }

    pub async fn stop_all_processes(&self) -> usize {
        let targets: Vec<(String, Option<u32>)> = {
            let map = self.bg_processes.lock().expect("bg_processes poisoned");
            map.iter()
                .filter(|(_, p)| p.info.running)
                .map(|(id, p)| (id.clone(), p.pid))
                .collect()
        };
        let count = targets.len();
        for (id, pid_opt) in targets {
            if let Some(pid) = pid_opt {
                terminate_process_group(pid).await;
            }
            if let Some(entry) = self
                .bg_processes
                .lock()
                .expect("bg_processes poisoned")
                .get_mut(&id)
            {
                entry.info.running = false;
            }
        }
        count
    }

    fn remove_active_pid(&self, pid: u32) {
        let mut guard = self
            .active_command_pids
            .lock()
            .expect("active_command_pids poisoned");
        guard.retain(|&p| p != pid);
    }
}

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn build_tokio_command(
    command_str: &str,
    direct_exec_argv: Option<&[String]>,
    cwd: &Path,
    env_map: &HashMap<String, String>,
) -> Result<Command, String> {
    let mut cmd = if let Some(argv) = direct_exec_argv {
        if argv.is_empty() {
            return Err("Empty command".into());
        }
        let mut c = Command::new(&argv[0]);
        c.args(&argv[1..]);
        c
    } else {
        #[cfg(unix)]
        {
            let shell = env_map
                .get("SHELL")
                .cloned()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(default_unix_shell);
            let mut c = Command::new(shell);
            c.arg("-c").arg(command_str);
            c
        }
        #[cfg(windows)]
        {
            let comspec = env_map
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("COMSPEC"))
                .map(|(_, v)| v.clone())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "cmd.exe".to_string());
            let mut c = Command::new(comspec);
            c.arg("/C").arg(command_str);
            c
        }
    };

    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    cmd.current_dir(cwd);
    cmd.env_clear();
    cmd.envs(env_map);
    // Inject non-interactive env vars to prevent hangs on pagers or prompts
    cmd.env("CI", "1");
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env("PAGER", "cat");
    Ok(cmd)
}

#[cfg(unix)]
fn default_unix_shell() -> String {
    #[cfg(target_os = "macos")]
    {
        "/bin/zsh".to_string()
    }
    #[cfg(not(target_os = "macos"))]
    {
        if Path::new("/bin/bash").is_file() {
            "/bin/bash".to_string()
        } else {
            "/bin/sh".to_string()
        }
    }
}

/// Load user login shell environment variables once at startup (avoids slow nvm/conda init per command).
fn load_login_shell_env() -> HashMap<String, String> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut base: HashMap<String, String> = std::env::vars().collect();

    #[cfg(unix)]
    {
        let shell = std::env::var("SHELL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(default_unix_shell);
        if let Ok(output) = std::process::Command::new(&shell)
            .args(["-l", "-c", "env -0"])
            .stdin(Stdio::null())
            .output()
        {
            if output.status.success() {
                for entry in output.stdout.split(|&b| b == 0) {
                    if entry.is_empty() {
                        continue;
                    }
                    let text = String::from_utf8_lossy(entry);
                    if let Some((k, v)) = text.split_once('=') {
                        if !k.is_empty() {
                            base.insert(k.to_string(), v.to_string());
                        }
                    }
                }
            }
        }
    }

    base
}

/// Send SIGTERM to the process group, escalating to SIGKILL after a short grace period.
#[cfg(unix)]
async fn terminate_process_group(pid: u32) {
    let pgid = -(pid as libc::pid_t);
    unsafe {
        libc::kill(pgid, libc::SIGTERM);
    }
    tokio::time::sleep(StdDuration::from_millis(300)).await;
    unsafe {
        libc::kill(pgid, libc::SIGKILL);
    }
}

/// Terminate the process and its entire child process tree on Windows via `taskkill /T /F`.
#[cfg(windows)]
async fn terminate_process_group(pid: u32) {
    let mut cmd = Command::new("taskkill");
    cmd.args(["/PID", &pid.to_string(), "/T", "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    let _ = cmd.status().await;
}

#[cfg(not(any(unix, windows)))]
async fn terminate_process_group(_pid: u32) {}

/// Head/tail truncation keeping the first head_max and last tail_max bytes to preserve trailing errors.
pub fn truncate_head_tail(bytes: &[u8], head_max: usize, tail_max: usize) -> String {
    if bytes.len() <= head_max + tail_max {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let omitted = bytes.len() - head_max - tail_max;
    let head = String::from_utf8_lossy(&bytes[..head_max]);
    let tail = String::from_utf8_lossy(&bytes[bytes.len() - tail_max..]);
    format!("{head}\n\n... [truncated {omitted} bytes] ...\n\n{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_tail_truncation_keeps_both_ends() {
        let mut data = Vec::new();
        data.extend_from_slice(b"START_MARKER_");
        data.extend(std::iter::repeat_n(b'x', 20_000));
        data.extend_from_slice(b"_END_ERROR_LINE");

        let out = truncate_head_tail(&data, 64, 64);
        assert!(out.contains("START_MARKER_"));
        assert!(out.contains("_END_ERROR_LINE"));
        assert!(out.contains("truncated"));
    }

    #[tokio::test]
    async fn run_command_and_background_process_lifecycle() {
        let pm = ProcessManager::new();
        let tmp = tempfile::tempdir().unwrap();

        #[cfg(unix)]
        let (short_cmd, short_argv, bg_cmd) = (
            "echo hello-workport",
            Some(vec!["echo".to_string(), "hello-workport".to_string()]),
            "echo bg-started && sleep 30",
        );

        #[cfg(windows)]
        let (short_cmd, short_argv, bg_cmd) = (
            "echo hello-workport",
            Some(vec![
                "cmd.exe".to_string(),
                "/C".to_string(),
                "echo hello-workport".to_string(),
            ]),
            "echo bg-started && ping -n 30 127.0.0.1 >nul",
        );

        let res = pm
            .run_command(short_cmd, short_argv.as_deref(), tmp.path(), 10)
            .await
            .unwrap();
        assert_eq!(res.exit_code, Some(0));
        assert!(!res.timed_out);
        assert!(res.stdout.contains("hello-workport"));

        // Test background process start, log reading, and stop
        let info = pm
            .start_background(bg_cmd, None, tmp.path(), Some("demo".into()), 10)
            .await
            .unwrap();
        tokio::time::sleep(StdDuration::from_millis(300)).await;
        let logs = pm.read_logs(&info.process_id, Some(20), None).unwrap();
        assert!(logs.lines.iter().any(|l| l.text.contains("bg-started")));

        let stopped = pm.stop_process(&info.process_id).await.unwrap();
        assert!(!stopped.running);
    }
}

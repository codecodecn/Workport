use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use serde_json::Value;

fn workport_bin() -> &'static str {
    env!("CARGO_BIN_EXE_workport")
}

fn run_cli(config_path: &Path, args: &[&str]) -> Output {
    Command::new(workport_bin())
        .arg("-c")
        .arg(config_path)
        .args(args)
        .output()
        .expect("failed to execute workport binary")
}

fn run_cli_with_stdin(config_path: &Path, args: &[&str], stdin_data: &str) -> Output {
    let mut child = Command::new(workport_bin())
        .arg("-c")
        .arg(config_path)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn workport binary");

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_data.as_bytes())
            .expect("failed to write stdin");
    }
    child.wait_with_output().expect("failed to wait for workport")
}

fn pick_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

#[test]
fn cli_interactive_config_wizard_and_management_flow() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("workport-data");
    let config_file = data_dir.join("custom-config.json");
    let ws1 = tmp.path().join("workspace-a");
    let ws2 = tmp.path().join("workspace-b");
    fs::create_dir_all(&ws1).unwrap();
    fs::create_dir_all(&ws2).unwrap();

    // 1. Interactive `workport config -c <config_file>`
    // Prompts:
    //   1. Allowed workspace paths
    //   2. Default working directory (Enter = ws1)
    //   3. Listen host (Enter = 127.0.0.1)
    //   4. Listen port (19876)
    //   5. Public Base URL (https://dev.example.com)
    //   6. Trust X-Forwarded-Host (y)
    //   7. Security mode (2 = auto-approve)
    //   8. Allow OAuth pairing (y)
    //   Confirm save (y)
    let answers = format!(
        "{}\n\n\n19876\nhttps://dev.example.com\ny\n2\ny\ny\n",
        ws1.display()
    );
    let out = run_cli_with_stdin(&config_file, &["config"], &answers);
    assert!(
        out.status.success(),
        "interactive config wizard failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(config_file.exists());
    assert!(data_dir.join("master.key").exists());
    assert!(data_dir.join("rules.json").exists());

    // 2. config show --json
    let out = run_cli(&config_file, &["config", "show", "--json"]);
    assert!(out.status.success());
    let cfg_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(cfg_json["config"]["listen_port"], 19876);
    assert_eq!(cfg_json["config"]["public_base_url"], "https://dev.example.com");
    assert_eq!(cfg_json["config"]["trust_forwarded_host"], true);
    assert_eq!(cfg_json["config"]["security_mode"], "auto_approve");
    assert_eq!(cfg_json["config"]["oauth_pairing_enabled"], true);
    assert_eq!(cfg_json["config"]["allowed_paths"].as_array().unwrap().len(), 1);

    // 3. config path add / remove
    let out = run_cli(
        &config_file,
        &["config", "path", "add", ws2.to_str().unwrap()],
    );
    assert!(out.status.success());

    let out = run_cli(&config_file, &["config", "path", "list", "--json"]);
    assert!(out.status.success());
    let paths_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(paths_json.as_array().unwrap().len(), 2);

    let out = run_cli(
        &config_file,
        &["config", "path", "remove", ws2.to_str().unwrap()],
    );
    assert!(out.status.success());

    // 4. invalid port rejected
    let out = run_cli(&config_file, &["config", "set", "--port", "80"]);
    assert!(!out.status.success());

    // 5. rules export / tamper detection / reset / import
    let exported = tmp.path().join("rules-export.json");
    let out = run_cli(&config_file, &["rules", "export", exported.to_str().unwrap()]);
    assert!(out.status.success());
    assert!(exported.exists());

    let raw_rules = fs::read_to_string(data_dir.join("rules.json")).unwrap();
    fs::write(data_dir.join("rules.json"), raw_rules.replace("allow", "deny")).unwrap();
    let tampered_check = run_cli(&config_file, &["rules", "show"]);
    assert!(!tampered_check.status.success());

    let out = run_cli(&config_file, &["rules", "reset"]);
    assert!(out.status.success());
    let out = run_cli(&config_file, &["rules", "show", "--json"]);
    assert!(out.status.success());

    let out = run_cli(&config_file, &["rules", "import", exported.to_str().unwrap()]);
    assert!(out.status.success());

    // 6. memory write / list / read / delete
    let out = run_cli(
        &config_file,
        &[
            "memory",
            "write",
            "linux-notes",
            "--title",
            "Linux Deployment",
            "--content",
            "Run via systemd user service.",
            "--tag",
            "linux,ops",
        ],
    );
    assert!(out.status.success());

    let out = run_cli(&config_file, &["memory", "list", "--tag", "linux", "--json"]);
    assert!(out.status.success());
    let mems: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(mems.as_array().unwrap().len(), 1);
    assert_eq!(mems[0]["name"], "linux-notes");

    let out = run_cli(&config_file, &["memory", "read", "linux-notes", "--json"]);
    assert!(out.status.success());
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        doc["content"].as_str().unwrap().trim(),
        "Run via systemd user service."
    );

    let out = run_cli(&config_file, &["memory", "delete", "linux-notes"]);
    assert!(out.status.success());

    // 7. oauth pairing toggle & systemd template
    let out = run_cli(&config_file, &["oauth", "pairing", "off"]);
    assert!(out.status.success());
    let out = run_cli(&config_file, &["oauth", "list", "--json"]);
    assert!(out.status.success());

    let out = run_cli(&config_file, &["systemd", "--system", "--user", "deploy"]);
    assert!(out.status.success());
    let unit = String::from_utf8_lossy(&out.stdout);
    assert!(unit.contains("User=deploy"));
    assert!(unit.contains(&format!(
        "ExecStart=/usr/local/bin/workport serve --non-interactive -c {}",
        config_file.display()
    )));
}

#[tokio::test]
async fn cli_serve_with_config_file_handles_health_and_mcp_requests() {
    let tmp = tempfile::tempdir().unwrap();
    let config_file = tmp.path().join("workport-data").join("config.json");
    let workspace = tmp.path().join("repo");
    fs::create_dir_all(&workspace).unwrap();
    fs::write(workspace.join("hello.txt"), "hello from linux cli\n").unwrap();

    let port = pick_free_port();

    // Generate config interactively via `workport config -c <config_file>`
    let answers = format!("{}\n\n127.0.0.1\n{port}\n\n1\ny\ny\n", workspace.display());
    let cfg_out = run_cli_with_stdin(&config_file, &["config"], &answers);
    assert!(
        cfg_out.status.success(),
        "config wizard failed: {}",
        String::from_utf8_lossy(&cfg_out.stderr)
    );

    let token_out = run_cli(
        &config_file,
        &[
            "token",
            "create",
            "--name",
            "cli-test-agent",
            "--scope",
            "tools:read",
            "--json",
        ],
    );
    assert!(
        token_out.status.success(),
        "token create failed: {}",
        String::from_utf8_lossy(&token_out.stderr)
    );
    let token_json: Value = serde_json::from_slice(&token_out.stdout).unwrap();
    let token_id = token_json["record"]["id"].as_str().unwrap().to_string();
    let raw_token = token_json["raw_token"].as_str().unwrap().to_string();

    // Start `workport serve -c <config_file> --non-interactive`
    let mut child = Command::new(workport_bin())
        .args(["serve", "-c"])
        .arg(&config_file)
        .arg("--non-interactive")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to spawn workport serve");

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();

    let base_url = format!("http://127.0.0.1:{port}");
    let mut ready = false;
    for _ in 0..40 {
        if let Ok(resp) = client.get(format!("{base_url}/health")).send().await {
            if resp.status().is_success() {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "workport serve did not become healthy in time");

    // 1. Unauthenticated /mcp returns 401
    let unauth = client
        .post(format!("{base_url}/mcp"))
        .header("content-type", "application/json")
        .body(
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {}
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 2. Authenticated initialize succeeds and returns Mcp-Session-Id
    let init_resp = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&raw_token)
        .header("content-type", "application/json")
        .body(
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "cli-test", "version": "1.0" }
                }
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(init_resp.status(), reqwest::StatusCode::OK);
    let session_id = init_resp
        .headers()
        .get("mcp-session-id")
        .expect("missing Mcp-Session-Id header")
        .to_str()
        .unwrap()
        .to_string();

    // 3. tools/list returns all 18 built-in tools
    let list_resp = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&raw_token)
        .header("Mcp-Session-Id", &session_id)
        .header("content-type", "application/json")
        .body(
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {}
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(list_resp.status(), reqwest::StatusCode::OK);
    let list_text = list_resp.text().await.unwrap();
    let list_body: Value = serde_json::from_str(&list_text).unwrap();
    assert_eq!(list_body["result"]["tools"].as_array().unwrap().len(), 18);

    // 4. Call read_file tool inside allowed workspace
    let call_resp = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&raw_token)
        .header("Mcp-Session-Id", &session_id)
        .header("content-type", "application/json")
        .body(
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "read_file",
                    "arguments": { "path": "hello.txt" }
                }
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(call_resp.status(), reqwest::StatusCode::OK);
    let call_text = call_resp.text().await.unwrap();
    assert!(call_text.contains("hello from linux cli"));

    // Stop server process
    let _ = child.kill();
    let _ = child.wait();

    // Verify audit log recorded the read_file call
    let audit_out = run_cli(&config_file, &["audit", "--limit", "10", "--json"]);
    assert!(audit_out.status.success());
    let audit_logs: Value = serde_json::from_slice(&audit_out.stdout).unwrap();
    assert!(
        audit_logs
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["tool_name"] == "read_file"),
        "expected read_file entry in audit logs"
    );

    // Revoke token via CLI
    let revoke_out = run_cli(&config_file, &["token", "revoke", &token_id]);
    assert!(revoke_out.status.success());
}

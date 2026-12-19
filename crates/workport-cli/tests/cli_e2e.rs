use std::fs;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use serde_json::Value;

fn workport_bin() -> &'static str {
    env!("CARGO_BIN_EXE_workport")
}

fn run_cli(data_dir: &Path, args: &[&str]) -> Output {
    Command::new(workport_bin())
        .arg("--data-dir")
        .arg(data_dir)
        .args(args)
        .output()
        .expect("failed to execute workport binary")
}

fn pick_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

#[test]
fn cli_init_config_paths_rules_memory_and_systemd_flow() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("workport-data");
    let ws1 = tmp.path().join("workspace-a");
    let ws2 = tmp.path().join("workspace-b");
    fs::create_dir_all(&ws1).unwrap();
    fs::create_dir_all(&ws2).unwrap();

    // 1. init
    let out = run_cli(
        &data_dir,
        &[
            "init",
            "--allow",
            ws1.to_str().unwrap(),
            "--host",
            "127.0.0.1",
            "--port",
            "19876",
            "--mode",
            "auto-approve",
        ],
    );
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(data_dir.join("master.key").exists());
    assert!(data_dir.join("config.json").exists());
    assert!(data_dir.join("rules.json").exists());

    // 2. config show --json
    let out = run_cli(&data_dir, &["config", "show", "--json"]);
    assert!(out.status.success());
    let cfg_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(cfg_json["config"]["listen_port"], 19876);
    assert_eq!(cfg_json["config"]["security_mode"], "auto_approve");
    assert_eq!(cfg_json["config"]["allowed_paths"].as_array().unwrap().len(), 1);

    // 3. config path add / remove
    let out = run_cli(
        &data_dir,
        &["config", "path", "add", ws2.to_str().unwrap()],
    );
    assert!(out.status.success());

    let out = run_cli(&data_dir, &["config", "path", "list", "--json"]);
    assert!(out.status.success());
    let paths_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(paths_json.as_array().unwrap().len(), 2);

    let out = run_cli(
        &data_dir,
        &["config", "path", "remove", ws2.to_str().unwrap()],
    );
    assert!(out.status.success());

    // 4. invalid port rejected
    let out = run_cli(&data_dir, &["config", "set", "--port", "80"]);
    assert!(!out.status.success());

    // 5. rules export / tamper detection / reset / import
    let exported = tmp.path().join("rules-export.json");
    let out = run_cli(&data_dir, &["rules", "export", exported.to_str().unwrap()]);
    assert!(out.status.success());
    assert!(exported.exists());

    // Tamper with rules.json directly on disk
    let raw_rules = fs::read_to_string(data_dir.join("rules.json")).unwrap();
    fs::write(data_dir.join("rules.json"), raw_rules.replace("allow", "deny")).unwrap();
    let tampered_check = run_cli(&data_dir, &["rules", "show"]);
    assert!(!tampered_check.status.success());

    // Recover with `rules reset`
    let out = run_cli(&data_dir, &["rules", "reset"]);
    assert!(out.status.success());
    let out = run_cli(&data_dir, &["rules", "show", "--json"]);
    assert!(out.status.success());

    // Re-import exported rules
    let out = run_cli(&data_dir, &["rules", "import", exported.to_str().unwrap()]);
    assert!(out.status.success());

    // 6. memory write / list / read / delete
    let out = run_cli(
        &data_dir,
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

    let out = run_cli(&data_dir, &["memory", "list", "--tag", "linux", "--json"]);
    assert!(out.status.success());
    let mems: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(mems.as_array().unwrap().len(), 1);
    assert_eq!(mems[0]["name"], "linux-notes");

    let out = run_cli(&data_dir, &["memory", "read", "linux-notes", "--json"]);
    assert!(out.status.success());
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        doc["content"].as_str().unwrap().trim(),
        "Run via systemd user service."
    );

    let out = run_cli(&data_dir, &["memory", "delete", "linux-notes"]);
    assert!(out.status.success());

    // 7. oauth pairing toggle & systemd template
    let out = run_cli(&data_dir, &["oauth", "pairing", "off"]);
    assert!(out.status.success());
    let out = run_cli(&data_dir, &["oauth", "list", "--json"]);
    assert!(out.status.success());

    let out = run_cli(&data_dir, &["systemd", "--system", "--user", "deploy"]);
    assert!(out.status.success());
    let unit = String::from_utf8_lossy(&out.stdout);
    assert!(unit.contains("User=deploy"));
    assert!(unit.contains("ExecStart=/usr/local/bin/workport serve --non-interactive"));
}

#[tokio::test]
async fn cli_serve_handles_health_and_authenticated_mcp_requests() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("workport-data");
    let workspace = tmp.path().join("repo");
    fs::create_dir_all(&workspace).unwrap();
    fs::write(workspace.join("hello.txt"), "hello from linux cli\n").unwrap();

    let port = pick_free_port();

    // Initialize workspace & create a Bearer token
    let init_out = run_cli(
        &data_dir,
        &[
            "init",
            "--allow",
            workspace.to_str().unwrap(),
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
        ],
    );
    assert!(init_out.status.success());

    let token_out = run_cli(
        &data_dir,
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

    // Start `workport serve --non-interactive`
    let mut child = Command::new(workport_bin())
        .arg("--data-dir")
        .arg(&data_dir)
        .args(["serve", "--non-interactive"])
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
    let audit_out = run_cli(&data_dir, &["audit", "--limit", "10", "--json"]);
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
    let revoke_out = run_cli(&data_dir, &["token", "revoke", &token_id]);
    assert!(revoke_out.status.success());
}

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration as StdDuration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{Method, redirect::Policy};
use serde_json::{Value, json};
use url::Url;

use crate::config::AppConfig;
use crate::process::truncate_head_tail;

const HTTP_HEAD_LIMIT: usize = 8 * 1024;
const HTTP_TAIL_LIMIT: usize = 16 * 1024;

/// Custom DNS resolver that blocks Workport self-port and link-local/cloud metadata IPs before connecting.
struct SafeDnsResolver {
    target_port: u16,
    workport_port: u16,
}

impl Resolve for SafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let target_port = self.target_port;
        let workport_port = self.workport_port;

        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), target_port))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();

            for addr in &addrs {
                if let Err(reason) = check_resolved_ip_and_port(addr.ip(), target_port, workport_port)
                {
                    let io_err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, reason);
                    return Err(Box::new(io_err) as Box<dyn std::error::Error + Send + Sync>);
                }
            }

            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Security checks:
/// 1. Block 169.254.0.0/16 (link-local / cloud metadata 169.254.169.254) and fe80::/10
/// 2. Block loopback/unspecified addresses (127.0.0.0/8, ::1, 0.0.0.0, ::) only on Workport own listen port
///    so local dev servers like localhost:3000 remain accessible.
pub fn check_resolved_ip_and_port(
    ip: IpAddr,
    target_port: u16,
    workport_port: u16,
) -> Result<(), String> {
    if is_link_local_or_metadata(ip) {
        return Err(format!("Security policy blocks link-local/cloud metadata address: {ip}"));
    }
    if target_port == workport_port && is_loopback_or_unspecified(ip) {
        return Err(format!(
            "Security policy blocks http_request to Workport own listen port ({ip}:{target_port})"
        ));
    }
    Ok(())
}

fn is_link_local_or_metadata(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(), // 169.254.0.0/16 includes 169.254.169.254
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped.is_link_local();
            }
            (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn is_loopback_or_unspecified(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4 == Ipv4Addr::UNSPECIFIED,
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped.is_loopback() || mapped == Ipv4Addr::UNSPECIFIED;
            }
            v6.is_loopback() || v6 == Ipv6Addr::UNSPECIFIED
        }
    }
}

/// Validate target URL and block Public Base URL to prevent tunnel loopback to Workport itself.
pub fn validate_http_target_url(raw_url: &str, config: &AppConfig) -> Result<Url, String> {
    let parsed = Url::parse(raw_url.trim()).map_err(|e| format!("Invalid URL: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => return Err(format!("Only http/https schemes are supported, got: {other}")),
    }

    let target_host = parsed
        .host_str()
        .ok_or_else(|| "URL is missing a host".to_string())?
        .to_ascii_lowercase();
    let target_port = parsed
        .port_or_known_default()
        .ok_or_else(|| "Unable to determine target port".to_string())?;

    // Block Public Base URL host to prevent looping back through the tunnel
    if let Some(ref pub_url) = config.public_base_url {
        if let Ok(parsed_pub) = Url::parse(pub_url) {
            if let Some(pub_host) = parsed_pub.host_str() {
                if target_host == pub_host.to_ascii_lowercase() {
                    return Err(format!(
                        "Security policy blocks http_request to Public Base URL host `{target_host}`"
                    ));
                }
            }
        }
    }

    // Validate IP literals immediately
    if let Ok(ip) = target_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
    {
        check_resolved_ip_and_port(ip, target_port, config.listen_port)?;
    }

    Ok(parsed)
}

pub async fn execute_http_request(args: &Value, config: &AppConfig) -> Result<Value, String> {
    let method_str = args
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("GET")
        .to_ascii_uppercase();
    let method = Method::from_bytes(method_str.as_bytes())
        .map_err(|_| format!("Invalid HTTP method: {method_str}"))?;

    let raw_url = args
        .get("url")
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing url parameter".to_string())?;
    let parsed_url = validate_http_target_url(raw_url, config)?;
    let target_port = parsed_url.port_or_known_default().unwrap_or(80);
    let timeout_secs = args
        .get("timeout_secs")
        .and_then(Value::as_u64)
        .unwrap_or(15)
        .clamp(1, 60);

    let resolver = Arc::new(SafeDnsResolver {
        target_port,
        workport_port: config.listen_port,
    });

    // Disable automatic redirects to prevent 302 SSRF to self-port or metadata endpoints
    let client = reqwest::Client::builder()
        .dns_resolver(resolver)
        .redirect(Policy::none())
        .timeout(StdDuration::from_secs(timeout_secs))
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {e}"))?;

    let mut req_builder = client.request(method, parsed_url);

    if let Some(headers_obj) = args.get("headers").and_then(Value::as_object) {
        for (k, v) in headers_obj {
            if let Some(val_str) = v.as_str() {
                req_builder = req_builder.header(k.as_str(), val_str);
            }
        }
    }

    if let Some(body) = args.get("body") {
        if let Some(s) = body.as_str() {
            req_builder = req_builder.body(s.to_string());
        } else if !body.is_null() {
            req_builder = req_builder
                .header("content-type", "application/json")
                .body(body.to_string());
        }
    }

    let started = std::time::Instant::now();
    let resp = req_builder
        .send()
        .await
        .map_err(|e| format!("HTTP request failed: {e}"))?;
    let elapsed_ms = started.elapsed().as_millis() as u64;

    let status = resp.status().as_u16();
    let mut resp_headers = HashMap::new();
    for (k, v) in resp.headers() {
        if let Ok(s) = v.to_str() {
            resp_headers.insert(k.to_string(), s.to_string());
        }
    }

    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("Failed to read response body: {e}"))?;
    let body_text = truncate_head_tail(&bytes, HTTP_HEAD_LIMIT, HTTP_TAIL_LIMIT);

    Ok(json!({
        "status": status,
        "duration_ms": elapsed_ms,
        "headers": resp_headers,
        "body": body_text,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_self_port_metadata_and_public_host_but_allows_dev_server() {
        let mut cfg = AppConfig::default();
        cfg.listen_port = 18765;
        cfg.public_base_url = Some("https://workport.example.com".into());

        // Allow local dev server localhost:3000
        assert!(validate_http_target_url("http://127.0.0.1:3000/api/health", &cfg).is_ok());
        assert!(check_resolved_ip_and_port(IpAddr::V4(Ipv4Addr::LOCALHOST), 3000, 18765).is_ok());

        // Block Workport own listen port
        assert!(validate_http_target_url("http://127.0.0.1:18765/mcp", &cfg).is_err());
        assert!(validate_http_target_url("http://[::1]:18765/mcp", &cfg).is_err());
        assert!(validate_http_target_url("http://0.0.0.0:18765/mcp", &cfg).is_err());

        // Block cloud metadata IP
        assert!(validate_http_target_url("http://169.254.169.254/latest/meta-data/", &cfg).is_err());

        // Block Public Base URL host
        assert!(validate_http_target_url("https://workport.example.com/mcp", &cfg).is_err());
    }
}

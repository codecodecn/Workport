use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

const AUDIT_MAX_JSON_BYTES: usize = 2000;

/// Redact sensitive fields (Authorization, Bearer tokens, API keys, etc.) before writing to audit logs.
/// Always emits valid JSON by truncating large field values instead of slicing the serialized string.
pub fn sanitize_args_for_audit(args: &Value) -> String {
    let redacted = redact_json_value(args);
    let raw = serde_json::to_string(&redacted).unwrap_or_default();
    if raw.len() <= AUDIT_MAX_JSON_BYTES {
        return raw;
    }

    // Pass 1: compact large text fields (content, old_text, new_text, body) while preserving metadata like path/cwd/name.
    let compact_1 = compact_json_value(&redacted, 240, 8, true);
    let raw_1 = serde_json::to_string(&compact_1).unwrap_or_default();
    if raw_1.len() <= AUDIT_MAX_JSON_BYTES {
        return raw_1;
    }

    // Pass 2: compact all long strings more aggressively so the output stays valid JSON within budget.
    let compact_2 = compact_json_value(&redacted, 100, 4, false);
    let raw_2 = serde_json::to_string(&compact_2).unwrap_or_default();
    if raw_2.len() <= AUDIT_MAX_JSON_BYTES {
        return raw_2;
    }

    // Final fallback: preserve top-level identifying fields as valid JSON.
    if let Value::Object(map) = &compact_2 {
        let mut summary = serde_json::Map::new();
        for key in ["path", "source_path", "destination_path", "cwd", "name", "url", "command", "query", "action"] {
            if let Some(v) = map.get(key) {
                summary.insert(key.to_string(), v.clone());
            }
        }
        summary.insert("_truncated".into(), Value::Bool(true));
        if let Ok(s) = serde_json::to_string(&Value::Object(summary)) {
            if s.len() <= AUDIT_MAX_JSON_BYTES {
                return s;
            }
        }
    }
    serde_json::json!({ "_truncated": true }).to_string()
}

/// Sanitize and truncate an error message for audit log storage.
pub fn sanitize_error_for_audit(msg: &str) -> String {
    let masked = redact_secret_strings(msg.trim());
    truncate_chars(&masked, 300)
}

fn is_large_payload_key(key: &str) -> bool {
    matches!(
        key,
        "content" | "old_text" | "new_text" | "body" | "edits"
    )
}

fn compact_json_value(
    val: &Value,
    max_str_chars: usize,
    max_array_items: usize,
    only_large_fields: bool,
) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                let child = if only_large_fields && !is_large_payload_key(k) {
                    compact_json_value(v, max_str_chars * 2, max_array_items, true)
                } else {
                    compact_json_value(v, max_str_chars, max_array_items, false)
                };
                out.insert(k.clone(), child);
            }
            Value::Object(out)
        }
        Value::Array(arr) => {
            let mut out: Vec<Value> = arr
                .iter()
                .take(max_array_items)
                .map(|v| compact_json_value(v, max_str_chars, max_array_items, only_large_fields))
                .collect();
            if arr.len() > max_array_items {
                out.push(Value::String(format!(
                    "...[+{} more items]",
                    arr.len() - max_array_items
                )));
            }
            Value::Array(out)
        }
        Value::String(s) => Value::String(truncate_chars(s, max_str_chars)),
        other => other.clone(),
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let total = s.chars().count();
    if total <= max_chars {
        return s.to_string();
    }
    let prefix: String = s.chars().take(max_chars).collect();
    format!("{prefix}...[truncated, {total} chars]")
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("authorization")
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("passphrase")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower == "cookie"
        || lower == "x-api-key"
}

fn redact_json_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                if is_sensitive_key(k) {
                    out.insert(k.clone(), Value::String("***REDACTED***".into()));
                } else {
                    out.insert(k.clone(), redact_json_value(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(redact_json_value).collect()),
        Value::String(s) => Value::String(redact_secret_strings(s)),
        other => other.clone(),
    }
}

fn redact_secret_strings(input: &str) -> String {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    let regexes = PATTERNS.get_or_init(|| {
        vec![
            Regex::new(r"(?i)Bearer\s+[A-Za-z0-9._\-]{12,}").unwrap(),
            Regex::new(r"wp_(live|at|rt|code)_[A-Za-z0-9]{12,}").unwrap(),
            Regex::new(r"sk-[A-Za-z0-9_\-]{16,}").unwrap(),
            Regex::new(r"gh[pousr]_[A-Za-z0-9]{16,}").unwrap(),
            Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(),
        ]
    });

    let mut current = input.to_string();
    for re in regexes {
        current = re.replace_all(&current, "***REDACTED***").into_owned();
    }
    current
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_headers_and_tokens() {
        let args = json!({
            "url": "https://api.example.com",
            "headers": {
                "Authorization": "Bearer super_secret_token_123456",
                "X-Custom": "safe"
            },
            "body": "key=sk-1234567890abcdefghij"
        });
        let sanitized = sanitize_args_for_audit(&args);
        assert!(!sanitized.contains("super_secret_token"));
        assert!(!sanitized.contains("sk-1234567890"));
        assert!(sanitized.contains("***REDACTED***"));
        assert!(sanitized.contains("safe"));
    }

    #[test]
    fn large_payload_truncation_preserves_valid_json_and_path() {
        let long_cn = "中文测试内容".repeat(500);
        let args = json!({
            "path": "/Users/ace/Workspace/demo/file.md",
            "content": long_cn,
            "overwrite": true
        });
        let sanitized = sanitize_args_for_audit(&args);
        assert!(sanitized.len() <= AUDIT_MAX_JSON_BYTES);
        let parsed: Value = serde_json::from_str(&sanitized).expect("must remain valid JSON");
        assert_eq!(parsed["path"], "/Users/ace/Workspace/demo/file.md");
        assert_eq!(parsed["overwrite"], true);
        assert!(parsed["content"].as_str().unwrap().contains("[truncated"));
    }
}

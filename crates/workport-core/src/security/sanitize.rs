use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

/// Redact sensitive fields (Authorization, Bearer tokens, API keys, etc.) before writing to audit logs.
pub fn sanitize_args_for_audit(args: &Value) -> String {
    let redacted = redact_json_value(args);
    let raw = serde_json::to_string(&redacted).unwrap_or_default();
    let masked = redact_secret_strings(&raw);
    if masked.len() > 2000 {
        format!("{}...[truncated]", &masked[..2000])
    } else {
        masked
    }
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
}

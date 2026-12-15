use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::security::atomic_write_preserving_perms;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryMeta {
    pub name: String,
    pub title: String,
    pub tags: Vec<String>,
    /// "user" | "agent" (shown in UI to guard against persistent prompt injection)
    pub source: String,
    pub updated_at: DateTime<Utc>,
    pub preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryDocument {
    pub meta: MemoryMeta,
    pub content: String,
}

/// Strictly validate memory filenames (alphanumeric, underscores, hyphens only; prevents path traversal).
pub fn validate_memory_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim().trim_end_matches(".md");
    if trimmed.is_empty() || trimmed.len() > 80 {
        return Err("Memory name must be between 1 and 80 characters".into());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err("Memory name may only contain letters, digits, underscores (_), and hyphens (-)".into());
    }
    Ok(trimmed.to_string())
}

fn memory_file_path(memory_dir: &Path, name: &str) -> Result<PathBuf, String> {
    let clean = validate_memory_name(name)?;
    Ok(memory_dir.join(format!("{clean}.md")))
}

pub fn list_memories(memory_dir: &Path, tag_filter: Option<&str>) -> Vec<MemoryMeta> {
    let Ok(entries) = fs::read_dir(memory_dir) else {
        return Vec::new();
    };
    let filter_lower = tag_filter.map(|t| t.trim().to_ascii_lowercase());
    let mut out = Vec::new();

    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("md") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if let Ok(raw) = fs::read_to_string(&path) {
            let doc = parse_markdown_doc(stem, &raw);
            if let Some(ref f) = filter_lower {
                if !f.is_empty()
                    && !doc
                        .meta
                        .tags
                        .iter()
                        .any(|t| t.to_ascii_lowercase() == *f)
                {
                    continue;
                }
            }
            out.push(doc.meta);
        }
    }

    out.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
    out
}

pub fn read_memory(memory_dir: &Path, name: &str) -> Result<MemoryDocument, String> {
    let clean = validate_memory_name(name)?;
    let path = memory_dir.join(format!("{clean}.md"));
    let raw = fs::read_to_string(&path)
        .map_err(|_| format!("Memory not found: {clean}"))?;
    Ok(parse_markdown_doc(&clean, &raw))
}

pub fn write_memory(
    memory_dir: &Path,
    name: &str,
    title: &str,
    content: &str,
    tags: &[String],
    source: &str,
) -> Result<MemoryDocument, String> {
    let clean = validate_memory_name(name)?;
    let path = memory_file_path(memory_dir, &clean)?;
    let now = Utc::now();
    let clean_title = if title.trim().is_empty() {
        clean.clone()
    } else {
        title.trim().replace('\n', " ")
    };
    let clean_tags: Vec<String> = tags
        .iter()
        .map(|t| t.trim().replace([',', '\n'], ""))
        .filter(|t| !t.is_empty())
        .collect();

    let serialized = format!(
        "---\ntitle: {}\ntags: [{}]\nsource: {}\nupdated_at: {}\n---\n\n{}\n",
        clean_title,
        clean_tags.join(", "),
        source,
        now.to_rfc3339(),
        content.trim_end()
    );

    atomic_write_preserving_perms(&path, serialized.as_bytes())
        .map_err(|e| format!("Failed to write memory: {e}"))?;

    Ok(parse_markdown_doc(&clean, &serialized))
}

pub fn delete_memory(memory_dir: &Path, name: &str) -> Result<(), String> {
    let path = memory_file_path(memory_dir, name)?;
    if !path.exists() {
        return Err(format!("Memory does not exist: {name}"));
    }
    fs::remove_file(&path).map_err(|e| format!("Failed to delete memory: {e}"))?;
    Ok(())
}

fn parse_markdown_doc(name: &str, raw: &str) -> MemoryDocument {
    let mut title = name.to_string();
    let mut tags = Vec::new();
    let mut source = "user".to_string();
    let mut updated_at = Utc::now();
    let mut body = raw;

    if let Some(rest) = raw.strip_prefix("---\n") {
        if let Some(end_idx) = rest.find("\n---\n") {
            let fm = &rest[..end_idx];
            body = rest[end_idx + 5..].trim_start_matches('\n');
            for line in fm.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    let key = k.trim();
                    let val = v.trim();
                    match key {
                        "title" if !val.is_empty() => title = val.to_string(),
                        "source" if !val.is_empty() => source = val.to_string(),
                        "updated_at" => {
                            if let Ok(dt) = DateTime::parse_from_rfc3339(val) {
                                updated_at = dt.with_timezone(&Utc);
                            }
                        }
                        "tags" => {
                            let inner = val.trim_start_matches('[').trim_end_matches(']');
                            tags = inner
                                .split(',')
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .collect();
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    let preview: String = body.chars().take(120).collect::<String>().replace('\n', " ");

    MemoryDocument {
        meta: MemoryMeta {
            name: name.to_string(),
            title,
            tags,
            source,
            updated_at,
            preview,
        },
        content: body.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_crud_and_traversal_block() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(validate_memory_name("../evil").is_err());
        assert!(validate_memory_name("a/b").is_err());

        let doc = write_memory(
            tmp.path(),
            "projects",
            "Local Projects",
            "- Workport: /Users/dev/workspace/workport",
            &["workspace".into(), "paths".into()],
            "agent",
        )
        .unwrap();
        assert_eq!(doc.meta.source, "agent");
        assert_eq!(doc.meta.tags, vec!["workspace", "paths"]);

        let list = list_memories(tmp.path(), Some("workspace"));
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].title, "Local Projects");

        let read_back = read_memory(tmp.path(), "projects").unwrap();
        assert!(read_back.content.contains("Workport"));

        delete_memory(tmp.path(), "projects").unwrap();
        assert!(list_memories(tmp.path(), None).is_empty());
    }
}

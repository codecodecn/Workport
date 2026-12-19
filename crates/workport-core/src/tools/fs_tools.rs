use std::fs;
use std::io::Read;
use std::path::Path;

use globset::GlobBuilder;
use grep_regex::RegexMatcherBuilder;
use grep_searcher::{BinaryDetection, SearcherBuilder, Sink, SinkContext, SinkMatch};
use ignore::WalkBuilder;
use serde::Deserialize;
use serde_json::{Value, json};
use similar::TextDiff;

use crate::security::{PathGuard, atomic_write_preserving_perms, open_file_no_follow};

const DEFAULT_IGNORED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "__pycache__",
    ".venv",
    "venv",
];

const MAX_READ_BYTES: usize = 64 * 1024;
const MAX_LINE_CHARS: usize = 2000;

pub fn execute_list_directory(args: &Value, guard: &PathGuard) -> Result<Value, String> {
    let raw_path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing path parameter".to_string())?;
    let resolved = guard.resolve_and_check(raw_path, false)?;
    if !resolved.canonical.is_dir() {
        return Err(format!("Path is not a directory: {}", resolved.canonical.display()));
    }

    let max_depth = args
        .get("max_depth")
        .and_then(Value::as_u64)
        .unwrap_or(3)
        .clamp(1, 10) as usize;
    let max_entries = args
        .get("max_entries")
        .and_then(Value::as_u64)
        .unwrap_or(200)
        .clamp(1, 1000) as usize;
    let include_hidden = args
        .get("include_hidden")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let guard_clone = guard.clone();
    let root = resolved.canonical.clone();
    let mut builder = WalkBuilder::new(&root);
    builder
        .max_depth(Some(max_depth))
        .follow_links(false)
        .hidden(!include_hidden)
        .git_ignore(true)
        .filter_entry(move |entry| {
            let p = entry.path();
            if p == root {
                return true;
            }
            if guard_clone.is_blacklisted(p) {
                return false;
            }
            if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    if DEFAULT_IGNORED_DIRS.contains(&name) {
                        return false;
                    }
                }
            }
            true
        });

    let mut entries = Vec::new();
    let mut truncated = false;
    for result in builder.build().flatten() {
        let p = result.path();
        if p == resolved.canonical {
            continue;
        }
        if entries.len() >= max_entries {
            truncated = true;
            break;
        }
        let rel = p
            .strip_prefix(&resolved.canonical)
            .unwrap_or(p)
            .to_string_lossy()
            .to_string();
        let kind = if result.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
            "dir"
        } else if result.file_type().map(|ft| ft.is_symlink()).unwrap_or(false) {
            "symlink"
        } else {
            "file"
        };
        entries.push(json!({
            "path": rel,
            "type": kind,
            "depth": result.depth(),
        }));
    }

    Ok(json!({
        "root": resolved.canonical.display().to_string(),
        "count": entries.len(),
        "truncated": truncated,
        "entries": entries,
    }))
}

pub fn execute_find_files(args: &Value, guard: &PathGuard) -> Result<Value, String> {
    let raw_path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing path parameter".to_string())?;
    let pattern = args
        .get("pattern")
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing pattern parameter".to_string())?;
    let max_results = args
        .get("max_results")
        .and_then(Value::as_u64)
        .unwrap_or(200)
        .clamp(1, 500) as usize;

    let resolved = guard.resolve_and_check(raw_path, false)?;
    let glob_matcher = GlobBuilder::new(pattern)
        .case_insensitive(cfg!(any(target_os = "macos", target_os = "windows")))
        .build()
        .map_err(|e| format!("Invalid glob pattern `{pattern}`: {e}"))?
        .compile_matcher();

    let guard_clone = guard.clone();
    let root = resolved.canonical.clone();
    let mut builder = WalkBuilder::new(&root);
    builder
        .follow_links(false)
        .git_ignore(true)
        .filter_entry(move |entry| {
            let p = entry.path();
            if p == root {
                return true;
            }
            if guard_clone.is_blacklisted(p) {
                return false;
            }
            if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    if DEFAULT_IGNORED_DIRS.contains(&name) {
                        return false;
                    }
                }
            }
            true
        });

    let mut matches = Vec::new();
    let mut truncated = false;
    for entry in builder.build().flatten() {
        let p = entry.path();
        if p == resolved.canonical || !entry.file_type().map(|ft| ft.is_file()).unwrap_or(false) {
            continue;
        }
        let rel = p.strip_prefix(&resolved.canonical).unwrap_or(p);
        let file_name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if glob_matcher.is_match(rel) || glob_matcher.is_match(file_name) {
            if matches.len() >= max_results {
                truncated = true;
                break;
            }
            matches.push(p.display().to_string());
        }
    }

    Ok(json!({
        "root": resolved.canonical.display().to_string(),
        "pattern": pattern,
        "count": matches.len(),
        "truncated": truncated,
        "files": matches,
    }))
}

struct CollectSink {
    matches: Vec<Value>,
    file_display: String,
    remaining: usize,
}

impl Sink for CollectSink {
    type Error = std::io::Error;

    fn matched(
        &mut self,
        _searcher: &grep_searcher::Searcher,
        mat: &SinkMatch<'_>,
    ) -> Result<bool, Self::Error> {
        if self.remaining == 0 {
            return Ok(false);
        }
        let line_no = mat.line_number().unwrap_or(0);
        let text = String::from_utf8_lossy(mat.bytes())
            .trim_end_matches(&['\r', '\n'][..])
            .chars()
            .take(500)
            .collect::<String>();
        self.matches.push(json!({
            "file": self.file_display,
            "line": line_no,
            "kind": "match",
            "text": text,
        }));
        self.remaining -= 1;
        Ok(self.remaining > 0)
    }

    fn context(
        &mut self,
        _searcher: &grep_searcher::Searcher,
        ctx: &SinkContext<'_>,
    ) -> Result<bool, Self::Error> {
        let line_no = ctx.line_number().unwrap_or(0);
        let text = String::from_utf8_lossy(ctx.bytes())
            .trim_end_matches(&['\r', '\n'][..])
            .chars()
            .take(500)
            .collect::<String>();
        self.matches.push(json!({
            "file": self.file_display,
            "line": line_no,
            "kind": "context",
            "text": text,
        }));
        Ok(true)
    }
}

pub fn execute_search_code(args: &Value, guard: &PathGuard) -> Result<Value, String> {
    let raw_path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing path parameter".to_string())?;
    let query = args
        .get("query")
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing query parameter".to_string())?;
    if query.is_empty() {
        return Err("query cannot be empty".into());
    }

    let is_regex = args
        .get("is_regex")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let context_lines = args
        .get("context_lines")
        .and_then(Value::as_u64)
        .unwrap_or(2)
        .min(10) as usize;
    let max_results = args
        .get("max_results")
        .and_then(Value::as_u64)
        .unwrap_or(100)
        .clamp(1, 500) as usize;
    let glob_filter = args
        .get("glob")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(|pat| {
            GlobBuilder::new(pat)
                .case_insensitive(cfg!(any(target_os = "macos", target_os = "windows")))
                .build()
                .map(|g| g.compile_matcher())
                .map_err(|e| format!("Invalid glob filter `{pat}`: {e}"))
        })
        .transpose()?;

    let resolved = guard.resolve_and_check(raw_path, false)?;
    let matcher = RegexMatcherBuilder::new()
        .fixed_strings(!is_regex)
        .build(query)
        .map_err(|e| {
            if is_regex && (query.contains("(?=") || query.contains("(?!") || query.contains("(?<=") || query.contains("(?<!")) {
                format!(
                    "Invalid search pattern: {e}. Note: search_code uses Rust regex syntax, which does not support lookaround assertions like (?=...) or (?!...); use a simpler regex or filter results after matching."
                )
            } else {
                format!("Invalid search pattern: {e}")
            }
        })?;

    let mut searcher = SearcherBuilder::new()
        .binary_detection(BinaryDetection::quit(b'\x00'))
        .line_number(true)
        .before_context(context_lines)
        .after_context(context_lines)
        .build();

    let guard_clone = guard.clone();
    let root = resolved.canonical.clone();
    let mut builder = WalkBuilder::new(&root);
    builder
        .follow_links(false)
        .git_ignore(true)
        .filter_entry(move |entry| {
            let p = entry.path();
            if p == root {
                return true;
            }
            if guard_clone.is_blacklisted(p) {
                return false;
            }
            if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    if DEFAULT_IGNORED_DIRS.contains(&name) {
                        return false;
                    }
                }
            }
            true
        });

    let mut all_hits = Vec::new();
    let mut remaining = max_results;
    let mut truncated = false;

    for entry in builder.build().flatten() {
        let p = entry.path();
        if !entry.file_type().map(|ft| ft.is_file()).unwrap_or(false) {
            continue;
        }
        if let Some(ref gf) = glob_filter {
            let rel = p.strip_prefix(&resolved.canonical).unwrap_or(p);
            let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !gf.is_match(rel) && !gf.is_match(fname) {
                continue;
            }
        }
        if remaining == 0 {
            truncated = true;
            break;
        }

        let mut sink = CollectSink {
            matches: Vec::new(),
            file_display: p.display().to_string(),
            remaining,
        };
        if searcher.search_path(&matcher, p, &mut sink).is_ok() && !sink.matches.is_empty() {
            remaining = sink.remaining;
            all_hits.extend(sink.matches);
        }
    }

    Ok(json!({
        "query": query,
        "truncated": truncated,
        "hits": all_hits,
    }))
}

pub fn execute_read_file(args: &Value, guard: &PathGuard) -> Result<Value, String> {
    let raw_path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing path parameter".to_string())?;
    let resolved = guard.resolve_and_check(raw_path, false)?;
    if !resolved.canonical.is_file() {
        return Err(format!("Path is not a regular file: {}", resolved.canonical.display()));
    }

    let mut file = open_file_no_follow(&resolved.canonical)
        .map_err(|e| format!("Failed to safely open file (possible symlink): {e}"))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| format!("Failed to read file: {e}"))?;

    // Binary file detection
    let probe_len = bytes.len().min(8192);
    if bytes[..probe_len].contains(&0) {
        return Err("Binary file detected; refusing to read as text".into());
    }

    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = text.lines().collect();
    let total_lines = lines.len();

    let start_line = args
        .get("start_line")
        .and_then(Value::as_u64)
        .unwrap_or(1)
        .max(1) as usize;
    let end_line = args
        .get("end_line")
        .and_then(Value::as_u64)
        .map(|v| v as usize)
        .unwrap_or(total_lines)
        .min(total_lines);

    if start_line > total_lines && total_lines > 0 {
        return Err(format!(
            "start_line ({start_line}) exceeds total lines ({total_lines})"
        ));
    }

    let mut out = String::new();
    let mut truncated_by_bytes = false;
    let mut actual_end = start_line.saturating_sub(1);

    for (idx, line) in lines
        .iter()
        .enumerate()
        .skip(start_line.saturating_sub(1))
        .take(end_line.saturating_sub(start_line.saturating_sub(1)))
    {
        let line_no = idx + 1;
        let display_line = if line.chars().count() > MAX_LINE_CHARS {
            let cut: String = line.chars().take(MAX_LINE_CHARS).collect();
            format!("{cut}...[line truncated]")
        } else {
            (*line).to_string()
        };
        let formatted = format!("{line_no}: {display_line}\n");
        if out.len() + formatted.len() > MAX_READ_BYTES {
            truncated_by_bytes = true;
            break;
        }
        out.push_str(&formatted);
        actual_end = line_no;
    }

    Ok(json!({
        "path": resolved.canonical.display().to_string(),
        "total_lines": total_lines,
        "start_line": start_line,
        "end_line": actual_end,
        "truncated": truncated_by_bytes,
        "content": out,
    }))
}

#[derive(Debug, Deserialize)]
struct EditItem {
    old_text: String,
    new_text: String,
    #[serde(default)]
    replace_all: bool,
}

pub fn execute_edit_file(args: &Value, guard: &PathGuard) -> Result<Value, String> {
    let raw_path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing path parameter".to_string())?;
    let edits_val = args
        .get("edits")
        .ok_or_else(|| "Missing edits parameter".to_string())?;
    let edits: Vec<EditItem> =
        serde_json::from_value(edits_val.clone()).map_err(|e| format!("Invalid edits format: {e}"))?;
    if edits.is_empty() {
        return Err("edits list cannot be empty".into());
    }

    let resolved = guard.resolve_and_check(raw_path, false)?;
    let mut file = open_file_no_follow(&resolved.canonical)
        .map_err(|e| format!("Failed to safely open file: {e}"))?;
    let mut raw_bytes = Vec::new();
    file.read_to_end(&mut raw_bytes)
        .map_err(|e| format!("Failed to read file: {e}"))?;
    drop(file);

    let original_raw = String::from_utf8(raw_bytes)
        .map_err(|_| "File is not valid UTF-8 text; cannot use edit_file".to_string())?;
    let uses_crlf = original_raw.contains("\r\n");
    let normalized_orig = if uses_crlf {
        original_raw.replace("\r\n", "\n")
    } else {
        original_raw.clone()
    };

    // Apply edits sequentially and validate match counts (unique match required unless replace_all)
    let mut current = normalized_orig.clone();
    for (idx, edit) in edits.iter().enumerate() {
        if edit.old_text.is_empty() {
            return Err(format!("Edit #{} has empty old_text", idx + 1));
        }
        let needle = edit.old_text.replace("\r\n", "\n");
        let replacement = edit.new_text.replace("\r\n", "\n");
        let count = current.matches(&needle).count();
        if count == 0 {
            return Err(format!("Edit #{} did not match any old_text", idx + 1));
        }
        if count > 1 && !edit.replace_all {
            return Err(format!(
                "Edit #{} matched {count} locations; provide more context or set replace_all: true",
                idx + 1
            ));
        }
        current = if edit.replace_all {
            current.replace(&needle, &replacement)
        } else {
            current.replacen(&needle, &replacement, 1)
        };
    }

    let diff_summary = TextDiff::from_lines(&normalized_orig, &current)
        .unified_diff()
        .context_radius(3)
        .header("before", "after")
        .to_string();

    let final_output = if uses_crlf {
        current.replace('\n', "\r\n")
    } else {
        current
    };

    atomic_write_preserving_perms(&resolved.canonical, final_output.as_bytes())
        .map_err(|e| format!("Atomic file write failed: {e}"))?;

    Ok(json!({
        "path": resolved.canonical.display().to_string(),
        "applied_edits": edits.len(),
        "diff": diff_summary,
    }))
}

pub fn execute_write_file(args: &Value, guard: &PathGuard) -> Result<Value, String> {
    let raw_path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing path parameter".to_string())?;
    let content = args
        .get("content")
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing content parameter".to_string())?;
    let overwrite = args
        .get("overwrite")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let resolved = guard.resolve_and_check(raw_path, true)?;
    if resolved.canonical.exists() && !overwrite {
        return Err(format!(
            "File already exists: {}. Pass overwrite: true to replace it (or prefer edit_file)",
            resolved.canonical.display()
        ));
    }

    atomic_write_preserving_perms(&resolved.canonical, content.as_bytes())
        .map_err(|e| format!("Failed to write file: {e}"))?;

    Ok(json!({
        "path": resolved.canonical.display().to_string(),
        "bytes_written": content.len(),
    }))
}

pub fn execute_manage_file(args: &Value, guard: &PathGuard) -> Result<Value, String> {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing action parameter (move/rename/delete)".to_string())?;
    let source_raw = args
        .get("source_path")
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing source_path parameter".to_string())?;

    let source = guard.resolve_and_check(source_raw, false)?;

    // Prevent moving, renaming, or deleting any ancestor directory of a blacklisted path
    if source.canonical.is_dir() && guard.is_ancestor_of_blacklisted(&source.canonical) {
        return Err(format!(
            "Security policy denied: directory `{}` contains a protected blacklisted path and cannot be moved, renamed, or deleted",
            source.canonical.display()
        ));
    }

    match action {
        "move" | "rename" => {
            let dest_raw = args
                .get("destination_path")
                .and_then(Value::as_str)
                .ok_or_else(|| "destination_path is required for move/rename".to_string())?;
            let dest = guard.resolve_and_check(dest_raw, true)?;
            if let Some(parent) = dest.canonical.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("Failed to create destination parent directory: {e}"))?;
            }
            fs::rename(&source.canonical, &dest.canonical)
                .map_err(|e| format!("Move/rename failed: {e}"))?;
            Ok(json!({
                "action": action,
                "source": source.canonical.display().to_string(),
                "destination": dest.canonical.display().to_string(),
            }))
        }
        "delete" => {
            let recursive = args
                .get("recursive")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if source.canonical.is_dir() && !recursive {
                return Err("Deleting a directory requires recursive: true".into());
            }
            trash_or_remove(&source.canonical)?;
            Ok(json!({
                "action": "delete",
                "path": source.canonical.display().to_string(),
                "moved_to_trash": true,
            }))
        }
        other => Err(format!("Unsupported manage_file action: {other}")),
    }
}

fn trash_or_remove(path: &Path) -> Result<(), String> {
    if trash::delete(path).is_ok() {
        return Ok(());
    }
    // Fallback removal if OS trash is unavailable (e.g., headless CI or /tmp)
    if path.is_dir() {
        fs::remove_dir_all(path).map_err(|e| format!("Failed to delete directory: {e}"))
    } else {
        fs::remove_file(path).map_err(|e| format!("Failed to delete file: {e}"))
    }
}

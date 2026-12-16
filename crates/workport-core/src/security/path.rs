use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use tempfile::NamedTempFile;
use unicode_normalization::UnicodeNormalization;

use crate::config::{AppConfig, RulesConfig, WorkportPaths};

/// Strict filesystem path guard.
#[derive(Debug, Clone)]
pub struct PathGuard {
    allowed_roots: Vec<PathBuf>,
    default_working_dir: Option<PathBuf>,
    hard_locked_workport_root: PathBuf,
    blacklist_globs: GlobSet,
    blacklist_exceptions: GlobSet,
    blacklist_concrete_paths: Vec<PathBuf>,
    protected_write_globs: GlobSet,
    case_insensitive: bool,
}

#[derive(Debug, Clone)]
pub struct ResolvedPath {
    pub canonical: PathBuf,
    pub is_protected_write: bool,
}

impl PathGuard {
    pub fn new(config: &AppConfig, rules: &RulesConfig, workport_paths: &WorkportPaths) -> Self {
        let case_insensitive = cfg!(any(target_os = "macos", target_os = "windows"));
        let home = dirs::home_dir();

        let allowed_roots: Vec<PathBuf> = config
            .allowed_paths
            .iter()
            .filter_map(|raw| {
                let expanded = expand_tilde(raw, home.as_deref());
                fs::canonicalize(&expanded).ok().or_else(|| {
                    if expanded.is_absolute() {
                        Some(lexical_normalize(&expanded))
                    } else {
                        None
                    }
                })
            })
            .collect();

        let default_working_dir = config
            .default_working_dir
            .as_deref()
            .map(|s| expand_tilde(s, home.as_deref()))
            .or_else(|| allowed_roots.first().cloned());

        let hard_locked_workport_root = fs::canonicalize(&workport_paths.root)
            .unwrap_or_else(|_| lexical_normalize(&workport_paths.root));

        let (blacklist_globs, blacklist_concrete_paths) =
            compile_path_globs(&rules.sensitive_path_blacklist, home.as_deref(), case_insensitive);
        let (blacklist_exceptions, _) =
            compile_path_globs(&rules.sensitive_path_exceptions, home.as_deref(), case_insensitive);
        let (protected_write_globs, _) =
            compile_path_globs(&rules.protected_write_paths, home.as_deref(), case_insensitive);

        Self {
            allowed_roots,
            default_working_dir,
            hard_locked_workport_root,
            blacklist_globs,
            blacklist_exceptions,
            blacklist_concrete_paths,
            protected_write_globs,
            case_insensitive,
        }
    }

    /// Resolve and validate a target path for reading or writing.
    pub fn resolve_and_check(&self, raw_path: &str, allow_nonexistent: bool) -> Result<ResolvedPath, String> {
        if raw_path.trim().is_empty() {
            return Err("Path cannot be empty".into());
        }

        let home = dirs::home_dir();
        let expanded = expand_tilde(raw_path.trim(), home.as_deref());
        let abs_path = if expanded.is_absolute() {
            expanded
        } else {
            let base = self
                .default_working_dir
                .as_ref()
                .ok_or_else(|| "Relative path provided, but no default working directory or allowed path is configured".to_string())?;
            base.join(expanded)
        };

        // 1. Reject `..` in non-existent suffixes and lexically normalize before canonicalizing
        let resolved = resolve_canonical_safely(&abs_path, allow_nonexistent)?;

        // 2. Hard-lock check: ~/.workport is never accessible through standard file tools
        if path_starts_with_normalized(&resolved, &self.hard_locked_workport_root, self.case_insensitive) {
            return Err("Access denied: ~/.workport is hard-locked and inaccessible via file tools".into());
        }

        // 3. Component-level whitelist check (Path::starts_with prevents /Workspace2 matching /Workspace)
        if self.allowed_roots.is_empty() {
            return Err("No allowed paths configured; disk access is denied by default".into());
        }
        let in_whitelist = self
            .allowed_roots
            .iter()
            .any(|root| path_starts_with_normalized(&resolved, root, self.case_insensitive));
        if !in_whitelist {
            return Err(format!(
                "Path is outside allowed directories: {}",
                resolved.display()
            ));
        }

        // 4. Sensitive path blacklist check (with *.example / *.sample exceptions)
        if self.is_blacklisted(&resolved) {
            return Err(format!(
                "Access denied to blocked sensitive path: {}",
                resolved.display()
            ));
        }

        let is_protected_write = self.is_protected_write_path(&resolved);
        Ok(ResolvedPath {
            canonical: resolved,
            is_protected_write,
        })
    }

    /// Check whether a path matches the sensitive blacklist (used for live traversal pruning).
    pub fn is_blacklisted(&self, path: &Path) -> bool {
        if path_starts_with_normalized(path, &self.hard_locked_workport_root, self.case_insensitive)
        {
            return true;
        }
        let norm_str = normalize_for_glob(path, self.case_insensitive);
        if self.blacklist_exceptions.is_match(&norm_str) {
            return false;
        }
        if self.blacklist_globs.is_match(&norm_str) {
            return true;
        }
        self.blacklist_concrete_paths
            .iter()
            .any(|blk| path_starts_with_normalized(path, blk, self.case_insensitive))
    }

    /// Check whether a directory is an ancestor of any blacklisted path (including ~/.workport) to prevent move/rename/delete escapes.
    pub fn is_ancestor_of_blacklisted(&self, dir_path: &Path) -> bool {
        if path_starts_with_normalized(&self.hard_locked_workport_root, dir_path, self.case_insensitive) {
            return true;
        }
        self.blacklist_concrete_paths
            .iter()
            .any(|blk| path_starts_with_normalized(blk, dir_path, self.case_insensitive))
    }

    /// Check whether a path is a protected persistence/auto-exec path (e.g., .git/**, ~/.zshrc, package.json).
    pub fn is_protected_write_path(&self, path: &Path) -> bool {
        let norm_str = normalize_for_glob(path, self.case_insensitive);
        self.protected_write_globs.is_match(&norm_str)
    }

    /// Check whether an absolute path falls inside an agent-writable allowed directory (for PATH hijack detection).
    pub fn is_inside_writable_whitelist(&self, path: &Path) -> bool {
        let canon = fs::canonicalize(path).unwrap_or_else(|_| lexical_normalize(path));
        self.allowed_roots
            .iter()
            .any(|root| path_starts_with_normalized(&canon, root, self.case_insensitive))
    }
}

/// Safely open an existing file (O_NOFOLLOW_ANY on macOS 11+, O_NOFOLLOW on other Unix).
pub fn open_file_no_follow(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);

    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // macOS 11+ O_NOFOLLOW_ANY (0x20000000) blocks symlinks at any path component
        const O_NOFOLLOW_ANY: i32 = 0x2000_0000;
        opts.custom_flags(O_NOFOLLOW_ANY);
        match opts.open(path) {
            Ok(f) => return Ok(f),
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                // Fallback to O_NOFOLLOW on older systems
                let mut fallback = OpenOptions::new();
                fallback.read(true).custom_flags(libc::O_NOFOLLOW);
                return fallback.open(path);
            }
            Err(e) => return Err(e),
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
        opts.open(path)
    }

    #[cfg(not(unix))]
    {
        opts.open(path)
    }
}

/// Atomically write a file (write to sibling temp file preserving permissions, then rename).
pub fn atomic_write_preserving_perms(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "Path has no parent directory")
    })?;
    fs::create_dir_all(parent)?;

    let existing_perms = fs::symlink_metadata(path).ok().map(|m| m.permissions());

    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(content)?;
    tmp.as_file().sync_all()?;
    if let Some(perms) = existing_perms {
        let _ = tmp.as_file().set_permissions(perms);
    }
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

/// Lexically normalize and safely resolve non-existent suffixes (forbids `..` in non-existent suffix).
fn resolve_canonical_safely(abs_path: &Path, allow_nonexistent: bool) -> Result<PathBuf, String> {
    if abs_path.exists() {
        return fs::canonicalize(abs_path)
            .map_err(|e| format!("Failed to canonicalize path {}: {e}", abs_path.display()));
    }
    if !allow_nonexistent {
        return Err(format!("Path does not exist: {}", abs_path.display()));
    }

    // Locate deepest existing ancestor and reject any `..` in the remaining suffix
    let mut existing = abs_path.to_path_buf();
    let mut suffix_parts: Vec<std::ffi::OsString> = Vec::new();

    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            return Err(format!("Failed to resolve parent directory: {}", abs_path.display()));
        };
        if name == ".." {
            return Err("Non-existent suffix of a new path must not contain `..`".into());
        }
        suffix_parts.push(name.to_os_string());
        if !existing.pop() {
            return Err(format!("Unable to locate an existing ancestor directory: {}", abs_path.display()));
        }
    }

    // Ensure the remaining portion of abs_path has no hidden `..`
    if let Ok(rel) = abs_path.strip_prefix(&existing) {
        for comp in rel.components() {
            if matches!(comp, Component::ParentDir) {
                return Err("Directory traversal via `..` is forbidden in new paths".into());
            }
        }
    }

    let mut canon = fs::canonicalize(&existing)
        .map_err(|e| format!("Failed to canonicalize ancestor directory {}: {e}", existing.display()))?;
    for part in suffix_parts.into_iter().rev() {
        canon.push(part);
    }
    Ok(canon)
}

fn expand_tilde(raw: &str, home: Option<&Path>) -> PathBuf {
    if raw == "~" {
        if let Some(h) = home {
            return h.to_path_buf();
        }
    }
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        if let Some(h) = home {
            return h.join(rest);
        }
    }
    PathBuf::from(raw)
}

/// Strip Windows verbatim prefix (`\\?\` or `\\?\UNC\`) so canonicalized and lexical paths match consistently.
pub fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let raw = path.to_string_lossy();
        if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{unc}"));
        }
        if let Some(rest) = raw.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

pub fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn normalize_component(s: &str, case_insensitive: bool) -> String {
    let nfc: String = s.nfc().collect();
    if case_insensitive {
        nfc.to_lowercase()
    } else {
        nfc
    }
}

fn normalize_for_glob(path: &Path, case_insensitive: bool) -> String {
    let cleaned = strip_verbatim_prefix(path);
    let raw = cleaned.to_string_lossy().replace('\\', "/");
    let nfc: String = raw.nfc().collect();
    if case_insensitive {
        nfc.to_lowercase()
    } else {
        nfc
    }
}

/// Component-level starts_with with case-insensitivity and Unicode NFC normalization on macOS/Windows.
pub fn path_starts_with_normalized(path: &Path, prefix: &Path, case_insensitive: bool) -> bool {
    let clean_path = strip_verbatim_prefix(path);
    let clean_prefix = strip_verbatim_prefix(prefix);
    let path_comps: Vec<String> = clean_path
        .components()
        .map(|c| normalize_component(&c.as_os_str().to_string_lossy(), case_insensitive))
        .collect();
    let prefix_comps: Vec<String> = clean_prefix
        .components()
        .map(|c| normalize_component(&c.as_os_str().to_string_lossy(), case_insensitive))
        .collect();

    if prefix_comps.is_empty() || path_comps.len() < prefix_comps.len() {
        return false;
    }
    path_comps
        .iter()
        .zip(prefix_comps.iter())
        .all(|(a, b)| a == b)
}

fn compile_path_globs(
    patterns: &[String],
    home: Option<&Path>,
    case_insensitive: bool,
) -> (GlobSet, Vec<PathBuf>) {
    let mut builder = GlobSetBuilder::new();
    let mut concrete_paths = Vec::new();

    for raw in patterns {
        let expanded_str = if raw.starts_with("~/") || raw == "~" {
            let expanded = expand_tilde(raw, home);
            // Extract concrete base path without wildcards for ancestor-move protection
            let concrete_str = expanded
                .to_string_lossy()
                .trim_end_matches("/**")
                .trim_end_matches("/*")
                .to_string();
            let concrete = PathBuf::from(&concrete_str);
            let canon = strip_verbatim_prefix(
                &fs::canonicalize(&concrete).unwrap_or_else(|_| lexical_normalize(&concrete)),
            );
            concrete_paths.push(canon.clone());
            // Rebuild /** pattern using canonicalized base (handles macOS /var -> /private/var)
            if raw.ends_with("/**") {
                format!("{}/**", canon.to_string_lossy().replace('\\', "/"))
            } else {
                canon.to_string_lossy().replace('\\', "/")
            }
        } else {
            raw.replace('\\', "/")
        };

        let norm_pattern = if case_insensitive {
            expanded_str.nfc().collect::<String>().to_lowercase()
        } else {
            expanded_str.nfc().collect::<String>()
        };

        if let Ok(glob) = GlobBuilder::new(&norm_pattern)
            .case_insensitive(case_insensitive)
            .build()
        {
            builder.add(glob);
        }
    }

    let set = builder.build().unwrap_or_else(|_| GlobSet::empty());
    (set, concrete_paths)
}

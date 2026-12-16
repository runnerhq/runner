//! Agent auto-registration: install the runner MCP server entry into
//! standard agent config files (merge-only, never clobbers), or print the
//! JSON snippet when the destination is missing or unwritable.

use std::path::{Path, PathBuf};

/// Agent config target for `runner mcp install`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpTarget {
    /// Cursor user config (`~/.cursor/mcp.json`).
    Cursor,
    /// Claude Desktop config (`~/.config/Claude/claude_desktop_config.json`).
    Claude,
    /// No file: print the snippet to stdout.
    Generic,
}

impl McpTarget {
    pub fn from_name(name: &str) -> Result<Self, String> {
        match name.trim().to_ascii_lowercase().as_str() {
            "cursor" => Ok(Self::Cursor),
            "claude" => Ok(Self::Claude),
            "generic" => Ok(Self::Generic),
            other => Err(format!(
                "unknown mcp target: '{other}' (want cursor|claude|generic)"
            )),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Cursor => "cursor",
            Self::Claude => "claude",
            Self::Generic => "generic",
        }
    }
}

/// Config file for file-backed targets (`None` = stdout snippet).
pub fn default_target_path(target: McpTarget) -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    match target {
        McpTarget::Cursor => Some(home.join(".cursor").join("mcp.json")),
        McpTarget::Claude => Some(
            home.join(".config")
                .join("Claude")
                .join("claude_desktop_config.json"),
        ),
        McpTarget::Generic => None,
    }
}

/// Absolute path of this binary (falls back to `runner` on PATH).
pub fn current_exe_string() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::canonicalize(p).ok())
        .and_then(|p| p.into_os_string().into_string().ok())
        .unwrap_or_else(|| "runner".to_string())
}

/// The `runner` MCP server entry for an `mcpServers` map.
pub fn server_entry(exe: &str) -> serde_json::Value {
    serde_json::json!({ "command": exe, "args": ["mcp"] })
}

/// Full snippet (`{"mcpServers": {"runner": ...}}`) as pretty JSON.
pub fn snippet_json(exe: &str) -> String {
    let doc = serde_json::json!({ "mcpServers": { "runner": server_entry(exe) } });
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
}

/// Cap on agent config reads: configs are small JSON, never megabytes.
pub const MAX_MCP_CONFIG_BYTES: usize = 4 * 1024 * 1024;

/// Guard for config paths: symlinks and non-regular files fail
/// closed. `Ok(false)` is the missing-path case the callers treat
/// as their normal empty state. Only the leaf is inspected, so
/// symlinked ancestors (macOS `/var` temp dirs) keep working.
fn refuse_symlink_or_non_regular(path: &Path, context: &str) -> Result<bool, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(format!("cannot stat {context} {}: {e}", path.display()));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(format!(
            "{context} is a symlink, refusing: {}",
            path.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "{context} is not a regular file: {}",
            path.display()
        ));
    }
    Ok(true)
}

/// Bounded config read: the symlink guard, then an `O_NOFOLLOW`
/// open on Unix (a link swapped in after the guard fails the open
/// itself), an `is_file` re-verification (open and check are two
/// syscalls), then at most `MAX_MCP_CONFIG_BYTES + 1` bytes,
/// failing closed past the cap. Missing files read `Ok(None)`.
fn read_bounded_config(path: &Path) -> Result<Option<String>, String> {
    if !refuse_symlink_or_non_regular(path, "MCP config")? {
        return Ok(None);
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| format!("read {}: {e}", path.display()))?
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if !file
        .metadata()
        .map_err(|e| format!("read {}: {e}", path.display()))?
        .file_type()
        .is_file()
    {
        return Err(format!(
            "MCP config is not a regular file: {}",
            path.display()
        ));
    }
    use std::io::Read as _;
    let mut bytes = Vec::new();
    file.take(MAX_MCP_CONFIG_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if bytes.len() > MAX_MCP_CONFIG_BYTES {
        return Err(format!(
            "MCP config exceeds {MAX_MCP_CONFIG_BYTES} bytes: {}",
            path.display()
        ));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|e| format!("MCP config {} is not UTF-8: {e}", path.display()))
}

/// Atomic config write through an exclusive sibling temp
/// (`create_new`, so a planted entry fails instead of truncating)
/// plus rename. The destination guard runs first, handles drop
/// before the rename, and the temp is unlinked on error.
fn atomic_write_config(path: &Path, bytes: &[u8]) -> Result<(), String> {
    refuse_symlink_or_non_regular(path, "MCP config")?;
    static WRITE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = path.with_extension(format!(
        "tmp-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
        WRITE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let staged = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)?
        };
        #[cfg(not(unix))]
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)?;
        use std::io::Write as _;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if staged.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    staged.map_err(|e| format!("write {}: {e}", path.display()))
}

/// Merge the runner entry into a config file, preserving every other
/// server. Creates parents; backs up an existing file to `<file>.bak`.
/// Refuses (without touching anything) when the file holds invalid JSON
/// or a non-object `mcpServers`. Returns a human-readable note.
pub fn install_to_file(path: &Path, exe: &str) -> Result<String, String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let original = read_bounded_config(path)?;
    let mut doc = match original.as_deref() {
        Some(text) => serde_json::from_str::<serde_json::Value>(text).map_err(|e| {
            format!(
                "{} holds invalid JSON ({e}); left untouched",
                path.display()
            )
        })?,
        None => serde_json::Value::Null,
    };
    if doc.is_null() {
        doc = serde_json::json!({});
    }
    let servers = doc
        .as_object_mut()
        .and_then(|map| {
            map.entry("mcpServers".to_string())
                .or_insert(serde_json::json!({}))
                .as_object_mut()
        })
        .ok_or_else(|| {
            format!(
                "{} has a non-object document or mcpServers; left untouched",
                path.display()
            )
        })?;
    servers.insert("runner".to_string(), server_entry(exe));
    if let Some(orig_text) = original.as_deref() {
        // A planted backup link fails closed instead of steering
        // the original bytes into a target.
        let backup = path.with_extension("json.bak");
        refuse_symlink_or_non_regular(&backup, "MCP config backup")?;
        atomic_write_config(&backup, orig_text.as_bytes())
            .map_err(|e| format!("back up {}: {e}", path.display()))?;
    }
    let text = serde_json::to_string_pretty(&doc).map_err(|e| format!("render JSON: {e}"))?;
    atomic_write_config(path, format!("{text}\n").as_bytes())?;
    Ok(format!(
        "registered runner MCP server in {}",
        path.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_parse_and_resolve() {
        assert_eq!(McpTarget::from_name("cursor").unwrap(), McpTarget::Cursor);
        assert_eq!(McpTarget::from_name("Claude").unwrap(), McpTarget::Claude);
        assert_eq!(McpTarget::from_name("GENERIC").unwrap(), McpTarget::Generic);
        assert!(McpTarget::from_name("antigravity").is_err());
        assert!(default_target_path(McpTarget::Generic).is_none());
        // HOME is set under Unix cargo test; Windows CI leaves it
        // unset, and the path must be absent exactly then.
        match default_target_path(McpTarget::Cursor) {
            Some(cursor) => assert!(cursor.ends_with(".cursor/mcp.json")),
            None => assert!(
                std::env::var_os("HOME").is_none(),
                "cursor path missing while HOME is set"
            ),
        }
    }

    #[test]
    fn snippet_has_stdio_server_entry() {
        let snippet: serde_json::Value =
            serde_json::from_str(&snippet_json("/bin/runner")).unwrap();
        assert_eq!(snippet["mcpServers"]["runner"]["command"], "/bin/runner");
        assert_eq!(snippet["mcpServers"]["runner"]["args"][0], "mcp");
    }

    #[test]
    fn install_merges_preserves_and_backs_up() {
        let dir = crate::test_support::TempDir::new("mcp-install").unwrap();
        let path = dir.path().join("sub").join("mcp.json");
        let note = install_to_file(&path, "/bin/runner").unwrap();
        assert!(note.contains("registered"));
        // Second tool merges alongside; original entry preserved.
        let mut doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        doc["mcpServers"]["other"] = serde_json::json!({"command": "x"});
        std::fs::write(&path, serde_json::to_string(&doc).unwrap()).unwrap();
        install_to_file(&path, "/bin/runner").unwrap();
        let merged: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(merged["mcpServers"]["runner"]["command"], "/bin/runner");
        assert_eq!(merged["mcpServers"]["other"]["command"], "x");
        assert!(path.with_extension("json.bak").exists());
    }

    #[test]
    fn install_refuses_foreign_shapes_without_touching() {
        let dir = crate::test_support::TempDir::new("mcp-refuse").unwrap();
        let bad_json = dir.path().join("bad.json");
        std::fs::write(&bad_json, "{nope").unwrap();
        assert!(install_to_file(&bad_json, "/bin/runner").is_err());
        assert_eq!(std::fs::read_to_string(&bad_json).unwrap(), "{nope");

        let bad_shape = dir.path().join("shape.json");
        std::fs::write(&bad_shape, r#"{"mcpServers": []}"#).unwrap();
        assert!(install_to_file(&bad_shape, "/bin/runner").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn install_refuses_symlinked_config_without_reading_target() {
        let dir = crate::test_support::TempDir::new("mcp-link").unwrap();
        let target = dir.path().join("target.json");
        std::fs::write(&target, r#"{"mcpServers": {}}"#).unwrap();
        let path = dir.path().join("mcp.json");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let err = install_to_file(&path, "/bin/runner").expect_err("link must refuse");
        assert!(err.contains("symlink"), "{err}");
        // Nothing read, nothing written, no backup planted.
        assert_eq!(
            std::fs::read(&target).unwrap(),
            br#"{"mcpServers": {}}"#.as_slice()
        );
        assert!(!path.with_extension("json.bak").exists());
    }

    #[cfg(unix)]
    #[test]
    fn install_refuses_symlinked_backup_without_clobbering_target() {
        let dir = crate::test_support::TempDir::new("mcp-baklink").unwrap();
        let path = dir.path().join("mcp.json");
        std::fs::write(&path, r#"{"mcpServers": {"other": {}}}"#).unwrap();
        let before = std::fs::read(&path).unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"original").unwrap();
        std::os::unix::fs::symlink(&victim, path.with_extension("json.bak")).unwrap();
        let err = install_to_file(&path, "/bin/runner").expect_err("link must refuse");
        assert!(err.contains("symlink"), "{err}");
        // The original config and the link target survive intact.
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(std::fs::read(&victim).unwrap(), b"original");
    }

    #[test]
    fn install_refuses_non_regular_and_oversize_without_leftovers() {
        let dir = crate::test_support::TempDir::new("mcp-big").unwrap();
        // A directory at the config path fails closed.
        let sub = dir.path().join("dir.json");
        std::fs::create_dir(&sub).unwrap();
        let err = install_to_file(&sub, "/bin/runner").expect_err("dir must refuse");
        assert!(err.contains("regular file"), "{err}");
        // An oversize config fails closed before parsing.
        let big = dir.path().join("big.json");
        std::fs::write(&big, vec![b'x'; MAX_MCP_CONFIG_BYTES + 1]).unwrap();
        let err = install_to_file(&big, "/bin/runner").expect_err("oversize must refuse");
        assert!(err.contains("exceeds"), "{err}");
        // No temp siblings survive any refusal.
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|entry| entry.ok().map(|e| e.file_name()))
            .filter(|name| name.to_string_lossy().contains("tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }
}

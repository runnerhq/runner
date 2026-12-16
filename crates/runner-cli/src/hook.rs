//! Git pre-commit hook management (`runner hook`): route local
//! pre-commit checks through `runner exec` so commits never freeze the
//! workstation. Only hooks carrying the manager marker are touched on
//! uninstall; foreign hooks are preserved via `.bak` backup.
//!
//! Pure helpers (detection, rendering) are unit-tested; filesystem
//! effects are tested against temp dirs, never the caller's repo.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Marker embedded in generated hooks; uninstall only manages scripts
/// that contain it, so foreign hooks are never deleted.
pub const HOOK_MARKER: &str = "# managed by runner hook";

/// Backup suffix for a pre-existing pre-commit hook.
pub const BACKUP_SUFFIX: &str = ".bak";

/// Cap on hook script reads: hooks are small shell, never megabytes.
pub const MAX_HOOK_BYTES: usize = 1024 * 1024;

/// Guard for hook paths: symlinks and non-regular files fail closed.
/// `Ok(false)` is the missing-path case the callers treat as their
/// normal empty state. Only the leaf is inspected, so symlinked
/// ancestors keep working.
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

/// Bounded regular read for hook scripts: the symlink guard, then
/// an `O_NOFOLLOW` open on Unix plus an `is_file` re-verification,
/// then at most `MAX_HOOK_BYTES + 1` bytes. Missing files read
/// `Ok(None)`.
fn read_bounded_hook(path: &Path, context: &str) -> Result<Option<String>, String> {
    if !refuse_symlink_or_non_regular(path, context)? {
        return Ok(None);
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| format!("cannot read hook {}: {e}", path.display()))?
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path)
        .map_err(|e| format!("cannot read hook {}: {e}", path.display()))?;
    if !file
        .metadata()
        .map_err(|e| format!("cannot read hook {}: {e}", path.display()))?
        .file_type()
        .is_file()
    {
        return Err(format!(
            "{context} is not a regular file: {}",
            path.display()
        ));
    }
    use std::io::Read as _;
    let mut bytes = Vec::new();
    file.take(MAX_HOOK_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read hook {}: {e}", path.display()))?;
    if bytes.len() > MAX_HOOK_BYTES {
        return Err(format!(
            "hook exceeds {MAX_HOOK_BYTES} bytes: {}",
            path.display()
        ));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|e| format!("cannot read hook {}: {e}", path.display()))
}

/// Atomic hook write through an exclusive sibling temp: the
/// destination guard runs first, permissions land on the temp
/// (never `set_permissions` on the live hook path), handles drop
/// before the rename, and the temp is unlinked on error. `mode`
/// sets Unix temp permissions (`None` keeps the default); backups
/// and restores pass the source file's mode through so a foreign
/// hook's executability survives the round trip.
fn atomic_write_hook(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<(), String> {
    // Non-Unix keeps default permissions; the mode is Unix-only.
    #[cfg(not(unix))]
    let _ = mode;
    refuse_symlink_or_non_regular(path, "hook")?;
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
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)?
        };
        #[cfg(not(unix))]
        let file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)?;
        use std::io::Write as _;
        let mut file = file;
        file.write_all(bytes)?;
        file.sync_all()?;
        #[cfg(unix)]
        if let Some(mode) = mode {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = file.metadata()?.permissions();
            perms.set_mode(mode);
            file.set_permissions(perms)?;
        }
        drop(file);
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if staged.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    staged.map_err(|e| format!("cannot write hook {}: {e}", path.display()))
}

/// Validate an install command before touching disk: empty and
/// whitespace-only commands refuse, as does anything carrying `\n`,
/// `\r`, or `\0` (a newline would inject raw shell past the `exec`
/// line into `pre-commit`).
fn validate_hook_command(command: &str) -> Result<(), String> {
    if command.trim().is_empty() {
        return Err("hook command must not be empty".to_string());
    }
    if command.chars().any(|c| c == '\n' || c == '\r' || c == '\0') {
        return Err("hook command must not contain line breaks or NUL".to_string());
    }
    Ok(())
}

/// Source mode passthrough for backup/restore (`None` off-Unix or
/// when the source cannot be statted — the temp default applies).
fn source_mode(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        fs::metadata(path)
            .map(|meta| meta.permissions().mode() & 0o7777)
            .ok()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Resolve the hooks dir and refuse a symlinked `.git/hooks`: link
/// plants must fail here, never steer hook installs off-repo.
/// (Worktree `.git`-file support lives in [`find_hooks_dir`].)
fn resolve_hooks_dir(repo: &Path) -> Result<PathBuf, String> {
    let hooks = find_hooks_dir(repo)?;
    match std::fs::symlink_metadata(&hooks) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "hooks directory is a symlink, refusing: {}",
            hooks.display()
        )),
        Ok(_) | Err(_) => Ok(hooks),
    }
}

/// Auto-detect the pre-commit check command for `dir` by probing for
/// well-known project markers. Explicit `--cmd` always wins over this.
pub fn detect_command(dir: &Path) -> Option<String> {
    if dir.join("Cargo.toml").is_file() {
        return Some("cargo test".to_string());
    }
    if dir.join("package.json").is_file() {
        return Some("npm test".to_string());
    }
    if dir.join("pytest.ini").is_file() || dir.join("pyproject.toml").is_file() {
        return Some("pytest".to_string());
    }
    None
}

/// Render the `pre-commit` shell script. It resolves the `runner`
/// binary from `PATH`, runs the check under `runner exec` (cgroup
/// governance, zero-freeze), and propagates the exit code so a
/// failing check blocks the commit.
///
/// `--no-sandbox` is deliberate: a pre-commit check runs the
/// developer's own tree in place (repo cwd), which a mount namespace
/// would hide; governance still applies. Trusted local code needs
/// freeze protection, not untrusted-code isolation.
pub fn render_hook(command: &str) -> String {
    format!(
        "#!/bin/sh\n{HOOK_MARKER}\n# Wraps pre-commit checks in `runner exec` (zero-freeze).\n\
         set -e\nRUNNER_BIN=\"$(command -v runner)\"\n\
         if [ -z \"$RUNNER_BIN\" ]; then\n  echo \"runner not found in PATH; skipping governed pre-commit\" >&2\n  exit 0\nfi\n\
         exec \"$RUNNER_BIN\" exec --no-sandbox -- {command}\n"
    )
}

/// Resolve the `.git/hooks` directory for the repo containing `start`.
/// Walks up until a `.git` dir (or worktree git-file) is found.
pub fn find_hooks_dir(start: &Path) -> Result<PathBuf, String> {
    let mut dir = start.to_path_buf();
    loop {
        let git = dir.join(".git");
        if git.is_dir() || git.is_file() {
            return Ok(dir.join(".git").join("hooks"));
        }
        if !dir.pop() {
            return Err("not inside a git repository (no .git found)".to_string());
        }
    }
}

/// Install the managed `pre-commit` hook. A pre-existing hook is
/// copied aside to `pre-commit.bak` (refusing to overwrite an
/// existing backup); reinstalling over a managed hook just rewrites
/// it. Every write is atomic, every path link-checked, and the
/// command is injection-screened before anything touches disk.
pub fn install(repo: &Path, command: &str) -> Result<PathBuf, String> {
    validate_hook_command(command)?;
    let hooks = resolve_hooks_dir(repo)?;
    fs::create_dir_all(&hooks).map_err(|e| format!("cannot create {}: {e}", hooks.display()))?;
    let hook_path = hooks.join("pre-commit");
    if let Some(current) = read_bounded_hook(&hook_path, "hook")? {
        if !current.contains(HOOK_MARKER) {
            let backup = hooks.join("pre-commit.bak");
            if refuse_symlink_or_non_regular(&backup, "hook backup")? {
                return Err(format!(
                    "existing pre-commit hook plus {} backup; move it aside first",
                    backup.display()
                ));
            }
            atomic_write_hook(&backup, current.as_bytes(), source_mode(&hook_path))
                .map_err(|e| format!("cannot back up existing hook: {e}"))?;
        }
    }
    atomic_write_hook(&hook_path, render_hook(command).as_bytes(), Some(0o755))?;
    #[cfg(windows)]
    eprintln!("[runner] unsupported on Windows: hook chmod (POSIX permissions)");
    Ok(hook_path)
}

/// Uninstall the managed hook. Only a script containing the manager
/// marker is removed; a `.bak` backup is restored when present.
/// Foreign hooks are left untouched (error, not deletion). Links are
/// never unlinked, followed, or overwritten: only regular files move.
pub fn uninstall(repo: &Path) -> Result<Option<PathBuf>, String> {
    let hooks = resolve_hooks_dir(repo)?;
    let hook_path = hooks.join("pre-commit");
    let Some(current) = read_bounded_hook(&hook_path, "hook")? else {
        return Err("no pre-commit hook installed".to_string());
    };
    if !current.contains(HOOK_MARKER) {
        return Err("pre-commit hook is not runner-managed; refusing to remove".to_string());
    }
    // Re-verified regular above: the only unlink in this function.
    fs::remove_file(&hook_path).map_err(|e| format!("cannot remove hook: {e}"))?;
    let backup = hooks.join("pre-commit.bak");
    match read_bounded_hook(&backup, "hook backup")? {
        Some(saved) => {
            let mode = source_mode(&backup);
            atomic_write_hook(&hook_path, saved.as_bytes(), mode)
                .map_err(|e| format!("cannot restore backup: {e}"))?;
            fs::remove_file(&backup).map_err(|e| format!("cannot restore backup: {e}"))?;
            Ok(Some(hook_path))
        }
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("runner-hook-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".git").join("hooks")).unwrap();
        dir
    }

    #[test]
    fn detect_prefers_cargo_then_npm_then_pytest() {
        let dir = scratch("detect");
        assert_eq!(detect_command(&dir), None);
        fs::write(dir.join("pyproject.toml"), "[tool.pytest]").unwrap();
        assert_eq!(detect_command(&dir).as_deref(), Some("pytest"));
        fs::write(dir.join("package.json"), "{}").unwrap();
        assert_eq!(detect_command(&dir).as_deref(), Some("npm test"));
        fs::write(dir.join("Cargo.toml"), "[package]").unwrap();
        assert_eq!(detect_command(&dir).as_deref(), Some("cargo test"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rendered_hook_routes_through_exec_and_marks_managed() {
        let script = render_hook("cargo test --workspace");
        assert!(script.starts_with("#!/bin/sh"));
        assert!(script.contains(HOOK_MARKER));
        assert!(script.contains("exec \"$RUNNER_BIN\" exec --no-sandbox -- cargo test --workspace"));
    }

    #[cfg(unix)]
    #[test]
    fn install_write_executable_and_reinstall_idempotent() {
        let dir = scratch("install");
        let path = install(&dir, "cargo test").unwrap();
        assert!(path.is_file());
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
        // Reinstall over a managed hook rewrites without backup.
        let path2 = install(&dir, "npm test").unwrap();
        assert_eq!(path, path2);
        assert!(!dir
            .join(".git")
            .join("hooks")
            .join("pre-commit.bak")
            .exists());
        assert!(fs::read_to_string(&path).unwrap().contains("npm test"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn install_backs_up_foreign_hook_and_uninstall_restores_it() {
        let dir = scratch("backup");
        let hooks = dir.join(".git").join("hooks");
        fs::write(hooks.join("pre-commit"), "#!/bin/sh\necho foreign\n").unwrap();
        install(&dir, "pytest").unwrap();
        assert!(hooks.join("pre-commit.bak").is_file());
        let restored = uninstall(&dir).unwrap();
        assert_eq!(restored, Some(hooks.join("pre-commit")));
        assert_eq!(
            fs::read_to_string(hooks.join("pre-commit")).unwrap(),
            "#!/bin/sh\necho foreign\n"
        );
        assert!(!hooks.join("pre-commit.bak").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn uninstall_refuses_foreign_hook_and_missing_hook() {
        let dir = scratch("refuse");
        assert!(uninstall(&dir).is_err());
        fs::write(
            dir.join(".git").join("hooks").join("pre-commit"),
            "#!/bin/sh\n",
        )
        .unwrap();
        let err = uninstall(&dir).unwrap_err();
        assert!(err.contains("not runner-managed"));
        assert!(dir.join(".git").join("hooks").join("pre-commit").is_file());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn find_hooks_dir_walks_up_and_fails_outside_repo() {
        let dir = scratch("walk");
        let nested = dir.join("a").join("b");
        fs::create_dir_all(&nested).unwrap();
        assert_eq!(
            find_hooks_dir(&nested).unwrap(),
            dir.join(".git").join("hooks")
        );
        let outside =
            std::env::temp_dir().join(format!("runner-hook-no-repo-{}", std::process::id()));
        // Guard: temp dir itself could sit inside a repo on some hosts.
        if find_hooks_dir(&outside).is_err() {
            assert!(find_hooks_dir(&outside)
                .unwrap_err()
                .contains("not inside a git"));
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn install_rejects_hostile_commands_before_touching_disk() {
        let dir = scratch("cmd");
        for hostile in ["", "   ", "cargo test\nmalicious", "x\ry", "x\0y"] {
            let err = install(&dir, hostile).expect_err("must refuse");
            assert!(
                err.contains("must not be empty") || err.contains("line breaks"),
                "{hostile:?}: {err}"
            );
        }
        // Nothing planted: no hook, no backup, no temps.
        let hooks = dir.join(".git").join("hooks");
        assert!(!hooks.join("pre-commit").exists());
        assert!(!hooks.join("pre-commit.bak").exists());
        let leftovers: Vec<_> = fs::read_dir(&hooks)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|e| e.file_name()))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        // Ordinary commands (flags, quotes, chains) still install.
        install(&dir, "cargo test --workspace && npm run lint").unwrap();
        assert!(hooks.join("pre-commit").is_file());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn install_and_uninstall_refuse_symlinked_hooks() {
        let dir = scratch("link");
        let hooks = dir.join(".git").join("hooks");
        // A linked pre-commit refuses both legs; the target keeps
        // its bytes and its mode (never read, written, or chmod'd).
        let victim = dir.join("victim");
        fs::write(&victim, "#!/bin/sh\necho victim\n").unwrap();
        let before = fs::metadata(&victim).unwrap().permissions().mode() & 0o7777;
        std::os::unix::fs::symlink(&victim, hooks.join("pre-commit")).unwrap();
        let err = install(&dir, "cargo test").expect_err("link must refuse");
        assert!(err.contains("symlink"), "{err}");
        let err = uninstall(&dir).expect_err("link must refuse");
        assert!(err.contains("symlink"), "{err}");
        assert!(!hooks.join("pre-commit.bak").exists());
        assert_eq!(fs::read(&victim).unwrap(), b"#!/bin/sh\necho victim\n");
        assert_eq!(
            fs::metadata(&victim).unwrap().permissions().mode() & 0o7777,
            before
        );
        fs::remove_file(hooks.join("pre-commit")).unwrap();
        // A linked backup refuses the install; original and victim intact.
        fs::write(hooks.join("pre-commit"), "#!/bin/sh\necho foreign\n").unwrap();
        let bak_victim = dir.join("bak-victim");
        fs::write(&bak_victim, b"original").unwrap();
        std::os::unix::fs::symlink(&bak_victim, hooks.join("pre-commit.bak")).unwrap();
        let err = install(&dir, "cargo test").expect_err("link must refuse");
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(
            fs::read_to_string(hooks.join("pre-commit")).unwrap(),
            "#!/bin/sh\necho foreign\n"
        );
        assert_eq!(fs::read(&bak_victim).unwrap(), b"original");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn install_and_uninstall_refuse_symlinked_hooks_dir() {
        let dir = scratch("hookslink");
        let hooks = dir.join(".git").join("hooks");
        // Swap the hooks dir for a link to a real dir elsewhere.
        let elsewhere = dir.join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        fs::remove_dir_all(&hooks).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &hooks).unwrap();
        let err = install(&dir, "cargo test").expect_err("link must refuse");
        assert!(err.contains("symlink"), "{err}");
        let err = uninstall(&dir).expect_err("link must refuse");
        assert!(err.contains("symlink"), "{err}");
        // The link target gained no hook, backup, or temp files.
        let leftovers: Vec<_> = fs::read_dir(&elsewhere)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|e| e.file_name()))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn refuses_non_regular_and_oversize_hooks_without_leftovers() {
        let dir = scratch("bighook");
        let hooks = dir.join(".git").join("hooks");
        // A directory at the hook path fails closed on both legs.
        let sub = hooks.join("pre-commit");
        fs::create_dir(&sub).unwrap();
        let err = install(&dir, "cargo test").expect_err("dir must refuse");
        assert!(err.contains("regular file"), "{err}");
        let err = uninstall(&dir).expect_err("dir must refuse");
        assert!(err.contains("regular file"), "{err}");
        fs::remove_dir(&sub).unwrap();
        // An oversize hook fails closed before parsing or unlinking.
        let mut big = vec![b'#'; MAX_HOOK_BYTES + 1];
        big.extend_from_slice(HOOK_MARKER.as_bytes());
        fs::write(&sub, &big).unwrap();
        let err = install(&dir, "cargo test").expect_err("oversize must refuse");
        assert!(err.contains("exceeds"), "{err}");
        let err = uninstall(&dir).expect_err("oversize must refuse");
        assert!(err.contains("exceeds"), "{err}");
        assert!(sub.is_file());
        // No temp siblings survive any refusal.
        let leftovers: Vec<_> = fs::read_dir(&hooks)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|e| e.file_name()))
            .filter(|name| name.to_string_lossy().contains("tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn backup_preserves_foreign_hook_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("mode");
        let hooks = dir.join(".git").join("hooks");
        fs::write(hooks.join("pre-commit"), "#!/bin/sh\necho foreign\n").unwrap();
        let mut perms = fs::metadata(hooks.join("pre-commit"))
            .unwrap()
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(hooks.join("pre-commit"), perms).unwrap();
        install(&dir, "pytest").unwrap();
        // The backup keeps the foreign hook's executability ...
        let mode = fs::metadata(hooks.join("pre-commit.bak"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
        // ... and the restore brings it back intact.
        uninstall(&dir).unwrap();
        let mode = fs::metadata(hooks.join("pre-commit"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
        assert_eq!(
            fs::read_to_string(hooks.join("pre-commit")).unwrap(),
            "#!/bin/sh\necho foreign\n"
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}

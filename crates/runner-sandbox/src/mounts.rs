//! Mount namespace and filesystem isolation.
//!
//! Jobs run in an unprivileged user namespace
//! (`unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID)`) with a clean
//! `tmpfs` workspace. Sensitive host roots are never mounted (see
//! [`validate_no_sensitive_mount`]).
//! On worker exit the workspace is cryptographically scrubbed and removed.
//!
//! Hosts that block unprivileged user namespaces (e.g. Ubuntu 24.04+
//! AppArmor defaults) cannot use Tier-2 container sandboxing; those jobs
//! require Tier-1 microVMs (roadmap) or run unsandboxed with an explicit
//! operator override. [`probe_userns`] detects support at runtime.

use std::io;
use std::path::{Path, PathBuf};

/// Root for ephemeral per-job workspaces (wiped on completion).
pub const JOB_ROOT: &str = "/tmp/runner-jobs";
/// In-sandbox workspace mount point.
pub const WORKSPACE_MOUNT: &str = "/workspace";
/// Env override for the job root (tests).
pub const JOB_ROOT_ENV: &str = "RUNNER_JOB_ROOT";

/// Resolve the job workspace root.
pub fn job_root() -> PathBuf {
    std::env::var(JOB_ROOT_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(JOB_ROOT))
}

/// Workspace directory for one job id.
pub fn job_workspace(job_id: &str) -> PathBuf {
    job_root().join(job_id)
}

/// Namespace flags for the unprivileged sandbox (Linux-only; other
/// platforms have no user namespaces and always degrade).
#[cfg(target_os = "linux")]
pub fn unshare_flags() -> nix::sched::CloneFlags {
    use nix::sched::CloneFlags;
    CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNS | CloneFlags::CLONE_NEWPID
}

/// Lexically normalize a mount source WITHOUT touching the
/// filesystem: collapse `.`, resolve inner `..` against the
/// preceding stack, clamp rooted climbs at the filesystem root.
/// Returns `None` for relatively-escaping garbage (`a/../../x`)
/// and drive-relative Windows paths (`C:foo`) — both refused
/// outright as hostile-shaped.
fn lexical_normalize(source: &Path) -> Option<PathBuf> {
    use std::ffi::OsString;
    use std::path::Component;
    let mut prefix: Option<OsString> = None;
    let mut rooted = false;
    let mut saw_root = false;
    let mut stack: Vec<OsString> = Vec::new();
    for component in source.components() {
        match component {
            Component::Prefix(part) => {
                prefix = Some(part.as_os_str().to_os_string());
                rooted = true;
                saw_root = false;
                stack.clear();
            }
            Component::RootDir => {
                rooted = true;
                saw_root = true;
                stack.clear();
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if stack.pop().is_none() && !rooted {
                    return None;
                }
            }
            Component::Normal(part) => stack.push(part.to_os_string()),
        }
    }
    if prefix.is_some() && !saw_root {
        return None;
    }
    let mut out = PathBuf::new();
    if let Some(prefix) = prefix {
        out.push(&prefix);
    }
    if rooted {
        out.push(Path::new("/"));
    }
    out.extend(stack);
    Some(out)
}

/// Canonicalize the deepest existing ancestor (dissolving symlink
/// aliases), re-appending the missing tail. Unresolvable paths
/// return the input unchanged — lexical checks still apply, and
/// nonexistent paths cannot redirect anywhere.
fn canonicalize_existing(path: &Path) -> PathBuf {
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        match std::fs::canonicalize(ancestor) {
            Ok(canonical) => {
                let mut out = canonical;
                for part in tail.iter().rev() {
                    out.push(part);
                }
                return out;
            }
            Err(_) => {
                if let Some(name) = ancestor.file_name() {
                    tail.push(name.to_os_string());
                }
            }
        }
    }
    path.to_path_buf()
}

/// Any-drive Windows tree match on the folded form (`d:/windows`,
/// `e:/users/dev`): drive letter, colon, slash, then the tree root
/// exact or descendant (`d:/windowsx` is not `d:/windows`).
fn is_windows_drive_tree(folded: &str, tree: &str) -> bool {
    let bytes = folded.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'/' {
        return false;
    }
    folded[3..]
        .strip_prefix(tree)
        .is_some_and(|tail| tail.is_empty() || tail.starts_with('/'))
}

/// Policy comparison form: verbatim prefixes resolved (local
/// drive paths unwrapped, UNC/device namespaces refused),
/// separators unified, case folded for Windows-insensitive
/// comparison. Returns the rule name on match.
fn match_sensitive_root(path: &Path) -> Option<&'static str> {
    let text = path.as_os_str().to_string_lossy();
    let text = text.as_ref();
    // Namespace gate: only `\\?\X:\…` unwraps to a local path;
    // every other `\\` namespace (UNC, devices) is refused.
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        let drive = rest.len() >= 2
            && rest.as_bytes()[0].is_ascii_alphabetic()
            && rest.as_bytes()[1] == b':';
        if !drive {
            return Some("UNC/device paths");
        }
    } else if text.starts_with(r"\\") {
        return Some("UNC/device paths");
    }
    let stripped = text.strip_prefix(r"\\?\").unwrap_or(text);
    let folded = stripped.to_ascii_lowercase().replace('\\', "/");
    let folded_path = Path::new(&folded);
    if folded == "/" {
        return Some("filesystem root (/)");
    }
    // Single-letter drive roots (`c:/`): ancestors of everything
    // on the volume, never valid mount sources.
    if folded.len() == 3
        && folded.as_bytes()[0].is_ascii_alphabetic()
        && folded.as_bytes()[1] == b':'
        && folded.as_bytes()[2] == b'/'
    {
        return Some("drive roots");
    }
    for (root, rule) in [
        ("/home", "user home roots (/home)"),
        ("/etc", "host config roots (/etc)"),
        // macOS canonical target of `/etc` (TempDir scratch lives
        // under `/private/var`, so this cannot match it).
        ("/private/etc", "macOS config roots (/private/etc)"),
    ] {
        if folded_path.starts_with(root) {
            return Some(rule);
        }
    }
    // Any drive letter: `d:/windows` is a system root exactly like
    // `c:/windows` (runner scratch never lives under one).
    if is_windows_drive_tree(&folded, "windows") {
        return Some("Windows system roots");
    }
    None
}

/// Match-only sensitive-root check for already-canonical paths:
/// unpack containment walks resolved ancestors, and re-normalizing
/// plus re-canonicalizing every ancestor of every layer entry
/// would be N×D redundant filesystem work for zero new signal.
pub(crate) fn validate_canonical_sensitive_mount(canonical: &Path) -> Result<(), String> {
    if let Some(rule) = match_sensitive_root(canonical) {
        return Err(format!(
            "refusing to mount {}: {} are never mounted into job sandboxes",
            canonical.display(),
            rule
        ));
    }
    Ok(())
}

/// Reject mount sources under sensitive host roots: untrusted
/// jobs must never see them, whether as mounts, workspaces, or
/// unpack destinations. `..` must never collapse before symlinks
/// resolve — the OS dissolves links first, so `/var/run/../etc`
/// opens `/etc` (when `/var/run -> /run`) while lexical collapse
/// sees a harmless `/var/etc`. Every form is checked: the raw
/// source, the canonicalization of the UN-collapsed path, the
/// normalization of that canonical form, and the normalized raw
/// source; any match fails closed.
pub fn validate_no_sensitive_mount(sources: &[&Path]) -> Result<(), String> {
    for source in sources {
        let Some(normalized) = lexical_normalize(source) else {
            return Err(format!(
                "refusing to mount {}: relative path escapes its base; never mounted into job sandboxes",
                source.display()
            ));
        };
        let canonical = canonicalize_existing(source);
        let canonical_normalized = lexical_normalize(&canonical);
        if let Some(rule) = match_sensitive_root(source)
            .or_else(|| match_sensitive_root(&canonical))
            .or_else(|| {
                canonical_normalized
                    .as_deref()
                    .and_then(match_sensitive_root)
            })
            .or_else(|| match_sensitive_root(&normalized))
        {
            return Err(format!(
                "refusing to mount {}: {} are never mounted into job sandboxes",
                source.display(),
                rule
            ));
        }
    }
    Ok(())
}

/// Strict user-volume check: the shared operational rule plus the
/// Windows user-profile tree (exact or descendant, any case, any
/// drive). Job authors must never mount it; the runner's own
/// TempDir scratch never flows through volume specs, so only
/// genuinely hostile or mistaken `-v` flags trip this. Both the
/// lexical and canonical forms match, so a symlink alias to a
/// profile (canonicalizing to verbatim `\\?\C:\Users\...` on
/// Windows) trips exactly like the literal path.
pub fn validate_user_volume_source(source: &Path) -> Result<(), String> {
    validate_no_sensitive_mount(&[source])?;
    let Some(normalized) = lexical_normalize(source) else {
        return Err(format!(
            "refusing to mount {}: relative path escapes its base; never mounted into job sandboxes",
            source.display()
        ));
    };
    for form in [normalized, canonicalize_existing(source)] {
        let folded = form
            .as_os_str()
            .to_string_lossy()
            .to_ascii_lowercase()
            .replace('\\', "/");
        // Verbatim `\\?\` unwraps post-fold (`//?/`); anything else
        // keeps its shape (on unix the prefix is inert text).
        let stripped = folded.strip_prefix("//?/").unwrap_or(&folded);
        // The shared rule already covers system trees; matching it
        // here too keeps the volume policy complete on its face.
        if is_windows_drive_tree(stripped, "users") || is_windows_drive_tree(stripped, "windows") {
            return Err(format!(
                "refusing to mount {}: Windows user profiles are never mounted into job sandboxes",
                source.display()
            ));
        }
    }
    Ok(())
}

/// Sandbox setup applied in the worker child before exec.
#[derive(Debug, Clone)]
pub struct SandboxSpec {
    /// Host workspace path (tmpfs-mounted over in the child).
    pub workspace: PathBuf,
    /// Enforce network egress filtering in the child sandbox
    /// (Seatbelt network verbs on macOS; inert elsewhere).
    pub network_egress_filtering: bool,
}

impl SandboxSpec {
    pub fn new(workspace: PathBuf) -> Result<Self, String> {
        validate_no_sensitive_mount(&[&workspace])?;
        Ok(Self {
            workspace,
            network_egress_filtering: false,
        })
    }
}

/// Child-side setup for `Command::pre_exec`: enter unprivileged namespaces,
/// map our own UID/GID 1:1, mount tmpfs over the workspace, chdir into it.
///
/// Returns `Err` (aborting the spawn) when any step fails. On macOS this
/// applies the Seatbelt profile instead: a failed apply (or nesting)
/// logs and continues unsandboxed, unless `strict`, which fails the
/// spawn. Elsewhere a no-op (callers gate on [`probe_userns`], always
/// false there), kept so `pre_exec` closures compile on every Unix.
pub fn sandbox_pre_exec(spec: &SandboxSpec, strict: bool) -> io::Result<()> {
    // Linux and fallback builds never consult the flag (their steps
    // already fail the spawn on error); the binding keeps every
    // platform warning-free.
    let _ = strict;
    #[cfg(target_os = "linux")]
    {
        use nix::mount::{mount, MsFlags};
        use nix::sched::unshare;
        use nix::unistd::{Gid, Uid};

        validate_no_sensitive_mount(&[&spec.workspace])
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
        unshare(unshare_flags())?;

        // 1:1 UID/GID mapping (unprivileged single-map write).
        std::fs::write("/proc/self/setgroups", "deny").ok();
        let uid = Uid::current();
        let gid = Gid::current();
        std::fs::write("/proc/self/uid_map", format!("0 {uid} 1"))?;
        std::fs::write("/proc/self/gid_map", format!("0 {gid} 1"))?;

        std::fs::create_dir_all(&spec.workspace)?;
        mount(
            Some("tmpfs"),
            &spec.workspace,
            Some("tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            Some("size=80%,mode=755"),
        )?;
        std::env::set_current_dir(&spec.workspace)?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        // Mirror the Linux cwd contract (the parent skips
        // `current_dir` when a spec rides along).
        std::env::set_current_dir(&spec.workspace)?;
        // Seatbelt matches resolved paths; canonicalize so a
        // `/tmp`-style workspace matches kernel-side checks.
        let workspace =
            std::fs::canonicalize(&spec.workspace).unwrap_or_else(|_| spec.workspace.clone());
        let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
        // Per-user temp (macOS: /var/folders/...) stays writable; an
        // unset or unresolvable TMPDIR simply omits the carve-out.
        let tmpdir = std::env::var_os("TMPDIR")
            .map(std::path::PathBuf::from)
            .and_then(|tmp| std::fs::canonicalize(&tmp).ok());
        if crate::seatbelt::is_sandboxed() {
            if strict {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "seatbelt: already sandboxed; --strict refuses nested spawn",
                ));
            }
            eprintln!("[runner] seatbelt: already sandboxed, skipping nested profile");
            return Ok(());
        }
        let profile = crate::seatbelt::build_profile(
            &workspace,
            home.as_deref(),
            tmpdir.as_deref(),
            spec.network_egress_filtering,
        );
        match crate::seatbelt::apply_profile(&profile) {
            Ok(()) => {
                if spec.network_egress_filtering {
                    eprintln!("[runner] seatbelt: Tier-2 sandbox active (network egress filtered)");
                } else {
                    eprintln!("[runner] seatbelt: Tier-2 sandbox active");
                }
            }
            Err(e) => {
                if strict {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "seatbelt: sandbox_init failed ({e}); \
                             --strict refuses unsandboxed execution"
                        ),
                    ));
                }
                eprintln!("[runner] seatbelt: sandbox_init failed ({e}); continuing unsandboxed")
            }
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = spec;
        Ok(())
    }
}

/// Probe unprivileged userns support by spawning `true` with the child
/// setup. Used once at startup to choose sandboxed vs plain spawning.
#[cfg(target_os = "linux")]
pub fn probe_userns() -> bool {
    let dir = std::env::temp_dir().join(format!("runner-userns-probe-{}", std::process::id()));
    let spec = match SandboxSpec::new(dir.clone()) {
        Ok(spec) => spec,
        Err(_) => return false,
    };
    std::fs::create_dir_all(&dir).ok();
    // SAFETY: pre_exec runs after fork in the child only.
    let mut cmd = std::process::Command::new("true");
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(move || sandbox_pre_exec(&spec, false));
    }
    let ok = cmd.status().map(|s| s.success()).unwrap_or(false);
    let _ = std::fs::remove_dir_all(&dir);
    ok
}

/// Non-Linux hosts have no user namespaces; Tier-2 always degrades to
/// governed direct spawning (plus platform QoS where available).
#[cfg(not(target_os = "linux"))]
pub fn probe_userns() -> bool {
    false
}

/// Tier-2 availability for this host: the Seatbelt facility on
/// macOS, the unprivileged userns probe elsewhere (always false off
/// Linux — Windows has no Tier-2). The single probe every dispatch
/// path consults; never call `probe_userns` directly for sandbox
/// decisions.
pub fn can_sandbox() -> bool {
    #[cfg(target_os = "macos")]
    {
        crate::seatbelt::probe_seatbelt()
    }
    #[cfg(not(target_os = "macos"))]
    {
        probe_userns()
    }
}

/// Overwrite a file's bytes with OS randomness (best-effort per file).
fn scrub_file(path: &Path) -> io::Result<()> {
    use rand::RngCore;
    let len = std::fs::metadata(path)?.len();
    if len == 0 {
        return Ok(());
    }
    let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
    let mut remaining = len;
    let mut chunk = [0u8; 65536];
    use std::io::{Seek, SeekFrom, Write};
    file.seek(SeekFrom::Start(0))?;
    while remaining > 0 {
        let n = remaining.min(chunk.len() as u64) as usize;
        rand::rngs::OsRng.fill_bytes(&mut chunk[..n]);
        file.write_all(&chunk[..n])?;
        remaining -= n as u64;
    }
    file.flush()?;
    Ok(())
}

/// Recursively scrub regular files under `root` (best-effort), then remove
/// the tree. Returns the count of scrubbed files.
pub fn scrub_workspace(root: &Path) -> usize {
    fn visit(dir: &Path, count: &mut usize) {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(_) => return,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() && !path.is_symlink() {
                visit(&path, count);
            } else if path.is_file() && scrub_file(&path).is_ok() {
                *count += 1;
            }
        }
    }

    let mut count = 0;
    visit(root, &mut count);
    let _ = std::fs::remove_dir_all(root);
    count
}

/// Owned workspace: created on construction, scrubbed + removed on drop.
pub struct Workspace {
    path: PathBuf,
    scrubbed_files: usize,
}

impl Workspace {
    /// Create a fresh workspace directory for one job id.
    pub fn create(job_id: &str) -> io::Result<Self> {
        let path = job_workspace(&sanitize_job_id(job_id));
        validate_no_sensitive_mount(&[&path])
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
        std::fs::create_dir_all(&path)?;
        Ok(Self {
            path,
            scrubbed_files: 0,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Sandbox spec mounting tmpfs over this workspace in the child.
    pub fn sandbox_spec(&self) -> Result<SandboxSpec, String> {
        SandboxSpec::new(self.path.clone())
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        self.scrubbed_files = scrub_workspace(&self.path);
    }
}

/// Strip path separators from job ids so workspaces cannot escape the root.
pub fn sanitize_job_id(job_id: &str) -> String {
    job_id
        .chars()
        .map(|c| {
            if c == '/' || c == '\\' || c == '.' {
                '_'
            } else {
                c
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_mounts_are_rejected() {
        assert!(validate_no_sensitive_mount(&[Path::new("/home/linux")]).is_err());
        assert!(validate_no_sensitive_mount(&[Path::new("/home/linux/.ssh")]).is_err());
        assert!(validate_no_sensitive_mount(&[Path::new("/etc")]).is_err());
        assert!(validate_no_sensitive_mount(&[Path::new("/etc/ssl")]).is_err());
        assert!(validate_no_sensitive_mount(&[Path::new("/workspace")]).is_ok());
    }

    #[test]
    fn job_ids_cannot_escape_root() {
        assert_eq!(sanitize_job_id("../../etc"), "______etc");
        // Single snapshot: a sibling test mutates RUNNER_JOB_ROOT, so the
        // root must be read once for both join and containment check.
        let root = job_root();
        let path = root.join(sanitize_job_id("../../etc"));
        assert!(path.starts_with(&root));
    }

    #[test]
    fn workspace_lifecycle_scrubs_on_drop() {
        let dir = runner_core::test_support::TempDir::new("ws").unwrap();
        std::env::set_var(JOB_ROOT_ENV, dir.path());
        let secret = {
            let ws = Workspace::create("job-1").unwrap();
            let secret = ws.path().join("secret.txt");
            std::fs::write(&secret, "s3cret").unwrap();
            assert!(secret.exists());
            secret
        };
        assert!(!secret.exists());
        std::env::remove_var(JOB_ROOT_ENV);
    }

    #[test]
    fn scrub_counts_files() {
        let dir = runner_core::test_support::TempDir::new("scrub").unwrap();
        std::fs::write(dir.path().join("a"), "x").unwrap();
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/b"), "y").unwrap();
        assert_eq!(scrub_workspace(dir.path()), 2);
        assert!(!dir.path().exists());
    }

    #[test]
    fn scrub_randomizes_bytes_in_place() {
        let dir = runner_core::test_support::TempDir::new("scrub-bytes").unwrap();
        let secret = dir.path().join("secret.bin");
        // 4KB of zeros: any surviving run proves a missed overwrite.
        std::fs::write(&secret, vec![0u8; 4096]).unwrap();
        scrub_file(&secret).unwrap();
        let after = std::fs::read(&secret).unwrap();
        assert_eq!(after.len(), 4096);
        assert!(
            after.iter().any(|b| *b != 0),
            "scrub left all-zero bytes behind"
        );
    }
}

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
/// aliases), re-appending the missing tail. Relative paths anchor
/// against the process cwd first, so a missing `evil/x` under a
/// forbidden cwd resolves there instead of sailing through as
/// inert text (and landing later via `create_dir_all`).
/// Unresolvable paths return the input unchanged — lexical checks
/// still apply.
fn canonicalize_existing(path: &Path) -> PathBuf {
    if path.is_relative() {
        if let Ok(cwd) = std::env::current_dir() {
            return canonicalize_existing_with_cwd(path, &cwd);
        }
    }
    canonicalize_existing_with_cwd(path, Path::new("/"))
}

/// [`canonicalize_existing`] with an explicit cwd: the anchor is a
/// parameter (not read here) so the anchoring logic stays pure and
/// hermetically testable; the wrapper above supplies the process
/// cwd. Only consulted for relative paths.
fn canonicalize_existing_with_cwd(path: &Path, cwd: &Path) -> PathBuf {
    use std::path::Component;
    let anchored;
    let path = if path.is_relative() {
        anchored = cwd.join(path);
        anchored.as_path()
    } else {
        path
    };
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
                // Preserve every trailing component verbatim —
                // including `..`, which `file_name()` drops and
                // whose loss would mis-resolve the tail (a later
                // lexical pass collapses it against the truth).
                match ancestor.components().next_back() {
                    Some(Component::Normal(name)) => tail.push(name.to_os_string()),
                    Some(Component::ParentDir) => {
                        tail.push(std::ffi::OsStr::new("..").to_os_string())
                    }
                    _ => {}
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
    // Namespace gate (zero I/O): only verbatim LOCAL-drive paths
    // (`\\?\X:\…`, `//?/X:/…`) unwrap; every other double-prefix
    // path — UNC/device namespaces in any separator mix — is
    // refused before canonicalization can dial or hang on it.
    // Single-slash POSIX paths (and `///…`) pass through intact.
    let verbatim = text
        .strip_prefix(r"\\?\")
        .or_else(|| text.strip_prefix("//?/"));
    if let Some(rest) = verbatim {
        let bytes = rest.as_bytes();
        let drive = rest.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'/' || bytes[2] == b'\\');
        if !drive {
            return Some("UNC/device paths");
        }
    } else if text.starts_with(r"\\")
        || text.starts_with("/\\")
        || text.starts_with(r"\/")
        || (text.starts_with("//") && !text.starts_with("///"))
    {
        return Some("UNC/device paths");
    }
    let stripped = verbatim.unwrap_or(text);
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
        // Either direction fails closed: descendants would expose
        // the root's contents, and ancestors (e.g. `/private`)
        // would expose the root itself. Component-wise, so `/priv`
        // and `/private/var/tmp` stay allowed. The reverse check
        // needs an anchored path: `""` (and relatives) pass through
        // to cwd-anchored canonicalization instead (`starts_with("")`
        // is vacuously true and would refuse every relative path).
        if folded_path.starts_with(root)
            || (folded.starts_with('/') && Path::new(root).starts_with(folded_path))
        {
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
///
/// Ordering is load-bearing: the raw and normalized forms match
/// BEFORE any filesystem I/O, so a UNC volume or stalled network
/// mount fails closed with zero dial instead of hanging (or worse,
/// authenticating) inside canonicalization.
pub fn validate_no_sensitive_mount(sources: &[&Path]) -> Result<(), String> {
    for source in sources {
        let Some(normalized) = lexical_normalize(source) else {
            return Err(format!(
                "refusing to mount {}: relative path escapes its base; never mounted into job sandboxes",
                source.display()
            ));
        };
        // Zero-I/O gate first: lexical matches never touch the disk.
        if let Some(rule) =
            match_sensitive_root(source).or_else(|| match_sensitive_root(&normalized))
        {
            return Err(format!(
                "refusing to mount {}: {} are never mounted into job sandboxes",
                source.display(),
                rule
            ));
        }
        let canonical = canonicalize_existing(source);
        let canonical_normalized = lexical_normalize(&canonical);
        if let Some(rule) = match_sensitive_root(&canonical).or_else(|| {
            canonical_normalized
                .as_deref()
                .and_then(match_sensitive_root)
        }) {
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
/// Zero-I/O lexical prefix of [`validate_user_volume_source`]:
/// normalization, both volume-tree checks, and both sensitive-root
/// matches — no canonicalization, no syscalls that dial. Async
/// launch paths call this BEFORE spawning workers or breadcrumb
/// walks so hostile UNC volumes die with zero side effects.
pub fn validate_user_volume_source_lexical(source: &Path) -> Result<(), String> {
    let Some(normalized) = lexical_normalize(source) else {
        return Err(format!(
            "refusing to mount {}: relative path escapes its base; never mounted into job sandboxes",
            source.display()
        ));
    };
    // Strict profiles refuse lexically BEFORE the shared check:
    // the shared policy deliberately permits them (Windows scratch
    // lives under a profile), so calling it first would
    // canonicalize — dialing the very volume we must reject.
    check_volume_tree(source, source)?;
    check_volume_tree(source, &normalized)?;
    if let Some(rule) = match_sensitive_root(source).or_else(|| match_sensitive_root(&normalized)) {
        return Err(format!(
            "refusing to mount {}: {} are never mounted into job sandboxes",
            source.display(),
            rule
        ));
    }
    Ok(())
}

pub fn validate_user_volume_source(source: &Path) -> Result<(), String> {
    validate_user_volume_source_traced(source, |_| {})
}

/// One step of the traced canonicalization walk: a prefix about
/// to be probed, or a symlink being traversed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TracedStep {
    /// About to probe this prefix: the hang point when the probe stalls.
    Prefix(PathBuf),
    /// Traversing this symlink itself: retries of the link spelling stall alike.
    Link(PathBuf),
}

/// [`validate_user_volume_source`] with step reporting: `on_step`
/// fires for each prefix probed and each link traversed while the
/// alias form resolves. One canonicalization total — the traced
/// walk IS the alias check, not a pre-pass plus a re-resolve.
pub(crate) fn validate_user_volume_source_traced<F>(source: &Path, on_step: F) -> Result<(), String>
where
    F: FnMut(TracedStep),
{
    validate_user_volume_source_lexical(source)?;
    validate_no_sensitive_mount(&[source])?;
    // Alias form last: a symlink to a profile canonicalizes to its
    // verbatim path, tripping exactly like the literal spelling.
    let canonical = canonicalize_traced(source, on_step);
    check_volume_tree(source, &canonical)?;
    Ok(())
}

/// One traversal part: a normal component or a `..` climb.
#[derive(Debug, Clone)]
enum WalkPart {
    Normal(std::ffi::OsString),
    Parent,
}

/// Split a path into its anchor (prefix/root portion) plus
/// traversal parts (`..` preserved, `.` dropped).
fn split_walk_parts(path: &Path) -> (PathBuf, std::collections::VecDeque<WalkPart>) {
    use std::path::Component;
    let mut anchor = PathBuf::new();
    let mut parts = std::collections::VecDeque::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => anchor.push(p.as_os_str()),
            Component::RootDir => anchor.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => parts.push_back(WalkPart::Parent),
            Component::Normal(name) => parts.push_back(WalkPart::Normal(name.to_os_string())),
        }
    }
    (anchor, parts)
}

/// Follow `source` left to right, reporting each prefix before
/// probing it and each symlink traversed, resolving links as met
/// (fuel-bounded at 40, the kernel's own `MAXSYMLINKS`). `..`
/// pops the resolved stack, so climbs past a link resolve against
/// the truth, not the spelling — exactly like the kernel.
/// Finishes with one [`canonicalize_existing_with_cwd`] on the
/// resolved path plus verbatim tail, so Windows `\\?\` and
/// short-name behavior stays intact.
fn canonicalize_traced<F>(source: &Path, mut on_step: F) -> PathBuf
where
    F: FnMut(TracedStep),
{
    let anchored;
    let path = if source.is_relative() {
        match std::env::current_dir() {
            Ok(cwd) => {
                anchored = cwd.join(source);
                anchored.as_path()
            }
            Err(_) => source,
        }
    } else {
        source
    };
    let (mut resolved, mut parts) = split_walk_parts(path);
    on_step(TracedStep::Prefix(resolved.clone()));
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let drain_rest = |parts: std::collections::VecDeque<WalkPart>,
                      tail: &mut Vec<std::ffi::OsString>| {
        for part in parts {
            tail.push(match part {
                WalkPart::Normal(name) => name,
                WalkPart::Parent => std::ffi::OsStr::new("..").to_os_string(),
            });
        }
    };
    let mut fuel = 40u32;
    while let Some(part) = parts.pop_front() {
        match part {
            // Clamped at the anchor: `pop` on a root is a nop.
            WalkPart::Parent => {
                resolved.pop();
            }
            WalkPart::Normal(name) => {
                let probe = resolved.join(&name);
                on_step(TracedStep::Prefix(probe.clone()));
                match std::fs::symlink_metadata(&probe) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        if fuel == 0 {
                            tail.push(name);
                            drain_rest(parts, &mut tail);
                            break;
                        }
                        fuel -= 1;
                        on_step(TracedStep::Link(probe.clone()));
                        match std::fs::read_link(&probe) {
                            Ok(target) => {
                                if target.is_absolute() {
                                    let (anchor, mut tparts) = split_walk_parts(&target);
                                    resolved = anchor;
                                    tparts.extend(parts.drain(..));
                                    parts = tparts;
                                } else {
                                    let (_, tparts) = split_walk_parts(&target);
                                    for part in tparts.into_iter().rev() {
                                        parts.push_front(part);
                                    }
                                }
                            }
                            Err(_) => {
                                tail.push(name);
                                drain_rest(parts, &mut tail);
                                break;
                            }
                        }
                    }
                    Ok(_) => {
                        resolved = probe;
                    }
                    Err(_) => {
                        tail.push(name);
                        drain_rest(parts, &mut tail);
                        break;
                    }
                }
            }
        }
    }
    let mut full = resolved;
    for part in &tail {
        full.push(part);
    }
    canonicalize_existing_with_cwd(&full, Path::new("/"))
}

/// Match one volume-source form against the Windows profile/system
/// trees (any drive, any case, verbatim prefixes unwrapped).
fn check_volume_tree(source: &Path, form: &Path) -> Result<(), String> {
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
/// Refuses symlinks fail-closed: overwriting through a link would
/// destroy the target's bytes instead of the workspace's.
fn scrub_file(path: &Path) -> io::Result<()> {
    use rand::RngCore;
    if std::fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to scrub symlink: {}", path.display()),
        ));
    }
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

/// `FILE_ATTRIBUTE_DIRECTORY` bit: marks directory symlinks, which
/// Windows refuses to unlink via `remove_file` (same value as the
/// unpack-side constant; both wrap the Win32 definition).
#[cfg(windows)]
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;

/// Recursively scrub regular files under `root` (best-effort), then remove
/// the tree. Returns the count of scrubbed files. Symlinks are never
/// followed or scrubbed — only real files are overwritten — so a
/// link smuggled into the workspace cannot aim the scrubber at
/// outside bytes. The root itself gets the same treatment: a root
/// symlink is unlinked (not traversed), since `read_dir` would
/// otherwise follow it into outside files.
pub fn scrub_workspace(root: &Path) -> usize {
    match std::fs::symlink_metadata(root) {
        Err(_) => return 0,
        Ok(meta) if meta.file_type().is_symlink() => {
            #[cfg(unix)]
            let _ = std::fs::remove_file(root);
            // Directory reparse points unlink as directories (a file
            // unlink refuses them); either way only the link goes,
            // never target files.
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0 {
                    let _ = std::fs::remove_dir(root);
                } else {
                    let _ = std::fs::remove_file(root);
                }
            }
            return 0;
        }
        Ok(_) => {}
    }
    fn visit(dir: &Path, count: &mut usize) {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(_) => return,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(_) => continue,
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                visit(&path, count);
            } else if meta.is_file() && scrub_file(&path).is_ok() {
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

    #[test]
    fn canonicalize_preserves_dotdot_in_missing_tail() {
        let dir = runner_core::test_support::TempDir::new("cparent").unwrap();
        let file = dir.path().join("file.txt");
        std::fs::write(&file, b"x").unwrap();
        // `..` over a non-directory cannot resolve: the tail must
        // keep it (dropping it would mis-resolve to the file
        // itself), and the downstream lexical pass collapses it
        // against the truth.
        let out = canonicalize_existing_with_cwd(&file.join(".."), Path::new("/"));
        assert!(
            out.ends_with(Path::new("file.txt").join("..")),
            "{}",
            out.display()
        );
        let base = std::fs::canonicalize(dir.path()).unwrap();
        assert_eq!(lexical_normalize(&out), Some(base));
    }

    #[test]
    fn drive_tree_matching_is_exact_per_drive() {
        for tree in ["windows", "users"] {
            for drive in ["c", "d", "e", "z"] {
                let base = format!("{drive}:/{tree}");
                assert!(is_windows_drive_tree(&base, tree), "{base}");
                assert!(
                    is_windows_drive_tree(&format!("{base}/sub/dir"), tree),
                    "{base}"
                );
                // Near-miss spellings never match.
                assert!(!is_windows_drive_tree(&format!("{base}x"), tree));
                assert!(!is_windows_drive_tree(&format!("{drive}:/other"), tree));
                assert!(!is_windows_drive_tree(&format!("{drive}:/"), tree));
            }
        }
        assert!(!is_windows_drive_tree("c:/windows", "users"));
        assert!(!is_windows_drive_tree("/c/windows", "windows"));
        assert!(!is_windows_drive_tree("", "windows"));
    }

    #[test]
    fn relative_paths_anchor_to_explicit_cwd() {
        let dir = runner_core::test_support::TempDir::new("anch").unwrap();
        // Benign anchor: resolves beneath it, matches nothing.
        let out = canonicalize_existing_with_cwd(Path::new("nope/x"), dir.path());
        assert!(
            out.ends_with(Path::new("nope").join("x")),
            "{}",
            out.display()
        );
        assert!(match_sensitive_root(&out).is_none());
        // Forbidden anchors: the anchored form trips the root
        // match, so a later create_dir_all can never land it.
        #[cfg(unix)]
        {
            let etc = canonicalize_existing_with_cwd(Path::new("evil/x"), Path::new("/etc"));
            assert!(match_sensitive_root(&etc).is_some(), "{}", etc.display());
        }
        #[cfg(windows)]
        {
            let sys = Path::new("C:\\Windows");
            if !sys.exists() {
                eprintln!("no C:\\Windows; skipping forbidden-anchor case");
                return;
            }
            let out = canonicalize_existing_with_cwd(Path::new("evil/x"), sys);
            assert!(match_sensitive_root(&out).is_some(), "{}", out.display());
        }
    }

    /// End-to-end: the live validator follows the process cwd for
    /// relative sources. Runs in a forked child (never in the test
    /// process, whose cwd every other test here shares).
    #[cfg(unix)]
    #[test]
    fn relative_validate_follows_process_cwd_in_child() {
        use std::os::unix::process::CommandExt;
        let dir = runner_core::test_support::TempDir::new("cwd-e2e").unwrap();
        let benign = dir.path().to_path_buf();
        let mut cmd = std::process::Command::new("true");
        // SAFETY: the closure only switches cwd and validates.
        unsafe {
            cmd.pre_exec(move || {
                std::env::set_current_dir("/etc").map_err(std::io::Error::other)?;
                assert!(
                    validate_no_sensitive_mount(&[Path::new("evil/x")]).is_err(),
                    "relative path under /etc allowed"
                );
                std::env::set_current_dir(&benign).map_err(std::io::Error::other)?;
                assert!(
                    validate_no_sensitive_mount(&[Path::new("evil/x")]).is_ok(),
                    "relative path under scratch refused"
                );
                Ok(())
            });
        }
        assert!(cmd.status().expect("spawn true").success());
    }

    #[test]
    fn scrub_never_follows_workspace_symlinks() {
        let dir = runner_core::test_support::TempDir::new("scrub-link").unwrap();
        let outside = dir.path().join("outside.txt");
        std::fs::write(&outside, b"untouched").unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("real.txt"), b"scrub me").unwrap();
        let link = ws.join("evil");
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(&outside, &link).is_ok();
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_file(&outside, &link).is_ok();
        if !made {
            eprintln!("no symlink privilege; skipping scrub-link test");
            return;
        }
        // Only the real file counts; the link is skipped, never scrubbed.
        assert!(scrub_file(&link).is_err());
        assert_eq!(scrub_workspace(&ws), 1);
        assert_eq!(std::fs::read(&outside).unwrap(), b"untouched");
        assert!(!ws.exists());
    }

    #[test]
    fn lexical_volume_gate_refuses_without_io() {
        // Hostile spellings die in the zero-I/O prefix: UNC/device
        // namespaces, profiles, and sensitive roots — while benign
        // paths (absolute or relative) pass through to the
        // canonical stages.
        for blocked in [
            "\\\\attacker\\share\\x",
            "//attacker/share/x",
            "C:\\Users\\dev",
            "/etc/passwd",
            "/private",
            "a/../../x",
        ] {
            assert!(
                validate_user_volume_source_lexical(Path::new(blocked)).is_err(),
                "{blocked}"
            );
        }
        for allowed in ["/opt/data", "data/x", "C:\\opt\\data"] {
            assert!(
                validate_user_volume_source_lexical(Path::new(allowed)).is_ok(),
                "{allowed}"
            );
        }
    }

    #[test]
    fn empty_and_relative_roots_skip_reverse_match() {
        // `starts_with("")` is vacuously true, so the ancestor check
        // must not see unanchored paths: they pass through to
        // cwd-anchored canonicalization instead.
        assert!(match_sensitive_root(Path::new("")).is_none());
        assert!(match_sensitive_root(Path::new("sub/..")).is_none());
        assert!(match_sensitive_root(Path::new("data/x")).is_none());
        // Anchored ancestors still refuse.
        assert!(match_sensitive_root(Path::new("/private")).is_some());
    }

    /// End-to-end: collapsed-relative sources (`.`, `sub/..`) follow
    /// the process cwd — allowed under scratch, refused under a
    /// sensitive root. Forked child on unix (never the test process,
    /// whose cwd every other test here shares).
    #[cfg(unix)]
    #[test]
    fn relative_dot_follows_process_cwd_in_child() {
        use std::os::unix::process::CommandExt;
        let dir = runner_core::test_support::TempDir::new("cwd-dot").unwrap();
        let benign = dir.path().to_path_buf();
        let mut cmd = std::process::Command::new("true");
        // SAFETY: the closure only switches cwd and validates.
        unsafe {
            cmd.pre_exec(move || {
                std::env::set_current_dir(&benign).map_err(std::io::Error::other)?;
                assert!(
                    validate_no_sensitive_mount(&[Path::new(".")]).is_ok(),
                    "dot under scratch refused"
                );
                assert!(
                    SandboxSpec::new(PathBuf::from("sub/..")).is_ok(),
                    "sub/.. under scratch refused"
                );
                std::env::set_current_dir("/etc").map_err(std::io::Error::other)?;
                assert!(
                    validate_no_sensitive_mount(&[Path::new(".")]).is_err(),
                    "dot under /etc allowed"
                );
                assert!(
                    SandboxSpec::new(PathBuf::from("sub/..")).is_err(),
                    "sub/.. under /etc allowed"
                );
                Ok(())
            });
        }
        assert!(cmd.status().expect("spawn true").success());
    }

    /// Child probe for the Windows cwd-dot test: asserts the `.`
    /// verdict under the cwd the PARENT sets via `Command::current_dir`
    /// (the child never mutates its own cwd). `#[ignore]`d so normal
    /// runs never execute it in-process; a no-op without the marker
    /// env so standalone `--ignored` runs pass harmlessly. Mirrors the
    /// Unix forked-cwd test's process isolation on forkless Windows.
    #[cfg(windows)]
    #[ignore]
    #[test]
    fn cwd_dot_child_probe() {
        match std::env::var("RUNNER_CWD_PROBE").as_deref() {
            Ok("benign") => {
                assert!(validate_no_sensitive_mount(&[Path::new(".")]).is_ok());
                assert!(SandboxSpec::new(PathBuf::from("sub/..")).is_ok());
            }
            Ok("sensitive") => {
                assert!(validate_no_sensitive_mount(&[Path::new(".")]).is_err());
                assert!(SandboxSpec::new(PathBuf::from("sub/..")).is_err());
            }
            _ => {}
        }
    }

    /// Windows counterpart of the forked-cwd test (see above): each
    /// cwd case runs in a CHILD process spawned with that cwd, so no
    /// test in this binary ever mutates the process-global cwd (a
    /// mutex cannot serialize against relative-path tests that do
    /// not acquire it).
    #[cfg(windows)]
    #[test]
    fn relative_dot_follows_process_cwd_subprocess() {
        let sys = Path::new("C:\\Windows");
        if !sys.exists() {
            eprintln!("no C:\\Windows; skipping cwd-dot test");
            return;
        }
        let dir = runner_core::test_support::TempDir::new("cwd-dot").unwrap();
        let exe = std::env::current_exe().expect("test binary path");
        for (cwd, probe) in [(dir.path(), "benign"), (sys, "sensitive")] {
            let out = std::process::Command::new(&exe)
                .arg("mounts::tests::cwd_dot_child_probe")
                .arg("--exact")
                .arg("--ignored")
                .current_dir(cwd)
                .env("RUNNER_CWD_PROBE", probe)
                .output()
                .expect("spawn cwd probe child");
            // The `1 passed` pin keeps the child honest: a filter
            // typo that ran zero tests must fail here, not pass
            // vacuously.
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success(), "{probe} cwd probe failed");
            assert!(
                stdout.contains("1 passed"),
                "{probe} cwd probe ran zero tests: {stdout}"
            );
        }
    }

    /// Traced validation reports every prefix before probing
    /// (anchor first), the link itself when traversed, and the
    /// target afterwards — while resolving exactly what the
    /// untraced alias form resolves, including `..` past a link.
    #[test]
    fn traced_validation_reports_prefixes_and_links() {
        let dir = runner_core::test_support::TempDir::new("traced").unwrap();
        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let portal = dir.path().join("portal");
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(&target, &portal).is_ok();
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_dir(&target, &portal).is_ok();
        if !made {
            eprintln!("no symlink privilege; skipping traced-link test");
            return;
        }
        let mut steps = Vec::new();
        validate_user_volume_source_traced(&portal.join("x"), |s| steps.push(s)).unwrap();
        assert!(matches!(steps.first(), Some(TracedStep::Prefix(_))));
        let prefix_at: Vec<usize> = steps
            .iter()
            .enumerate()
            .filter(|(_, s)| matches!(s, TracedStep::Prefix(p) if p == &portal))
            .map(|(i, _)| i)
            .collect();
        let link_at: Vec<usize> = steps
            .iter()
            .enumerate()
            .filter(|(_, s)| matches!(s, TracedStep::Link(p) if p == &portal))
            .map(|(i, _)| i)
            .collect();
        let target_at: Vec<usize> = steps
            .iter()
            .enumerate()
            .filter(|(_, s)| matches!(s, TracedStep::Prefix(p) if p == &target))
            .map(|(i, _)| i)
            .collect();
        // The portal is probed, then reported as a link, then the
        // walk continues inside the target — in that order.
        assert_eq!(prefix_at.len(), 1);
        assert_eq!(link_at.len(), 1);
        assert_eq!(target_at.len(), 1);
        assert!(prefix_at[0] < link_at[0] && link_at[0] < target_at[0]);
        // Canonical parity with the untraced alias form: through
        // the link, past the link with `..`, and link-free.
        for source in [
            portal.join("x"),
            portal.join("../sibling"),
            target.join("y"),
        ] {
            assert_eq!(
                canonicalize_traced(&source, |_| {}),
                canonicalize_existing(&source),
                "{}",
                source.display()
            );
        }
    }

    #[test]
    fn scrub_unlinks_symlink_root_without_traversal() {
        let dir = runner_core::test_support::TempDir::new("scrub-root").unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("sentinel.txt"), b"untouched").unwrap();
        let root = dir.path().join("ws-link");
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(&outside, &root).is_ok();
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_dir(&outside, &root).is_ok();
        if !made {
            eprintln!("no symlink privilege; skipping scrub-root test");
            return;
        }
        // Nothing scrubbed, only the link unlinked, target intact.
        assert_eq!(scrub_workspace(&root), 0);
        assert!(std::fs::symlink_metadata(&root).is_err());
        assert_eq!(
            std::fs::read(outside.join("sentinel.txt")).unwrap(),
            b"untouched"
        );
    }
}

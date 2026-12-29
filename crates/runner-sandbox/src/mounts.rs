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
/// Private temp directory created inside each job workspace.
pub const JOB_TMP_LEAF: &str = "tmp";
/// In-sandbox workspace mount point.
pub const WORKSPACE_MOUNT: &str = "/workspace";
/// Env override for the job root (tests).
pub const JOB_ROOT_ENV: &str = "RUNNER_JOB_ROOT";

/// Resolve the job workspace root from an explicit override.
/// `None` is the compiled-in [`JOB_ROOT`].
pub fn job_root_from(override_root: Option<&str>) -> PathBuf {
    match override_root {
        Some(root) => PathBuf::from(root),
        None => PathBuf::from(JOB_ROOT),
    }
}

/// Resolve the job workspace root.
pub fn job_root() -> PathBuf {
    job_root_from(std::env::var(JOB_ROOT_ENV).ok().as_deref())
}

/// Workspace directory for one job id.
pub fn job_workspace(job_id: &str) -> PathBuf {
    job_root().join(job_id)
}

/// Private temp directory for one workspace. Never the host `/tmp`.
pub fn job_tmp_path(workspace: &Path) -> PathBuf {
    workspace.join(JOB_TMP_LEAF)
}

/// Owner-only mode for job roots, workspaces, and private tmp dirs.
pub fn tighten_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Create the job-private tmp dir and restrict it to the owner.
pub fn prepare_job_tmp(workspace: &Path) -> io::Result<PathBuf> {
    let tmp = job_tmp_path(workspace);
    std::fs::create_dir_all(&tmp)?;
    tighten_private_dir(&tmp)?;
    Ok(tmp)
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
pub(crate) fn lexical_normalize(source: &Path) -> Option<PathBuf> {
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

/// Canonical walk base for traced/breadcrumb test fixtures: the
/// TempDir root resolved exactly as the walk reports it, so
/// expected step/link paths compare equal on macOS (where
/// `/var/...` scratch canonicalizes to `/private/var/...`). On
/// Windows the walk reports non-verbatim spellings, so a verbatim
/// canonical form is unwrapped when the fixture root is not.
#[cfg(test)]
pub(crate) fn canonical_walk_base(dir: &Path) -> PathBuf {
    let canon = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    #[cfg(windows)]
    if !is_verbatim_windows(dir) {
        if let Some(stripped) = canon.to_string_lossy().strip_prefix(r"\\?\") {
            return PathBuf::from(stripped);
        }
    }
    canon
}

/// Test-only classifier: whether scratch under `dir` trips the
/// shared Windows profile/system-tree rule — the exact
/// precondition for `"user profiles"` refusal assertions
/// (`check_volume_tree` has a single error message, so `is_err()`
/// is exact, and TempDir paths never match on unix).
#[cfg(test)]
pub(crate) fn temp_scratch_refused_by_policy(dir: &Path) -> bool {
    check_volume_tree(dir, dir).is_err()
}

/// [`canonicalize_existing`] with an explicit cwd: the anchor is a
/// parameter (not read here) so the anchoring logic stays pure and
/// hermetically testable; the wrapper above supplies the process
/// cwd. Only consulted for relative paths.
fn canonicalize_existing_with_cwd(path: &Path, cwd: &Path) -> PathBuf {
    // The probe closure is infallible, so the error arm is
    // unreachable by construction (and borrows the ancestor —
    // zero extra allocations on the untraced path).
    match canonicalize_existing_with_probe(path, cwd, |_| Ok(())) {
        Ok(path) => path,
        Err(_) => unreachable!("untraced ancestor probe cannot fail"),
    }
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
    let folded = stripped.to_lowercase().replace('\\', "/");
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
        check_canonical_sensitive_roots(source, &canonical)?;
    }
    Ok(())
}

/// Canonical phase of the sensitive-root check, shared by
/// [`validate_no_sensitive_mount`] and the traced user-volume
/// validator: matches the canonical form and its lexical
/// normalization, blaming the original `source` spelling with the
/// exact historical error string.
fn check_canonical_sensitive_roots(source: &Path, canonical: &Path) -> Result<(), String> {
    let canonical_normalized = lexical_normalize(canonical);
    if let Some(rule) = match_sensitive_root(canonical).or_else(|| {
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
    /// Final gate before the closing canonicalize: settled
    /// stragglers abort here instead of touching released domains.
    Checkpoint,
    /// Closing ancestor fallback about to probe this ancestor: like
    /// `Prefix` for gating and blame, but counted separately so
    /// `Prefix`/`Checkpoint` pins stay exact.
    AncestorProbe(PathBuf),
}

/// Gate verdict for a freshly revealed symlink target: proceed
/// into it, refuse the validation, or defer to async re-admission
/// (the worker exits promptly; the waiter re-runs merged).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TargetHalt {
    Refused(String),
    Deferred,
}

/// [`validate_user_volume_source`] with step reporting: `on_step`
/// fires for each prefix probed and each link traversed while the
/// alias form resolves. Ungated targets (test/simulated paths).
pub(crate) fn validate_user_volume_source_traced<F>(
    source: &Path,
    mut on_step: F,
) -> Result<(), String>
where
    F: FnMut(TracedStep),
{
    validate_user_volume_source_traced_gated(
        source,
        |step| {
            on_step(step);
            Ok(())
        },
        |_| Ok(()),
        cfg!(windows),
    )
}

/// Gated traced validation: `on_target` runs after every link
/// splice, before probing any component of the revealed
/// destination. One canonicalization total — the traced walk IS
/// the alias check, not a pre-pass plus a re-resolve — and every
/// filesystem touch happens inside it, so a hang always leaves
/// breadcrumbs behind (no untraced pre-canonicalization).
pub(crate) fn validate_user_volume_source_traced_gated<F, G>(
    source: &Path,
    on_step: F,
    on_target: G,
    win32_lex_first: bool,
) -> Result<(), String>
where
    F: FnMut(TracedStep) -> Result<(), TargetHalt>,
    G: FnMut(&Path) -> Result<(), TargetHalt>,
{
    // Lexical gate first (escape, tree, and sensitive-root
    // matches): zero I/O, before anything that could dial.
    validate_user_volume_source_lexical(source)?;
    // Single traced resolution, then every canonical check runs on
    // its output: sensitive roots plus the profile tree, each on
    // both the canonical and normalized-canonical forms.
    let canonical = match canonicalize_traced_with(source, on_step, on_target, win32_lex_first) {
        Ok(canonical) => canonical,
        Err(TargetHalt::Refused(msg)) => return Err(msg),
        // Deferred means the books hold the stashed target plan
        // and the waiter re-runs merged; this message only ever
        // surfaces if that protocol is broken.
        Err(TargetHalt::Deferred) => {
            return Err("volume validation deferred for target admission; re-running".to_string())
        }
    };
    check_canonical_sensitive_roots(source, &canonical)?;
    check_volume_tree(source, &canonical)?;
    if let Some(normalized) = lexical_normalize(&canonical) {
        check_volume_tree(source, &normalized)?;
    }
    Ok(())
}

/// True for Win32 verbatim paths (`\\?\…` or `//?/…`), whose
/// components the OS resolver takes literally (no lexical
/// collapse, no `.`/`..` processing before traversal).
pub(crate) fn is_verbatim_windows(path: &Path) -> bool {
    let text = path.as_os_str().to_string_lossy();
    text.starts_with(r"\\?\") || text.starts_with("//?/")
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
/// Finishes with one [`canonicalize_existing_traced_with_cwd`]
/// on the resolved path plus verbatim tail (each ancestor probe
/// gated), so Windows `\\?\` and short-name behavior stays
/// intact. `on_target` runs right after
/// every link splice updates the resolved path and remaining
/// parts, before probing any component of the revealed
/// destination, so fresh aliases into a stalled target refuse or
/// defer instead of entering blocking probes.
fn canonicalize_traced_with<F, G>(
    source: &Path,
    mut on_step: F,
    mut on_target: G,
    win32_lex_first: bool,
) -> Result<PathBuf, TargetHalt>
where
    F: FnMut(TracedStep) -> Result<(), TargetHalt>,
    G: FnMut(&Path) -> Result<(), TargetHalt>,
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
    // Win32 non-verbatim paths collapse `.`/`..` lexically BEFORE
    // resolving links/junctions (matching `std::fs::canonicalize`
    // and the OS resolver); verbatim paths and Unix walk
    // link-first. Unreachable post-gate: escapes were already
    // rejected lexically, so fall back to the raw walk on `None`.
    let lexed;
    let path = if win32_lex_first && !is_verbatim_windows(path) {
        match lexical_normalize(path) {
            Some(normalized) => {
                lexed = normalized;
                lexed.as_path()
            }
            None => path,
        }
    } else {
        path
    };
    let (mut resolved, mut parts) = split_walk_parts(path);
    on_step(TracedStep::Prefix(resolved.clone()))?;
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
            // Reports the climbed-to prefix so a hang in the final
            // canonicalization leg still blames a walked location.
            WalkPart::Parent => {
                resolved.pop();
                on_step(TracedStep::Prefix(resolved.clone()))?;
            }
            WalkPart::Normal(name) => {
                let probe = resolved.join(&name);
                on_step(TracedStep::Prefix(probe.clone()))?;
                match std::fs::symlink_metadata(&probe) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        if fuel == 0 {
                            // Fail closed: never let an overlong
                            // chain fall through to the OS
                            // canonicalizer with a fresh symlink
                            // budget past the admission gate.
                            return Err(TargetHalt::Refused(format!(
                                "refusing to mount {}: symlink traversal depth exceeded",
                                source.display()
                            )));
                        }
                        fuel -= 1;
                        on_step(TracedStep::Link(probe.clone()))?;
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
                                // Gate the revealed destination once
                                // before probing any of it — a single
                                // call per splice (firing even when
                                // `parts` is empty, so root-draining
                                // splices gate once and deep tails
                                // stay O(N)). The uncollapsed
                                // `remaining` path preserves
                                // intermediate climbs for admission
                                // (`enter_target` plans without
                                // lex-first collapse).
                                let mut remaining = resolved.clone();
                                for part in &parts {
                                    match part {
                                        WalkPart::Normal(name) => remaining.push(name),
                                        WalkPart::Parent => remaining.push(".."),
                                    }
                                }
                                on_target(&remaining)?;
                                // A splice that drains the walk (link
                                // -> /) reports the resolved root so
                                // hung_prefix never trails behind on
                                // a succeeded splice.
                                if parts.is_empty() {
                                    on_step(TracedStep::Prefix(resolved.clone()))?;
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                tail.push(name);
                                drain_rest(parts, &mut tail);
                                break;
                            }
                            Err(_) => {
                                // A confirmed symlink that cannot be
                                // read is hostile or broken — never
                                // let it fall through ungated.
                                return Err(TargetHalt::Refused(format!(
                                    "refusing to mount {}: unreadable symlink {}",
                                    source.display(),
                                    probe.display()
                                )));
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
    on_step(TracedStep::Checkpoint)?;
    let mut full = resolved;
    for part in &tail {
        full.push(part);
    }
    canonicalize_existing_traced_with_cwd(&full, Path::new("/"), &mut on_step)
}

/// [`canonicalize_existing_with_cwd`] with per-ancestor gating: every
/// `std::fs::canonicalize(ancestor)` attempt reports an
/// [`TracedStep::AncestorProbe`] first, so settled walks abort before
/// climbing and blame tracks the probed ancestor. The untraced twin
/// stays for callers without a breadcrumb.
fn canonicalize_existing_traced_with_cwd<F>(
    path: &Path,
    cwd: &Path,
    on_step: &mut F,
) -> Result<PathBuf, TargetHalt>
where
    F: FnMut(TracedStep) -> Result<(), TargetHalt>,
{
    canonicalize_existing_with_probe(path, cwd, |ancestor| {
        on_step(TracedStep::AncestorProbe(ancestor.to_path_buf()))
    })
}

/// Shared ancestor-climbing core behind both canonicalize twins:
/// walks `path.ancestors()` deepest-first, invoking `on_probe`
/// before every `std::fs::canonicalize(ancestor)` attempt and
/// re-appending the verbatim tail past the first hit.
fn canonicalize_existing_with_probe(
    path: &Path,
    cwd: &Path,
    mut on_probe: impl FnMut(&Path) -> Result<(), TargetHalt>,
) -> Result<PathBuf, TargetHalt> {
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
        on_probe(ancestor)?;
        match std::fs::canonicalize(ancestor) {
            Ok(canonical) => {
                let mut out = canonical;
                for part in tail.iter().rev() {
                    out.push(part);
                }
                return Ok(out);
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
    Ok(path.to_path_buf())
}

/// Match one volume-source form against the Windows profile/system
/// trees (any drive, any case, verbatim prefixes unwrapped).
pub(crate) fn check_volume_tree(source: &Path, form: &Path) -> Result<(), String> {
    let folded = form
        .as_os_str()
        .to_string_lossy()
        .to_lowercase()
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
    /// Keep the host directory contents. The Linux child skips
    /// only the empty tmpfs overmount.
    pub prewarmed: bool,
    /// Prepared root mount. When set, the Linux child `pivot_root`s
    /// into it. `None` (the default from [`Self::new`]) keeps the
    /// host root so `probe_userns`'s `true` and host-toolchain spawns
    /// are never detached from `/`.
    pub rootfs: Option<PathBuf>,
}

impl SandboxSpec {
    pub fn new(workspace: PathBuf) -> Result<Self, String> {
        validate_no_sensitive_mount(&[&workspace])?;
        Ok(Self {
            workspace,
            network_egress_filtering: false,
            prewarmed: false,
            rootfs: None,
        })
    }

    /// Mark this workspace as already populated (pool claim or CoW).
    pub fn with_prewarmed(mut self) -> Self {
        self.prewarmed = true;
        self
    }

    /// Pivot the child into an already-prepared rootfs mount.
    pub fn with_rootfs(mut self, rootfs: PathBuf) -> Self {
        self.rootfs = Some(rootfs);
        self
    }
}

/// `true` when the Linux child should hide the host directory
/// under an empty tmpfs. Pre-warmed claims keep their files.
pub fn mounts_empty_tmpfs(spec: &SandboxSpec) -> bool {
    !spec.prewarmed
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
    #[cfg(target_os = "linux")]
    {
        use nix::mount::{mount, MsFlags};
        use nix::sched::unshare;
        use nix::unistd::{Gid, Uid};

        validate_no_sensitive_mount(&[&spec.workspace])
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
        // Capture the host ids before unshare: afterwards the task is
        // the overflow uid and a 1:1 map of 65534 is refused.
        let uid = Uid::current();
        let gid = Gid::current();
        unshare(unshare_flags())?;

        // 1:1 UID/GID mapping (unprivileged single-map write).
        std::fs::write("/proc/self/setgroups", "deny").ok();
        std::fs::write("/proc/self/uid_map", format!("0 {uid} 1"))?;
        std::fs::write("/proc/self/gid_map", format!("0 {gid} 1"))?;

        std::fs::create_dir_all(&spec.workspace)?;
        if mounts_empty_tmpfs(spec) {
            mount(
                Some("tmpfs"),
                &spec.workspace,
                Some("tmpfs"),
                MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
                Some("size=80%,mode=755"),
            )?;
        }
        // Recreate after the optional tmpfs overmount so the child
        // always has a private TMPDIR inside the workspace.
        tighten_private_dir(&spec.workspace)?;
        prepare_job_tmp(&spec.workspace)?;
        std::env::set_current_dir(&spec.workspace)?;

        // (b) Private propagation so later mounts cannot leak back
        // to the host. Nested containers often refuse this.
        if let Err(err) = mount(
            None::<&str>,
            "/",
            None::<&str>,
            MsFlags::MS_REC | MsFlags::MS_PRIVATE,
            None::<&str>,
        ) {
            soften_errno(err as i32, strict, false)?;
        }

        // (c) Pivot only when the caller prepared a rootfs. Bare
        // workspace spawns, including `probe_userns`'s `true`, keep
        // the host root.
        if let Some(rootfs) = &spec.rootfs {
            pivot_and_proc(rootfs, strict)?;
        }

        // (d) CLOEXEC on inherited fds so the Rust child-error pipe
        // stays open until execve. Flag 4 is CLOSE_RANGE_CLOEXEC.
        close_range_cloexec(strict)?;

        // (e) No-new-privs, then Landlock, then seccomp, immediately
        // before returning to execve.
        if let Err(err) = set_no_new_privs() {
            soften_io(err, strict, true)?;
        } else {
            crate::landlock::install(&spec.workspace, spec.network_egress_filtering, strict)?;
            crate::seccomp::install(strict)?;
        }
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
        let _ = (spec, strict);
        Ok(())
    }
}

/// `ENOSYS` / `EPERM`, plus `EINVAL` when `inval` is set, are skipped
/// unless the caller asked for a strict sandbox.
#[cfg(target_os = "linux")]
fn soften_errno(raw: i32, strict: bool, inval: bool) -> io::Result<()> {
    let soft = raw == libc::ENOSYS
        || raw == libc::EPERM
        || raw == libc::EOPNOTSUPP
        || (inval && raw == libc::EINVAL);
    if !strict && soft {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(raw))
    }
}

#[cfg(target_os = "linux")]
fn soften_io(err: io::Error, strict: bool, inval: bool) -> io::Result<()> {
    match err.raw_os_error() {
        Some(raw) => soften_errno(raw, strict, inval),
        None if strict => Err(err),
        None => Ok(()),
    }
}

#[cfg(target_os = "linux")]
fn set_no_new_privs() -> io::Result<()> {
    // SAFETY: the flag is process-local and takes no pointers.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn close_range_cloexec(strict: bool) -> io::Result<()> {
    // close_range(2) is 436 on x86_64 and aarch64. Flag 4 is
    // CLOSE_RANGE_CLOEXEC: fds stay open until execve.
    // SAFETY: the arguments are plain integers.
    let rc = unsafe { libc::syscall(436, 3u32, u32::MAX, 4u32) };
    if rc == 0 {
        Ok(())
    } else {
        soften_io(io::Error::last_os_error(), strict, true)
    }
}

#[cfg(target_os = "linux")]
fn pivot_and_proc(rootfs: &Path, strict: bool) -> io::Result<()> {
    let put_old = rootfs.join("put_old");
    std::fs::create_dir_all(&put_old).ok();
    let root = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(rootfs.as_os_str()))
        .map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "rootfs path contains an interior nul",
        )
    })?;
    let old = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(put_old.as_os_str()))
        .map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "pivot put_old path contains an interior nul",
        )
    })?;
    #[cfg(target_arch = "x86_64")]
    let sys_pivot: libc::c_long = 155;
    #[cfg(target_arch = "aarch64")]
    let sys_pivot: libc::c_long = 41;
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = (root, old);
        return soften_errno(libc::ENOSYS, strict, true);
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        // A plain directory is not a mount point. Bind it to itself
        // first so pivot_root can move it. Nested hosts may refuse.
        if let Err(err) = nix::mount::mount(
            Some(rootfs),
            rootfs,
            None::<&str>,
            nix::mount::MsFlags::MS_BIND | nix::mount::MsFlags::MS_REC,
            None::<&str>,
        ) {
            soften_errno(err as i32, strict, true)?;
        }
        // SAFETY: both pointers are nul-terminated paths in this frame.
        let rc = unsafe { libc::syscall(sys_pivot, root.as_ptr(), old.as_ptr()) };
        if rc < 0 {
            return soften_io(io::Error::last_os_error(), strict, true);
        }
        std::env::set_current_dir("/")?;
        let old_in_new = std::ffi::CString::new("/put_old").expect("static path");
        // MNT_DETACH = 2. A failed detach after a successful pivot is
        // reported only in strict mode; the process is already inside
        // the new root.
        let um = unsafe { libc::umount2(old_in_new.as_ptr(), 2) };
        if um < 0 && strict {
            return Err(io::Error::last_os_error());
        }
        let _ = std::fs::create_dir_all("/proc");
        match nix::mount::mount(
            Some("proc"),
            "/proc",
            Some("proc"),
            nix::mount::MsFlags::MS_NOSUID
                | nix::mount::MsFlags::MS_NODEV
                | nix::mount::MsFlags::MS_NOEXEC,
            None::<&str>,
        ) {
            Ok(()) => Ok(()),
            Err(err) => soften_errno(err as i32, strict, true),
        }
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

/// Non-Linux hosts have no user namespaces. macOS uses Seatbelt and
/// Windows uses AppContainer; both still count as Tier-2.
#[cfg(not(target_os = "linux"))]
pub fn probe_userns() -> bool {
    false
}

/// Tier-2 availability for this host: Seatbelt on macOS, AppContainer
/// (`FWPM_CONDITION_ALE_PACKAGE_ID`, restricted-token fallback only
/// when the job is not `--strict`) on Windows, and the unprivileged
/// userns probe on Linux. The single probe every dispatch path
/// consults; never call `probe_userns` directly for sandbox decisions.
pub fn can_sandbox() -> bool {
    #[cfg(target_os = "macos")]
    {
        crate::seatbelt::probe_seatbelt()
    }
    #[cfg(windows)]
    {
        crate::winbox::probe_ready()
    }
    #[cfg(not(any(target_os = "macos", windows)))]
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

/// Shared `..` rule for creation and teardown: workspace roots,
/// bundle parents, and scrub roots fail closed on any parent
/// reference.
pub(crate) fn contains_parent_dir(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
}

/// Recursively scrub regular files under `root` (best-effort), then remove
/// the tree. Returns the count of scrubbed files. Symlinks are never
/// followed or scrubbed — only real files are overwritten — so a
/// link smuggled into the workspace cannot aim the scrubber at
/// outside bytes. The root itself gets the same treatment: a root
/// symlink is unlinked (not traversed), since `read_dir` would
/// otherwise follow it into outside files. Trailing separators (or a
/// trailing `/.`) are normalized away first: the OS resolves
/// through them, so `symlink_metadata("ws-link/")` reports the
/// TARGET dir and would bypass the unlink arm entirely.
/// `..` components fail closed for the same reason: the OS
/// resolves them through symlinks before any metadata check, so
/// `ws-link/sub/..` stats as the outside dir.
///
pub fn scrub_workspace(root: &Path) -> usize {
    // Component rebuild strips trailing separators and dots while
    // naming the same tree (`ws-link/` -> `ws-link`), so the guard
    // below always sees a root symlink as a symlink. `..`
    // survives the rebuild and resolves through links, so any
    // parent reference fails closed here — no metadata, no scrub,
    // no unlink.
    let normalized: PathBuf = root.components().collect();
    if contains_parent_dir(&normalized) {
        return 0;
    }
    let root = normalized.as_path();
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

/// Atomically establish ownership of a fresh directory: ancestor
/// symlinks (e.g. macOS `/var -> /private/var` on scratch roots)
/// resolve normally while parents are created, but the leaf itself
/// is created with `create_dir`, which never follows a final
/// symlink — a pre-planted leaf link (or any pre-existing entry)
/// fails closed instead of capturing job files or bundles.
/// Trailing separators/dots normalize away first so the leaf check
/// cannot be bypassed by spelling.
pub(crate) fn create_owned_dir(path: &Path) -> io::Result<()> {
    let normalized: PathBuf = path.components().collect();
    if let Some(parent) = normalized.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    if std::fs::symlink_metadata(&normalized)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to use {}: leaf is a symlink, never a workspace root",
                normalized.display()
            ),
        ));
    }
    // Atomic: `create_dir` fails on any pre-existing entry without
    // following it, so even a symlink swapped in after the check
    // above fails closed here (with the generic message).
    std::fs::create_dir(&normalized).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "refusing to use {}: workspace roots are created fresh, never reused: {e}",
                normalized.display()
            ),
        )
    })?;
    Ok(())
}

/// Process-wide disambiguator for [`Workspace::create_unique`]
/// leaves (OS randomness + PID recycle make the nonce alone
/// near-unique; the sequence closes the loop within one process).
static WORKSPACE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Owned workspace: created on construction, scrubbed + removed on drop.
pub struct Workspace {
    path: PathBuf,
    scrubbed_files: usize,
}

impl Workspace {
    /// Create a fresh workspace directory for one job id.
    pub fn create(job_id: &str) -> io::Result<Self> {
        Self::create_in(&job_root(), job_id)
    }

    /// Create a workspace under `root` without reading [`JOB_ROOT_ENV`].
    pub fn create_in(root: &Path, job_id: &str) -> io::Result<Self> {
        // `sanitize_job_id` maps `/`, `\\`, and `.` to `_`, so only
        // the empty leaf can still target the job root itself.
        let leaf = sanitize_job_id(job_id);
        if leaf.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to create workspace: job id sanitizes to an empty path segment",
            ));
        }
        let path = root.join(&leaf);
        // Consistency with `scrub_workspace` (which refuses `..`
        // roots): a `..` job root must fail here, before creation,
        // or teardown could never clean what setup built.
        if contains_parent_dir(&path) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to create workspace {}: parent references (..) never escape the job root",
                    path.display()
                ),
            ));
        }
        validate_no_sensitive_mount(&[&path])
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
        create_owned_dir(&path)?;
        tighten_private_dir(root)?;
        tighten_private_dir(&path)?;
        write_workspace_owner(&path)?;
        prepare_job_tmp(&path)?;
        Ok(Self {
            path,
            scrubbed_files: 0,
        })
    }

    /// Create a workspace with a unique leaf so redispatch after a
    /// daemon crash/kill never collides with a surviving directory:
    /// `{sanitized-prefix}-{nonce:016x}-{seq}` via OS randomness
    /// plus a process-wide sequence. Retries (up to 4) happen ONLY
    /// on `AlreadyExists`; symlink/policy refusals propagate
    /// immediately, and existing directories are never adopted.
    pub fn create_unique(prefix: &str) -> io::Result<Self> {
        Self::create_unique_in(&job_root(), prefix)
    }

    /// Unique workspace under `root` without reading [`JOB_ROOT_ENV`].
    pub fn create_unique_in(root: &Path, prefix: &str) -> io::Result<Self> {
        use rand::RngCore;
        let base = sanitize_job_id(prefix);
        if base.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to create workspace: prefix sanitizes to an empty path segment",
            ));
        }
        let nonce = rand::rngs::OsRng.next_u64();
        let mut last_err = None;
        for _ in 0..4 {
            // `Relaxed` suffices: process-local uniqueness only,
            // never cross-thread synchronization.
            let seq = WORKSPACE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            match Self::create_in(root, &format!("{base}-{nonce:016x}-{seq}")) {
                Ok(workspace) => return Ok(workspace),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last_err = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last_err.expect("retry loop always attempts at least once"))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Sandbox spec mounting tmpfs over this workspace in the child.
    pub fn sandbox_spec(&self) -> Result<SandboxSpec, String> {
        SandboxSpec::new(self.path.clone())
    }

    /// Adopt an existing populated directory. Drop still scrubs it.
    /// The directory is not created here.
    pub fn from_prewarmed_dir(path: PathBuf) -> io::Result<Self> {
        if contains_parent_dir(&path) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to adopt workspace {}: parent references (..) never escape the job root",
                    path.display()
                ),
            ));
        }
        validate_no_sensitive_mount(&[&path])
            .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err))?;
        let meta = std::fs::symlink_metadata(&path).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!("prewarmed workspace {}: {err}", path.display()),
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to adopt {}: prewarmed workspaces are real directories",
                    path.display()
                ),
            ));
        }
        write_workspace_owner(&path)?;
        tighten_private_dir(&path)?;
        prepare_job_tmp(&path)?;
        Ok(Self {
            path,
            scrubbed_files: 0,
        })
    }

    /// Sandbox spec that keeps the files already in this directory.
    pub fn prewarmed_sandbox_spec(&self) -> Result<SandboxSpec, String> {
        self.sandbox_spec().map(SandboxSpec::with_prewarmed)
    }
}

/// Sidecar owner file for a workspace dir: `<leaf>.owner` BESIDE
/// the workspace in the job root — never inside it, where job
/// code (`current_dir`) could spoof or delete it. Derived from the
/// workspace path itself (immune to `JOB_ROOT` env churn).
fn owner_sidecar_for(workspace: &Path) -> Option<PathBuf> {
    let leaf = workspace.file_name()?;
    let mut name = leaf.to_os_string();
    name.push(".owner");
    workspace.parent().map(|root| root.join(name))
}

/// Parsed owner sidecar: creator pid plus its start identity
/// (`None` = Unknown — alive-but-unknown is always treated live).
struct WorkspaceOwner {
    pid: u32,
    start: Option<u64>,
}

/// Strict sidecar parse (`"<pid> <start>"`, start `-` when
/// unknown): anything malformed reads as absent (unowned path).
/// The read itself is plant-proof: `symlink_metadata` first
/// (regular files under 128 bytes only — symlinks and FIFOs
/// refuse without touching them), then on Unix an
/// `O_NOFOLLOW | O_NONBLOCK` open plus an fd re-check, so a
/// swap race between the check and the read still fails closed
/// instead of following a link or hanging on a fifo.
fn read_workspace_owner(path: &Path) -> Option<WorkspaceOwner> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > 128 {
        return None;
    }
    let text = read_sidecar_bytes(path)?;
    let mut parts = text.split_whitespace();
    let pid = parts.next()?.parse::<u32>().ok()?;
    let start = match parts.next()? {
        "-" => None,
        digits => Some(digits.parse::<u64>().ok()?),
    };
    if parts.next().is_some() {
        return None;
    }
    Some(WorkspaceOwner { pid, start })
}

/// Plant-proof sidecar body read: the metadata gate above ran on
/// the path; this re-verifies the opened fd (same file, regular,
/// still small) and reads bounded.
#[cfg(unix)]
fn read_sidecar_bytes(path: &Path) -> Option<String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() > 128 {
        return None;
    }
    let mut text = String::new();
    file.take(129).read_to_string(&mut text).ok()?;
    Some(text)
}

/// Non-Unix sidecars: the metadata gate above suffices (no FIFOs
/// and no `/proc`-style races; symlinks already refused).
#[cfg(not(unix))]
fn read_sidecar_bytes(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// Record this process as a fresh workspace's owner. Failure
/// removes the just-created dir and fails creation: an owned dir
/// without a sidecar must never exist.
fn write_workspace_owner(dir: &Path) -> io::Result<()> {
    let sidecar = owner_sidecar_for(dir).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("cannot derive owner sidecar for {}", dir.display()),
        )
    })?;
    let pid = std::process::id();
    let start = runner_core::pidfile::process_start_time(pid)
        .map(|s| s.to_string())
        .unwrap_or_else(|| "-".to_string());
    // Clear any stale sidecar first (a previous generation's dir is
    // gone — `create_owned_dir` just proved this leaf fresh — so no
    // live generation owns it): `remove_file` unlinks plants
    // without following them, and anything re-planted in the race
    // window still fails closed below via `create_new`.
    let _ = std::fs::remove_file(&sidecar);
    if let Err(e) = runner_core::auth::store::atomic_private_write(
        &sidecar,
        format!("{pid} {start}\n").as_bytes(),
    ) {
        let _ = std::fs::remove_dir(dir);
        return Err(e);
    }
    Ok(())
}

impl Drop for Workspace {
    fn drop(&mut self) {
        self.scrubbed_files = scrub_workspace(&self.path);
        // Owner sidecar goes only after the scrub: a crash between
        // leaves a dead-owned dir the reaper reclaims (never a
        // live dir without provenance).
        if let Some(sidecar) = owner_sidecar_for(&self.path) {
            let _ = std::fs::remove_file(sidecar);
        }
    }
}

/// Sweep ceilings for [`reap_stale_workspaces`].
#[derive(Debug, Clone)]
pub struct ReapConfig {
    /// Owned dirs reap only past this age (default 60s; `ZERO` in
    /// tests for immediate eligibility).
    pub min_owned_age: std::time::Duration,
    /// Ownerless legacy dirs reap only past this age (default 24h,
    /// so concurrent/in-progress setups are never disturbed).
    pub unowned_ttl: std::time::Duration,
    /// Max workspaces reclaimed per sweep (default 64; dirs and
    /// orphan sidecars share the budget).
    pub max_reap: usize,
    /// Report decisions without deleting anything.
    pub dry_run: bool,
}

impl Default for ReapConfig {
    fn default() -> Self {
        Self {
            min_owned_age: std::time::Duration::from_secs(60),
            unowned_ttl: std::time::Duration::from_secs(24 * 3600),
            max_reap: 64,
            dry_run: false,
        }
    }
}

/// One sweep's outcome (counts only; callers log what they need).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReapReport {
    /// Entries examined (dirs, sidecars, strays, links).
    pub scanned: usize,
    /// Workspace dirs reclaimed (or would-be, under `dry_run`).
    pub reaped: usize,
    /// Orphan sidecars unlinked (or would-be).
    pub reclaimed_sidecars: usize,
    /// Owned dirs kept: owner live (or alive-but-unknown).
    pub skipped_live: usize,
    /// Dead-owned dirs kept: younger than `min_owned_age`.
    pub skipped_recent: usize,
    /// Ownerless dirs kept: younger than `unowned_ttl`.
    pub skipped_unowned: usize,
    /// Symlink leaves refused (never followed).
    pub skipped_symlink: usize,
    /// Unreadable entries + failed deletions.
    pub errors: usize,
}

/// Reclaim abandoned job workspaces under `root` (sibling of the
/// live-workspace paths — call off-executor; IO is synchronous).
/// Fail-safe in every direction: symlink leaves are never
/// followed; alive owners (including alive-but-unknown start
/// identity) always keep their dirs; pid reuse only reaps on a
/// PROVEN start-time mismatch; unowned dirs wait out the long TTL;
/// each sweep reaps at most `max_reap` entries in sorted-name
/// order (deterministic caps). Best-effort throughout: unreadable
/// entries and failed deletions count as `errors`, never panic.
pub fn reap_stale_workspaces(root: &Path, config: &ReapConfig) -> ReapReport {
    let mut report = ReapReport::default();
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(_) => {
            report.errors += 1;
            return report;
        }
    };
    let mut names: Vec<std::ffi::OsString> = entries
        .filter_map(|entry| entry.ok().map(|e| e.file_name()))
        .collect();
    names.sort();
    let now = std::time::SystemTime::now();
    for name in names {
        if report.reaped + report.reclaimed_sidecars >= config.max_reap {
            break;
        }
        report.scanned += 1;
        let path = root.join(&name);
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(_) => {
                report.errors += 1;
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            report.skipped_symlink += 1;
            continue;
        }
        // Strict UTF-8 sidecar match: our sidecars are always
        // UTF-8 (`<leaf>.owner`); anything else is a stray real
        // file (ignored) or a foreign entry (unowned path below).
        let name_str = name.to_str().unwrap_or("");
        if !meta.file_type().is_dir() {
            if let Some(leaf) = name_str.strip_suffix(".owner") {
                let sibling = root.join(leaf);
                let sibling_gone = std::fs::symlink_metadata(&sibling).is_err();
                if sibling_gone && unlink_quietly_unless_dry(&path, config.dry_run) {
                    report.reclaimed_sidecars += 1;
                }
            }
            continue;
        }
        // Workspace dir: resolve liveness, then age-gate. The
        // sidecar derives from the path itself (byte-exact for
        // non-UTF-8 leaves — never through a lossy string).
        let sidecar = match owner_sidecar_for(&path) {
            Some(sidecar) => sidecar,
            None => {
                report.errors += 1;
                continue;
            }
        };
        let owned = read_workspace_owner(&sidecar);
        let dead_owned = match owned {
            None => None, // Unowned path below.
            Some(owner) => {
                if !runner_core::pidfile::process_alive(owner.pid) {
                    Some(true)
                } else {
                    match (
                        owner.start,
                        runner_core::pidfile::process_start_time(owner.pid),
                    ) {
                        // Proven pid reuse: same number, new boot.
                        (Some(recorded), Some(current)) if recorded != current => Some(true),
                        // Live owner, or alive-but-unknown: keep.
                        _ => {
                            report.skipped_live += 1;
                            continue;
                        }
                    }
                }
            }
        };
        let age = meta
            .modified()
            .ok()
            .and_then(|mtime| now.duration_since(mtime).ok())
            .unwrap_or(std::time::Duration::ZERO);
        match dead_owned {
            // Owned + dead: short fuse.
            Some(true) if age >= config.min_owned_age => {
                if reap_workspace_dir(&path, &sidecar, config.dry_run) {
                    report.reaped += 1;
                } else {
                    report.errors += 1;
                }
            }
            Some(true) => report.skipped_recent += 1,
            // Unowned legacy: long fuse (in-progress setups without
            // sidecars are never disturbed).
            None if age >= config.unowned_ttl => {
                if reap_workspace_dir(&path, &sidecar, config.dry_run) {
                    report.reaped += 1;
                } else {
                    report.errors += 1;
                }
            }
            None => report.skipped_unowned += 1,
            // `Some(false)` is uninhabited (all live owners
            // `continue` above); keep the sweep total anyway.
            Some(false) => report.skipped_live += 1,
        }
    }
    report
}

/// Scrub + remove one dead workspace and its sidecar (or report
/// success without touching anything under `dry_run`).
fn reap_workspace_dir(dir: &Path, sidecar: &Path, dry_run: bool) -> bool {
    if dry_run {
        return true;
    }
    scrub_workspace(dir);
    if dir.exists() {
        return false;
    }
    unlink_quietly_unless_dry(sidecar, dry_run)
}

/// Unlink one path, best-effort (`true` unless the file survives;
/// `dry_run` always reports success without touching anything).
fn unlink_quietly_unless_dry(path: &Path, dry_run: bool) -> bool {
    if dry_run {
        return true;
    }
    // `symlink_metadata` (not `exists`, which follows links): a
    // surviving entry — including a dangling link — reports
    // failure so the sweep retries instead of lying clean.
    if std::fs::remove_file(path).is_err() && std::fs::symlink_metadata(path).is_ok() {
        return false;
    }
    true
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
    fn prewarmed_spec_skips_the_empty_tmpfs() {
        let dir = runner_core::test_support::TempDir::new("mnt-prewarm").unwrap();
        let spec = SandboxSpec::new(dir.path().to_path_buf()).unwrap();
        assert!(!spec.prewarmed);
        assert!(mounts_empty_tmpfs(&spec));
        let kept = spec.with_prewarmed();
        assert!(kept.prewarmed);
        assert!(!mounts_empty_tmpfs(&kept));
        assert!(kept.rootfs.is_none());
        let rooted = kept.with_rootfs(dir.path().join("root"));
        assert!(rooted.rootfs.is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pre_exec_true_skips_when_userns_unavailable() {
        if !probe_userns() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("runner-z1-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let spec = SandboxSpec::new(dir.clone()).unwrap();
        assert!(spec.rootfs.is_none());
        let mut cmd = std::process::Command::new("true");
        // SAFETY: pre_exec runs in the child only.
        unsafe {
            use std::os::unix::process::CommandExt;
            cmd.pre_exec(move || sandbox_pre_exec(&spec, false));
        }
        let status = cmd.status().expect("spawn true");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(status.success(), "{status:?}");
    }

    #[test]
    fn from_prewarmed_dir_adopts_a_real_directory() {
        let dir = runner_core::test_support::TempDir::new("mnt-adopt").unwrap();
        let work = dir.path().join("work");
        std::fs::create_dir(&work).unwrap();
        std::fs::write(work.join("hello.txt"), b"kept").unwrap();
        let workspace = Workspace::from_prewarmed_dir(work).unwrap();
        assert_eq!(
            std::fs::read(workspace.path().join("hello.txt")).unwrap(),
            b"kept"
        );
        let path = workspace.path().to_path_buf();
        drop(workspace);
        assert!(!path.exists());
        let file = dir.path().join("not-a-dir");
        std::fs::write(&file, b"x").unwrap();
        assert!(Workspace::from_prewarmed_dir(file).is_err());
    }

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
        assert_eq!(job_root_from(None), PathBuf::from(JOB_ROOT));
        assert_eq!(
            job_root_from(Some("/custom/jobs")),
            PathBuf::from("/custom/jobs")
        );
        let root = job_root_from(None);
        let path = root.join(sanitize_job_id("../../etc"));
        assert!(path.starts_with(&root));
    }

    #[test]
    fn workspace_lifecycle_scrubs_on_drop() {
        let dir = runner_core::test_support::TempDir::new("ws").unwrap();
        let secret = {
            let ws = Workspace::create_in(dir.path(), "job-1").unwrap();
            let secret = ws.path().join("secret.txt");
            std::fs::write(&secret, "s3cret").unwrap();
            assert!(secret.exists());
            secret
        };
        assert!(!secret.exists());
    }

    #[test]
    fn workspace_creates_private_tmp_and_owner_only_mode() {
        let dir = runner_core::test_support::TempDir::new("ws-tmp").unwrap();
        let ws = Workspace::create_in(dir.path(), "job-tmp").unwrap();
        let tmp = job_tmp_path(ws.path());
        assert!(tmp.is_dir(), "{}", tmp.display());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let root_mode = std::fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777;
            let ws_mode = std::fs::metadata(ws.path()).unwrap().permissions().mode() & 0o777;
            let tmp_mode = std::fs::metadata(&tmp).unwrap().permissions().mode() & 0o777;
            assert_eq!(root_mode, 0o700);
            assert_eq!(ws_mode, 0o700);
            assert_eq!(tmp_mode, 0o700);
        }
    }

    #[test]
    fn workspace_create_rejects_empty_id() {
        let dir = runner_core::test_support::TempDir::new("ws-empty").unwrap();
        let err = Workspace::create_in(dir.path(), "").err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("empty path segment"));
        let leftovers: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
        assert!(leftovers.is_empty(), "orphaned workspaces: {leftovers:?}");
    }

    /// Redispatch after surviving directories: a pre-existing
    /// `job-42` dir (crashed daemon's deterministic leaf) and a
    /// `mem::forget`-surviving previous `create_unique("job-42")`
    /// dir both stay unadopted and byte-intact while the retry
    /// lands in a distinct directory that scrubs on drop. Strict
    /// `create` on the survivor still fails `AlreadyExists`.
    #[test]
    fn workspace_create_unique_isolates_surviving_directories() {
        let dir = runner_core::test_support::TempDir::new("ws-unique").unwrap();
        // Survivor 1: the old deterministic leaf, left behind by a
        // crash between `create` and `drop`.
        let legacy = dir.path().join("job-42");
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join("sentinel.txt"), b"legacy").unwrap();
        // Strict (non-unique) create on the survivor fails closed.
        let err = Workspace::create_in(dir.path(), "job-42").err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        // Survivor 2: a previous unique workspace leaked without
        // drop/scrub (crash simulation via `mem::forget`).
        let leaked = Workspace::create_unique_in(dir.path(), "job-42").unwrap();
        let leaked_path = leaked.path().to_path_buf();
        assert_ne!(leaked_path, legacy);
        std::fs::write(leaked_path.join("sentinel.txt"), b"leaked").unwrap();
        std::mem::forget(leaked);
        // The retry lands in a third, distinct directory.
        let retry_path = {
            let retry = Workspace::create_unique_in(dir.path(), "job-42").unwrap();
            assert_ne!(retry.path(), legacy);
            assert_ne!(retry.path(), leaked_path);
            assert!(retry.path().starts_with(dir.path()));
            let retry_path = retry.path().to_path_buf();
            std::fs::write(retry_path.join("transient.txt"), b"scratch").unwrap();
            retry_path
        };
        // The retry scrubbed on drop; both survivors are intact.
        assert!(!retry_path.exists());
        assert_eq!(
            std::fs::read(legacy.join("sentinel.txt")).unwrap(),
            b"legacy"
        );
        assert_eq!(
            std::fs::read(leaked_path.join("sentinel.txt")).unwrap(),
            b"leaked"
        );
    }

    /// A pid that is deterministically dead (spawned and waited).
    /// Forged owner starts use `u64::MAX` (never a real boot-tick
    /// count), so even instant pid reuse still mismatches.
    fn exited_pid() -> u32 {
        #[cfg(unix)]
        let mut child = std::process::Command::new("true").spawn().unwrap();
        #[cfg(windows)]
        let mut child = std::process::Command::new("cmd")
            .args(["/c", "exit"])
            .spawn()
            .unwrap();
        let pid = child.id();
        child.wait().unwrap();
        pid
    }

    /// Forge one owned workspace dir directly (bypassing
    /// `Workspace::create`, which always stamps the live owner).
    fn forge_owned_dir(root: &std::path::Path, leaf: &str, pid: u32, start: &str) -> PathBuf {
        let dir = root.join(leaf);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("payload.txt"), b"stale").unwrap();
        std::fs::write(
            root.join(format!("{leaf}.owner")),
            format!("{pid} {start}\n"),
        )
        .unwrap();
        dir
    }

    /// A live owner keeps its workspace through any sweep, even
    /// with zero age gates (liveness beats age).
    #[test]
    fn reaper_preserves_live_owner() {
        let dir = runner_core::test_support::TempDir::new("reap-live").unwrap();
        let ws = Workspace::create_in(dir.path(), "job-live").unwrap();
        assert!(dir.path().join("job-live.owner").exists());
        let config = ReapConfig {
            min_owned_age: std::time::Duration::ZERO,
            unowned_ttl: std::time::Duration::ZERO,
            ..ReapConfig::default()
        };
        let report = reap_stale_workspaces(dir.path(), &config);
        assert_eq!(report.skipped_live, 1);
        assert_eq!(report.reaped, 0);
        assert!(ws.path().exists());
        // Drop unlinks the sidecar only after the scrub.
        let sidecar = dir.path().join("job-live.owner");
        drop(ws);
        assert!(!sidecar.exists());
    }

    /// Dead owners reap (dir + payload + sidecar gone) while an
    /// alive-but-unknown owner is always kept.
    #[test]
    fn reaper_reaps_dead_and_keeps_unknown() {
        let dir = runner_core::test_support::TempDir::new("reap-dead").unwrap();
        let dead = forge_owned_dir(dir.path(), "job-dead", exited_pid(), &u64::MAX.to_string());
        let unknown = forge_owned_dir(dir.path(), "job-unk", std::process::id(), "-");
        let config = ReapConfig {
            min_owned_age: std::time::Duration::ZERO,
            ..ReapConfig::default()
        };
        let report = reap_stale_workspaces(dir.path(), &config);
        assert_eq!(report.reaped, 1);
        assert_eq!(report.skipped_live, 1);
        assert!(!dead.exists());
        assert!(!dir.path().join("job-dead.owner").exists());
        assert!(unknown.join("payload.txt").exists());
        assert!(dir.path().join("job-unk.owner").exists());
    }

    /// Proven pid reuse (live pid, mismatching start) reaps like a
    /// death; when our own start is Unknown the same shape keeps.
    #[test]
    fn reaper_handles_pid_reuse_safely() {
        let dir = runner_core::test_support::TempDir::new("reap-reuse").unwrap();
        let me = std::process::id();
        let forged = match runner_core::pidfile::process_start_time(me) {
            Some(real) => {
                let wrong = real.wrapping_add(1);
                assert_ne!(wrong, real);
                (
                    forge_owned_dir(dir.path(), "job-re", me, &wrong.to_string()),
                    true,
                )
            }
            None => (forge_owned_dir(dir.path(), "job-re", me, "1"), false),
        };
        let config = ReapConfig {
            min_owned_age: std::time::Duration::ZERO,
            ..ReapConfig::default()
        };
        let report = reap_stale_workspaces(dir.path(), &config);
        if forged.1 {
            assert_eq!(report.reaped, 1);
            assert!(!forged.0.exists());
        } else {
            assert_eq!(report.skipped_live, 1);
            assert!(forged.0.join("payload.txt").exists());
        }
    }

    /// Symlink leaves are refused (never followed): link, target,
    /// and target bytes all survive the sweep.
    #[test]
    fn reaper_refuses_symlink_leaves() {
        let dir = runner_core::test_support::TempDir::new("reap-link").unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("sentinel.txt"), b"untouched").unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        let link = root.join("job-link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_dir(&outside, &link).unwrap();
        let config = ReapConfig {
            min_owned_age: std::time::Duration::ZERO,
            unowned_ttl: std::time::Duration::ZERO,
            ..ReapConfig::default()
        };
        let report = reap_stale_workspaces(&root, &config);
        assert_eq!(report.skipped_symlink, 1);
        assert_eq!(report.reaped, 0);
        assert!(link.is_symlink());
        assert_eq!(
            std::fs::read(outside.join("sentinel.txt")).unwrap(),
            b"untouched"
        );
    }

    /// Quiet unlink reports honestly: a dangling link in an
    /// unwritable dir survives removal and must report `false`
    /// (the old `exists()` check followed the link, saw nothing,
    /// and lied success).
    #[cfg(unix)]
    #[test]
    fn unlink_reports_surviving_dangling_link() {
        use std::os::unix::fs::PermissionsExt;
        let dir = runner_core::test_support::TempDir::new("reap-unlink").unwrap();
        let sub = dir.path().join("ro");
        std::fs::create_dir_all(&sub).unwrap();
        std::os::unix::fs::symlink(dir.path().join("nowhere"), sub.join("dangling")).unwrap();
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o555)).unwrap();
        assert!(!unlink_quietly_unless_dry(&sub.join("dangling"), false));
        assert!(unlink_quietly_unless_dry(&sub.join("dangling"), true));
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Planted sidecars fail closed: a symlink sidecar reads as
    /// absent (unowned path — never followed), so with a long TTL
    /// the dir is kept and the link left intact.
    #[test]
    fn reaper_refuses_symlink_sidecar() {
        let dir = runner_core::test_support::TempDir::new("reap-symside").unwrap();
        let leaf = dir.path().join("job-x");
        std::fs::create_dir_all(&leaf).unwrap();
        let loot = dir.path().join("loot.txt");
        std::fs::write(&loot, format!("{} 1\n", u32::MAX - 100)).unwrap();
        let sidecar = dir.path().join("job-x.owner");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&loot, &sidecar).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&loot, &sidecar).unwrap();
        let report = reap_stale_workspaces(dir.path(), &ReapConfig::default());
        assert_eq!(report.skipped_unowned, 1);
        assert_eq!(report.reaped, 0);
        assert!(sidecar.is_symlink());
        assert!(leaf.exists());
    }

    /// A FIFO sidecar never hangs the sweep: the metadata gate
    /// refuses it before any read (test completion is the
    /// assertion), and the dir falls back to the unowned TTL.
    #[cfg(unix)]
    #[test]
    fn reaper_never_blocks_on_fifo_sidecar() {
        let dir = runner_core::test_support::TempDir::new("reap-fifo").unwrap();
        let leaf = dir.path().join("job-f");
        std::fs::create_dir_all(&leaf).unwrap();
        {
            use std::os::unix::ffi::OsStrExt;
            let path = dir.path().join("job-f.owner");
            let cpath = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
            // SAFETY: valid NUL-terminated path, mode bits only.
            assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
        }
        let report = reap_stale_workspaces(dir.path(), &ReapConfig::default());
        assert_eq!(report.skipped_unowned, 1);
        assert_eq!(report.reaped, 0);
        assert!(leaf.exists());
    }

    /// Malformed sidecars read as absent (unowned path), never as
    /// a live owner and never as a parse panic.
    #[test]
    fn reaper_treats_garbage_sidecar_as_unowned() {
        let dir = runner_core::test_support::TempDir::new("reap-garbage").unwrap();
        let leaf = dir.path().join("job-g");
        std::fs::create_dir_all(&leaf).unwrap();
        std::fs::write(dir.path().join("job-g.owner"), b"not a pid at all\n").unwrap();
        let report = reap_stale_workspaces(dir.path(), &ReapConfig::default());
        assert_eq!(report.skipped_unowned, 1);
        assert!(leaf.exists());
    }

    /// Non-UTF-8 leaves resolve their sidecars byte-exactly: a
    /// dead-owned non-UTF-8 dir reaps via the owned path (zero
    /// owned age) even with a huge unowned TTL that would keep
    /// an unowned dir.
    #[cfg(unix)]
    #[test]
    fn reaper_resolves_non_utf8_sidecar() {
        use std::os::unix::ffi::OsStringExt;
        let dir = runner_core::test_support::TempDir::new("reap-nonutf8").unwrap();
        let leaf_name = std::ffi::OsString::from_vec(b"job-\xff\xfe".to_vec());
        let leaf = dir.path().join(&leaf_name);
        std::fs::create_dir_all(&leaf).unwrap();
        let mut sidecar_name = leaf_name.clone();
        sidecar_name.push(".owner");
        std::fs::write(
            dir.path().join(&sidecar_name),
            format!("{} {}\n", exited_pid(), u64::MAX),
        )
        .unwrap();
        let config = ReapConfig {
            min_owned_age: std::time::Duration::ZERO,
            unowned_ttl: std::time::Duration::from_secs(24 * 3600),
            ..ReapConfig::default()
        };
        let report = reap_stale_workspaces(dir.path(), &config);
        assert_eq!(report.reaped, 1);
        assert!(!leaf.exists());
    }

    /// Sweeps stop at `max_reap` (sorted-name order), `dry_run`
    /// reports without deleting, and unowned dirs obey the long
    /// TTL while orphan sidecars sweep cheaply.
    #[test]
    fn reaper_caps_dry_runs_and_ages_unowned() {
        let dir = runner_core::test_support::TempDir::new("reap-cap").unwrap();
        let dead_pid = exited_pid();
        for leaf in ["job-a", "job-b", "job-c"] {
            forge_owned_dir(dir.path(), leaf, dead_pid, &u64::MAX.to_string());
        }
        let zero = ReapConfig {
            min_owned_age: std::time::Duration::ZERO,
            max_reap: 1,
            ..ReapConfig::default()
        };
        // Dry run first: identical report, zero deletion.
        let dry = ReapConfig {
            dry_run: true,
            ..zero.clone()
        };
        let report = reap_stale_workspaces(dir.path(), &dry);
        assert_eq!(report.reaped, 1);
        assert!(dir.path().join("job-a").exists());
        assert!(dir.path().join("job-a.owner").exists());
        // Live cap: exactly one goes (sorted order: job-a).
        let report = reap_stale_workspaces(dir.path(), &zero);
        assert_eq!(report.reaped, 1);
        assert!(!dir.path().join("job-a").exists());
        assert!(dir.path().join("job-b").exists());
        // Unowned legacy: fresh dirs wait out the TTL…
        let legacy = dir.path().join("legacy");
        std::fs::create_dir_all(legacy.join("sub")).unwrap();
        let report = reap_stale_workspaces(dir.path(), &ReapConfig::default());
        assert_eq!(report.skipped_unowned, 1);
        assert!(legacy.exists());
        // …while a zero TTL reaps them (and the orphan sidecar).
        std::fs::write(dir.path().join("ghost.owner"), b"1 2\n").unwrap();
        let sweep = ReapConfig {
            unowned_ttl: std::time::Duration::ZERO,
            max_reap: 64,
            ..ReapConfig::default()
        };
        let report = reap_stale_workspaces(dir.path(), &sweep);
        assert!(!legacy.exists());
        assert!(!dir.path().join("ghost.owner").exists());
        assert_eq!(report.reclaimed_sidecars, 1);
    }

    #[test]
    fn workspace_create_rejects_dotdot_job_root() {
        // A `..` job root fails closed before creation (nothing
        // built, nothing to clean), consistently with the scrub
        // guard: teardown can never strand what setup refused.
        let dir = runner_core::test_support::TempDir::new("ws-dotdot").unwrap();
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        let root = dir.path().join("sub").join("..").join("jobs");
        let err = Workspace::create_in(&root, "job-1").err().unwrap();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("(..)"), "{err}");
        assert!(!dir.path().join("jobs").exists());
        assert_eq!(scrub_workspace(&root.join("job-1")), 0);
    }

    #[test]
    fn workspace_create_refuses_symlink_root() {
        // A leaf pre-planted as a symlink (even to a non-sensitive
        // dir) fails closed with an explicit diagnostic: nothing is
        // created inside the target, and the link itself is left
        // untouched. Pre-existing real entries fail closed too,
        // while legitimate ancestor links (the macOS `/var` case)
        // keep working.
        fn mklink(target: &Path, link: &Path) -> bool {
            #[cfg(unix)]
            let made = std::os::unix::fs::symlink(target, link).is_ok();
            #[cfg(windows)]
            let made = std::os::windows::fs::symlink_dir(target, link).is_ok();
            made
        }
        let dir = runner_core::test_support::TempDir::new("ws-linkroot").unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("sentinel.txt"), b"untouched").unwrap();
        // Leaf link at the workspace path itself.
        if !mklink(&outside, &dir.path().join("job-1")) {
            eprintln!("no symlink privilege; skipping ws-linkroot test");
            return;
        }
        let err = Workspace::create_in(dir.path(), "job-1").err().unwrap();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("symlink"), "{err}");
        assert!(std::fs::symlink_metadata(dir.path().join("job-1"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(
            std::fs::read(outside.join("sentinel.txt")).unwrap(),
            b"untouched"
        );
        let leftovers: Vec<_> = std::fs::read_dir(&outside).unwrap().collect();
        assert_eq!(leftovers.len(), 1);
        // Directory symlinks unlink via `remove_dir` on Windows
        // (`remove_file` fails there); `remove_file` everywhere else.
        #[cfg(unix)]
        std::fs::remove_file(dir.path().join("job-1")).unwrap();
        #[cfg(windows)]
        std::fs::remove_dir(dir.path().join("job-1")).unwrap();
        // Pre-existing real entries fail closed as well.
        let taken = dir.path().join("taken");
        std::fs::create_dir_all(taken.join("job-1")).unwrap();
        assert!(Workspace::create_in(&taken, "job-1").is_err());
        // Legitimate ancestor links (macOS `/var`) keep working.
        let real = dir.path().join("real");
        std::fs::create_dir_all(&real).unwrap();
        let alias = dir.path().join("alias");
        assert!(mklink(&real, &alias));
        let ws = Workspace::create_in(&alias, "job-1").unwrap();
        assert!(ws.path().exists());
        assert_eq!(
            std::fs::canonicalize(ws.path()).unwrap(),
            std::fs::canonicalize(real.join("job-1")).unwrap()
        );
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
        if cfg!(unix) {
            assert!(
                out.ends_with(Path::new("file.txt").join("..")),
                "{}",
                out.display()
            );
        }
        let base = std::fs::canonicalize(dir.path()).unwrap();
        assert_eq!(lexical_normalize(&out), Some(base.clone()));
        let missing = dir.path().join("missing").join("leaf").join("..");
        let missing_out = canonicalize_existing_with_cwd(&missing, Path::new("/"));
        // Verbatim `\\?\` paths collapse `leaf\..` inside `PathBuf::push`.
        // Unix keeps the unresolved tail.
        if cfg!(unix) {
            assert!(
                missing_out.ends_with(Path::new("missing").join("leaf").join("..")),
                "{}",
                missing_out.display()
            );
        }
        if cfg!(windows) {
            assert_eq!(missing_out, base.join("missing"));
        }
        assert_eq!(lexical_normalize(&missing_out), Some(base.join("missing")));
        let kept = missing.join("kept");
        let kept_out = canonicalize_existing_with_cwd(&kept, Path::new("/"));
        assert_eq!(
            lexical_normalize(&kept_out),
            Some(base.join("missing").join("kept"))
        );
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
            // All-caps adversarial spellings fold before matching.
            "C:\\WINDOWS\\System32",
            "C:\\USERS\\ADMIN",
            "C:/WINDOWS",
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

    /// Explicit profile spellings refuse through the full
    /// traced validator on every host — TempDir-independent (the
    /// lexical gate fires pre-I/O, so no filesystem touch is
    /// needed whatever TEMP holds).
    #[test]
    fn explicit_profile_paths_refuse_traced_without_io() {
        for blocked in [
            "C:\\Users\\Alice\\x",
            "C:\\USERS\\ADMIN",
            "\\\\?\\C:\\Users\\Alice\\x",
        ] {
            let err = validate_user_volume_source_traced(Path::new(blocked), |_| {}).unwrap_err();
            assert!(err.contains("user profiles"), "{blocked}: {err}");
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

    /// Child probe for the cwd-verdict test: asserts the
    /// relative-source verdicts (`evil/x`, `.`, `sub/..`) under the
    /// cwd the PARENT sets via `Command::current_dir` (the child
    /// never mutates its own cwd and never runs validators
    /// post-fork — async-signal-safe on Unix, fork-free on
    /// Windows). `#[ignore]`d so normal runs never execute it
    /// in-process; a no-op without the marker env so standalone
    /// `--ignored` runs pass harmlessly.
    #[ignore]
    #[test]
    fn cwd_verdict_child_probe() {
        match std::env::var("RUNNER_CWD_PROBE").as_deref() {
            Ok("benign") => {
                assert!(validate_no_sensitive_mount(&[Path::new("evil/x")]).is_ok());
                assert!(validate_no_sensitive_mount(&[Path::new(".")]).is_ok());
                assert!(SandboxSpec::new(PathBuf::from("sub/..")).is_ok());
            }
            Ok("sensitive") => {
                assert!(validate_no_sensitive_mount(&[Path::new("evil/x")]).is_err());
                assert!(validate_no_sensitive_mount(&[Path::new(".")]).is_err());
                assert!(SandboxSpec::new(PathBuf::from("sub/..")).is_err());
            }
            _ => {}
        }
    }

    /// End-to-end: relative sources (`evil/x`, `.`, `sub/..`)
    /// follow the process cwd — allowed under scratch, refused
    /// under a sensitive root (`/etc` on Unix, `C:\Windows` on
    /// Windows). Each case runs in a CHILD process spawned with
    /// that cwd, so no test in this binary ever mutates the
    /// process-global cwd (a mutex cannot serialize against
    /// relative-path tests that do not acquire it).
    #[test]
    fn relative_cwd_verdicts_follow_process_cwd_subprocess() {
        #[cfg(unix)]
        let sys = Path::new("/etc");
        #[cfg(windows)]
        let sys = Path::new("C:\\Windows");
        if !sys.exists() {
            eprintln!("no sensitive root; skipping cwd verdict test");
            return;
        }
        let dir = runner_core::test_support::TempDir::new("cwd-dot").unwrap();
        let exe = std::env::current_exe().expect("test binary path");
        for (cwd, probe) in [(dir.path(), "benign"), (sys, "sensitive")] {
            let out = std::process::Command::new(&exe)
                .arg("mounts::tests::cwd_verdict_child_probe")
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
        let base = canonical_walk_base(dir.path());
        let target = base.join("target");
        std::fs::create_dir(&target).unwrap();
        let portal = base.join("portal");
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(&target, &portal).is_ok();
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_dir(&target, &portal).is_ok();
        if !made {
            eprintln!("no symlink privilege; skipping traced-link test");
            return;
        }
        // Refusal follows the actual TempDir classification —
        // not the host: TEMP outside any refused tree runs the
        // full walk on every host.
        if temp_scratch_refused_by_policy(dir.path()) {
            let mut steps = Vec::new();
            let err = validate_user_volume_source_traced(&portal.join("x"), |s| steps.push(s))
                .unwrap_err();
            assert!(err.contains("user profiles"), "{err}");
            assert!(steps.is_empty());
        } else {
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
        }
        // Canonical parity with the untraced alias form: through
        // the link, past the link with `..`, and link-free.
        for source in [
            portal.join("x"),
            portal.join("../sibling"),
            target.join("y"),
        ] {
            assert_eq!(
                canonicalize_traced_with(&source, |_| Ok(()), |_| Ok(()), cfg!(windows)).unwrap(),
                canonicalize_existing(&source),
                "{}",
                source.display()
            );
        }
    }

    /// Single-pass traced attribution: one walk emits the dead
    /// prefixes AND the portal link (no untraced pre-pass can hang
    /// silently first), `..` climbs report their landing prefix,
    /// and symlink targets into `/etc` still refuse.
    #[cfg(unix)]
    #[test]
    fn traced_walk_reports_dead_prefixes_links_and_climbs() {
        if !std::path::Path::new("/mnt").exists() {
            eprintln!("no /mnt; skipping dead-prefix walk test");
            return;
        }
        let dir = runner_core::test_support::TempDir::new("traced-dead").unwrap();
        let base = canonical_walk_base(dir.path());
        // Portal to a dead target (dangling is fine — `read_link`
        // never touches the target).
        let portal = base.join("portal");
        let made = std::os::unix::fs::symlink("/mnt/dead/data", &portal).is_ok();
        if !made {
            eprintln!("no symlink privilege; skipping portal walk test");
            return;
        }
        let mut steps = Vec::new();
        validate_user_volume_source_traced(&portal.join("x"), |s| steps.push(s)).unwrap();
        for want in [
            TracedStep::Prefix(std::path::PathBuf::from("/mnt")),
            TracedStep::Prefix(std::path::PathBuf::from("/mnt/dead")),
            TracedStep::Link(portal.clone()),
        ] {
            assert!(steps.contains(&want), "missing {want:?} in {steps:?}");
        }
        // Non-existing tail under the dead mount: same prefixes,
        // no link.
        let mut tail_steps = Vec::new();
        validate_user_volume_source_traced(std::path::Path::new("/mnt/dead/job-1/x"), |s| {
            tail_steps.push(s)
        })
        .unwrap();
        assert!(
            tail_steps.contains(&TracedStep::Prefix(std::path::PathBuf::from("/mnt/dead"))),
            "{tail_steps:?}"
        );
        assert!(
            !tail_steps.iter().any(|s| matches!(s, TracedStep::Link(_))),
            "{tail_steps:?}"
        );
        // A `..` climb reports its landing prefix (bites if
        // `Parent` pops ever go silent again).
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let mut climb_steps = Vec::new();
        canonicalize_traced_with(
            &real.join("../real/y"),
            |s| {
                climb_steps.push(s);
                Ok(())
            },
            |_| Ok(()),
            cfg!(windows),
        )
        .unwrap();
        let landings = climb_steps
            .iter()
            .filter(|s| matches!(s, TracedStep::Prefix(p) if p == &base))
            .count();
        assert_eq!(landings, 2, "{climb_steps:?}");
        // Alias targets into `/etc` still refuse.
        let evil = dir.path().join("evil");
        std::os::unix::fs::symlink("/etc", &evil).unwrap();
        let err = validate_user_volume_source_traced(&evil.join("x"), |_| {}).unwrap_err();
        assert!(err.contains("never mounted"), "{err}");
    }

    /// Win32 vs Unix `..` ordering across symlinks: with
    /// `jump -> other/dir` and `secret -> /etc` under `vol/`,
    /// Win32 mode collapses `vol/jump/../secret` lexically FIRST
    /// while Unix mode follows `jump` first — the destinations
    /// always diverge; on Unix the Win32 destination lands in
    /// `/etc` and refuses. Runs on every host; the mode is forced.
    #[test]
    fn traced_walk_win32_lex_first_diverges_from_unix() {
        let dir = runner_core::test_support::TempDir::new("traced-mode").unwrap();
        let vol = dir.path().join("vol");
        let other = vol.join("other").join("dir");
        std::fs::create_dir_all(&other).unwrap();
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(&other, vol.join("jump")).is_ok()
            && std::os::unix::fs::symlink("/etc", vol.join("secret")).is_ok();
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_dir(&other, vol.join("jump")).is_ok()
            && std::os::windows::fs::symlink_file("/etc", vol.join("secret")).is_ok();
        if !made {
            eprintln!("no symlink privilege; skipping lex-first test");
            return;
        }
        let source = vol.join("jump").join("..").join("secret");
        // Destinations always diverge by mode.
        let win32 = canonicalize_traced_with(&source, |_| Ok(()), |_| Ok(()), true).unwrap();
        assert!(
            win32.to_string_lossy().ends_with("etc"),
            "win32 resolved to {}",
            win32.display()
        );
        let unix = canonicalize_traced_with(&source, |_| Ok(()), |_| Ok(()), false).unwrap();
        assert_ne!(win32, unix);
        if temp_scratch_refused_by_policy(dir.path()) {
            // TempDir scratch lives under a refused tree, so the
            // lexical gate refuses in both modes before the walk
            // can run; the lex-first divergence itself is pinned by
            // canonicalize above, and profile-alias refusal by the
            // win32 e2e test below.
            for win32_mode in [true, false] {
                let err = validate_user_volume_source_traced_gated(
                    &source,
                    |_| Ok(()),
                    |_| Ok(()),
                    win32_mode,
                )
                .unwrap_err();
                assert!(err.contains("user profiles"), "{err}");
            }
        } else if cfg!(windows) {
            // Allowed TempDir on Windows: the POSIX `/etc` target
            // splices relatively, so both modes complete benignly
            // here; refusal shape stays pinned by the e2e test.
            validate_user_volume_source_traced_gated(&source, |_| Ok(()), |_| Ok(()), true)
                .unwrap();
            validate_user_volume_source_traced_gated(&source, |_| Ok(()), |_| Ok(()), false)
                .unwrap();
        } else {
            // Unix: Win32 destination lands in `/etc` and refuses;
            // Unix destination (`other/secret`) is allowed.
            let err =
                validate_user_volume_source_traced_gated(&source, |_| Ok(()), |_| Ok(()), true)
                    .unwrap_err();
            assert!(err.contains("never mounted"), "{err}");
            validate_user_volume_source_traced_gated(&source, |_| Ok(()), |_| Ok(()), false)
                .unwrap();
        }
    }

    /// Windows end-to-end: `vol\jump\..\secret` with
    /// `jump -> vol\other\dir` and `secret -> C:\Users\...`
    /// resolves lex-first into the profile tree and refuses —
    /// never into `other\secret` past the link.
    #[cfg(windows)]
    #[test]
    fn traced_walk_win32_mode_refuses_profile_alias() {
        let dir = runner_core::test_support::TempDir::new("traced-win32").unwrap();
        let vol = dir.path().join("vol");
        let other = vol.join("other").join("dir");
        std::fs::create_dir_all(&other).unwrap();
        let made = std::os::windows::fs::symlink_dir(&other, vol.join("jump")).is_ok()
            && std::os::windows::fs::symlink_file("C:\\Users\\Alice", vol.join("secret")).is_ok();
        if !made {
            eprintln!("no symlink privilege; skipping win32 e2e test");
            return;
        }
        let source = vol.join("jump").join("..").join("secret");
        // Production wrapper computes the mode: lex-first on
        // Windows for this non-verbatim path. Refusal holds under
        // any TEMP: lexically under a refused tree, via the profile
        // alias itself on allowed scratch.
        let err = validate_user_volume_source_traced(&source, |_| {}).unwrap_err();
        assert!(err.contains("user profiles"), "{err}");
        let canonical = canonicalize_traced_with(&source, |_| Ok(()), |_| Ok(()), true).unwrap();
        let text = canonical.to_string_lossy();
        assert!(text.contains("Users"), "{text}");
        assert!(!text.contains("other"), "{text}");
        if temp_scratch_refused_by_policy(dir.path()) {
            // TempDir scratch lives under a refused tree: unix mode
            // refuses at the lexical gate too, before any mode
            // distinction can apply.
            let err =
                validate_user_volume_source_traced_gated(&source, |_| Ok(()), |_| Ok(()), false)
                    .unwrap_err();
            assert!(err.contains("user profiles"), "{err}");
        } else {
            // Allowed scratch: unix mode resolves past the link to
            // benign `other\secret` and allows it.
            validate_user_volume_source_traced_gated(&source, |_| Ok(()), |_| Ok(()), false)
                .unwrap();
        }
    }

    /// A splice that drains the walk (link -> `/`) reports the
    /// resolved root right after gating, so hung_prefix never
    /// trails behind on a succeeded splice.
    #[cfg(unix)]
    #[test]
    fn traced_walk_reports_resolved_root_after_draining_splice() {
        let dir = runner_core::test_support::TempDir::new("traced-rootlink").unwrap();
        let base = canonical_walk_base(dir.path());
        let canon_rlink = base.join("rlink");
        let made = std::os::unix::fs::symlink("/", &canon_rlink).is_ok();
        if !made {
            eprintln!("no symlink privilege; skipping root-splice test");
            return;
        }
        let mut steps = Vec::new();
        let canonical = canonicalize_traced_with(
            &canon_rlink,
            |s| {
                steps.push(s);
                Ok(())
            },
            |_| Ok(()),
            false,
        )
        .unwrap();
        assert_eq!(canonical, std::path::PathBuf::from("/"));
        let link_at = steps
            .iter()
            .position(|s| matches!(s, TracedStep::Link(p) if p == &canon_rlink))
            .expect("link step");
        let roots_after = steps[link_at..]
            .iter()
            .filter(|s| matches!(s, TracedStep::Prefix(p) if p == std::path::Path::new("/")))
            .count();
        assert_eq!(roots_after, 1, "{steps:?}");
    }

    /// Post-splice admission fires exactly once per splice with
    /// the uncollapsed `remaining` path: `portal ->
    /// ../offline/../data` gates `links/../offline/../data/x`
    /// (intermediate climbs preserved for `enter_target`, which
    /// plans without lex-first collapse).
    #[test]
    fn post_splice_gating_covers_intermediate_climbs() {
        let dir = runner_core::test_support::TempDir::new("splice-gate").unwrap();
        let base = canonical_walk_base(dir.path());
        for d in ["links", "offline", "data"] {
            std::fs::create_dir(base.join(d)).unwrap();
        }
        let portal = base.join("links").join("portal");
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink("../offline/../data", &portal).is_ok();
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_file("../offline/../data", &portal).is_ok();
        if !made {
            eprintln!("no symlink privilege; skipping splice-gate test");
            return;
        }
        let mut gated = Vec::new();
        canonicalize_traced_with(
            &portal.join("x"),
            |_| Ok(()),
            |t| {
                gated.push(t.to_path_buf());
                Ok(())
            },
            cfg!(windows),
        )
        .unwrap();
        assert_eq!(
            gated,
            vec![base
                .join("links")
                .join("..")
                .join("offline")
                .join("..")
                .join("data")
                .join("x")],
            "{gated:?}"
        );
    }

    /// Symlink fuel fails closed: a 41-link chain refuses with
    /// "symlink traversal depth exceeded" at `fuel == 0` without
    /// resolving (or gating) the 41st link, while a 40-link chain
    /// under the cap resolves cleanly.
    #[test]
    fn traced_walk_fuel_exhaustion_fails_closed() {
        let dir = runner_core::test_support::TempDir::new("traced-fuel").unwrap();
        // Canonical base: ancestor links (macOS `/var`) must not
        // consume walk fuel before the fixture chain does.
        let base = canonical_walk_base(dir.path());
        let mut made = true;
        for n in 1..=41 {
            let target = if n == 41 {
                "end".to_string()
            } else {
                format!("l{}", n + 1)
            };
            #[cfg(unix)]
            let ok = std::os::unix::fs::symlink(&target, dir.path().join(format!("l{n}"))).is_ok();
            #[cfg(windows)]
            let ok = std::os::windows::fs::symlink_file(&target, dir.path().join(format!("l{n}")))
                .is_ok();
            made = made && ok;
        }
        if !made {
            eprintln!("no symlink privilege; skipping fuel test");
            return;
        }
        // 41 links: refused, 41st never resolved or gated.
        let mut gates = 0usize;
        let mut steps = Vec::new();
        let err = canonicalize_traced_with(
            &base.join("l1"),
            |s| {
                steps.push(s);
                Ok(())
            },
            |_| {
                gates += 1;
                Ok(())
            },
            false,
        )
        .unwrap_err();
        match err {
            TargetHalt::Refused(msg) => assert!(msg.contains("symlink traversal depth exceeded")),
            TargetHalt::Deferred => panic!("fuel exhaustion must refuse, not defer"),
        }
        assert_eq!(gates, 40);
        assert!(
            !steps
                .iter()
                .any(|s| matches!(s, TracedStep::Link(p) if p.ends_with("l41"))),
            "41st link followed: {steps:?}"
        );
        // TempDir scratch under a refused tree trips the lexical
        // gate before fuel can; everywhere else the validator
        // reports fuel exhaustion.
        let err = validate_user_volume_source_traced_gated(
            &base.join("l1"),
            |_| Ok(()),
            |_| Ok(()),
            false,
        )
        .unwrap_err();
        if temp_scratch_refused_by_policy(&base) {
            assert!(err.contains("user profiles"), "{err}");
        } else {
            assert!(err.contains("symlink traversal depth exceeded"), "{err}");
        }
        // 40 links: under the cap, resolves cleanly.
        for n in 1..=40 {
            let target = if n == 40 {
                "end".to_string()
            } else {
                format!("m{}", n + 1)
            };
            #[cfg(unix)]
            let ok = std::os::unix::fs::symlink(&target, dir.path().join(format!("m{n}"))).is_ok();
            #[cfg(windows)]
            let ok = std::os::windows::fs::symlink_file(&target, dir.path().join(format!("m{n}")))
                .is_ok();
            assert!(ok, "symlink creation must succeed here");
        }
        let canonical =
            canonicalize_traced_with(&base.join("m1"), |_| Ok(()), |_| Ok(()), false).unwrap();
        assert!(canonical.ends_with("end"), "{}", canonical.display());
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

    #[test]
    fn scrub_trailing_slash_symlink_root_stays_unlinked() {
        // Trailing separators (or `/.`) make the OS report a root
        // symlink as its TARGET dir — without normalization the
        // unlink arm never fires and outside bytes get scrubbed.
        let dir = runner_core::test_support::TempDir::new("scrub-trailing").unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("sentinel.txt"), b"untouched").unwrap();
        for spelling in [0, 1] {
            let root = dir.path().join(format!("ws-link-{spelling}"));
            #[cfg(unix)]
            let made = std::os::unix::fs::symlink(&outside, &root).is_ok();
            #[cfg(windows)]
            let made = std::os::windows::fs::symlink_dir(&outside, &root).is_ok();
            if !made {
                eprintln!("no symlink privilege; skipping scrub-trailing test");
                return;
            }
            let spelled = if spelling == 0 {
                root.join("")
            } else {
                root.join(".")
            };
            assert_eq!(scrub_workspace(&spelled), 0);
            assert!(std::fs::symlink_metadata(&root).is_err());
            assert_eq!(
                std::fs::read(outside.join("sentinel.txt")).unwrap(),
                b"untouched"
            );
        }
    }

    #[test]
    fn scrub_dotdot_symlink_root_fails_closed() {
        // `..` resolves through symlinks before any metadata check,
        // so `ws-link/sub/..` stats as the outside dir itself — any
        // parent reference fails closed (count 0, link preserved,
        // outside bytes intact). A real dir with `..` fails closed
        // the same way: nothing scrubbed, tree intact.
        let dir = runner_core::test_support::TempDir::new("scrub-dotdot").unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(outside.join("sub")).unwrap();
        std::fs::write(outside.join("sentinel.txt"), b"untouched").unwrap();
        let root = dir.path().join("ws-link");
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(&outside, &root).is_ok();
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_dir(&outside, &root).is_ok();
        if !made {
            eprintln!("no symlink privilege; skipping scrub-dotdot test");
            return;
        }
        assert_eq!(scrub_workspace(&root.join("sub").join("..")), 0);
        assert!(std::fs::symlink_metadata(&root).is_ok());
        assert_eq!(
            std::fs::read(outside.join("sentinel.txt")).unwrap(),
            b"untouched"
        );
        let real = dir.path().join("real");
        std::fs::create_dir_all(real.join("sub")).unwrap();
        std::fs::write(real.join("sentinel.txt"), b"untouched").unwrap();
        assert_eq!(scrub_workspace(&real.join("sub").join("..")), 0);
        assert_eq!(
            std::fs::read(real.join("sentinel.txt")).unwrap(),
            b"untouched"
        );
        assert!(real.join("sub").is_dir());
    }
}

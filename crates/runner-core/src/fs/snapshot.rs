//! Agent workspace snapshots: named checkpoints of a working tree
//! stored under `<repo>/.runner/snapshots/`, captured and restored
//! through hardware CoW clones (instant on supporting filesystems,
//! plain copies elsewhere). Version-control metadata (`.git`) and
//! runner state (`.runner`, including the snapshots themselves)
//! never enter a snapshot — the former would rewrite VCS history on
//! restore, the latter would nest snapshots infinitely (and both
//! would leak secrets into checkpoint payloads).

use super::cow::{
    cow_clone_file, cow_clone_tree_excluding, mirror_mode, mirror_symlink, remove_file_or_symlink,
};
use crate::auth::store::{lock_path_for, StoreLock};
use std::path::{Path, PathBuf};

/// Entry names skipped at every depth during capture (and preserved
/// in the worktree during restore).
pub const WORKSPACE_EXCLUDES: &[&str] = &[".git", ".runner"];

/// Snapshot metadata sidecar (`<name>/meta.json`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SnapshotMeta {
    /// User-chosen snapshot name.
    pub name: String,
    /// Creation time, unix seconds.
    pub created_secs: u64,
    /// Worktree the snapshot was captured from.
    pub source: PathBuf,
    /// SHA-256 of sorted paths, lengths, and contents. Absent on older snapshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    /// Manifest digest generation: absent (or 1) for the legacy
    /// content-only digest, 2 for mode-inclusive digests. Unknown
    /// generations fail closed during verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_version: Option<u32>,
}

/// Manifest generation written by new captures (mode-inclusive).
const CURRENT_MANIFEST_VERSION: u32 = 2;

/// Chunk size for streamed manifest hashing (O(1) RAM per file).
const DIGEST_CHUNK_LEN: usize = 65536;

/// Crash-debris grace for foreign `.tmp.*` names no holder pid
/// parses from (pid-bearing staging reaps by liveness, clock-free).
const STAGING_DEBRIS_GRACE: std::time::Duration = std::time::Duration::from_secs(3600);

/// Outcome of one restore: content reverted plus untracked extras
/// deleted (the latter only under `force`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RestoreStats {
    /// Files cloned back from the snapshot baseline.
    pub files_restored: u64,
    /// Worktree entries absent from the snapshot, deleted.
    pub entries_removed: u64,
}

/// Named workspace checkpoints rooted at one snapshots directory.
#[derive(Debug, Clone)]
pub struct WorkspaceSnapshots {
    root: PathBuf,
}

/// Snapshot failures: invalid requests (bad names, unknown
/// snapshots, refused force-gated deletes, missing repos) versus
/// operational I/O failures. MCP maps these to `invalid_params`
/// and `internal` respectively.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotError {
    Invalid(String),
    Io(String),
}

impl std::fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SnapshotError::Invalid(message) | SnapshotError::Io(message) => {
                write!(f, "{message}")
            }
        }
    }
}

impl std::error::Error for SnapshotError {}

/// Fallible snapshot result (see [`SnapshotError`]).
pub type SnapshotResult<T> = Result<T, SnapshotError>;

/// Disambiguates temp paths created within the same nanosecond
/// by concurrent same-process captures.
static STAGING_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// One snapshot tree entry hashed into `manifest_sha256`
/// (metadata only — file bytes stream straight into the digest and
/// never sit in RAM).
enum ManifestKind {
    Dir { mode: u32 },
    File { len: u64, mode: u32 },
    Link(String),
}

fn collect_manifest(
    root: &Path,
    rel: &Path,
    out: &mut Vec<(PathBuf, ManifestKind)>,
) -> SnapshotResult<()> {
    let dir = root.join(rel);
    let read = std::fs::read_dir(&dir).map_err(|err| {
        SnapshotError::Io(format!(
            "cannot read snapshot tree {}: {err}",
            dir.display()
        ))
    })?;
    for entry in read {
        let entry = entry.map_err(|err| SnapshotError::Io(format!("snapshot entry: {err}")))?;
        let name = entry.file_name();
        let child = rel.join(name);
        let meta = std::fs::symlink_metadata(root.join(&child)).map_err(|err| {
            SnapshotError::Io(format!("snapshot stat {}: {err}", child.display()))
        })?;
        if meta.file_type().is_symlink() {
            let target = std::fs::read_link(root.join(&child)).map_err(|err| {
                SnapshotError::Io(format!("snapshot link {}: {err}", child.display()))
            })?;
            out.push((
                child,
                ManifestKind::Link(target.to_string_lossy().into_owned()),
            ));
        } else if meta.is_dir() {
            let mode = entry_mode(&meta, true);
            collect_manifest(root, &child, out)?;
            out.push((child, ManifestKind::Dir { mode }));
        } else {
            out.push((
                child,
                ManifestKind::File {
                    len: meta.len(),
                    mode: entry_mode(&meta, false),
                },
            ));
        }
    }
    Ok(())
}

/// Normalized permission bits hashed with each entry: the POSIX mode
/// masked to `0o7777` (setuid/setgid/sticky included, file-type bits
/// excluded) on Unix; conventional defaults off Unix.
fn entry_mode(meta: &std::fs::Metadata, is_dir: bool) -> u32 {
    #[cfg(unix)]
    {
        let _ = is_dir;
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o7777
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        if is_dir {
            0o755
        } else {
            0o644
        }
    }
}

/// Slash-joined digest key for one relative entry path.
fn manifest_key(rel: &Path) -> String {
    rel.to_string_lossy().replace('\\', "/")
}

/// Digest over sorted entry keys, kinds, lengths, modes, and
/// streamed contents. `include_modes` selects the v2 generation;
/// without it the digest is byte-identical to the legacy v1 value
/// (the same bytes feed the hash, only streamed), so old snapshots
/// verify without a second code path.
fn manifest_digest(tree: &Path, include_modes: bool) -> SnapshotResult<String> {
    use sha2::{Digest, Sha256};
    let mut entries = Vec::new();
    collect_manifest(tree, Path::new(""), &mut entries)?;
    entries.sort_by_key(|entry| manifest_key(&entry.0));
    let mut hasher = Sha256::new();
    let mut chunk = vec![0u8; DIGEST_CHUNK_LEN];
    for (rel, kind) in &entries {
        hasher.update(manifest_key(rel).as_bytes());
        hasher.update([0]);
        match kind {
            ManifestKind::Dir { mode } => {
                hasher.update(b"d");
                if include_modes {
                    hasher.update(mode.to_le_bytes());
                }
            }
            ManifestKind::Link(target) => {
                hasher.update(b"l");
                hasher.update(target.as_bytes());
            }
            ManifestKind::File { len, mode } => {
                hasher.update(b"f");
                hasher.update(len.to_le_bytes());
                if include_modes {
                    hasher.update(mode.to_le_bytes());
                }
                hash_file_bytes(&tree.join(rel), &mut hasher, &mut chunk)?;
            }
        }
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Stream one file into the manifest digest in 64 KiB chunks (O(1)
/// memory no matter the file size).
fn hash_file_bytes(path: &Path, hasher: &mut sha2::Sha256, chunk: &mut [u8]) -> SnapshotResult<()> {
    use sha2::Digest;
    use std::io::Read;
    let mut file = std::fs::File::open(path)
        .map_err(|err| SnapshotError::Io(format!("snapshot read {}: {err}", path.display())))?;
    loop {
        let filled = file
            .read(chunk)
            .map_err(|err| SnapshotError::Io(format!("snapshot read {}: {err}", path.display())))?;
        if filled == 0 {
            break;
        }
        hasher.update(&chunk[..filled]);
    }
    Ok(())
}

fn verify_manifest(dir: &Path) -> SnapshotResult<()> {
    let text = std::fs::read_to_string(dir.join("meta.json"))
        .map_err(|err| SnapshotError::Io(format!("cannot read snapshot metadata: {err}")))?;
    let meta: SnapshotMeta = serde_json::from_str(&text)
        .map_err(|err| SnapshotError::Io(format!("cannot decode snapshot metadata: {err}")))?;
    let Some(expected) = meta.manifest_sha256.as_deref() else {
        return Ok(());
    };
    match meta.manifest_version.unwrap_or(1) {
        1 => {
            let actual = manifest_digest(&dir.join("tree"), false)?;
            if actual != expected {
                return Err(SnapshotError::Io(format!(
                    "snapshot integrity mismatch {actual} != {expected}"
                )));
            }
        }
        CURRENT_MANIFEST_VERSION => {
            let actual = manifest_digest(&dir.join("tree"), true)?;
            if actual != expected {
                return Err(SnapshotError::Io(format!(
                    "snapshot integrity mismatch {actual} != {expected} (content or permissions changed)"
                )));
            }
        }
        other => {
            return Err(SnapshotError::Invalid(format!(
                "snapshot '{}' uses unsupported manifest version {other}",
                meta.name
            )));
        }
    }
    Ok(())
}

/// Cross-process exclusivity for store mutations, via the sibling
/// `<store>.lock` file (outside the store directory, so it can never
/// collide with a user snapshot name).
fn acquire_store_lock(root: &Path) -> SnapshotResult<StoreLock> {
    StoreLock::acquire(&lock_path_for(root)).map_err(|e| {
        if e.kind() == std::io::ErrorKind::TimedOut {
            SnapshotError::Io(
                "snapshot store busy (another snapshot operation holds it); please retry"
                    .to_string(),
            )
        } else {
            SnapshotError::Io(format!("cannot lock snapshot store: {e}"))
        }
    })
}

/// Best-effort directory fsync (platforms that refuse directory
/// handles simply skip it).
fn sync_dir(path: &Path) {
    if let Ok(file) = std::fs::File::open(path) {
        let _ = file.sync_all();
    }
}

/// Durable metadata write: temp file, content fsync, atomic rename,
/// staging-dir fsync. A crash leaves the previous sidecar or nothing
/// — never a torn `meta.json`.
fn persist_meta(staging: &Path, meta: &SnapshotMeta) -> SnapshotResult<()> {
    let body = serde_json::to_string_pretty(meta)
        .map_err(|e| SnapshotError::Io(format!("cannot encode snapshot metadata: {e}")))?;
    let tmp = staging.join(format!(".tmp.meta-{}", unique_tag()));
    std::fs::write(&tmp, &body)
        .map_err(|e| SnapshotError::Io(format!("cannot record snapshot metadata: {e}")))?;
    if let Ok(file) = std::fs::File::open(&tmp) {
        let _ = file.sync_data();
    }
    std::fs::rename(&tmp, staging.join("meta.json"))
        .map_err(|e| SnapshotError::Io(format!("cannot record snapshot metadata: {e}")))?;
    sync_dir(staging);
    Ok(())
}

/// Holder pid parsed from store staging names (`.tmp.{pid}-…` and
/// `.tmp.del-{pid}-…`); foreign shapes yield `None`.
fn staging_pid(name: &str) -> Option<u32> {
    let rest = name.strip_prefix(".tmp.")?;
    let rest = rest.strip_prefix("del-").unwrap_or(rest);
    let pid: u32 = rest.split('-').next()?.parse().ok()?;
    if pid == 0 {
        None
    } else {
        Some(pid)
    }
}

/// Cross-process liveness probe for staging holders. Only a clean
/// ESRCH proves death (EPERM means alive but unpermitted);
/// unprobable pids are dead, never holders.
#[cfg(unix)]
fn pid_is_live(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    // SAFETY: kill(pid, 0) performs no action — it only probes
    // existence. pid > 0 is checked above (0 would address the
    // process group, never a holder).
    let probed = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if probed == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

/// Whether a `.tmp.*` store entry may be reaped while holding the
/// store lock: pid-bearing staging by holder liveness on Unix
/// (clock-free), foreign or unprobable names only past the debris
/// grace (unreadable ages are kept, never guessed).
fn staging_is_reapable(path: &Path, name: &str) -> bool {
    match staging_pid(name) {
        Some(pid) => holder_is_reapable(path, pid),
        None => staging_is_older_than(path, STAGING_DEBRIS_GRACE),
    }
}

/// Pid-bearing debris reaps by holder liveness on Unix
/// (clock-free); elsewhere only past the debris grace.
#[cfg(unix)]
fn holder_is_reapable(_path: &Path, pid: u32) -> bool {
    !pid_is_live(pid)
}

/// Pid-bearing debris reaps by holder liveness on Unix
/// (clock-free); elsewhere only past the debris grace.
#[cfg(not(unix))]
fn holder_is_reapable(path: &Path, pid: u32) -> bool {
    let _ = pid;
    staging_is_older_than(path, STAGING_DEBRIS_GRACE)
}

fn staging_is_older_than(path: &Path, grace: std::time::Duration) -> bool {
    std::fs::metadata(path)
        .and_then(|meta| meta.modified())
        .ok()
        .map(|mtime| {
            std::time::SystemTime::now()
                .duration_since(mtime)
                .unwrap_or_default()
                >= grace
        })
        .unwrap_or(false)
}

/// Sweep dead `.tmp.*` crash debris from the store. Callers hold the
/// store lock: live same-store publishers are excluded, pid checks
/// cover pre-lock-era leftovers, and symlinks are never touched.
fn sweep_dead_staging(root: &Path) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(".tmp.") {
            continue;
        }
        if entry
            .file_type()
            .map(|kind| kind.is_symlink())
            .unwrap_or(true)
        {
            continue;
        }
        if staging_is_reapable(&entry.path(), &name) {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// Best-effort user-writable bit so repeat restores over captured
/// `0555`/`0444` trees can replace and remove again: directories
/// gain `u+rwx`, files `u+rw` (read-only attributes cleared
/// elsewhere). Symlinks are never followed or altered; failures
/// stay silent here — the mutating pass surfaces them.
fn ensure_user_writable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return;
        };
        if meta.file_type().is_symlink() {
            return;
        }
        let extra = if meta.file_type().is_dir() {
            0o700
        } else {
            0o200
        };
        let mode = meta.permissions().mode() | extra;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return;
        };
        if meta.file_type().is_symlink() {
            return;
        }
        if meta.permissions().readonly() {
            let mut perms = meta.permissions();
            // Clearing the read-only attribute is the correct Windows
            // spelling; the lint's Unix world-writable concern cannot
            // apply to this cfg'd-out-on-Unix block.
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(path, perms);
        }
    }
}

/// Grant the whole worktree counterpart user-writable bits before a
/// restore's fill and sweep (exclusions skipped, symlinks never
/// descended). Runs only after the extras gate, so refusals still
/// modify nothing; captured modes land afterwards (files via the
/// clone, directories via Phase D).
fn ensure_tree_writable(worktree: &Path) {
    let mut stack = vec![worktree.to_path_buf()];
    while let Some(dir) = stack.pop() {
        ensure_user_writable(&dir);
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if is_excluded(&entry.file_name()) {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                stack.push(path);
            } else {
                ensure_user_writable(&path);
            }
        }
    }
}

/// Refuse symlink directory escapes in worktree targets: the
/// worktree root and every intermediate component of `rel` must be
/// real directories. The leaf itself may be anything — links and
/// missing paths are handled by the atomic replacer.
fn ensure_no_symlink_escape(worktree: &Path, rel: &Path) -> SnapshotResult<()> {
    let root = std::fs::symlink_metadata(worktree)
        .map_err(|e| SnapshotError::Io(format!("cannot inspect {}: {e}", worktree.display())))?;
    if root.file_type().is_symlink() {
        return Err(SnapshotError::Invalid(format!(
            "refusing restore through symlinked worktree {}",
            worktree.display()
        )));
    }
    let mut acc = worktree.to_path_buf();
    let mut components = rel.components().peekable();
    while let Some(component) = components.next() {
        if components.peek().is_none() {
            break;
        }
        acc.push(component);
        match std::fs::symlink_metadata(&acc) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(SnapshotError::Invalid(format!(
                    "refusing restore through symlinked directory {}",
                    acc.display()
                )));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Redact secret values from human-facing text (future CLI rendering
/// for snapshot paths and errors). Every non-empty secret is
/// replaced with `[redacted]`; empty needles never match.
pub fn scrub_secrets(text: &str, secrets: &[&str]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if secret.is_empty() {
            continue;
        }
        out = out.replace(secret, "[redacted]");
    }
    out
}

/// Unique per-call tag for staging directories, tombstones, and
/// restore temp files (process + time + counter: no two collide).
fn unique_tag() -> String {
    format!(
        "{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0),
        STAGING_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
    )
}

/// Locate the enclosing repository root by walking up from `start`
/// for a `.git` entry (directory or worktree/submodule file). No git
/// binary involved, so hermetic tests need only plain directories.
/// Anchor a possibly-relative discovery start against an
/// explicit base directory (callers pass the process working
/// directory): relative starts (including `""`) resolve stably,
/// absolute starts pass through untouched. Pure for tests — no
/// ambient working directory reads here.
fn anchor_start(start: &Path, base: &Path) -> PathBuf {
    if start.is_relative() {
        base.join(start)
    } else {
        start.to_path_buf()
    }
}

pub fn discover_repo_root(start: &Path) -> SnapshotResult<PathBuf> {
    let base = std::env::current_dir()
        .map_err(|e| SnapshotError::Invalid(format!("cannot resolve working directory: {e}")))?;
    let mut dir = anchor_start(start, &base);
    loop {
        if dir.join(".git").symlink_metadata().is_ok() {
            return Ok(dir);
        }
        match dir.parent() {
            Some(parent) => dir = parent.to_path_buf(),
            None => {
                return Err(SnapshotError::Invalid(format!(
                    "not inside a git repository (no .git above {})",
                    start.display()
                )));
            }
        }
    }
}

/// Validate a user snapshot name: non-empty, no path separators or
/// NUL/control bytes, never `.`/`..`, never trailing dots or spaces
/// (Windows strips those, aliasing distinct names together), and
/// never the `.tmp.` prefix (reserved for staging and tombstones,
/// which `list()` skips — a public name there would restore but
/// never list).
pub fn validate_snapshot_name(name: &str) -> SnapshotResult<()> {
    if name.is_empty() {
        return Err(SnapshotError::Invalid(
            "snapshot name must not be empty".to_string(),
        ));
    }
    if name == "." || name == ".." {
        return Err(SnapshotError::Invalid(format!(
            "snapshot name must not be '{name}'"
        )));
    }
    // Colons stay rejected even though unix permits them: on Windows
    // `C:src` resolves drive-relative and escapes the store.
    if name
        .chars()
        .any(|c| c == '/' || c == '\\' || c == ':' || c == '\0' || c.is_control())
    {
        return Err(SnapshotError::Invalid(format!(
            "snapshot name holds path characters: '{name}'"
        )));
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(SnapshotError::Invalid(format!(
            "snapshot name must not end with a dot or space: '{name}'"
        )));
    }
    if name.starts_with(".tmp.") {
        return Err(SnapshotError::Invalid(format!(
            "snapshot name must not use the reserved '.tmp.' prefix: '{name}'"
        )));
    }
    // Structural backstop: exactly one normal component (no roots,
    // prefixes, or parent escapes on any platform).
    let mut components = Path::new(name).components();
    match (components.next(), components.next()) {
        (Some(std::path::Component::Normal(_)), None) => Ok(()),
        _ => Err(SnapshotError::Invalid(format!(
            "snapshot name is not a plain file name: '{name}'"
        ))),
    }
}

impl WorkspaceSnapshots {
    /// Snapshot store rooted at an explicit directory (callers pass
    /// `<repo>/.runner/snapshots`).
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// Snapshot store for the repository enclosing `start`.
    pub fn for_repository(start: &Path) -> SnapshotResult<Self> {
        Ok(Self::new(
            discover_repo_root(start)?.join(".runner").join("snapshots"),
        ))
    }

    /// Snapshot store for a plain directory (no `.git` required):
    /// `<dir>/.runner/snapshots`. For repository discovery see
    /// [`for_repository`](Self::for_repository).
    pub fn for_directory(dir: &Path) -> Self {
        Self::new(dir.join(".runner").join("snapshots"))
    }

    /// Capture `worktree` into the store rooted at `store_dir`
    /// directly (no repository discovery; see [`create`](Self::create)
    /// for the capture rules).
    pub fn create_at(
        store_dir: &Path,
        worktree: &Path,
        name: &str,
    ) -> SnapshotResult<SnapshotMeta> {
        Self::new(store_dir.to_path_buf()).create(worktree, name)
    }

    /// Store root (created lazily by capture, never here).
    pub fn dir(&self) -> &Path {
        &self.root
    }

    fn snapshot_dir(&self, name: &str) -> SnapshotResult<PathBuf> {
        validate_snapshot_name(name)?;
        let dir = self.root.join(name);
        if std::fs::symlink_metadata(&dir)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(SnapshotError::Invalid(format!(
                "snapshot path is a symlink, refusing: '{name}'"
            )));
        }
        Ok(dir)
    }

    /// Lock the store when it exists; missing stores have nothing to
    /// serialize, and callers report them as unknown snapshots.
    fn lock_if_present(&self) -> SnapshotResult<Option<StoreLock>> {
        if self.root.symlink_metadata().is_err() {
            return Ok(None);
        }
        Ok(Some(acquire_store_lock(&self.root)?))
    }

    /// Capture the worktree into a named snapshot (VCS metadata and
    /// runner state excluded). Staging is private (unique per call),
    /// so concurrent captures never share a directory; the atomic
    /// rename arbitrates same-name races (losers see the winner and
    /// fail cleanly), and only the caller's own staging is ever
    /// cleaned — never the final name.
    pub fn create(&self, worktree: &Path, name: &str) -> SnapshotResult<SnapshotMeta> {
        let dir = self.snapshot_dir(name)?;
        ensure_no_symlink_escape(worktree, Path::new(""))?;
        if std::fs::symlink_metadata(&dir).is_ok() {
            return Err(SnapshotError::Invalid(format!(
                "snapshot already exists: '{name}'"
            )));
        }
        std::fs::create_dir_all(&self.root)
            .map_err(|e| SnapshotError::Io(format!("cannot create snapshot store: {e}")))?;
        // Serialize captures against concurrent mutations; the
        // existence check repeats under the lock so losers fail
        // cleanly without a wasted clone.
        let _store_guard = acquire_store_lock(&self.root)?;
        if std::fs::symlink_metadata(&dir).is_ok() {
            return Err(SnapshotError::Invalid(format!(
                "snapshot already exists: '{name}'"
            )));
        }
        sweep_dead_staging(&self.root);
        let staging = self.root.join(format!(".tmp.{}", unique_tag()));
        let tree = staging.join("tree");
        if let Err(e) = cow_clone_tree_excluding(worktree, &tree, WORKSPACE_EXCLUDES) {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(SnapshotError::Io(format!("snapshot capture failed: {e}")));
        }
        let manifest_sha256 = match manifest_digest(&tree, true) {
            Ok(digest) => Some(digest),
            Err(err) => {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(err);
            }
        };
        let meta = SnapshotMeta {
            name: name.to_string(),
            created_secs: std::time::SystemTime::now()
                .duration_since(std::time::SystemTime::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs())
                .unwrap_or(0),
            source: worktree.to_path_buf(),
            manifest_sha256,
            manifest_version: Some(CURRENT_MANIFEST_VERSION),
        };
        if let Err(e) = persist_meta(&staging, &meta) {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(e);
        }
        // Atomic publish: a complete snapshot appears under its name
        // in one step (readers never see a partial tree). A lost
        // rename race reports the winner, never wipes it.
        if let Err(e) = std::fs::rename(&staging, &dir) {
            let _ = std::fs::remove_dir_all(&staging);
            if std::fs::symlink_metadata(&dir).is_ok() {
                return Err(SnapshotError::Invalid(format!(
                    "snapshot already exists: '{name}'"
                )));
            }
            return Err(SnapshotError::Io(format!(
                "cannot publish snapshot '{name}': {e}"
            )));
        }
        sync_dir(&self.root);
        Ok(meta)
    }

    /// Restore the worktree to a named snapshot in two phases.
    /// First the whole tree is scanned for extras (worktree paths
    /// absent from the snapshot, plus kind-mismatched counterparts
    /// whose content cannot survive); any extras without `force`
    /// abort before a single file is modified. Then the baseline is
    /// reconciled granularly — files overwritten in place, never
    /// wholesale directory replacement — force-gated extras are
    /// deleted, and only then do captured directory modes apply
    /// (locking a directory before deleting inside it would fail).
    /// Modes finalize even when the fill or sweep fails midway,
    /// so partial restores never leave permissive leftovers.
    /// `.git`/`.runner` are never touched on either side, and
    /// symlinks restore verbatim (never followed).
    pub fn restore(
        &self,
        worktree: &Path,
        name: &str,
        force: bool,
    ) -> SnapshotResult<RestoreStats> {
        let dir = self.snapshot_dir(name)?;
        require_complete_snapshot(&dir, name)?;
        // Pin the baseline against concurrent removals for the whole
        // restore; missing stores fail fast above with no side effects.
        let _store_guard = self.lock_if_present()?;
        ensure_no_symlink_escape(worktree, Path::new(""))?;
        require_complete_snapshot(&dir, name)?;
        verify_manifest(&dir)?;
        let tree = dir.join("tree");
        let mut stats = RestoreStats::default();
        // Phase A: scan every extra before modifying anything.
        let mut extras = Vec::new();
        collect_extras(&tree, worktree, Path::new(""), &mut extras)?;
        if !extras.is_empty() && !force {
            return Err(SnapshotError::Invalid(format!(
                "restore would delete {} untracked entr{}; pass force to proceed{}",
                extras.len(),
                if extras.len() == 1 { "y" } else { "ies" },
                describe_extras(&extras),
            )));
        }
        // Repeat restores over captured `0555`/`0444` trees would
        // otherwise fail replacing and removing: grant user-writable
        // bits first (after the gate, so refusals modify nothing).
        // Captured modes land afterwards — files via the clone,
        // directories via Phase D.
        ensure_tree_writable(worktree);
        // Phases B and C run inside a closure so Phase D still
        // executes when they fail: recreated private directories
        // must land their captured modes even on a partial
        // restore, never permissive umask leftovers.
        let mut mode_queue = Vec::new();
        let outcome: SnapshotResult<()> = (|| {
            // Phase B: reconcile the baseline granularly. Directory
            // modes queue for Phase D — nothing locks down yet.
            restore_tree(&tree, worktree, &mut stats, &mut mode_queue)?;
            // Phase C: delete genuine extras (mismatched counterparts
            // were already replaced above and no longer qualify).
            for extra in &extras {
                ensure_no_symlink_escape(worktree, extra)?;
                if tree.join(extra).symlink_metadata().is_ok() {
                    continue;
                }
                let target = worktree.join(extra);
                match std::fs::symlink_metadata(&target) {
                    Ok(meta) if meta.file_type().is_dir() && !meta.file_type().is_symlink() => {
                        std::fs::remove_dir_all(&target).map_err(|e| {
                            SnapshotError::Io(format!("cannot remove {}: {e}", target.display()))
                        })?;
                    }
                    Ok(_) => {
                        remove_file_or_symlink(&target).map_err(|e| {
                            SnapshotError::Io(format!("cannot remove {}: {e}", target.display()))
                        })?;
                    }
                    // Vanished between scan and sweep (external actor):
                    // already gone is already correct.
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        return Err(SnapshotError::Io(format!(
                            "cannot inspect {}: {e}",
                            target.display()
                        )));
                    }
                }
                stats.entries_removed += 1;
            }
            Ok(())
        })();
        // Phase D: finalize captured directory modes (queued
        // deepest-first during the fill). Always runs — on the
        // happy path deletions are done so restricted trees lock
        // down without trapping extras; on a partial failure every
        // recreated directory still locks down. Best-effort here:
        // each entry attempts its mode, the first failure is kept,
        // and the original fill/sweep error propagates first (the
        // cause reports, collateral yields).
        let mut mode_error: Option<SnapshotError> = None;
        for (from, onto) in mode_queue {
            if let Err(e) = mirror_mode(&from, &onto) {
                if mode_error.is_none() {
                    mode_error = Some(SnapshotError::Io(format!(
                        "cannot restore modes {}: {e}",
                        onto.display()
                    )));
                }
            }
        }
        outcome?;
        if let Some(error) = mode_error {
            return Err(error);
        }
        Ok(stats)
    }

    /// List snapshots newest-last (unreadable records skipped, never
    /// fatal: one corrupt sidecar must not hide the rest). Staging
    /// and tombstone debris (`.tmp.*`) never lists, even mid-flight
    /// with a sidecar already written.
    pub fn list(&self) -> Vec<SnapshotMeta> {
        let mut metas = Vec::new();
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return metas;
        };
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with(".tmp.") {
                continue;
            }
            if entry
                .file_type()
                .map(|kind| kind.is_symlink())
                .unwrap_or(true)
            {
                continue;
            }
            let body = std::fs::read(entry.path().join("meta.json"));
            let Ok(body) = body else {
                continue;
            };
            if let Ok(meta) = serde_json::from_slice::<SnapshotMeta>(&body) {
                metas.push(meta);
            }
        }
        metas.sort_by_key(|meta| meta.created_secs);
        metas
    }

    /// Delete one snapshot by name (missing names fail loudly —
    /// typos must not silently succeed). The baseline renames to a
    /// private tombstone first, so an interrupted deletion can never
    /// leave a truncated snapshot eligible for restore.
    pub fn remove(&self, name: &str) -> SnapshotResult<()> {
        let dir = self.snapshot_dir(name)?;
        if std::fs::symlink_metadata(&dir).is_err() {
            return Err(SnapshotError::Invalid(format!(
                "unknown snapshot: '{name}'"
            )));
        }
        let _store_guard = self.lock_if_present()?;
        if std::fs::symlink_metadata(&dir).is_err() {
            return Err(SnapshotError::Invalid(format!(
                "unknown snapshot: '{name}'"
            )));
        }
        sweep_dead_staging(&self.root);
        let tombstone = self.root.join(format!(".tmp.del-{}", unique_tag()));
        std::fs::rename(&dir, &tombstone)
            .map_err(|e| SnapshotError::Io(format!("cannot remove snapshot '{name}': {e}")))?;
        std::fs::remove_dir_all(&tombstone)
            .map_err(|e| SnapshotError::Io(format!("cannot remove snapshot '{name}': {e}")))?;
        sync_dir(&self.root);
        Ok(())
    }
}

/// Sorted entry names of one directory (missing directories are a
/// loud error: restores never silently operate on nothing).
fn read_names_sorted(dir: &Path) -> SnapshotResult<Vec<std::ffi::OsString>> {
    let mut names = Vec::new();
    let entries = std::fs::read_dir(dir)
        .map_err(|e| SnapshotError::Io(format!("cannot list {}: {e}", dir.display())))?;
    for entry in entries {
        let entry =
            entry.map_err(|e| SnapshotError::Io(format!("cannot list {}: {e}", dir.display())))?;
        names.push(entry.file_name());
    }
    names.sort();
    Ok(names)
}

/// Require a complete, parseable snapshot baseline (atomic
/// captures land whole, so anything else is hand-placed debris or
/// a typo — both fail closed, never restored from).
fn require_complete_snapshot(dir: &Path, name: &str) -> SnapshotResult<()> {
    if std::fs::symlink_metadata(dir).is_err() {
        return Err(SnapshotError::Invalid(format!(
            "unknown snapshot: '{name}'"
        )));
    }
    let body = std::fs::read(dir.join("meta.json")).map_err(|_| {
        SnapshotError::Invalid(format!(
            "snapshot '{name}' is incomplete (missing metadata)"
        ))
    })?;
    serde_json::from_slice::<SnapshotMeta>(&body)
        .map_err(|_| SnapshotError::Invalid(format!("snapshot '{name}' metadata is corrupt")))?;
    if !dir.join("tree").is_dir() {
        return Err(SnapshotError::Invalid(format!(
            "snapshot '{name}' is incomplete (missing baseline)"
        )));
    }
    Ok(())
}

/// Collect every worktree path restore would destroy: paths absent
/// from the snapshot (counted once at the topmost level, never
/// descended) plus kind-mismatched counterparts whose content
/// cannot survive replacement. Exclusions skip on sight at every
/// depth; symlinks never followed. Pure scan — modifies nothing.
fn collect_extras(
    snapshot_dir: &Path,
    worktree_dir: &Path,
    rel: &Path,
    out: &mut Vec<PathBuf>,
) -> SnapshotResult<()> {
    for name in read_names_sorted(worktree_dir)? {
        if is_excluded(&name) {
            continue;
        }
        let work_path = worktree_dir.join(&name);
        let entry_rel = rel.join(&name);
        let work_type = match std::fs::symlink_metadata(&work_path) {
            Ok(meta) => meta.file_type(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(SnapshotError::Io(format!(
                    "cannot inspect {}: {e}",
                    work_path.display()
                )));
            }
        };
        let snap_type = match std::fs::symlink_metadata(snapshot_dir.join(&name)) {
            Ok(meta) => Some(meta.file_type()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(SnapshotError::Io(format!(
                    "cannot inspect {}: {e}",
                    snapshot_dir.join(&name).display()
                )));
            }
        };
        match snap_type {
            None => out.push(entry_rel),
            Some(kind) => {
                let snap_dir = kind.is_dir() && !kind.is_symlink();
                let work_dir = work_type.is_dir() && !work_type.is_symlink();
                if snap_dir && work_dir {
                    collect_extras(&snapshot_dir.join(&name), &work_path, &entry_rel, out)?;
                } else if snap_dir != work_dir {
                    out.push(entry_rel);
                }
            }
        }
    }
    Ok(())
}

/// Short human listing for refusal messages (first five, counted).
fn describe_extras(extras: &[PathBuf]) -> String {
    if extras.is_empty() {
        return String::new();
    }
    let shown: Vec<String> = extras
        .iter()
        .take(5)
        .map(|path| path.display().to_string())
        .collect();
    let mut out = format!(": {}", shown.join(", "));
    if extras.len() > 5 {
        out.push_str(&format!(" and {} more", extras.len() - 5));
    }
    out
}

/// Reconcile one snapshot level into its worktree counterpart:
/// directories merge (created as needed, never wholesale-replaced),
/// files clone over cleared counterparts, links recreate verbatim.
/// Directory modes only queue here — the caller applies them
/// after extras deletion, so restricted trees stay writable
/// while filling and sweeping. Exclusions skip defensively
/// (captures never store them, but hand-built baselines must
/// not touch VCS state either).
fn restore_tree(
    snapshot_dir: &Path,
    worktree_dir: &Path,
    stats: &mut RestoreStats,
    mode_queue: &mut Vec<(PathBuf, PathBuf)>,
) -> SnapshotResult<()> {
    std::fs::create_dir_all(worktree_dir)
        .map_err(|e| SnapshotError::Io(format!("cannot create {}: {e}", worktree_dir.display())))?;
    for name in read_names_sorted(snapshot_dir)? {
        if is_excluded(&name) {
            continue;
        }
        let from = snapshot_dir.join(&name);
        let onto = worktree_dir.join(&name);
        let file_type = std::fs::symlink_metadata(&from)
            .map_err(|e| SnapshotError::Io(format!("cannot read snapshot entry: {e}")))?
            .file_type();
        if file_type.is_dir() && !file_type.is_symlink() {
            if let Ok(meta) = std::fs::symlink_metadata(&onto) {
                if !(meta.file_type().is_dir() && !meta.file_type().is_symlink()) {
                    remove_worktree_entry(&onto)?;
                }
            }
            restore_tree(&from, &onto, stats, mode_queue)?;
            // Queue only — the caller finalizes modes after extras
            // deletion, deepest first.
            mode_queue.push((from, onto));
        } else if file_type.is_file() {
            replace_counterpart_atomic(&onto, stats, |tmp| {
                cow_clone_file(&from, tmp).map_err(|e| {
                    SnapshotError::Io(format!("cannot restore {}: {e}", from.display()))
                })
            })?;
            stats.files_restored += 1;
        } else if file_type.is_symlink() {
            replace_counterpart_atomic(&onto, stats, |tmp| {
                mirror_symlink(&from, tmp).map_err(|e| {
                    SnapshotError::Io(format!("cannot restore {}: {e}", from.display()))
                })
            })?;
            stats.files_restored += 1;
        } else {
            return Err(SnapshotError::Io(format!(
                "cannot restore special file {}",
                from.display()
            )));
        }
    }
    Ok(())
}

/// Replace one restore counterpart atomically: the new content
/// materializes in a unique sibling temp file first, then renames
/// over the target — a failed write never destroys the existing
/// file or link. A real directory in the way is removed first and
/// counted (mismatched subtrees were force-gated during the extras
/// scan); a failed produce or rename cleans up its temp and reports
/// loudly with the original untouched.
fn replace_counterpart_atomic(
    onto: &Path,
    stats: &mut RestoreStats,
    produce: impl FnOnce(&Path) -> SnapshotResult<()>,
) -> SnapshotResult<()> {
    let is_real_dir = match std::fs::symlink_metadata(onto) {
        Ok(meta) => meta.file_type().is_dir() && !meta.file_type().is_symlink(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            return Err(SnapshotError::Io(format!(
                "cannot inspect {}: {e}",
                onto.display()
            )));
        }
    };
    if is_real_dir {
        std::fs::remove_dir_all(onto)
            .map_err(|e| SnapshotError::Io(format!("cannot clear {}: {e}", onto.display())))?;
        stats.entries_removed += 1;
    }
    let parent = onto.parent().unwrap_or(Path::new("."));
    let tmp = parent.join(format!(".tmp.restore-{}", unique_tag()));
    if let Err(e) = produce(&tmp) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, onto) {
        let _ = std::fs::remove_file(&tmp);
        return Err(SnapshotError::Io(format!(
            "cannot install {}: {e}",
            onto.display()
        )));
    }
    Ok(())
}

/// Clear one worktree path for restore-overwrite: directories go
/// recursively, files and links go singly, missing paths pass.
/// Never touches `.git`/`.runner` (callers filter those first).
fn remove_worktree_entry(path: &Path) -> SnapshotResult<()> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(SnapshotError::Io(format!(
                "cannot inspect {}: {e}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
        std::fs::remove_dir_all(path)
            .map_err(|e| SnapshotError::Io(format!("cannot clear {}: {e}", path.display())))?;
    } else {
        remove_file_or_symlink(path)
            .map_err(|e| SnapshotError::Io(format!("cannot clear {}: {e}", path.display())))?;
    }
    Ok(())
}

/// Uniform exclusion test (mirrors the walker rule).
fn is_excluded(name: &std::ffi::OsStr) -> bool {
    super::cow::name_is_excluded(name, WORKSPACE_EXCLUDES)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fake repository: `.git` marker plus two content files.
    fn fake_repo(dir: &Path) -> PathBuf {
        let repo = dir.join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::write(repo.join(".git").join("HEAD"), b"ref: main").unwrap();
        std::fs::write(repo.join("main.rs"), b"fn main() {}").unwrap();
        std::fs::create_dir_all(repo.join("src")).unwrap();
        std::fs::write(repo.join("src").join("lib.rs"), b"lib v1").unwrap();
        repo
    }

    fn store_for(repo: &Path) -> WorkspaceSnapshots {
        WorkspaceSnapshots::for_repository(repo).unwrap()
    }

    #[test]
    fn tampered_snapshot_restore_fails_before_touching_the_worktree() {
        let dir = crate::test_support::TempDir::new("snap-tamper").unwrap();
        let repo = fake_repo(dir.path());
        let snaps = store_for(&repo);
        let meta = snaps.create(&repo, "v1").unwrap();
        assert!(meta.manifest_sha256.is_some());
        let captured = repo
            .join(".runner")
            .join("snapshots")
            .join("v1")
            .join("tree")
            .join("main.rs");
        std::fs::write(&captured, b"tampered").unwrap();
        let err = snaps.restore(&repo, "v1", true).unwrap_err();
        let message = err.to_string();
        assert!(message.contains("snapshot integrity mismatch"), "{message}");
        assert_eq!(
            std::fs::read(repo.join("main.rs")).unwrap(),
            b"fn main() {}"
        );
    }

    #[test]
    fn snapshot_without_a_manifest_still_restores() {
        let dir = crate::test_support::TempDir::new("snap-legacy").unwrap();
        let repo = fake_repo(dir.path());
        let snaps = store_for(&repo);
        snaps.create(&repo, "v1").unwrap();
        let meta_path = repo
            .join(".runner")
            .join("snapshots")
            .join("v1")
            .join("meta.json");
        let mut meta: SnapshotMeta =
            serde_json::from_str(&std::fs::read_to_string(&meta_path).unwrap()).unwrap();
        meta.manifest_sha256 = None;
        std::fs::write(&meta_path, serde_json::to_string_pretty(&meta).unwrap()).unwrap();
        let captured = repo
            .join(".runner")
            .join("snapshots")
            .join("v1")
            .join("tree")
            .join("main.rs");
        std::fs::write(&captured, b"legacy-bytes").unwrap();
        std::fs::write(repo.join("main.rs"), b"dirty").unwrap();
        snaps.restore(&repo, "v1", false).unwrap();
        assert_eq!(
            std::fs::read(repo.join("main.rs")).unwrap(),
            b"legacy-bytes"
        );
    }

    #[test]
    fn discovery_walks_up_to_git_marker() {
        let dir = crate::test_support::TempDir::new("snap-discover").unwrap();
        let repo = fake_repo(dir.path());
        let nested = repo.join("src");
        assert_eq!(discover_repo_root(&nested).unwrap(), repo);
        assert_eq!(discover_repo_root(&repo).unwrap(), repo);
        // Bare `.git` files (worktrees, submodules) count too.
        let linked = dir.path().join("linked");
        std::fs::create_dir_all(linked.join("sub")).unwrap();
        std::fs::write(linked.join(".git"), b"gitdir: elsewhere").unwrap();
        assert_eq!(discover_repo_root(&linked.join("sub")).unwrap(), linked);
        assert!(discover_repo_root(dir.path()).is_err());
    }

    #[test]
    fn names_reject_paths_and_tricky_shapes() {
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "a\0b",
            "trail.",
            "C:src",
            "a:b",
            ".tmp.evil",
            ".tmp.",
        ] {
            assert!(validate_snapshot_name(bad).is_err(), "{bad:?}");
        }
        for ok in ["v1", "before-refactor", "Agent.Try_2"] {
            assert!(validate_snapshot_name(ok).is_ok(), "{ok}");
        }
        // The temp prefix can never become a real snapshot: it
        // would restore but never list.
        let dir = crate::test_support::TempDir::new("snap-tmpname").unwrap();
        let repo = fake_repo(dir.path());
        let store = store_for(&repo);
        assert!(store.create(&repo, ".tmp.evil").is_err());
        assert!(store.remove(".tmp.evil").is_err());
        assert!(store.list().is_empty());
    }

    #[test]
    fn anchor_start_resolves_relative_paths() {
        // Expectations built by joining (never literals), so the
        // assertions hold under every platform's path grammar.
        let base = std::env::temp_dir();
        assert_eq!(anchor_start(Path::new("."), &base), base.join("."));
        assert_eq!(anchor_start(Path::new(""), &base), base.join(""));
        assert_eq!(anchor_start(Path::new("sub"), &base), base.join("sub"));
        // Absolute starts pass through untouched.
        let abs = base.join("there");
        assert_eq!(anchor_start(&abs, Path::new("ignored")), abs);
    }

    #[test]
    fn create_captures_content_without_vcs_or_runner_state() {
        let dir = crate::test_support::TempDir::new("snap-create").unwrap();
        let repo = fake_repo(dir.path());
        let store = store_for(&repo);
        let meta = store.create(&repo, "v1").unwrap();
        assert_eq!(meta.name, "v1");
        assert!(meta.created_secs > 0);
        let snap = store.dir().join("v1").join("tree");
        assert_eq!(
            std::fs::read(snap.join("main.rs")).unwrap(),
            b"fn main() {}"
        );
        assert_eq!(
            std::fs::read(snap.join("src").join("lib.rs")).unwrap(),
            b"lib v1"
        );
        assert!(!snap.join(".git").exists());
        assert!(!snap.join(".runner").exists());
        // Duplicate names fail loudly; listing shows the one.
        assert!(store.create(&repo, "v1").is_err());
        let listed = store.list();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "v1");
    }

    #[test]
    fn restore_reverts_tracked_and_gates_extras() {
        let dir = crate::test_support::TempDir::new("snap-restore").unwrap();
        let repo = fake_repo(dir.path());
        let store = store_for(&repo);
        store.create(&repo, "v1").unwrap();
        // Mutate tracked content, add an untracked extra, touch VCS.
        std::fs::write(repo.join("src").join("lib.rs"), b"lib v2").unwrap();
        std::fs::write(repo.join("scratch.txt"), b"new work").unwrap();
        std::fs::write(repo.join(".git").join("HEAD"), b"ref: changed").unwrap();
        // Without force: extras block with a loud count.
        let err = store.restore(&repo, "v1", false).unwrap_err();
        assert!(matches!(err, SnapshotError::Invalid(_)));
        assert!(err.to_string().contains('1'), "{err}");
        // Nothing modified: the refusal precedes all writes.
        assert_eq!(
            std::fs::read(repo.join("src").join("lib.rs")).unwrap(),
            b"lib v2"
        );
        assert!(repo.join("scratch.txt").exists());
        // With force: extras go, stats account everything.
        let stats = store.restore(&repo, "v1", true).unwrap();
        assert_eq!(stats.files_restored, 2);
        assert_eq!(stats.entries_removed, 1);
        assert_eq!(
            std::fs::read(repo.join("src").join("lib.rs")).unwrap(),
            b"lib v1"
        );
        assert!(!repo.join("scratch.txt").exists());
        // VCS state never touched either way.
        assert_eq!(
            std::fs::read(repo.join(".git").join("HEAD")).unwrap(),
            b"ref: changed"
        );
        assert!(store.restore(&repo, "missing", true).is_err());
    }

    /// Nested extras block the whole restore with zero modification:
    /// every worktree byte is identical before and after refusal.
    #[test]
    fn restore_refusal_leaves_nested_tree_untouched() {
        let dir = crate::test_support::TempDir::new("snap-nested-block").unwrap();
        let repo = fake_repo(dir.path());
        let store = store_for(&repo);
        store.create(&repo, "v1").unwrap();
        std::fs::write(repo.join("src").join("lib.rs"), b"lib v2").unwrap();
        std::fs::write(repo.join("src").join("new.rs"), b"nested extra").unwrap();
        let before = dir_tree_bytes(&repo);
        let err = store.restore(&repo, "v1", false).unwrap_err();
        assert!(matches!(err, SnapshotError::Invalid(_)));
        assert_eq!(dir_tree_bytes(&repo), before);
        // Forced restore reverts and removes, reporting both.
        let stats = store.restore(&repo, "v1", true).unwrap();
        assert_eq!(stats.files_restored, 2);
        assert_eq!(stats.entries_removed, 1);
        assert!(!repo.join("src").join("new.rs").exists());
    }

    /// Nested VCS databases (submodules) and nested runner state
    /// survive restores at any depth, forced or not.
    #[test]
    fn restore_preserves_nested_vcs_and_runner_state() {
        let dir = crate::test_support::TempDir::new("snap-nested-keep").unwrap();
        let repo = fake_repo(dir.path());
        std::fs::create_dir_all(repo.join("vendor").join("pkg").join(".git")).unwrap();
        std::fs::write(
            repo.join("vendor").join("pkg").join(".git").join("config"),
            b"submodule",
        )
        .unwrap();
        let store = store_for(&repo);
        store.create(&repo, "v1").unwrap();
        std::fs::write(
            repo.join("vendor").join("pkg").join(".git").join("config"),
            b"mutated",
        )
        .unwrap();
        std::fs::write(repo.join("vendor").join("extra.txt"), b"x").unwrap();
        store.restore(&repo, "v1", true).unwrap();
        assert_eq!(
            std::fs::read(repo.join("vendor").join("pkg").join(".git").join("config")).unwrap(),
            b"mutated"
        );
        assert!(!repo.join("vendor").join("extra.txt").exists());
    }

    /// Links restore verbatim: same targets, still links — dangling
    /// and absolute links included, host bytes never materialized.
    #[cfg(unix)]
    #[test]
    fn restore_preserves_symlinks_verbatim() {
        let dir = crate::test_support::TempDir::new("snap-links").unwrap();
        let repo = fake_repo(dir.path());
        std::os::unix::fs::symlink("main.rs", repo.join("alias.rs")).unwrap();
        std::os::unix::fs::symlink("no-such-target", repo.join("dangling")).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", repo.join("absolute")).unwrap();
        let store = store_for(&repo);
        store.create(&repo, "v1").unwrap();
        // Clobber every link with a real file, then restore.
        for name in ["alias.rs", "dangling", "absolute"] {
            std::fs::remove_file(repo.join(name)).unwrap();
            std::fs::write(repo.join(name), b"clobbered").unwrap();
        }
        let stats = store.restore(&repo, "v1", false).unwrap();
        assert_eq!(stats.files_restored, 5);
        for (name, target) in [
            ("alias.rs", "main.rs"),
            ("dangling", "no-such-target"),
            ("absolute", "/etc/hostname"),
        ] {
            let link = repo.join(name);
            assert!(
                std::fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "{name}"
            );
            assert_eq!(std::fs::read_link(&link).unwrap(), PathBuf::from(target));
        }
    }

    /// Concurrent same-name captures: exactly one wins with intact
    /// bytes; losers fail cleanly without touching the winner.
    #[test]
    fn concurrent_create_yields_single_winner() {
        let dir = crate::test_support::TempDir::new("snap-race").unwrap();
        let repo = fake_repo(dir.path());
        let store = store_for(&repo);
        let results: Vec<_> = std::thread::scope(|scope| {
            (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        let local = WorkspaceSnapshots::for_repository(&repo).unwrap();
                        local.create(&repo, "v1")
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|handle| handle.join().unwrap().is_ok())
                .collect()
        });
        assert_eq!(results.iter().filter(|ok| **ok).count(), 1);
        assert!(store.list().iter().any(|meta| meta.name == "v1"));
        assert_eq!(
            std::fs::read(store.dir().join("v1").join("tree").join("main.rs")).unwrap(),
            b"fn main() {}"
        );
    }

    /// Hand-placed debris without valid metadata is rejected, never
    /// restored from (and listing skips it silently).
    #[test]
    fn incomplete_baselines_reject_loudly() {
        let dir = crate::test_support::TempDir::new("snap-debris").unwrap();
        let repo = fake_repo(dir.path());
        let store = store_for(&repo);
        let debris = store.dir().join("junk");
        std::fs::create_dir_all(debris.join("tree")).unwrap();
        assert!(matches!(
            store.restore(&repo, "junk", true),
            Err(SnapshotError::Invalid(_))
        ));
        assert!(store.list().is_empty());
        std::fs::write(debris.join("meta.json"), b"{oops").unwrap();
        assert!(matches!(
            store.restore(&repo, "junk", true),
            Err(SnapshotError::Invalid(_))
        ));
    }

    #[test]
    fn capture_excludes_case_folded_vcs_and_runner_state() {
        let dir = crate::test_support::TempDir::new("snap-fold").unwrap();
        let repo = fake_repo(dir.path());
        std::fs::create_dir_all(repo.join(".GIT")).unwrap();
        std::fs::write(repo.join(".GIT").join("evil"), b"x").unwrap();
        let store = store_for(&repo);
        store.create(&repo, "v1").unwrap();
        let snap = store.dir().join("v1").join("tree");
        assert!(!snap.join(".GIT").exists());
        assert!(!snap.join(".runner").exists());
        assert!(snap.join("main.rs").exists());
    }

    #[test]
    fn remove_leaves_no_debris_behind() {
        let dir = crate::test_support::TempDir::new("snap-tomb").unwrap();
        let repo = fake_repo(dir.path());
        let store = store_for(&repo);
        store.create(&repo, "v1").unwrap();
        store.remove("v1").unwrap();
        let leftovers: Vec<_> = std::fs::read_dir(store.dir()).unwrap().collect();
        assert!(leftovers.is_empty());
        assert!(store.list().is_empty());
    }

    #[test]
    fn list_skips_staging_and_tombstone_debris() {
        let dir = crate::test_support::TempDir::new("snap-skip").unwrap();
        let repo = fake_repo(dir.path());
        let store = store_for(&repo);
        store.create(&repo, "v1").unwrap();
        // In-flight staging with a sidecar already written, plus a
        // leftover tombstone: neither may ever list.
        let staging = store.dir().join(".tmp.1-2-3");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(staging.join("meta.json"), b"{}").unwrap();
        let tomb = store.dir().join(".tmp.del-4-5-6");
        std::fs::create_dir_all(&tomb).unwrap();
        let listed = store.list();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "v1");
    }

    /// Restricted directories roundtrip with their restrictions
    /// (modes land after the fill and extras sweep, deepest
    /// first, so nothing locks down mid-restore).
    #[cfg(unix)]
    #[test]
    fn restore_preserves_restricted_directory_modes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = crate::test_support::TempDir::new("snap-modes").unwrap();
        let repo = fake_repo(dir.path());
        let locked = repo.join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::write(locked.join("secret.txt"), b"s").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        let store = store_for(&repo);
        store.create(&repo, "v1").unwrap();
        // Loosen and mutate, then restore.
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(locked.join("secret.txt"), b"mutated").unwrap();
        store.restore(&repo, "v1", true).unwrap();
        let mode = std::fs::metadata(&locked).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        assert_eq!(std::fs::read(locked.join("secret.txt")).unwrap(), b"s");
    }

    /// Extras inside a read-only tree still delete: modes apply
    /// only after the extras sweep, so a captured 0555 directory
    /// never locks its own cleanup out with PermissionDenied.
    #[cfg(unix)]
    #[test]
    fn restore_deletes_extras_before_directory_lockdown() {
        use std::os::unix::fs::PermissionsExt;

        let dir = crate::test_support::TempDir::new("snap-lockorder").unwrap();
        let repo = fake_repo(dir.path());
        let locked = repo.join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::write(locked.join("keep.txt"), b"keep").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o555)).unwrap();
        let store = store_for(&repo);
        store.create(&repo, "v1").unwrap();
        // Loosen, then plant an untracked extra inside.
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(locked.join("extra.txt"), b"extra").unwrap();
        store.restore(&repo, "v1", true).unwrap();
        assert!(!locked.join("extra.txt").exists());
        assert_eq!(std::fs::read(locked.join("keep.txt")).unwrap(), b"keep");
        let mode = std::fs::metadata(&locked).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o555);
        // Loosen both copies so TempDir drops without debris.
        let baseline = store.dir().join("v1").join("tree").join("locked");
        for dir in [&locked, &baseline] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    /// Partial restores still lock down: when the fill fails
    /// midway, queued directory modes apply before the error
    /// propagates, so recreated private trees never keep
    /// permissive umask modes.
    #[cfg(unix)]
    #[test]
    fn restore_partial_failure_still_finalizes_modes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = crate::test_support::TempDir::new("snap-unwind").unwrap();
        let repo = fake_repo(dir.path());
        let locked = repo.join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::write(locked.join("keep.txt"), b"keep").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        let store = store_for(&repo);
        store.create(&repo, "v1").unwrap();
        // Integrity verification reads every baseline byte. Drop the
        // digest so this test still fails inside the fill (unreadable
        // baseline) and the mode finalizer after it still runs.
        let meta_path = store.dir().join("v1").join("meta.json");
        let mut meta: SnapshotMeta =
            serde_json::from_str(&std::fs::read_to_string(&meta_path).unwrap()).unwrap();
        meta.manifest_sha256 = None;
        std::fs::write(&meta_path, serde_json::to_string_pretty(&meta).unwrap()).unwrap();
        // Break one baseline file so the fill fails midway.
        let victim = store.dir().join("v1").join("tree").join("main.rs");
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&victim).is_ok() {
            eprintln!("running privileged; skipping unwind test");
            return;
        }
        // Loosen the worktree copy so the lockdown is observable.
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(store.restore(&repo, "v1", true).is_err());
        let mode = std::fs::metadata(&locked).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    /// Failed restores preserve the worktree: counterparts are
    /// replaced via temp-rename, so a mid-restore failure leaves
    /// originals (and no debris) behind.
    #[cfg(unix)]
    #[test]
    fn restore_failure_preserves_counterparts() {
        use std::os::unix::fs::PermissionsExt;

        let dir = crate::test_support::TempDir::new("snap-atomic").unwrap();
        let repo = fake_repo(dir.path());
        let store = store_for(&repo);
        store.create(&repo, "v1").unwrap();
        // Make the baseline unreadable so the clone fails mid-way.
        let baseline = store.dir().join("v1").join("tree").join("main.rs");
        std::fs::set_permissions(&baseline, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&baseline).is_ok() {
            eprintln!("running privileged; skipping atomic-restore test");
            return;
        }
        std::fs::write(repo.join("main.rs"), b"mutated").unwrap();
        assert!(store.restore(&repo, "v1", true).is_err());
        // Original bytes intact; temp debris cleaned up.
        assert_eq!(std::fs::read(repo.join("main.rs")).unwrap(), b"mutated");
        let debris: Vec<_> = std::fs::read_dir(&repo)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name.to_string_lossy().starts_with(".tmp.restore-"))
            .collect();
        assert!(debris.is_empty());
        std::fs::set_permissions(&baseline, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    /// Snapshot of a whole tree for before/after refusal proofs.
    fn dir_tree_bytes(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let mut names: Vec<_> = std::fs::read_dir(&dir)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect();
            names.sort();
            for path in names {
                // Tag symlinks distinctly so a link/file swap
                // cannot compare equal.
                let file_type = std::fs::symlink_metadata(&path).unwrap().file_type();
                if file_type.is_dir() && !file_type.is_symlink() {
                    stack.push(path);
                } else if file_type.is_symlink() {
                    out.push((path.clone(), b"<symlink>".to_vec()));
                } else if file_type.is_file() {
                    out.push((path.clone(), std::fs::read(&path).unwrap()));
                } else {
                    out.push((path.clone(), b"<special>".to_vec()));
                }
            }
        }
        out.sort();
        out
    }

    #[test]
    fn remove_drops_snapshots_loudly() {
        let dir = crate::test_support::TempDir::new("snap-rm").unwrap();
        let repo = fake_repo(dir.path());
        let store = store_for(&repo);
        store.create(&repo, "v1").unwrap();
        store.remove("v1").unwrap();
        assert!(store.list().is_empty());
        assert!(store.remove("v1").is_err());
        assert!(store.remove("../evil").is_err());
    }

    /// Streamed digests stay correct on files far larger than the 64
    /// KiB chunk: content round-trips through capture and restore.
    #[test]
    fn streamed_digest_verifies_large_files() {
        let dir = crate::test_support::TempDir::new("snap-stream").unwrap();
        let repo = fake_repo(dir.path());
        let big: Vec<u8> = (0..3 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
        std::fs::write(repo.join("big.bin"), &big).unwrap();
        let store = store_for(&repo);
        let meta = store.create(&repo, "v1").unwrap();
        assert_eq!(meta.manifest_version, Some(2));
        assert!(meta.manifest_sha256.is_some());
        std::fs::write(repo.join("big.bin"), b"dirty").unwrap();
        store.restore(&repo, "v1", false).unwrap();
        assert_eq!(std::fs::read(repo.join("big.bin")).unwrap(), big);
    }

    /// Mode tampering fails verification: setuid bits and `+x` flips
    /// on the baseline break the v2 digest before anything restores.
    #[cfg(unix)]
    #[test]
    fn tampered_modes_reject_with_clear_message() {
        use std::os::unix::fs::PermissionsExt;

        let dir = crate::test_support::TempDir::new("snap-modetamper").unwrap();
        let repo = fake_repo(dir.path());
        let store = store_for(&repo);
        store.create(&repo, "v1").unwrap();
        let captured = store.dir().join("v1").join("tree").join("main.rs");
        std::fs::set_permissions(&captured, std::fs::Permissions::from_mode(0o4755)).unwrap();
        let err = store.restore(&repo, "v1", true).unwrap_err();
        let message = err.to_string();
        assert!(message.contains("snapshot integrity mismatch"), "{message}");
        assert!(message.contains("permissions"), "{message}");
        assert_eq!(
            std::fs::read(repo.join("main.rs")).unwrap(),
            b"fn main() {}"
        );
        // Plain `+x` flips trip the same wire.
        std::fs::set_permissions(&captured, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = store.restore(&repo, "v1", true).unwrap_err();
        assert!(
            err.to_string().contains("snapshot integrity mismatch"),
            "{err}"
        );
    }

    /// Legacy v1 manifests keep their content-only semantics: mode
    /// drift passes, content tampering still fails loudly.
    #[cfg(unix)]
    #[test]
    fn legacy_v1_manifest_ignores_modes_but_catches_content() {
        use std::os::unix::fs::PermissionsExt;

        let dir = crate::test_support::TempDir::new("snap-legacy-modes").unwrap();
        let repo = fake_repo(dir.path());
        let store = store_for(&repo);
        store.create(&repo, "v1").unwrap();
        // Rewrite the sidecar as a v1 record (content-only digest,
        // no version marker).
        let tree = store.dir().join("v1").join("tree");
        let meta_path = store.dir().join("v1").join("meta.json");
        let mut meta: SnapshotMeta =
            serde_json::from_str(&std::fs::read_to_string(&meta_path).unwrap()).unwrap();
        meta.manifest_sha256 = Some(manifest_digest(&tree, false).unwrap());
        meta.manifest_version = None;
        std::fs::write(&meta_path, serde_json::to_string_pretty(&meta).unwrap()).unwrap();
        // Mode-only drift verifies and restores.
        let captured = tree.join("main.rs");
        std::fs::set_permissions(&captured, std::fs::Permissions::from_mode(0o4755)).unwrap();
        std::fs::write(repo.join("main.rs"), b"dirty").unwrap();
        store.restore(&repo, "v1", false).unwrap();
        assert_eq!(
            std::fs::read(repo.join("main.rs")).unwrap(),
            b"fn main() {}"
        );
        // Content tampering still fails.
        std::fs::write(&captured, b"tampered").unwrap();
        let err = store.restore(&repo, "v1", true).unwrap_err();
        assert!(
            err.to_string().contains("snapshot integrity mismatch"),
            "{err}"
        );
    }

    /// Unknown manifest generations fail closed with an actionable
    /// invalid-params error (never a false integrity alarm).
    #[test]
    fn unknown_manifest_version_fails_closed() {
        let dir = crate::test_support::TempDir::new("snap-version").unwrap();
        let repo = fake_repo(dir.path());
        let store = store_for(&repo);
        store.create(&repo, "v1").unwrap();
        let meta_path = store.dir().join("v1").join("meta.json");
        let mut meta: SnapshotMeta =
            serde_json::from_str(&std::fs::read_to_string(&meta_path).unwrap()).unwrap();
        meta.manifest_version = Some(99);
        std::fs::write(&meta_path, serde_json::to_string_pretty(&meta).unwrap()).unwrap();
        let err = store.restore(&repo, "v1", true).unwrap_err();
        assert!(matches!(err, SnapshotError::Invalid(_)), "{err}");
        assert!(
            err.to_string().contains("unsupported manifest version"),
            "{err}"
        );
    }

    /// Repeat restores over captured `0555`/`0444` trees: the second
    /// restore succeeds (no EACCES) and exact modes land every time.
    #[cfg(unix)]
    #[test]
    fn repeat_restore_over_restricted_trees() {
        use std::os::unix::fs::PermissionsExt;

        let dir = crate::test_support::TempDir::new("snap-repeat").unwrap();
        let repo = fake_repo(dir.path());
        let locked = repo.join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::write(locked.join("keep.txt"), b"keep").unwrap();
        std::fs::write(locked.join("ro.txt"), b"read-only").unwrap();
        std::fs::set_permissions(
            locked.join("ro.txt"),
            std::fs::Permissions::from_mode(0o444),
        )
        .unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o555)).unwrap();
        let store = store_for(&repo);
        store.create(&repo, "v1").unwrap();
        for _ in 0..2 {
            // Loosen, mutate, plant an extra, then restore.
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::write(locked.join("keep.txt"), b"mutated").unwrap();
            std::fs::write(locked.join("extra.txt"), b"extra").unwrap();
            store.restore(&repo, "v1", true).unwrap();
            assert!(!locked.join("extra.txt").exists());
            assert_eq!(std::fs::read(locked.join("keep.txt")).unwrap(), b"keep");
            let mode = std::fs::metadata(&locked).unwrap().permissions().mode();
            assert_eq!(mode & 0o7777, 0o555);
            let file_mode = std::fs::metadata(locked.join("ro.txt"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(file_mode & 0o7777, 0o444);
        }
        // Loosen every copy so TempDir drops without debris.
        let baseline = store.dir().join("v1").join("tree").join("locked");
        for dir in [&locked, &baseline] {
            let _ = std::fs::set_permissions(
                dir.join("ro.txt"),
                std::fs::Permissions::from_mode(0o644),
            );
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755));
        }
    }

    /// Symlink escapes refuse loudly: a symlinked worktree root and
    /// planted symlink store entries never capture or restore, and
    /// listing skips the plants.
    #[cfg(unix)]
    #[test]
    fn symlink_escapes_refuse_loudly() {
        let dir = crate::test_support::TempDir::new("snap-escape").unwrap();
        let repo = fake_repo(dir.path());
        let store = store_for(&repo);
        store.create(&repo, "v1").unwrap();
        // Symlinked worktree root: capture and restore both refuse.
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(&repo, &alias).unwrap();
        let err = store.create(&alias, "evil").unwrap_err();
        assert!(matches!(err, SnapshotError::Invalid(_)), "{err}");
        let err = store.restore(&alias, "v1", true).unwrap_err();
        assert!(matches!(err, SnapshotError::Invalid(_)), "{err}");
        assert!(err.to_string().contains("symlink"), "{err}");
        // Planted symlink store entry: restore, remove, and list all
        // refuse to follow it.
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), b"secret").unwrap();
        std::os::unix::fs::symlink(&outside, store.dir().join("planted")).unwrap();
        assert!(matches!(
            store.restore(&repo, "planted", true),
            Err(SnapshotError::Invalid(_))
        ));
        assert!(matches!(
            store.remove("planted"),
            Err(SnapshotError::Invalid(_))
        ));
        assert!(store.list().iter().all(|meta| meta.name != "planted"));
        assert_eq!(
            std::fs::read(outside.join("secret.txt")).unwrap(),
            b"secret"
        );
    }

    /// A peer holding the store lock turns writers away with a busy
    /// error; once released, the same write succeeds.
    #[test]
    fn store_lock_contention_fails_busy_then_recovers() {
        use crate::auth::store::{lock_path_for, StoreLock};

        let dir = crate::test_support::TempDir::new("snap-contend").unwrap();
        let repo = fake_repo(dir.path());
        let store = store_for(&repo);
        std::fs::create_dir_all(store.dir()).unwrap();
        let lock_path = lock_path_for(store.dir());
        let (tx, rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let guard = StoreLock::acquire(&lock_path).unwrap();
            tx.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_secs(3));
            drop(guard);
        });
        rx.recv().unwrap();
        let err = store.create(&repo, "v1").unwrap_err();
        assert!(matches!(err, SnapshotError::Io(_)), "{err}");
        assert!(err.to_string().contains("busy"), "{err}");
        holder.join().unwrap();
        store.create(&repo, "v1").unwrap();
        assert_eq!(store.list().len(), 1);
    }

    /// Dead crash debris sweeps on the next mutation while live
    /// publishers' staging and planted symlinks survive.
    #[cfg(unix)]
    #[test]
    fn dead_tmp_staging_sweeps_safely() {
        let dir = crate::test_support::TempDir::new("snap-sweep").unwrap();
        let repo = fake_repo(dir.path());
        let store = store_for(&repo);
        std::fs::create_dir_all(store.dir()).unwrap();
        // Dead-holder debris (unprobable pids are dead by
        // construction) plus a dead tombstone.
        for name in [".tmp.4294967295-1-2", ".tmp.del-4294967294-3-4"] {
            let debris = store.dir().join(name);
            std::fs::create_dir_all(debris.join("tree")).unwrap();
            std::fs::write(debris.join("tree").join("junk"), b"x").unwrap();
        }
        // Live-holder staging (own pid) must survive the sweep.
        let live = store.dir().join(format!(".tmp.{}-5-6", std::process::id()));
        std::fs::create_dir_all(&live).unwrap();
        // Planted symlinks are never touched.
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, store.dir().join(".tmp.link")).unwrap();
        store.create(&repo, "v1").unwrap();
        assert!(!store.dir().join(".tmp.4294967295-1-2").exists());
        assert!(!store.dir().join(".tmp.del-4294967294-3-4").exists());
        assert!(live.is_dir());
        assert!(std::fs::symlink_metadata(store.dir().join(".tmp.link"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(store.list().iter().any(|meta| meta.name == "v1"));
    }

    /// Plain (non-git) directories snapshot through `create_at` and
    /// `for_directory` with no repository discovery.
    #[test]
    fn create_at_supports_plain_directories() {
        let dir = crate::test_support::TempDir::new("snap-plain").unwrap();
        let work = dir.path().join("work");
        std::fs::create_dir_all(work.join("sub")).unwrap();
        std::fs::write(work.join("sub").join("file.txt"), b"v1").unwrap();
        assert!(discover_repo_root(&work).is_err());
        let store_dir = dir.path().join("store");
        let meta = WorkspaceSnapshots::create_at(&store_dir, &work, "v1").unwrap();
        assert_eq!(meta.name, "v1");
        std::fs::write(work.join("sub").join("file.txt"), b"dirty").unwrap();
        let store = WorkspaceSnapshots::new(store_dir);
        store.restore(&work, "v1", false).unwrap();
        assert_eq!(
            std::fs::read(work.join("sub").join("file.txt")).unwrap(),
            b"v1"
        );
        // `for_directory` anchors the same conventional layout.
        let anchored = WorkspaceSnapshots::for_directory(&work);
        assert!(anchored
            .dir()
            .ends_with(Path::new(".runner").join("snapshots")));
    }

    /// Secret scrubbing redacts every non-empty needle and never
    /// matches empty ones.
    #[test]
    fn scrub_secrets_redacts_values() {
        assert_eq!(
            scrub_secrets("token abc123 here", &["abc123"]),
            "token [redacted] here"
        );
        assert_eq!(
            scrub_secrets("a-X-b-X-c", &["X"]),
            "a-[redacted]-b-[redacted]-c"
        );
        assert_eq!(scrub_secrets("untouched", &["", "missing"]), "untouched");
        assert_eq!(scrub_secrets("untouched", &[]), "untouched");
    }
}

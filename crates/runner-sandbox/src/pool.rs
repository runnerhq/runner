//! Pre-warmed CoW workspace pool.
//!
//! Ready slots live at `<root>/<owner>/<repo>/ready-<nonce>/work`
//! with `.complete` and `.revision` sentinels. A claim renames one
//! matching `work` directory into `<root>/.active/`. An empty pool
//! clones the mirror checkout. No checkout means a fresh cold
//! workspace. Scrubbing a claim does not touch the baseline.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

use super::mounts::{job_root, sanitize_job_id, Workspace};
use runner_core::fs::cow::cow_clone_tree;
use runner_core::fs::mirror::validate_repo_slug;

/// Checkout a pool can clone. `head_sha` is the mirror `HEAD`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolBaseline {
    pub slug: String,
    pub work: PathBuf,
    pub head_sha: Option<String>,
}

/// Where a claimed directory came from.
pub enum ClaimedWorkspace {
    /// Ready slot or CoW clone. The Linux child keeps these files.
    Populated(Workspace),
    /// Empty directory from [`Workspace::create_unique`].
    Cold(Workspace),
}

impl ClaimedWorkspace {
    pub fn workspace(&self) -> &Workspace {
        match self {
            Self::Populated(workspace) | Self::Cold(workspace) => workspace,
        }
    }

    pub fn is_populated(&self) -> bool {
        matches!(self, Self::Populated(_))
    }
}

/// Pool of ready worktrees for one host.
#[derive(Debug, Clone)]
pub struct WorkspacePool {
    root: PathBuf,
    pool_size: usize,
}

impl WorkspacePool {
    pub fn new(root: PathBuf, pool_size: usize) -> Self {
        Self { root, pool_size }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Claim a workspace for `job_tag`. A pool error is returned so
    /// the caller can fall open to a cold directory. An empty pool
    /// with a baseline clones it. No baseline returns [`ClaimedWorkspace::Cold`].
    /// Holds the cross-process pool lock across inspection, pruning,
    /// and claim handoff.
    pub fn claim_workspace(
        &self,
        slug: &str,
        expected_rev: Option<&str>,
        baseline_work: Option<&Path>,
        job_tag: &str,
    ) -> Result<ClaimedWorkspace, String> {
        let mutex = repo_mutex(slug)?;
        let _guard = mutex.lock().unwrap_or_else(|err| err.into_inner());
        let repo_dir = self.repo_dir(slug)?;
        let _pool_lock = runner_core::auth::store::acquire_path_lock(&repo_dir.join(".pool"))
            .map_err(|err| format!("workspace pool lock {}: {err}", repo_dir.display()))?;
        self.reap_stale_tmp(&repo_dir);
        if let Some(rev) = expected_rev {
            self.prune_other_revisions(&repo_dir, rev);
        }
        if let Some(workspace) = self.take_ready(&repo_dir, expected_rev, job_tag)? {
            return Ok(ClaimedWorkspace::Populated(workspace));
        }
        if let Some(baseline) = baseline_work.filter(|path| path.is_dir()) {
            match self.cow_into_active(baseline, job_tag) {
                Ok(workspace) => return Ok(ClaimedWorkspace::Populated(workspace)),
                Err(err) => {
                    eprintln!("runner: workspace cow clone failed ({err}); cold workspace");
                }
            }
        }
        let workspace = Workspace::create_unique(&format!("job-{job_tag}"))
            .map_err(|err| format!("workspace: {err}"))?;
        Ok(ClaimedWorkspace::Cold(workspace))
    }

    /// Fill ready slots up to `pool_size` from `baseline.work`.
    /// Slots whose revision is not `head_sha` are removed first.
    /// Holds the cross-process pool lock across inspection,
    /// pruning, and slot promotion.
    pub fn warm_pool(&self, baseline: &PoolBaseline) -> Result<(), String> {
        let Some(sha) = baseline
            .head_sha
            .as_deref()
            .map(str::trim)
            .filter(|sha| !sha.is_empty())
        else {
            return Ok(());
        };
        let mutex = repo_mutex(&baseline.slug)?;
        let _guard = mutex.lock().unwrap_or_else(|err| err.into_inner());
        let repo_dir = self.repo_dir(&baseline.slug)?;
        let _pool_lock = runner_core::auth::store::acquire_path_lock(&repo_dir.join(".pool"))
            .map_err(|err| format!("workspace pool lock {}: {err}", repo_dir.display()))?;
        self.reap_stale_tmp(&repo_dir);
        self.prune_other_revisions(&repo_dir, sha);
        let mut ready = count_matching(&repo_dir, sha);
        while ready < self.pool_size {
            self.stage_slot(&repo_dir, &baseline.work, sha)?;
            ready += 1;
        }
        Ok(())
    }

    fn repo_dir(&self, slug: &str) -> Result<PathBuf, String> {
        let (owner, repo) = validate_repo_slug(slug)?;
        refuse_symlink(&self.root)?;
        std::fs::create_dir_all(&self.root).map_err(|err| format!("workspace pool root: {err}"))?;
        refuse_symlink(&self.root)?;
        let owner_dir = self.root.join(owner);
        ensure_real_dir(&owner_dir)?;
        let repo_dir = owner_dir.join(repo);
        ensure_real_dir(&repo_dir)?;
        Ok(repo_dir)
    }

    fn active_dest(&self, job_tag: &str) -> Result<PathBuf, String> {
        use rand::RngCore;
        let active = self.root.join(".active");
        ensure_real_dir(&active)?;
        let mut nonce = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let leaf = format!(
            "{}-{}",
            sanitize_job_id(&format!("pool-{job_tag}")),
            hex_encode(&nonce)
        );
        let dest = active.join(leaf);
        refuse_symlink(&dest)?;
        Ok(dest)
    }

    fn take_ready(
        &self,
        repo_dir: &Path,
        expected_rev: Option<&str>,
        job_tag: &str,
    ) -> Result<Option<Workspace>, String> {
        let Some(expected) = expected_rev.map(str::trim).filter(|rev| !rev.is_empty()) else {
            return Ok(None);
        };
        let entries = match std::fs::read_dir(repo_dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(format!("workspace pool read: {err}")),
        };
        let slots: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("ready-"))
            })
            .collect();
        for slot in &slots {
            if is_symlink(slot) {
                continue;
            }
            let marker = slot.join(".complete");
            let work = slot.join("work");
            let broken =
                is_symlink(&marker) || !marker.is_file() || is_symlink(&work) || !work.is_dir();
            if broken {
                let _ = std::fs::remove_dir_all(slot);
            }
        }
        for slot in slots {
            if is_symlink(&slot) || !slot.exists() {
                continue;
            }
            if read_revision(&slot) != Some(expected.to_string()) {
                continue;
            }
            let work = slot.join("work");
            let dest = self.active_dest(job_tag)?;
            if std::fs::rename(&work, &dest).is_err() {
                continue;
            }
            let _ = std::fs::remove_dir_all(&slot);
            return Ok(Some(adopt_prewarmed(dest)?));
        }
        Ok(None)
    }

    fn cow_into_active(&self, baseline: &Path, job_tag: &str) -> Result<Workspace, String> {
        let dest = self.active_dest(job_tag)?;
        if let Err(err) = cow_clone_tree(baseline, &dest) {
            let _ = std::fs::remove_dir_all(&dest);
            return Err(format!("workspace cow: {err}"));
        }
        adopt_prewarmed(dest)
    }

    fn stage_slot(&self, repo_dir: &Path, baseline: &Path, sha: &str) -> Result<(), String> {
        use rand::RngCore;
        let mut nonce = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let nonce = hex_encode(&nonce);
        let staging = repo_dir.join(format!(".tmp-{nonce}"));
        refuse_symlink(&staging)?;
        std::fs::create_dir(&staging).map_err(|err| format!("workspace pool stage: {err}"))?;
        let staged = (|| {
            cow_clone_tree(baseline, &staging.join("work"))
                .map_err(|err| format!("workspace cow: {err}"))?;
            std::fs::write(staging.join(".revision"), sha)
                .map_err(|err| format!("workspace pool revision: {err}"))?;
            std::fs::write(staging.join(".complete"), b"ok")
                .map_err(|err| format!("workspace pool marker: {err}"))?;
            let ready = repo_dir.join(format!("ready-{nonce}"));
            refuse_symlink(&ready)?;
            std::fs::rename(&staging, &ready)
                .map_err(|err| format!("workspace pool publish: {err}"))
        })();
        if staged.is_err() {
            let _ = std::fs::remove_dir_all(&staging);
        }
        staged
    }

    fn reap_stale_tmp(&self, repo_dir: &Path) {
        let Ok(entries) = std::fs::read_dir(repo_dir) else {
            return;
        };
        let cutoff = SystemTime::now()
            .checked_sub(crate::microvm::STALE_SNAPSHOT_GRACE)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if !name.starts_with(".tmp-") {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                let _ = std::fs::remove_file(&path);
                continue;
            }
            if !meta.is_dir() {
                continue;
            }
            let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            if modified <= cutoff {
                let _ = std::fs::remove_dir_all(&path);
            }
        }
    }

    fn prune_other_revisions(&self, repo_dir: &Path, sha: &str) {
        let Ok(entries) = std::fs::read_dir(repo_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if !name.starts_with("ready-") {
                continue;
            }
            let path = entry.path();
            if is_symlink(&path) {
                continue;
            }
            if read_revision(&path).as_deref() == Some(sha) {
                continue;
            }
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

/// Configured pool directory, else `<mirror>/.workspace-pool` when
/// that path is allowed as a workspace, else `job_root()/.pool`.
pub fn resolve_pool_root(configured: Option<&Path>, mirror_root: &Path) -> PathBuf {
    if let Some(path) = configured {
        return path.to_path_buf();
    }
    let candidate = mirror_root.join(".workspace-pool");
    if crate::mounts::validate_no_sensitive_mount(&[&candidate]).is_ok() {
        candidate
    } else {
        job_root().join(".pool")
    }
}

/// Scrub a slot before a worker receives it: persisted HTTP
/// extraheaders and credential sections leave `.git/config`, and
/// stale `.git/*.lock` files are swept. Slots without git pass
/// through untouched.
fn sanitize_workspace_git(workspace: &Path) -> Result<(), String> {
    let git_dir = workspace.join(".git");
    let meta = match std::fs::symlink_metadata(&git_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(format!("workspace pool git {}: {err}", git_dir.display()));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(format!(
            "workspace pool path is a symlink, refusing: {}",
            git_dir.display()
        ));
    }
    if !meta.is_dir() {
        return Ok(());
    }
    sanitize_git_config(&git_dir.join("config"))?;
    runner_core::fs::mirror::sweep_git_locks(&git_dir)?;
    Ok(())
}

/// Strip persisted credentials from a git config file: every
/// `[credential]` section and every `extraheader` key under
/// `[http]` sections (matching is case-insensitive, values may
/// span continuations). Everything else — including the `origin`
/// remote — is preserved byte for byte, and the file is left
/// untouched when already clean.
fn sanitize_git_config(config: &Path) -> Result<(), String> {
    let meta = match std::fs::symlink_metadata(config) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(format!("workspace pool config {}: {err}", config.display()));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(format!(
            "workspace pool path is a symlink, refusing: {}",
            config.display()
        ));
    }
    if !meta.is_file() {
        return Ok(());
    }
    let content = std::fs::read_to_string(config)
        .map_err(|err| format!("workspace pool config {}: {err}", config.display()))?;
    let mut kept: Vec<&str> = Vec::new();
    let mut in_credential = false;
    let mut in_http = false;
    let mut dropping_continuation = false;
    for line in content.lines() {
        let trimmed = line.trim_start();
        if let Some(head) = section_head(trimmed) {
            in_credential = head.eq_ignore_ascii_case("credential");
            in_http = head.eq_ignore_ascii_case("http");
            dropping_continuation = false;
            if in_credential {
                continue;
            }
            kept.push(line);
            continue;
        }
        if in_credential {
            continue;
        }
        if dropping_continuation {
            dropping_continuation = ends_continued(trimmed);
            continue;
        }
        if in_http && is_extraheader_key(trimmed) {
            dropping_continuation = ends_continued(trimmed);
            continue;
        }
        kept.push(line);
    }
    let mut scrubbed = kept.join("\n");
    if !scrubbed.is_empty() && content.ends_with('\n') {
        scrubbed.push('\n');
    }
    if scrubbed != content {
        std::fs::write(config, scrubbed)
            .map_err(|err| format!("workspace pool config {}: {err}", config.display()))?;
    }
    Ok(())
}

/// Head token of an INI section header (`[credential "url"]` →
/// `credential`), or `None` for non-header lines.
fn section_head(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix('[')?;
    let end = rest.find([']', ' ', '\t', '"']).unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    Some(&rest[..end])
}

/// True for a well-formed `extraheader = ...` entry line.
fn is_extraheader_key(trimmed: &str) -> bool {
    if trimmed.starts_with('#') || trimmed.starts_with(';') {
        return false;
    }
    trimmed
        .split_once('=')
        .is_some_and(|(key, _)| key.trim().eq_ignore_ascii_case("extraheader"))
}

/// True when the line ends in an unescaped continuation backslash.
fn ends_continued(trimmed: &str) -> bool {
    trimmed
        .trim_end()
        .bytes()
        .rev()
        .take_while(|&byte| byte == b'\\')
        .count()
        % 2
        == 1
}

fn adopt_prewarmed(dest: PathBuf) -> Result<Workspace, String> {
    if let Err(err) = sanitize_workspace_git(&dest) {
        let _ = std::fs::remove_dir_all(&dest);
        return Err(err);
    }
    match Workspace::from_prewarmed_dir(dest.clone()) {
        Ok(workspace) => Ok(workspace),
        Err(err) => {
            let _ = std::fs::remove_dir_all(&dest);
            Err(format!("workspace adopt: {err}"))
        }
    }
}

fn read_revision(slot: &Path) -> Option<String> {
    let text = std::fs::read_to_string(slot.join(".revision")).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn count_matching(repo_dir: &Path, sha: &str) -> usize {
    let Ok(entries) = std::fs::read_dir(repo_dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|entry| {
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                return false;
            };
            let work = entry.path().join("work");
            name.starts_with("ready-")
                && !is_symlink(&entry.path())
                && !is_symlink(&work)
                && work.is_dir()
                && read_revision(&entry.path()).as_deref() == Some(sha)
                && entry.path().join(".complete").is_file()
                && !is_symlink(&entry.path().join(".complete"))
        })
        .count()
}

fn ensure_real_dir(path: &Path) -> Result<(), String> {
    refuse_symlink(path)?;
    if path.is_dir() && !is_symlink(path) {
        return Ok(());
    }
    if path.exists() {
        return Err(format!(
            "workspace pool path is not a directory: {}",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|err| format!("workspace pool dir: {err}"))?;
        }
    }
    std::fs::create_dir(path).map_err(|err| format!("workspace pool dir: {err}"))?;
    refuse_symlink(path)?;
    Ok(())
}

fn repo_mutex(slug: &str) -> Result<std::sync::Arc<Mutex<()>>, String> {
    let (owner, repo) = validate_repo_slug(slug)?;
    let key = format!("{owner}/{repo}");
    let mut map = pool_locks().lock().unwrap_or_else(|err| err.into_inner());
    Ok(map
        .entry(key)
        .or_insert_with(|| std::sync::Arc::new(Mutex::new(())))
        .clone())
}

fn pool_locks() -> &'static Mutex<std::collections::HashMap<String, std::sync::Arc<Mutex<()>>>> {
    static LOCKS: OnceLock<Mutex<std::collections::HashMap<String, std::sync::Arc<Mutex<()>>>>> =
        OnceLock::new();
    LOCKS.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

fn refuse_symlink(path: &Path) -> Result<(), String> {
    if is_symlink(path) {
        return Err(format!(
            "workspace pool path is a symlink, refusing: {}",
            path.display()
        ));
    }
    Ok(())
}

fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn baseline(dir: &Path, body: &[u8], sha: &str) -> PoolBaseline {
        let work = dir.join("baseline");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::write(work.join("hello.txt"), body).unwrap();
        PoolBaseline {
            slug: "acme/widget".to_string(),
            work,
            head_sha: Some(sha.to_string()),
        }
    }

    #[test]
    fn resolve_pool_root_keeps_safe_volumes_and_leaves_home() {
        let configured = Path::new("/var/cache/runner/pool");
        assert_eq!(
            resolve_pool_root(Some(configured), Path::new("/anywhere")),
            configured
        );
        let scratch = runner_core::test_support::TempDir::new("pool-root").unwrap();
        assert_eq!(
            resolve_pool_root(None, scratch.path()),
            scratch.path().join(".workspace-pool")
        );
        assert_eq!(
            resolve_pool_root(None, Path::new("/home/alice/mirrors")),
            job_root().join(".pool")
        );
    }

    #[test]
    fn broken_ready_shell_is_removed_and_does_not_fill_the_pool() {
        let dir = runner_core::test_support::TempDir::new("pool-shell").unwrap();
        let sha = "cd".repeat(20);
        let base = baseline(dir.path(), b"fresh", &sha);
        let pool = WorkspacePool::new(dir.path().join("pool"), 1);
        let slot = pool.root().join("acme").join("widget").join("ready-broken");
        std::fs::create_dir_all(&slot).unwrap();
        std::fs::write(slot.join(".revision"), &sha).unwrap();
        std::fs::write(slot.join(".complete"), b"ok").unwrap();
        pool.warm_pool(&base).unwrap();
        let real = std::fs::read_dir(slot.parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.starts_with("ready-") && name != "ready-broken")
            })
            .count();
        assert_eq!(real, 1, "an empty shell counted as a full slot");
        let claimed = pool
            .claim_workspace("acme/widget", Some(&sha), Some(&base.work), "shell")
            .unwrap();
        assert!(claimed.is_populated());
        assert!(!slot.exists(), "broken ready shell was kept");
        assert_eq!(
            std::fs::read(claimed.workspace().path().join("hello.txt")).unwrap(),
            b"fresh"
        );
    }

    #[test]
    fn claim_keeps_the_baseline_and_scrubs_only_itself() {
        let dir = runner_core::test_support::TempDir::new("pool-cow").unwrap();
        let base = baseline(dir.path(), b"v1", &"ab".repeat(20));
        let pool = WorkspacePool::new(dir.path().join("pool"), 1);
        pool.warm_pool(&base).unwrap();
        let claimed = pool
            .claim_workspace(
                "acme/widget",
                base.head_sha.as_deref(),
                Some(&base.work),
                "job-1",
            )
            .unwrap();
        assert!(claimed.is_populated());
        let path = claimed.workspace().path().to_path_buf();
        std::fs::write(path.join("hello.txt"), b"dirty").unwrap();
        assert_eq!(std::fs::read(base.work.join("hello.txt")).unwrap(), b"v1");
        drop(claimed);
        assert!(!path.exists());
        assert_eq!(std::fs::read(base.work.join("hello.txt")).unwrap(), b"v1");
    }

    #[test]
    fn stale_revision_is_not_claimed() {
        let dir = runner_core::test_support::TempDir::new("pool-rev").unwrap();
        let old = "aa".repeat(20);
        let new = "bb".repeat(20);
        let base = baseline(dir.path(), b"new", &new);
        let pool = WorkspacePool::new(dir.path().join("pool"), 1);
        let slot = pool.root().join("acme").join("widget").join("ready-old");
        std::fs::create_dir_all(slot.join("work")).unwrap();
        std::fs::write(slot.join("work").join("hello.txt"), b"old").unwrap();
        std::fs::write(slot.join(".revision"), &old).unwrap();
        std::fs::write(slot.join(".complete"), b"ok").unwrap();
        let claimed = pool
            .claim_workspace("acme/widget", Some(&new), Some(&base.work), "job-2")
            .unwrap();
        assert!(claimed.is_populated());
        assert_eq!(
            std::fs::read(claimed.workspace().path().join("hello.txt")).unwrap(),
            b"new"
        );
        assert!(!slot.exists(), "stale ready slot was kept");
    }

    #[test]
    fn two_claims_receive_distinct_directories() {
        let dir = runner_core::test_support::TempDir::new("pool-two").unwrap();
        let base = baseline(dir.path(), b"shared", &"cd".repeat(20));
        let pool = WorkspacePool::new(dir.path().join("pool"), 2);
        pool.warm_pool(&base).unwrap();
        let sha = base.head_sha.clone();
        let work = base.work.clone();
        let left_pool = pool.clone();
        let right_pool = pool.clone();
        let (left, right) = std::thread::scope(|scope| {
            let left = scope.spawn(|| {
                left_pool.claim_workspace("acme/widget", sha.as_deref(), Some(&work), "a")
            });
            let right = scope.spawn(|| {
                right_pool.claim_workspace("acme/widget", sha.as_deref(), Some(&work), "b")
            });
            (
                left.join().unwrap().unwrap(),
                right.join().unwrap().unwrap(),
            )
        });
        assert_ne!(left.workspace().path(), right.workspace().path());
        assert!(left.is_populated());
        assert!(right.is_populated());
        std::fs::write(left.workspace().path().join("hello.txt"), b"left").unwrap();
        assert_eq!(
            std::fs::read(right.workspace().path().join("hello.txt")).unwrap(),
            b"shared"
        );
    }

    #[cfg(unix)]
    #[test]
    fn pool_refuses_a_symlink_root() {
        let dir = runner_core::test_support::TempDir::new("pool-link").unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let pool = WorkspacePool::new(link, 1);
        let err = match pool.claim_workspace("acme/widget", None, None, "job") {
            Err(err) => err,
            Ok(_) => panic!("symlink pool root was claimed"),
        };
        assert!(err.contains("symlink"), "{err}");
    }

    #[test]
    fn missing_baseline_falls_open_to_a_cold_workspace() {
        let dir = runner_core::test_support::TempDir::new("pool-cold").unwrap();
        let pool = WorkspacePool::new(dir.path().join("pool"), 2);
        let claimed = pool
            .claim_workspace("acme/widget", None, None, "cold")
            .unwrap();
        assert!(!claimed.is_populated());
        assert!(claimed.workspace().path().is_dir());
    }

    #[test]
    fn sanitize_git_config_strips_credentials_and_keeps_origin() {
        let dir = runner_core::test_support::TempDir::new("pool-scrub-config").unwrap();
        let config = dir.path().join("config");
        std::fs::write(
            &config,
            "# leading comment\n\
             [core]\n\
             \trepositoryformatversion = 0\n\
             [remote \"origin\"]\n\
             \turl = https://example.com/acme/widget.git\n\
             [http]\n\
             \textraheader = X-Extra: one\n\
             [http \"https://example.com/\"]\n\
             \tExtraHeader = X-Multi: one \\\n\
             \t\ttwo\n\
             \tsslVerify = true\n\
             [credential]\n\
             \thelper = store\n\
             [credential \"https://example.com/\"]\n\
             \tusername = u\n\
             [credentials]\n\
             \tkeep = yes\n",
        )
        .unwrap();
        sanitize_git_config(&config).unwrap();
        let scrubbed = std::fs::read_to_string(&config).unwrap();
        for kept in [
            "# leading comment",
            "[core]",
            "repositoryformatversion = 0",
            "[remote \"origin\"]",
            "url = https://example.com/acme/widget.git",
            "[http]",
            "sslVerify = true",
            "[credentials]",
            "keep = yes",
        ] {
            assert!(scrubbed.contains(kept), "{scrubbed}");
        }
        for gone in [
            "extraheader",
            "ExtraHeader",
            "X-Extra",
            "X-Multi",
            "two",
            "[credential]",
            "[credential \"https://example.com/\"]",
            "helper = store",
            "username = u",
        ] {
            assert!(!scrubbed.contains(gone), "{scrubbed}");
        }
        // Idempotent: a second pass changes nothing.
        sanitize_git_config(&config).unwrap();
        assert_eq!(std::fs::read_to_string(&config).unwrap(), scrubbed);
    }

    #[cfg(unix)]
    #[test]
    fn sanitize_workspace_git_sweeps_locks_symlink_safely() {
        let dir = runner_core::test_support::TempDir::new("pool-scrub-slot").unwrap();
        let work = dir.path().join("work");
        let git_dir = work.join(".git");
        std::fs::create_dir_all(&git_dir).unwrap();
        std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(git_dir.join("HEAD.lock"), b"stale").unwrap();
        let target = dir.path().join("target.txt");
        std::fs::write(&target, b"target").unwrap();
        std::os::unix::fs::symlink(&target, git_dir.join("evil.lock")).unwrap();
        sanitize_workspace_git(&work).unwrap();
        assert!(!git_dir.join("HEAD.lock").exists());
        assert!(is_symlink(&git_dir.join("evil.lock")));
        assert_eq!(std::fs::read(&target).unwrap(), b"target");
        assert_eq!(
            std::fs::read(git_dir.join("HEAD")).unwrap(),
            b"ref: refs/heads/main\n"
        );
        // Slots without git pass through untouched.
        sanitize_workspace_git(&dir.path().join("plain")).unwrap();
        // A symlinked .git fails closed.
        let linkfarm = dir.path().join("linked");
        std::fs::create_dir(&linkfarm).unwrap();
        std::os::unix::fs::symlink(&git_dir, linkfarm.join(".git")).unwrap();
        assert!(sanitize_workspace_git(&linkfarm).is_err());
    }

    #[test]
    fn pool_lock_coordinates_warm_and_claim_across_threads() {
        let dir = runner_core::test_support::TempDir::new("pool-lock").unwrap();
        let sha = "ef".repeat(20);
        let base = baseline(dir.path(), b"shared", &sha);
        let pool = WorkspacePool::new(dir.path().join("pool"), 2);
        pool.warm_pool(&base).unwrap();
        let work = base.work.clone();
        // Warm and claim the same slug from two threads: both
        // complete, no deadlock, distinct handoffs.
        let warm_pool = pool.clone();
        let (warmed, claimed) = std::thread::scope(|scope| {
            let warm = scope.spawn(|| warm_pool.warm_pool(&base));
            let claim = scope
                .spawn(|| pool.claim_workspace("acme/widget", Some(&sha), Some(&work), "raced"));
            (warm.join().unwrap(), claim.join().unwrap())
        });
        warmed.unwrap();
        let claimed = claimed.unwrap();
        assert!(claimed.is_populated());
        assert!(
            pool.root()
                .join("acme")
                .join("widget")
                .join(".pool.lock")
                .is_file(),
            "cross-process pool lock was never engaged"
        );
        drop(claimed);
        let again = pool
            .claim_workspace("acme/widget", Some(&sha), Some(&base.work), "raced-2")
            .unwrap();
        assert!(again.is_populated());
    }
}

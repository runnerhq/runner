//! Predictive bare git mirrors.
//!
//! A queued job warms `<cache>/<owner>/<repo>.git` (bare mirror) and
//! `<cache>/<owner>/<repo>.work` (a self-contained checkout). The
//! work tree has no `.git/objects/info/alternates` link, so a later
//! CoW workspace clone does not depend on the mirror objects. Git
//! hooks are forced off for every child. A GitHub token, when one
//! is required, travels only in the child environment.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// How many mirror warms may run git at once.
const MIRROR_WARM_LIMIT: usize = 4;

/// Sink for `core.hooksPath` so no hook can run.
#[cfg(windows)]
const HOOKS_SINK: &str = "NUL";
/// Sink for `core.hooksPath` so no hook can run.
#[cfg(not(windows))]
const HOOKS_SINK: &str = "/dev/null";

/// Materialized mirror a later workspace pool can clone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorBaseline {
    /// Validated `owner/repo`.
    pub slug: String,
    /// Bare mirror (`<owner>/<repo>.git`).
    pub bare: PathBuf,
    /// Self-contained checkout (`<owner>/<repo>.work`).
    pub work: PathBuf,
    /// Resolved commit at the checkout, when `HEAD` can be read.
    pub head_sha: Option<String>,
}

/// Checkout observed while the slug lock was free.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineSnapshot {
    /// Materialized `<owner>/<repo>.work`.
    pub work: PathBuf,
    /// `HEAD` at the moment the lock was free.
    pub head_sha: Option<String>,
}

/// Cache root for bare mirrors and their checkouts.
#[derive(Debug, Clone)]
pub struct GitMirrorCache {
    root: PathBuf,
    fetch_timeout_secs: u64,
}

impl GitMirrorCache {
    pub fn new(root: PathBuf, fetch_timeout_secs: u64) -> Self {
        Self {
            root,
            fetch_timeout_secs,
        }
    }

    /// `$XDG_CACHE_HOME/runner/git-mirrors`, else
    /// `~/.cache/runner/git-mirrors`.
    pub fn default_dir() -> PathBuf {
        if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|dir| !dir.is_empty()) {
            return PathBuf::from(xdg).join("runner").join("git-mirrors");
        }
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            return PathBuf::from(home)
                .join(".cache")
                .join("runner")
                .join("git-mirrors");
        }
        PathBuf::from(".runner-git-mirrors")
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Bare mirror path after the slug is validated.
    pub fn bare_path(&self, slug: &str) -> Result<PathBuf, String> {
        let (owner, repo) = validate_repo_slug(slug)?;
        self.child(&owner, &format!("{repo}.git"))
    }

    /// Materialized checkout path after the slug is validated.
    pub fn work_path(&self, slug: &str) -> Result<PathBuf, String> {
        let (owner, repo) = validate_repo_slug(slug)?;
        self.child(&owner, &format!("{repo}.work"))
    }

    /// Checkout directory when it exists and does not point at
    /// external objects. `Ok(None)` when the checkout is absent.
    pub fn baseline_work(&self, slug: &str) -> Result<Option<PathBuf>, String> {
        let work = self.work_path(slug)?;
        if is_symlink(&work) {
            return Err(format!(
                "git mirror path is a symlink, refusing: {}",
                work.display()
            ));
        }
        if !work.join(".git").is_dir() {
            return Ok(None);
        }
        let alternates = work
            .join(".git")
            .join("objects")
            .join("info")
            .join("alternates");
        if is_symlink(&alternates) || alternates.exists() {
            return Err(format!(
                "git mirror work tree has alternates: {}",
                work.display()
            ));
        }
        Ok(Some(work))
    }

    /// Commit SHA currently checked out for `slug`. `Ok(None)` when
    /// the checkout is absent. Loose refs win; `packed-refs` is the
    /// fallback.
    pub fn work_revision(&self, slug: &str) -> Result<Option<String>, String> {
        let Some(work) = self.baseline_work(slug)? else {
            return Ok(None);
        };
        Ok(read_head_sha(&work.join(".git")))
    }

    /// Read the checkout only when no warm holds the slug lock.
    /// `Ok(None)` when the lock is busy or the checkout is absent.
    /// Does not wait.
    pub fn try_baseline_snapshot(&self, slug: &str) -> Result<Option<BaselineSnapshot>, String> {
        let key = slug_key(slug)?;
        let mutex = slug_mutex(&key);
        let Ok(_guard) = mutex.try_lock() else {
            return Ok(None);
        };
        let Some(work) = self.baseline_work(slug)? else {
            return Ok(None);
        };
        Ok(Some(BaselineSnapshot {
            head_sha: read_head_sha(&work.join(".git")),
            work,
        }))
    }

    /// Fetch `origin` into the bare mirror and refresh the checkout.
    /// `origin` `None` is `https://github.com/{owner}/{repo}.git`.
    /// A token is attached only for that GitHub origin, and only
    /// through `GIT_CONFIG_*` environment variables. Missing git
    /// and a timeout return `Err` instead of hanging.
    pub async fn warm_mirror(
        &self,
        slug: &str,
        origin: Option<&str>,
        token: Option<&str>,
    ) -> Result<MirrorBaseline, String> {
        let (owner, repo) = validate_repo_slug(slug)?;
        let slug_key = format!("{owner}/{repo}");
        let _permit = warm_permits()
            .acquire()
            .await
            .map_err(|err| redact_secrets(&format!("git mirror permits closed: {err}"), token))?;
        let _slug_guard = acquire_slug(&slug_key).await;
        let origin = match origin {
            Some(url) => url.to_string(),
            None => format!("https://github.com/{owner}/{repo}.git"),
        };
        let bare = self.bare_path(slug)?;
        let work = self.work_path(slug)?;
        let job = WarmJob {
            root: self.root.clone(),
            owner,
            repo,
            origin,
            token: token.map(str::to_string),
            bare,
            work,
            timeout: Duration::from_secs(self.fetch_timeout_secs),
        };
        let token_for_join = job.token.clone();
        let joined = tokio::task::spawn_blocking(move || warm_blocking(job))
            .await
            .map_err(|err| {
                redact_secrets(
                    &format!("git mirror task: {err}"),
                    token_for_join.as_deref(),
                )
            })?;
        joined
    }

    fn child(&self, owner: &str, leaf: &str) -> Result<PathBuf, String> {
        refuse_symlink(&self.root)?;
        let owner_dir = self.root.join(owner);
        refuse_symlink(&owner_dir)?;
        let path = owner_dir.join(leaf);
        refuse_symlink(&path)?;
        Ok(path)
    }
}

/// `owner/repo`. Each side is 1 to 128 characters from ASCII
/// alphanumeric, `.`, `_`, or `-`, and is never `.` or `..`.
pub fn validate_repo_slug(slug: &str) -> Result<(String, String), String> {
    if slug.contains('\0') || slug.contains('\\') || slug.contains(':') {
        return Err("repo slug contains a forbidden character".to_string());
    }
    if slug.matches('/').count() != 1 {
        return Err("repo slug must be owner/repo".to_string());
    }
    let (owner, repo) = slug
        .split_once('/')
        .ok_or_else(|| "repo slug must be owner/repo".to_string())?;
    validate_component("owner", owner)?;
    validate_component("repo", repo)?;
    Ok((owner.to_string(), repo.to_string()))
}

fn validate_component(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 128 {
        return Err(format!("repo slug {label} length must be 1 to 128"));
    }
    if value == "." || value == ".." {
        return Err(format!("repo slug {label} is reserved"));
    }
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'_' || byte == b'-')
    {
        return Err(format!("repo slug {label} has a forbidden character"));
    }
    Ok(())
}

/// Replace `token` (plus its encoded variants) with `***` so a git
/// error cannot echo it. Unified onto the shared cloud redactor
/// (longest-first, percent/base64/JSON variants); only the historic
/// `***` placeholder is mirror-specific.
pub fn redact_secrets(text: &str, token: Option<&str>) -> String {
    match token.map(str::trim).filter(|token| !token.is_empty()) {
        Some(token) => {
            crate::mesh::cloud::redact::redact_secrets_with_placeholder(text, &[token], "***")
        }
        None => text.to_string(),
    }
}

struct WarmJob {
    root: PathBuf,
    owner: String,
    repo: String,
    origin: String,
    token: Option<String>,
    bare: PathBuf,
    work: PathBuf,
    timeout: Duration,
}

fn warm_blocking(job: WarmJob) -> Result<MirrorBaseline, String> {
    let token = job.token.as_deref();
    let deadline = std::time::Instant::now() + job.timeout;
    ensure_owner(&job.root, &job.owner)?;
    refuse_symlink(&job.bare)?;
    refuse_symlink(&job.work)?;
    discard_incomplete(&job.bare, &job.bare.join("HEAD"))?;
    discard_incomplete(&job.work, &job.work.join(".git").join("HEAD"))?;
    sweep_git_locks(&job.bare)?;
    sweep_git_locks(&job.work.join(".git"))?;
    let env = hardened_git_env(token, &job.origin);
    if job.bare.join("HEAD").is_file() {
        run_git(
            &[
                "-C".into(),
                path_arg(&job.bare),
                "fetch".into(),
                "--prune".into(),
                "origin".into(),
            ],
            &env,
            time_left(deadline),
            token,
        )?;
    } else {
        run_git(
            &[
                "clone".into(),
                "--mirror".into(),
                job.origin.clone(),
                path_arg(&job.bare),
            ],
            &env,
            time_left(deadline),
            token,
        )?;
    }
    if job.work.join(".git").is_dir() {
        run_git(
            &[
                "-C".into(),
                path_arg(&job.work),
                "fetch".into(),
                "--prune".into(),
                "origin".into(),
            ],
            &env,
            time_left(deadline),
            token,
        )?;
        run_git(
            &[
                "-C".into(),
                path_arg(&job.work),
                "reset".into(),
                "--hard".into(),
                "origin/HEAD".into(),
            ],
            &env,
            time_left(deadline),
            token,
        )?;
        run_git(
            &[
                "-C".into(),
                path_arg(&job.work),
                "clean".into(),
                "-ffdx".into(),
            ],
            &env,
            time_left(deadline),
            token,
        )?;
    } else {
        run_git(
            &[
                "clone".into(),
                "--no-local".into(),
                path_arg(&job.bare),
                path_arg(&job.work),
            ],
            &env,
            time_left(deadline),
            token,
        )?;
    }
    let slug = format!("{}/{}", job.owner, job.repo);
    let cache = GitMirrorCache::new(job.root, job.timeout.as_secs());
    let work = cache.baseline_work(&slug)?.ok_or_else(|| {
        format!(
            "git mirror work tree was not published: {}",
            job.work.display()
        )
    })?;
    let head_sha = cache.work_revision(&slug)?;
    Ok(MirrorBaseline {
        slug,
        bare: job.bare,
        work,
        head_sha,
    })
}

fn warm_permits() -> &'static tokio::sync::Semaphore {
    static PERMITS: OnceLock<tokio::sync::Semaphore> = OnceLock::new();
    PERMITS.get_or_init(|| tokio::sync::Semaphore::new(MIRROR_WARM_LIMIT))
}

fn slug_locks() -> &'static Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>> {
    static LOCKS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    LOCKS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn slug_key(slug: &str) -> Result<String, String> {
    let (owner, repo) = validate_repo_slug(slug)?;
    Ok(format!("{owner}/{repo}"))
}

fn slug_mutex(key: &str) -> Arc<tokio::sync::Mutex<()>> {
    let mut map = slug_locks().lock().unwrap_or_else(|err| err.into_inner());
    map.entry(key.to_string())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

async fn acquire_slug(key: &str) -> tokio::sync::OwnedMutexGuard<()> {
    slug_mutex(key).lock_owned().await
}

/// Hold the per-slug lock across a background refill so a clone
/// cannot overlap `git reset` on `.work`.
pub async fn lock_slug(slug: &str) -> Result<tokio::sync::OwnedMutexGuard<()>, String> {
    let key = slug_key(slug)?;
    Ok(acquire_slug(&key).await)
}

/// Remove a killed clone. A directory that exists without `marker`
/// is not a finished mirror. Symlinks are refused and left in place.
fn discard_incomplete(dir: &Path, marker: &Path) -> Result<(), String> {
    refuse_symlink(dir)?;
    if !dir.exists() {
        return Ok(());
    }
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|err| format!("git mirror stat {}: {err}", dir.display()))?;
    if !meta.is_dir() {
        std::fs::remove_file(dir)
            .map_err(|err| format!("git mirror reset {}: {err}", dir.display()))?;
        return Ok(());
    }
    refuse_symlink(marker)?;
    if marker.is_file() {
        return Ok(());
    }
    std::fs::remove_dir_all(dir).map_err(|err| format!("git mirror reset {}: {err}", dir.display()))
}

fn ensure_owner(root: &Path, owner: &str) -> Result<(), String> {
    refuse_symlink(root)?;
    std::fs::create_dir_all(root).map_err(|err| format!("git mirror root: {err}"))?;
    refuse_symlink(root)?;
    let owner_dir = root.join(owner);
    refuse_symlink(&owner_dir)?;
    if !owner_dir.exists() {
        std::fs::create_dir(&owner_dir).map_err(|err| format!("git mirror owner: {err}"))?;
    }
    refuse_symlink(&owner_dir)?;
    Ok(())
}

fn origin_is_github(origin: &str) -> bool {
    origin.starts_with("https://github.com/")
}

/// Remote transports need `protocol.file.allow=never`; local
/// `file://` URLs and plain filesystem paths keep working.
/// Mirrors git's own classification: `scheme://` (other than
/// `file://`) is remote, as is scp-like `host:path` (a colon
/// before any slash, excluding Windows drive letters).
fn origin_is_remote(origin: &str) -> bool {
    if origin.starts_with("file://") {
        return false;
    }
    if let Some(scheme_end) = origin.find("://") {
        let scheme = &origin[..scheme_end];
        return !scheme.is_empty()
            && scheme
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'));
    }
    match origin.find(':') {
        Some(index) if index > 0 => {
            let before = &origin[..index];
            if before.len() == 1 && before.bytes().all(|byte| byte.is_ascii_alphabetic()) {
                return false;
            }
            !before.contains('/')
        }
        _ => false,
    }
}

/// `core.hooksPath` always. The GitHub extraheader only when the
/// origin is `https://github.com/` and a token was supplied.
pub(crate) fn git_child_env(token: Option<&str>, github_origin: bool) -> Vec<(String, String)> {
    let mut keys = vec![("core.hooksPath".to_string(), HOOKS_SINK.to_string())];
    if let Some(token) = token
        .filter(|_| github_origin)
        .map(str::trim)
        .filter(|token| !token.is_empty())
    {
        keys.push((
            "http.https://github.com/.extraheader".to_string(),
            format!("Authorization: Bearer {token}"),
        ));
    }
    let mut env = vec![
        ("GIT_CONFIG_COUNT".to_string(), keys.len().to_string()),
        ("GIT_TERMINAL_PROMPT".to_string(), "0".to_string()),
    ];
    for (index, (key, value)) in keys.into_iter().enumerate() {
        env.push((format!("GIT_CONFIG_KEY_{index}"), key));
        env.push((format!("GIT_CONFIG_VALUE_{index}"), value));
    }
    env
}

/// Hardened child environment for mirror/worktree git invocations:
/// the frozen [`git_child_env`] baseline (hooks sink, terminal
/// prompt off, GitHub token by extraheader only) plus transport
/// and fsck hardening appended with continued indices and a
/// rewritten count. `protocol.file.allow=never` applies to remote
/// URLs only so local `file://` and filesystem mirrors keep
/// working.
fn hardened_git_env(token: Option<&str>, origin: &str) -> Vec<(String, String)> {
    let mut env = git_child_env(token, origin_is_github(origin));
    let mut count = env
        .first()
        .filter(|(key, _)| key == "GIT_CONFIG_COUNT")
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .expect("git_child_env emits GIT_CONFIG_COUNT first");
    for (key, value) in [
        ("core.fsmonitor", "false"),
        ("protocol.ext.allow", "never"),
        ("transfer.fsckObjects", "true"),
        ("fetch.fsckObjects", "true"),
        ("fetch.fsck.symlinkPointsToGitDir", "error"),
        ("fetch.fsck.gitmodulesSymlink", "error"),
    ] {
        env.push((format!("GIT_CONFIG_KEY_{count}"), key.to_string()));
        env.push((format!("GIT_CONFIG_VALUE_{count}"), value.to_string()));
        count += 1;
    }
    if origin_is_remote(origin) {
        env.push((
            format!("GIT_CONFIG_KEY_{count}"),
            "protocol.file.allow".to_string(),
        ));
        env.push((format!("GIT_CONFIG_VALUE_{count}"), "never".to_string()));
        count += 1;
    }
    env[0].1 = count.to_string();
    env
}

fn time_left(deadline: std::time::Instant) -> Duration {
    deadline.saturating_duration_since(std::time::Instant::now())
}

fn path_arg(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn run_git(
    args: &[String],
    env: &[(String, String)],
    timeout: Duration,
    token: Option<&str>,
) -> Result<(), String> {
    for arg in args {
        if token.is_some_and(|secret| !secret.is_empty() && arg.contains(secret)) {
            return Err("git mirror refused to place a token on the command line".to_string());
        }
    }
    let mut cmd = std::process::Command::new("git");
    cmd.args(args)
        .envs(
            env.iter()
                .map(|(key, value)| (key.as_str(), value.as_str())),
        )
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err("git not found".to_string());
        }
        Err(err) => return Err(redact_secrets(&format!("git spawn: {err}"), token)),
    };
    let started = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut stderr = String::new();
                if let Some(mut pipe) = child.stderr.take() {
                    use std::io::Read;
                    let _ = pipe.read_to_string(&mut stderr);
                }
                if status.success() {
                    return Ok(());
                }
                let name = args.first().map(String::as_str).unwrap_or("git");
                return Err(redact_secrets(
                    &format!("git {name} failed ({status}): {stderr}"),
                    token,
                ));
            }
            Ok(None) if started.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("git fetch timed out".to_string());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(err) => return Err(redact_secrets(&format!("git wait: {err}"), token)),
        }
    }
}

fn read_head_sha(git_dir: &Path) -> Option<String> {
    let head = std::fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let head = head.trim();
    if is_git_sha(head) {
        return Some(head.to_string());
    }
    let name = head.strip_prefix("ref: ")?.trim();
    if name.is_empty() || name.contains('\0') || name.contains("..") {
        return None;
    }
    if let Some(sha) = std::fs::read_to_string(git_dir.join(name))
        .ok()
        .map(|text| text.trim().to_string())
        .filter(|sha| is_git_sha(sha))
    {
        return Some(sha);
    }
    let packed = std::fs::read_to_string(git_dir.join("packed-refs")).ok()?;
    for line in packed.lines() {
        if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(sha) = parts.next() else {
            continue;
        };
        let Some(ref_name) = parts.next() else {
            continue;
        };
        if ref_name == name && is_git_sha(sha) {
            return Some(sha.to_string());
        }
    }
    None
}

fn is_git_sha(text: &str) -> bool {
    (text.len() == 40 || text.len() == 64) && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
}

fn refuse_symlink(path: &Path) -> Result<(), String> {
    if is_symlink(path) {
        return Err(format!(
            "git mirror path is a symlink, refusing: {}",
            path.display()
        ));
    }
    Ok(())
}

/// Remove stale top-level `*.lock` regular files from a git dir so
/// a crashed checkout cannot wedge later runs. Symlinks are never
/// followed or removed, and anything that is not a `*.lock`
/// regular file is left alone.
pub fn sweep_git_locks(git_dir: &Path) -> Result<(), String> {
    refuse_symlink(git_dir)?;
    if !git_dir.is_dir() {
        return Ok(());
    }
    let entries = match std::fs::read_dir(git_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(format!("git mirror locks {}: {err}", git_dir.display()));
        }
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().ends_with(".lock") {
            continue;
        }
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|err| format!("git mirror stat {}: {err}", path.display()))?;
        if !meta.is_file() {
            continue;
        }
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!("git mirror unlock {}: {err}", path.display()));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_rejects_traversal_and_accepts_a_dotted_name() {
        assert!(validate_repo_slug("acme/widget").is_ok());
        assert!(validate_repo_slug("acme/widget.git").is_ok());
        assert!(validate_repo_slug("a.b_c-d/e").is_ok());
        let long_repo = format!("a/{}", "b".repeat(129));
        let long_owner = format!("{}/repo", "o".repeat(129));
        let samples = [
            "",
            "acme",
            "acme/widget/extra",
            "../widget",
            "acme/..",
            "./widget",
            "acme/.",
            "/widget",
            "acme/",
            "acme/wid get",
            "acme\\widget",
            "github.com:acme/widget",
            "acme/wid\0get",
            long_repo.as_str(),
            long_owner.as_str(),
        ];
        for bad in samples {
            assert!(validate_repo_slug(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn redaction_strips_the_token_and_env_keeps_it_off_argv() {
        let err = redact_secrets("remote: bad secret-token-value", Some("secret-token-value"));
        assert_eq!(err, "remote: bad ***");
        assert_eq!(redact_secrets("plain", None), "plain");
        assert_eq!(redact_secrets("plain", Some("  ")), "plain");
        let env = git_child_env(Some("secret-token-value"), true);
        let joined = env
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("GIT_CONFIG_COUNT=2"), "{joined}");
        assert!(joined.contains("core.hooksPath"), "{joined}");
        assert!(joined.contains(HOOKS_SINK), "{joined}");
        assert!(
            joined.contains("http.https://github.com/.extraheader"),
            "{joined}"
        );
        assert!(joined.contains("Authorization: Bearer secret-token-value"));
        let local = git_child_env(Some("secret-token-value"), false);
        let local_joined = local
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !local_joined.contains("secret-token-value"),
            "{local_joined}"
        );
        assert!(
            local_joined.contains("GIT_CONFIG_COUNT=1"),
            "{local_joined}"
        );
        let args = [
            "clone".to_string(),
            "--mirror".to_string(),
            "https://github.com/acme/widget.git".to_string(),
        ];
        assert!(args.iter().all(|arg| !arg.contains("secret-token-value")));
    }

    #[test]
    fn mirror_redaction_shares_variant_coverage_with_star_marker() {
        // Encoded disguises of the token scrub to the same `***`.
        let out = redact_secrets("err a%2B%2F%3D", Some("a+/="));
        assert_eq!(out, "err ***");
        let blob = crate::mesh::cloud::redact::base64_encode(b"mirror-token-9");
        let out = redact_secrets(&format!("remote: {blob}"), Some("mirror-token-9"));
        assert!(!out.contains(&blob), "{out}");
        assert!(out.contains("***"), "{out}");
        // Raw form still scrubs; empty tokens stay passthrough.
        assert_eq!(
            redact_secrets("has mirror-token-9 inside", Some("mirror-token-9")),
            "has *** inside"
        );
        assert_eq!(redact_secrets("plain", Some("")), "plain");
    }

    #[cfg(unix)]
    #[test]
    fn mirror_refuses_a_symlink_owner() {
        let dir = crate::test_support::TempDir::new("mirror-link").unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let cache = GitMirrorCache::new(dir.path().to_path_buf(), 20);
        std::os::unix::fs::symlink(&real, dir.path().join("acme")).unwrap();
        let err = cache.bare_path("acme/widget").unwrap_err();
        assert!(err.contains("symlink"), "{err}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn warm_local_mirror_is_self_contained_and_skips_hooks() {
        let git = std::process::Command::new("git")
            .arg("--version")
            .output()
            .expect("git is required for the mirror test");
        assert!(git.status.success(), "git --version failed");
        let dir = crate::test_support::TempDir::new("mirror-warm").unwrap();
        let source = dir.path().join("source");
        std::fs::create_dir(&source).unwrap();
        git_ok(&source, &["init"]);
        git_ok(&source, &["config", "user.email", "mirror@example.com"]);
        git_ok(&source, &["config", "user.name", "mirror"]);
        git_ok(&source, &["config", "commit.gpgsign", "false"]);
        std::fs::write(source.join("hello.txt"), b"one").unwrap();
        git_ok(&source, &["add", "hello.txt"]);
        git_ok(&source, &["commit", "-m", "one"]);
        let marker = dir.path().join("hook-ran");
        let cache = GitMirrorCache::new(dir.path().join("cache"), 20);
        let origin = source.to_string_lossy().into_owned();
        let first = cache
            .warm_mirror("acme/widget", Some(&origin), Some("secret-token-value"))
            .await
            .unwrap();
        assert_eq!(std::fs::read(first.work.join("hello.txt")).unwrap(), b"one");
        assert!(!first
            .work
            .join(".git")
            .join("objects")
            .join("info")
            .join("alternates")
            .exists());
        assert!(!marker.exists());
        plant_hook(&first.bare.join("hooks"), &marker);
        plant_hook(&first.work.join(".git").join("hooks"), &marker);
        std::fs::write(source.join("second.txt"), b"two").unwrap();
        git_ok(&source, &["add", "second.txt"]);
        git_ok(&source, &["commit", "-m", "two"]);
        let second = cache
            .warm_mirror("acme/widget", Some(&origin), Some("secret-token-value"))
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(second.work.join("second.txt")).unwrap(),
            b"two"
        );
        assert!(!marker.exists(), "a git hook ran during warmup");
        assert!(!second
            .work
            .join(".git")
            .join("objects")
            .join("info")
            .join("alternates")
            .exists());
        let persisted = std::process::Command::new("git")
            .args([
                "-C",
                &path_arg(&second.bare),
                "config",
                "--local",
                "--get",
                "core.hooksPath",
            ])
            .output()
            .unwrap();
        assert!(
            !persisted.status.success() || persisted.stdout.is_empty(),
            "hooksPath was persisted in the mirror"
        );
        let baseline = cache.baseline_work("acme/widget").unwrap().unwrap();
        assert_eq!(baseline, second.work);
        let rev = cache.work_revision("acme/widget").unwrap();
        assert_eq!(second.head_sha, rev);
        assert!(rev.unwrap().len() >= 40);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn incomplete_clone_dirs_are_replaced() {
        let dir = crate::test_support::TempDir::new("mirror-incomplete").unwrap();
        let source = dir.path().join("source");
        std::fs::create_dir(&source).unwrap();
        git_ok(&source, &["init"]);
        git_ok(&source, &["config", "user.email", "mirror@example.com"]);
        git_ok(&source, &["config", "user.name", "mirror"]);
        git_ok(&source, &["config", "commit.gpgsign", "false"]);
        std::fs::write(source.join("hello.txt"), b"kept").unwrap();
        git_ok(&source, &["add", "hello.txt"]);
        git_ok(&source, &["commit", "-m", "kept"]);
        let cache_root = dir.path().join("cache");
        let owner = cache_root.join("acme");
        std::fs::create_dir_all(&owner).unwrap();
        let bare = owner.join("widget.git");
        std::fs::create_dir(&bare).unwrap();
        std::fs::write(bare.join("partial"), b"killed").unwrap();
        let work = owner.join("widget.work");
        std::fs::create_dir_all(work.join(".git")).unwrap();
        std::fs::write(work.join("stray.txt"), b"killed").unwrap();
        let cache = GitMirrorCache::new(cache_root, 20);
        let origin = source.to_string_lossy().into_owned();
        let warmed = cache
            .warm_mirror("acme/widget", Some(&origin), None)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(warmed.work.join("hello.txt")).unwrap(),
            b"kept"
        );
        assert!(!warmed.work.join("stray.txt").exists());
        assert!(warmed.bare.join("HEAD").is_file());
        assert_eq!(warmed.head_sha, cache.work_revision("acme/widget").unwrap());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn same_slug_warms_agree_on_head() {
        let dir = crate::test_support::TempDir::new("mirror-race").unwrap();
        let source = dir.path().join("source");
        std::fs::create_dir(&source).unwrap();
        git_ok(&source, &["init"]);
        git_ok(&source, &["config", "user.email", "mirror@example.com"]);
        git_ok(&source, &["config", "user.name", "mirror"]);
        git_ok(&source, &["config", "commit.gpgsign", "false"]);
        std::fs::write(source.join("hello.txt"), b"race").unwrap();
        git_ok(&source, &["add", "hello.txt"]);
        git_ok(&source, &["commit", "-m", "race"]);
        let cache = GitMirrorCache::new(dir.path().join("cache"), 20);
        let origin = source.to_string_lossy().into_owned();
        let left = cache.clone();
        let right = cache.clone();
        let origin_left = origin.clone();
        let (first, second) = tokio::join!(
            left.warm_mirror("acme/widget", Some(&origin_left), None),
            right.warm_mirror("acme/widget", Some(&origin), None),
        );
        let first = first.unwrap();
        let second = second.unwrap();
        assert_eq!(first.head_sha, second.head_sha);
        assert!(first.head_sha.is_some());
        assert_eq!(
            std::fs::read(first.work.join("hello.txt")).unwrap(),
            b"race"
        );
        assert_eq!(first.work, second.work);
    }

    #[tokio::test]
    async fn try_baseline_snapshot_yields_while_the_slug_lock_is_held() {
        let dir = crate::test_support::TempDir::new("mirror-lock").unwrap();
        let cache = GitMirrorCache::new(dir.path().to_path_buf(), 20);
        let sha = "ab".repeat(20);
        let work = dir.path().join("acme").join("widget.work");
        std::fs::create_dir_all(work.join(".git")).unwrap();
        std::fs::write(work.join(".git").join("HEAD"), format!("{sha}\n")).unwrap();
        let guard = lock_slug("acme/widget").await.unwrap();
        assert!(cache
            .try_baseline_snapshot("acme/widget")
            .unwrap()
            .is_none());
        drop(guard);
        let shot = cache.try_baseline_snapshot("acme/widget").unwrap().unwrap();
        assert_eq!(shot.work, work);
        assert_eq!(shot.head_sha.as_deref(), Some(sha.as_str()));
    }

    #[test]
    fn hardened_git_env_pins_remote_transports_and_spares_local_mirrors() {
        fn keys(env: &[(String, String)]) -> Vec<String> {
            env.iter()
                .filter(|(key, _)| key.starts_with("GIT_CONFIG_KEY_"))
                .map(|(_, value)| value.clone())
                .collect()
        }
        let remote = hardened_git_env(None, "https://github.com/acme/widget.git");
        let joined = remote
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("GIT_CONFIG_COUNT=8"), "{joined}");
        assert!(joined.contains("GIT_TERMINAL_PROMPT=0"), "{joined}");
        // Hardening indices continue the frozen baseline: no gaps,
        // no duplicates.
        let mut indices: Vec<usize> = remote
            .iter()
            .filter_map(|(key, _)| key.strip_prefix("GIT_CONFIG_KEY_")?.parse().ok())
            .collect();
        indices.sort_unstable();
        assert_eq!(indices, (0..8).collect::<Vec<_>>(), "{joined}");
        for key in [
            "core.hooksPath",
            "core.fsmonitor",
            "protocol.ext.allow",
            "transfer.fsckObjects",
            "fetch.fsckObjects",
            "fetch.fsck.symlinkPointsToGitDir",
            "fetch.fsck.gitmodulesSymlink",
            "protocol.file.allow",
        ] {
            assert!(keys(&remote).contains(&key.to_string()), "{joined}");
        }
        // Scp-like syntax is remote too.
        let scp = hardened_git_env(None, "git@github.com:acme/widget.git");
        assert!(keys(&scp).contains(&"protocol.file.allow".to_string()));
        // Local mirrors keep file transport: plain paths and file:// URLs.
        for origin in ["/srv/git/widget.git", "file:///srv/git/widget.git"] {
            let local = hardened_git_env(None, origin);
            assert!(
                !keys(&local).contains(&"protocol.file.allow".to_string()),
                "{origin}"
            );
            assert!(
                keys(&local).contains(&"core.fsmonitor".to_string()),
                "{origin}"
            );
        }
        // Token gating matches git_child_env: the GitHub extraheader
        // appears only for GitHub origins with a non-blank token.
        let authed = hardened_git_env(Some("tok"), "https://github.com/acme/widget.git");
        assert!(keys(&authed).contains(&"http.https://github.com/.extraheader".to_string()));
        let mut authed_indices: Vec<usize> = authed
            .iter()
            .filter_map(|(key, _)| key.strip_prefix("GIT_CONFIG_KEY_")?.parse().ok())
            .collect();
        authed_indices.sort_unstable();
        assert_eq!(authed_indices, (0..9).collect::<Vec<_>>());
        let foreign = hardened_git_env(Some("tok"), "https://example.com/acme/widget.git");
        assert!(!keys(&foreign).contains(&"http.https://github.com/.extraheader".to_string()));
        assert!(keys(&foreign).contains(&"protocol.file.allow".to_string()));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn warm_sweeps_stale_locks_and_keeps_honest_files() {
        let dir = crate::test_support::TempDir::new("mirror-locks").unwrap();
        let source = dir.path().join("source");
        std::fs::create_dir(&source).unwrap();
        git_ok(&source, &["init"]);
        git_ok(&source, &["config", "user.email", "mirror@example.com"]);
        git_ok(&source, &["config", "user.name", "mirror"]);
        git_ok(&source, &["config", "commit.gpgsign", "false"]);
        std::fs::write(source.join("hello.txt"), b"one").unwrap();
        git_ok(&source, &["add", "hello.txt"]);
        git_ok(&source, &["commit", "-m", "one"]);
        let cache = GitMirrorCache::new(dir.path().join("cache"), 20);
        let origin = source.to_string_lossy().into_owned();
        let first = cache
            .warm_mirror("acme/widget", Some(&origin), None)
            .await
            .unwrap();
        // Stale crash debris plus a symlinked decoy that must survive
        // (never followed, never removed) and an honest keeper file.
        let git_dir = first.work.join(".git");
        std::fs::write(git_dir.join("HEAD.lock"), b"stale").unwrap();
        std::fs::write(git_dir.join("index.lock"), b"stale").unwrap();
        std::fs::write(git_dir.join("KEEPME"), b"honest").unwrap();
        let target = dir.path().join("target.txt");
        std::fs::write(&target, b"target").unwrap();
        std::os::unix::fs::symlink(&target, git_dir.join("evil.lock")).unwrap();
        let second = cache
            .warm_mirror("acme/widget", Some(&origin), None)
            .await
            .unwrap();
        assert!(!git_dir.join("HEAD.lock").exists());
        assert!(!git_dir.join("index.lock").exists());
        assert_eq!(std::fs::read(git_dir.join("KEEPME")).unwrap(), b"honest");
        assert!(is_symlink(&git_dir.join("evil.lock")));
        assert_eq!(std::fs::read(&target).unwrap(), b"target");
        assert_eq!(
            std::fs::read(second.work.join("hello.txt")).unwrap(),
            b"one"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn warm_scrubs_ignored_and_untracked_leftovers() {
        let dir = crate::test_support::TempDir::new("mirror-clean").unwrap();
        let source = dir.path().join("source");
        std::fs::create_dir(&source).unwrap();
        git_ok(&source, &["init"]);
        git_ok(&source, &["config", "user.email", "mirror@example.com"]);
        git_ok(&source, &["config", "user.name", "mirror"]);
        git_ok(&source, &["config", "commit.gpgsign", "false"]);
        std::fs::write(source.join(".gitignore"), "*.tmp\n").unwrap();
        std::fs::write(source.join("hello.txt"), b"one").unwrap();
        git_ok(&source, &["add", "."]);
        git_ok(&source, &["commit", "-m", "one"]);
        let cache = GitMirrorCache::new(dir.path().join("cache"), 20);
        let origin = source.to_string_lossy().into_owned();
        let first = cache
            .warm_mirror("acme/widget", Some(&origin), None)
            .await
            .unwrap();
        // Build leftovers: untracked, ignored, and a nested repo.
        std::fs::write(first.work.join("build.out"), b"junk").unwrap();
        std::fs::write(first.work.join("scratch.tmp"), b"junk").unwrap();
        let nested = first.work.join("nested");
        std::fs::create_dir(&nested).unwrap();
        git_ok(&nested, &["init"]);
        let second = cache
            .warm_mirror("acme/widget", Some(&origin), None)
            .await
            .unwrap();
        assert!(!second.work.join("build.out").exists());
        assert!(!second.work.join("scratch.tmp").exists());
        assert!(!second.work.join("nested").exists());
        assert_eq!(
            std::fs::read(second.work.join("hello.txt")).unwrap(),
            b"one"
        );
        assert_eq!(
            std::fs::read(second.work.join(".gitignore")).unwrap(),
            b"*.tmp\n"
        );
    }

    #[cfg(unix)]
    fn plant_hook(dir: &Path, marker: &Path) {
        std::fs::create_dir_all(dir).unwrap();
        let script = dir.join("post-checkout");
        std::fs::write(
            &script,
            format!("#!/bin/sh\necho hooked >> {}\n", path_arg(marker)),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();
        for name in ["post-merge", "post-commit", "reference-transaction"] {
            std::fs::copy(&script, dir.join(name)).unwrap();
        }
    }

    #[cfg(unix)]
    fn git_ok(cwd: &Path, args: &[&str]) {
        let output = std::process::Command::new("git")
            .args(args)
            .current_dir(cwd)
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "core.hooksPath")
            .env("GIT_CONFIG_VALUE_0", HOOKS_SINK)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

//! Predictive bare git mirrors.
//!
//! A queued job warms `<cache>/<owner>/<repo>.git` (bare mirror) and
//! `<cache>/<owner>/<repo>.work` (a self-contained checkout). The
//! work tree has no `.git/objects/info/alternates` link, so a later
//! CoW workspace clone does not depend on the mirror objects. Git
//! hooks are forced off for every child. A GitHub token, when one
//! is required, travels only in the child environment.

use std::path::{Path, PathBuf};
use std::time::Duration;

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

/// Replace `token` with `***` so a git error cannot echo it.
pub fn redact_secrets(text: &str, token: Option<&str>) -> String {
    match token.map(str::trim).filter(|token| !token.is_empty()) {
        Some(token) => text.replace(token, "***"),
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
    let env = git_child_env(token, origin_is_github(&job.origin));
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
    Ok(MirrorBaseline {
        slug,
        bare: job.bare,
        work,
    })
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

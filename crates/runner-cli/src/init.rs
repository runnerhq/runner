//! Host onboarding (`runner init`): write config, seed layout, store secrets.
//!
//! All filesystem locations arrive as explicit paths so tests stay hermetic
//! (no `$HOME` reads here); `main.rs` resolves the real defaults. Existing
//! configs merge (never clobber), an unparsable config is refused, secrets
//! go to the 0600 env store, and report text never contains secret values.

use std::path::{Path, PathBuf};

use runner_core::auth::{ProviderSlot, TokenStore};
use runner_core::config::RunnerConfig;

/// Onboarding inputs with explicit output paths.
#[derive(Debug, Clone)]
pub struct InitOptions {
    pub org: Option<String>,
    /// Repository slug (`owner/name`) for coordinator queue polling.
    pub repo: Option<String>,
    /// GitHub token: stored in the env file, never printed.
    pub token: Option<String>,
    pub config_path: PathBuf,
    pub env_path: PathBuf,
    pub cache_dir: PathBuf,
}

/// What `run_init` did, plus operator next steps.
#[derive(Debug, Clone)]
pub struct InitReport {
    pub config_path: PathBuf,
    pub created_config: bool,
    pub changes: Vec<String>,
    pub next_steps: Vec<String>,
}

/// Split an `owner/name` slug; both parts must be non-empty.
pub fn parse_repo_slug(raw: &str) -> Result<(String, String), String> {
    let slug = raw.trim();
    let invalid = || format!("invalid --repo {raw:?}: expected owner/name (e.g. acme/web)");
    let (owner, name) = slug.split_once('/').ok_or_else(invalid)?;
    let (owner, name) = (owner.trim(), name.trim());
    if owner.is_empty() || name.is_empty() || name.contains('/') {
        return Err(invalid());
    }
    Ok((owner.to_string(), name.to_string()))
}

fn non_empty(value: &Option<String>) -> Option<String> {
    value
        .as_ref()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Reject ASCII control characters (`\n`, `\r`, `\0`, …) in a
/// config-bound value: they would smuggle extra TOML directives
/// or terminal escapes into written files and reports.
pub fn validate_no_control_chars(value: &str, field: &str) -> Result<(), String> {
    if value.bytes().any(|b| b.is_ascii_control()) {
        return Err(format!("{field} must not contain control characters"));
    }
    Ok(())
}

/// Inspect one onboarding target without dereferencing links:
/// missing paths report `Ok(false)`, symlinks and wrong file
/// types fail closed, everything else reports `Ok(true)`.
pub fn check_regular_leaf_or_absent(
    path: &Path,
    expect_dir: bool,
    what: &str,
) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("cannot inspect {what} {}: {e}", path.display())),
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(format!("{what} is a symlink, refusing: {}", path.display()))
        }
        Ok(meta) if expect_dir && !meta.file_type().is_dir() => Err(format!(
            "{what} is not a directory, refusing: {}",
            path.display()
        )),
        Ok(meta) if !expect_dir && !meta.file_type().is_file() => Err(format!(
            "{what} is not a regular file, refusing: {}",
            path.display()
        )),
        Ok(_) => Ok(true),
    }
}

/// Write/merge config, store the token, seed the cache dir. Fails closed:
/// validation and parsing happen before any write.
pub fn run_init(opts: &InitOptions) -> Result<InitReport, String> {
    // Validate everything before touching the filesystem.
    let repo = match non_empty(&opts.repo) {
        Some(slug) => Some(parse_repo_slug(&slug)?),
        None => None,
    };
    if let Some((owner, name)) = repo.as_ref() {
        validate_no_control_chars(owner, "repo owner")?;
        validate_no_control_chars(name, "repo name")?;
    }
    let org = non_empty(&opts.org);
    if let Some(org) = org.as_ref() {
        validate_no_control_chars(org, "org")?;
    }
    let token = non_empty(&opts.token);

    // Symlink-aware target checks: `Path::exists` follows links
    // (and lies about dangling ones), so the checked `existed`
    // boolean drives the merge-vs-create branch below.
    let existed = check_regular_leaf_or_absent(&opts.config_path, false, "config file")?;
    check_regular_leaf_or_absent(&opts.env_path, false, "env file")?;
    check_regular_leaf_or_absent(&opts.cache_dir, true, "cache dir")?;
    let mut changes = Vec::new();
    if existed {
        // Table merge keeps unknown sections (`[custom_extension]`, …).
        // `RunnerConfig` validation happens before the write.
        changes.extend(RunnerConfig::merge_init_document(
            &opts.config_path,
            org.as_deref(),
            repo.as_ref()
                .map(|(owner, name)| (owner.as_str(), name.as_str())),
        )?);
    } else {
        let mut config = RunnerConfig::default();
        if let Some(org) = org {
            changes.push(format!("set org = {org}"));
            config.org = Some(org);
        }
        if let Some((owner, name)) = repo {
            changes.push(format!("set coordinator repository = {owner}/{name}"));
            config.coordinator.repo_owner = Some(owner);
            config.coordinator.repo_name = Some(name);
        }
        config
            .save_to(&opts.config_path)
            .map_err(|e| format!("write {}: {e}", opts.config_path.display()))?;
    }

    if let Some(secret) = token {
        TokenStore::new(opts.env_path.clone())
            .set_token(ProviderSlot::Github, &secret)
            .map_err(|e| format!("store github token: {e}"))?;
        changes.push(format!(
            "stored github token in {} (value never shown)",
            opts.env_path.display()
        ));
    }

    std::fs::create_dir_all(&opts.cache_dir)
        .map_err(|e| format!("create {}: {e}", opts.cache_dir.display()))?;

    let token_present = TokenStore::new(opts.env_path.clone()).has_token(ProviderSlot::Github);
    let mut next_steps = vec![
        "runner start  # launch the coordinator".to_string(),
        "runner dashboard  # open the local console".to_string(),
        "runner exec --help".to_string(),
        "runner machine --help".to_string(),
    ];
    if token_present {
        next_steps.push("runner auth status  # verify stored credentials".to_string());
    } else {
        next_steps.push("runner auth github --token <T>  # optional GitHub CI setup".to_string());
    }
    next_steps.push("runner service install  # run the daemon under systemd".to_string());
    next_steps.push("runner doctor  # verify host readiness".to_string());
    if let Some(home) = std::env::var_os("HOME") {
        let bin = std::path::PathBuf::from(home).join(".local/bin");
        if !std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).any(|p| p == bin) {
            next_steps.push(
                r#"Add ~/.local/bin to PATH: export PATH="$HOME/.local/bin:$PATH""#.to_string(),
            );
        }
    }

    Ok(InitReport {
        config_path: opts.config_path.clone(),
        created_config: !existed,
        changes,
        next_steps,
    })
}

/// Render a human-readable report (text-only; outside the schema freeze).
pub fn render_report(report: &InitReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("initialized {}\n", report.config_path.display()));
    if report.changes.is_empty() {
        out.push_str("config already up to date (no changes)\n");
    } else {
        for change in &report.changes {
            out.push_str(&format!("  + {change}\n"));
        }
    }
    out.push_str("next steps:\n");
    for step in &report.next_steps {
        out.push_str(&format!("  - {step}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_slugs_split_and_reject() {
        assert_eq!(
            parse_repo_slug("acme/web").unwrap(),
            ("acme".to_string(), "web".to_string())
        );
        assert_eq!(
            parse_repo_slug("  acme/web  ").unwrap(),
            ("acme".to_string(), "web".to_string())
        );
        for bad in ["noslash", "a/b/c", "/name", "owner/", "", "  "] {
            let err = parse_repo_slug(bad).unwrap_err();
            assert!(err.contains("owner/name"), "slug {bad:?}: {err}");
        }
    }

    #[test]
    fn report_renders_changes_and_next_steps() {
        let report = InitReport {
            config_path: PathBuf::from("/tmp/x/config.toml"),
            created_config: true,
            changes: vec!["set org = acme".to_string()],
            next_steps: vec!["runner doctor".to_string()],
        };
        let rendered = render_report(&report);
        // `Path::display` renders native separators (backslashes on
        // Windows), so expect exactly what the platform prints.
        let expect_path = report.config_path.display().to_string();
        assert!(rendered.contains(&expect_path), "{rendered}");
        assert!(rendered.contains("set org = acme"), "{rendered}");
        assert!(rendered.contains("runner doctor"), "{rendered}");

        let idle = InitReport {
            changes: Vec::new(),
            ..report
        };
        assert!(render_report(&idle).contains("already up to date"));
    }

    use runner_core::test_support::TempDir;

    fn init_opts(dir: &std::path::Path) -> InitOptions {
        InitOptions {
            org: Some("acme".to_string()),
            repo: Some("acme/web".to_string()),
            token: None,
            config_path: dir.join("config.toml"),
            env_path: dir.join("env"),
            cache_dir: dir.join("cache"),
        }
    }

    #[test]
    fn control_chars_fail_before_touching_disk() {
        assert!(validate_no_control_chars("acme", "org").is_ok());
        assert!(validate_no_control_chars("acme-web_2.0", "org").is_ok());
        for hostile in ["ac\nme", "ac\rme", "ac\0me", "ac\x1bme", "ac\x7fme"] {
            assert!(
                validate_no_control_chars(hostile, "org").is_err(),
                "{hostile:?} must be rejected"
            );
        }
        let dir = TempDir::new("init-control").unwrap();
        let mut opts = init_opts(dir.path());
        opts.org = Some("ac\nme".to_string());
        assert!(run_init(&opts).is_err());
        opts.org = Some("acme".to_string());
        opts.repo = Some("ac\tme/web".to_string());
        assert!(run_init(&opts).is_err());
        // Nothing was written anywhere.
        assert!(!opts.config_path.exists());
        assert!(!opts.env_path.exists());
        assert!(!opts.cache_dir.exists());
    }

    #[test]
    fn leaf_check_reports_absence_and_refuses_wrong_types() {
        let dir = TempDir::new("init-leaf").unwrap();
        assert!(!check_regular_leaf_or_absent(&dir.path().join("absent"), false, "leaf").unwrap());
        assert!(!check_regular_leaf_or_absent(&dir.path().join("absent"), true, "leaf").unwrap());
        let file = dir.path().join("file");
        std::fs::write(&file, "x").unwrap();
        assert!(check_regular_leaf_or_absent(&file, false, "leaf").unwrap());
        assert!(check_regular_leaf_or_absent(&file, true, "leaf").is_err());
        assert!(check_regular_leaf_or_absent(dir.path(), true, "leaf").unwrap());
        assert!(check_regular_leaf_or_absent(dir.path(), false, "leaf").is_err());
    }

    #[test]
    fn wrong_type_targets_fail_closed() {
        let dir = TempDir::new("init-wrongtype").unwrap();
        // cache_dir occupied by a file: refused, nothing written.
        let opts = init_opts(dir.path());
        std::fs::write(&opts.cache_dir, "blocker").unwrap();
        assert!(run_init(&opts).is_err());
        assert!(!opts.config_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_targets_fail_closed_without_modifying() {
        let dir = TempDir::new("init-symlink").unwrap();
        let target = dir.path().join("victim.toml");
        std::fs::write(&target, "untouched = true\n").unwrap();
        // Live symlinked config: refused, target byte-identical.
        let opts = init_opts(dir.path());
        std::os::unix::fs::symlink(&target, &opts.config_path).unwrap();
        let err = run_init(&opts).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "untouched = true\n"
        );
        assert!(!opts.env_path.exists());
        assert!(!opts.cache_dir.exists());
        // Dangling symlinked config: refused (never created through).
        std::fs::remove_file(&opts.config_path).unwrap();
        let dangling_target = dir.path().join("never-created.toml");
        std::os::unix::fs::symlink(&dangling_target, &opts.config_path).unwrap();
        let err = run_init(&opts).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert!(!dangling_target.exists());
        // Symlinked env and cache dir: refused just the same.
        std::fs::remove_file(&opts.config_path).unwrap();
        std::os::unix::fs::symlink(&target, &opts.env_path).unwrap();
        let err = run_init(&opts).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert!(!opts.config_path.exists());
        std::fs::remove_file(&opts.env_path).unwrap();
        std::os::unix::fs::symlink(&target, &opts.cache_dir).unwrap();
        let err = run_init(&opts).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert!(!opts.config_path.exists());
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "untouched = true\n"
        );
    }
}

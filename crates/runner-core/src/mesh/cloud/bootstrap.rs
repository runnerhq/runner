//! Opt-in cloud-init bootstrap: render a validated POSIX join
//! script into provider user-data so burst nodes join the mesh on
//! first boot.
//!
//! Everything rendered here is untrusted-operator input until
//! validated: every interpolated value is rejected on shell
//! metacharacters and whitespace before it reaches the template,
//! and every interpolation is single-quoted (single-quote itself
//! is rejected, so a value can never break out of quoting).

use serde::{Deserialize, Serialize};

/// Environment carrying the ephemeral mesh join secret. Never
/// stored in TOML: the pool reads it at construction, and the
/// rendered script is the only place it travels.
pub const JOIN_TOKEN_ENV: &str = "RUNNER_CLOUD_JOIN_TOKEN";

fn default_idle_shutdown_mins() -> u32 {
    5
}

/// `[cloud.bootstrap]`: opt-in auto-join for burst nodes.
/// Disabled by default — an explicit `enabled = true` plus a
/// join token is required before any provision call carries
/// user-data.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CloudBootstrapConfig {
    /// Master switch (default `false`: strictly opt-in).
    #[serde(default)]
    pub enabled: bool,
    /// Coordinator `host:port` for join-announce.
    #[serde(default)]
    pub coordinator_url: String,
    /// Coordinator WireGuard public key (base64, 32 bytes).
    #[serde(default)]
    pub coordinator_pubkey: String,
    /// Pinned release (`None` = this crate's version). Always
    /// strict `X.Y.Z` so the download URL cannot be steered.
    #[serde(default)]
    pub release_version: Option<String>,
    /// Idle minutes before the worker exits for shutdown.
    /// Carried in the script for the worker (inert today: no
    /// worker flag consumes it yet); validated as a plain
    /// integer so it can never inject.
    #[serde(default = "default_idle_shutdown_mins")]
    pub idle_shutdown_mins: u32,
    /// Extra node labels. Validated like every other input and
    /// recorded in the script header (inert today: `join`
    /// accepts no labels yet); each label must be a single
    /// shell-safe word.
    #[serde(default)]
    pub extra_labels: Vec<String>,
}

impl Default for CloudBootstrapConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            coordinator_url: String::new(),
            coordinator_pubkey: String::new(),
            release_version: None,
            idle_shutdown_mins: default_idle_shutdown_mins(),
            extra_labels: Vec::new(),
        }
    }
}

/// Rendered bootstrap payload: the user-data script plus the
/// join secret it embeds (both must reach `redact_secrets` on
/// every provision error path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedBootstrap {
    pub user_data: String,
    pub join_token: String,
}

/// Reject empty values, whitespace, and shell metacharacters.
/// Single-quote is rejected so a value can never break out of
/// the template's single-quoting; `$` is rejected wholesale
/// (`$()`, `$VAR`, and `${VAR}` all expand, so listing only
/// `$()` would miss two live forms).
fn check_shell_safe(field: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("bootstrap {field} must not be empty"));
    }
    if value.chars().any(|ch| ch.is_whitespace()) {
        return Err(format!("bootstrap {field} must not contain whitespace"));
    }
    const FORBIDDEN: &[char] = &['\'', '"', '`', '$', ';', '|', '&', '<', '>'];
    if let Some(bad) = value.chars().find(|ch| FORBIDDEN.contains(ch)) {
        return Err(format!(
            "bootstrap {field} must not contain shell metacharacter {bad:?}"
        ));
    }
    Ok(())
}

/// Strict `X.Y.Z`: exactly three dot-separated all-digit parts.
fn check_version(field: &str, value: &str) -> Result<(), String> {
    let parts: Vec<&str> = value.split('.').collect();
    let strict = parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    if strict {
        Ok(())
    } else {
        Err(format!(
            "bootstrap {field} must be strict X.Y.Z, got {value:?}"
        ))
    }
}

/// Coordinator endpoint grammar, mirroring `runner join`
/// (`host:port`, port 1-65535) so a bad endpoint fails here —
/// before billing starts — instead of on the node.
fn check_coordinator_url(value: &str) -> Result<(), String> {
    check_shell_safe("coordinator_url", value)?;
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| "bootstrap coordinator_url must be host:port".to_string())?;
    if host.trim().is_empty() {
        return Err("bootstrap coordinator_url host is empty".to_string());
    }
    let port: u16 = port
        .parse()
        .map_err(|_| "bootstrap coordinator_url port must be 1-65535".to_string())?;
    if port == 0 {
        return Err("bootstrap coordinator_url port must be 1-65535".to_string());
    }
    Ok(())
}

/// Render the cloud-init join script. Every input is validated
/// before interpolation; any failure refuses the render (the
/// pool then fails the provision — no unbootstrapped node is
/// ever launched when bootstrap is on).
pub fn render_cloud_init_script(
    config: &CloudBootstrapConfig,
    worker_name: &str,
    join_token: &str,
    is_gpu: bool,
) -> Result<String, String> {
    check_shell_safe("worker_name", worker_name)?;
    check_shell_safe("join_token", join_token)?;
    check_coordinator_url(&config.coordinator_url)?;
    check_shell_safe("coordinator_pubkey", &config.coordinator_pubkey)?;
    if !crate::mesh::peer::valid_public_key(&config.coordinator_pubkey) {
        return Err("bootstrap coordinator_pubkey is not a valid base64 WireGuard key".to_string());
    }
    let version = config
        .release_version
        .clone()
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
    check_version("release_version", &version)?;
    for label in &config.extra_labels {
        check_shell_safe("extra_labels entry", label)?;
    }
    let kind = if is_gpu { "gpu" } else { "cpu" };
    let labels = if config.extra_labels.is_empty() {
        "none".to_string()
    } else {
        config.extra_labels.join(",")
    };
    let idle = config.idle_shutdown_mins;
    let coordinator = config.coordinator_url.as_str();
    let pubkey = config.coordinator_pubkey.as_str();
    // Single-quoted interpolations only (all validated above);
    // `$VAR` form except the download base, which renders the
    // strict version inline so no shell expansion can restyle it.
    // Tarball layout mirrors release.yml: `runner-v<V>-<target>/`
    // stage dir holding the `runner` binary plus docs.
    Ok(format!(
        "#!/bin/sh\n\
        # runner cloud bootstrap: worker '{worker_name}' ({kind}), release {version}.\n\
        # Labels: {labels}. Idle shutdown after {idle} min without jobs.\n\
        set -eu\n\
        RUNNER_IDLE_SHUTDOWN_MINS='{idle}'\n\
        RUNNER_EXTRA_LABELS='{labels}'\n\
        WORKER='{worker_name}'\n\
        VERSION='{version}'\n\
        BASE='https://github.com/runnerhq/runner/releases/download/v{version}'\n\
        ARCH=\"$(uname -m)\"\n\
        case \"$ARCH\" in\n\
        \tx86_64) TARGET='x86_64-unknown-linux-gnu' ;;\n\
        \taarch64|arm64) TARGET='aarch64-unknown-linux-gnu' ;;\n\
        \t*) echo \"runner: unsupported arch $ARCH\" >&2; exit 1 ;;\n\
        esac\n\
        STAGE=\"runner-v$VERSION-$TARGET\"\n\
        TARBALL=\"$STAGE.tar.gz\"\n\
        cd /tmp\n\
        curl -fsSL -o \"$TARBALL\" \"$BASE/$TARBALL\"\n\
        curl -fsSL -o \"$TARBALL.sha256\" \"$BASE/$TARBALL.sha256\"\n\
        sha256sum -c \"$TARBALL.sha256\"\n\
        tar -xzf \"$TARBALL\"\n\
        rm -f \"$TARBALL\" \"$TARBALL.sha256\"\n\
        cd \"$STAGE\"\n\
        if ./runner join '{join_token}' --coordinator '{coordinator}' --coordinator-pubkey '{pubkey}' --origin managed-cloud; then\n\
        \tset +e\n\
        \t./runner start --strict\n\
        \tCODE=$?\n\
        \tset -e\n\
        else\n\
        \tCODE=$?\n\
        fi\n\
        rm -f ./runner\n\
        echo \"runner: worker $WORKER exited ($CODE); shutting down\" >&2\n\
        shutdown -h now || poweroff -f || exit $CODE\n",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 32 zero bytes: decodes, so `valid_public_key` accepts it.
    const PUBKEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    fn config() -> CloudBootstrapConfig {
        CloudBootstrapConfig {
            enabled: true,
            coordinator_url: "coord.example:8443".to_string(),
            coordinator_pubkey: PUBKEY.to_string(),
            release_version: None,
            idle_shutdown_mins: 5,
            extra_labels: Vec::new(),
        }
    }

    #[test]
    fn defaults_are_opt_in_with_five_minute_idle() {
        let parsed: CloudBootstrapConfig = serde_json::from_str("{}").unwrap();
        assert!(!parsed.enabled);
        assert_eq!(parsed.idle_shutdown_mins, 5);
        assert_eq!(parsed, CloudBootstrapConfig::default());
    }

    #[test]
    fn render_emits_join_start_verify_and_shutdown() {
        let script = render_cloud_init_script(&config(), "worker-1", "join-token-1", false)
            .expect("valid inputs render");
        assert!(script.starts_with("#!/bin/sh\n"), "{script}");
        assert!(script.contains("\nset -eu\n"), "{script}");
        assert!(
            script.contains(&format!("release {}", env!("CARGO_PKG_VERSION"))),
            "{script}"
        );
        assert!(
            script.contains("curl -fsSL -o \"$TARBALL\" \"$BASE/$TARBALL\""),
            "{script}"
        );
        assert!(
            script.contains("sha256sum -c \"$TARBALL.sha256\""),
            "{script}"
        );
        assert!(script.contains("tar -xzf \"$TARBALL\""), "{script}");
        assert!(
            script.contains(
                "./runner join 'join-token-1' --coordinator 'coord.example:8443' \
                 --coordinator-pubkey 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='"
            ),
            "{script}"
        );
        assert!(script.contains("./runner start --strict"), "{script}");
        assert!(
            script.contains("shutdown -h now || poweroff -f"),
            "{script}"
        );
        assert!(script.contains("(cpu)"), "{script}");
        let gpu = render_cloud_init_script(&config(), "worker-1", "join-token-1", true).unwrap();
        assert!(gpu.contains("(gpu)"), "{gpu}");
    }

    #[test]
    fn render_pins_an_explicit_release() {
        let mut cfg = config();
        cfg.release_version = Some("2.24.0".to_string());
        let script = render_cloud_init_script(&cfg, "worker-1", "tok", false).unwrap();
        assert!(script.contains("VERSION='2.24.0'"), "{script}");
    }

    #[test]
    fn render_rejects_injection_and_malformed_inputs() {
        let cfg = config();
        // Every forbidden character class, in every free-text field.
        for hostile in [
            "a b", "a\nb", "a\rb", "a'b", "a\"b", "a`b", "a$(b)", "a$b", "a;b", "a|b", "a&b",
            "a<b", "a>b", "",
        ] {
            assert!(
                render_cloud_init_script(&cfg, hostile, "tok", false).is_err(),
                "worker {hostile:?}"
            );
            assert!(
                render_cloud_init_script(&cfg, "worker-1", hostile, false).is_err(),
                "token {hostile:?}"
            );
            let mut bad = cfg.clone();
            bad.coordinator_url = hostile.to_string();
            assert!(
                render_cloud_init_script(&bad, "worker-1", "tok", false).is_err(),
                "url {hostile:?}"
            );
            let mut bad = cfg.clone();
            bad.coordinator_pubkey = hostile.to_string();
            assert!(
                render_cloud_init_script(&bad, "worker-1", "tok", false).is_err(),
                "pubkey {hostile:?}"
            );
            let mut bad = cfg.clone();
            bad.extra_labels = vec![hostile.to_string()];
            assert!(
                render_cloud_init_script(&bad, "worker-1", "tok", false).is_err(),
                "label {hostile:?}"
            );
        }
        // Coordinator grammar mirrors `runner join` (host:port).
        for bad_url in ["no-port", ":8443", "host:0", "host:abc", "host:99999"] {
            let mut bad = cfg.clone();
            bad.coordinator_url = bad_url.to_string();
            assert!(
                render_cloud_init_script(&bad, "worker-1", "tok", false).is_err(),
                "url {bad_url:?}"
            );
        }
        // Pubkey must decode to 32 bytes.
        let mut bad = cfg.clone();
        bad.coordinator_pubkey = "not-a-key".to_string();
        assert!(render_cloud_init_script(&bad, "worker-1", "tok", false).is_err());
        // Version is strict X.Y.Z.
        for bad_version in ["1.2", "v1.2.3", "1.2.3.4", "1.x.0", "1..0", ""] {
            let mut bad = cfg.clone();
            bad.release_version = Some(bad_version.to_string());
            assert!(
                render_cloud_init_script(&bad, "worker-1", "tok", false).is_err(),
                "version {bad_version:?}"
            );
        }
    }

    #[test]
    fn download_base_renders_version_inline_with_no_shell_expansion() {
        let mut cfg = config();
        cfg.release_version = Some("2.24.0".to_string());
        let script = render_cloud_init_script(&cfg, "worker-1", "tok", false).unwrap();
        assert!(
            script.contains("BASE='https://github.com/runnerhq/runner/releases/download/v2.24.0'"),
            "{script}"
        );
        // The download base carries no `$VERSION`: the strict
        // version is render-time text there, never
        // shell-expandable (local STAGE/TARBALL names still
        // derive from the shell variable — no URL steers them).
        let base = script
            .lines()
            .find(|line| line.starts_with("BASE="))
            .expect("BASE line");
        assert!(!base.contains("$VERSION"), "{script}");
        assert!(!base.contains("${VERSION}"), "{script}");
    }

    #[test]
    fn shutdown_tail_runs_with_errexit_off() {
        let script = render_cloud_init_script(&config(), "worker-1", "tok", false).unwrap();
        // errexit drops BEFORE start runs (a bare `set +e`
        // after `CODE=$?` would never execute: `set -eu`
        // aborts on the failing `start` line first).
        let plus_e = script.find("set +e").expect("errexit guard");
        let start = script.find("./runner start --strict").expect("start");
        let code = script.find("CODE=$?").expect("exit capture");
        let shutdown = script.find("shutdown -h now").expect("shutdown");
        assert!(
            plus_e < start && start < code && code < shutdown,
            "{script}"
        );
        // Both join and start failures still reach cleanup.
        assert!(script.contains("if ./runner join 'tok'"), "{script}");
    }

    #[cfg(unix)]
    #[test]
    fn rendered_script_parses_under_bin_sh() {
        if !std::path::Path::new("/bin/sh").exists() {
            return;
        }
        for gpu in [false, true] {
            let script =
                render_cloud_init_script(&config(), "worker-1", "tok", gpu).expect("renders");
            let dir = std::env::temp_dir().join(format!(
                "runner-bootstrap-check-{}-{gpu}",
                std::process::id()
            ));
            std::fs::write(&dir, &script).expect("write check script");
            let checked = std::process::Command::new("/bin/sh")
                .arg("-n")
                .arg(&dir)
                .output()
                .expect("run sh -n");
            std::fs::remove_file(&dir).ok();
            assert!(
                checked.status.success(),
                "gpu={gpu}: {}",
                String::from_utf8_lossy(&checked.stderr)
            );
        }
    }
}

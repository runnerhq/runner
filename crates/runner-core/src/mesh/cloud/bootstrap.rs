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

/// Strict upper bound on the rendered user-data script (bytes).
/// Provider user-data fields cap near 16 KiB; refusing here fails
/// the provision before billing instead of launching a node whose
/// bootstrap was silently truncated.
pub const MAX_USER_DATA_BYTES: usize = 16_384;

fn default_idle_shutdown_mins() -> u32 {
    5
}

fn default_require_imdsv2() -> bool {
    true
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
    /// Pinned tarball digest for `x86_64` (exact 64-hex when
    /// present). A pin for the boot arch is embedded in the
    /// script and verified directly instead of trusting a
    /// same-origin `.sha256` sidecar file.
    #[serde(default)]
    pub sha256_x86_64: Option<String>,
    /// Pinned tarball digest for `aarch64` (exact 64-hex when
    /// present). Same semantics as [`Self::sha256_x86_64`].
    #[serde(default)]
    pub sha256_aarch64: Option<String>,
    /// Alternate artifact mirror root (`https://` anywhere, or
    /// `http://` loopback for tests). `None` keeps the default
    /// release download base.
    #[serde(default)]
    pub artifact_base_url: Option<String>,
    /// Request instance metadata isolation (token-based metadata
    /// only, single-hop responses) on drivers that support
    /// metadata options. Fail-safe default `true`.
    #[serde(default = "default_require_imdsv2")]
    pub require_imdsv2: bool,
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
            sha256_x86_64: None,
            sha256_aarch64: None,
            artifact_base_url: None,
            require_imdsv2: default_require_imdsv2(),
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
    /// Carry-through of [`CloudBootstrapConfig::require_imdsv2`]
    /// so drivers that support metadata options can isolate the
    /// instance metadata service without re-reading config.
    pub require_imdsv2: bool,
}

/// Reject empty values, whitespace, and shell metacharacters.
/// Single-quote is rejected so a value can never break out of
/// the template's single-quoting; `$` is rejected wholesale
/// (`$()`, `$VAR`, and `${VAR}` all expand, so listing only
/// `$()` would miss two live forms). Glob (`*?[]~`), subshell
/// (`()`), escape (`\`), and comment (`#`) characters are
/// rejected too: every interpolation stays a literal word even
/// if a future template line drops its quoting.
fn check_shell_safe(field: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("bootstrap {field} must not be empty"));
    }
    if value.chars().any(|ch| ch.is_whitespace()) {
        return Err(format!("bootstrap {field} must not contain whitespace"));
    }
    const FORBIDDEN: &[char] = &[
        '\'', '"', '`', '$', ';', '|', '&', '<', '>', '\\', '#', '(', ')', '*', '?', '[', ']', '~',
    ];
    if let Some(bad) = value.chars().find(|ch| FORBIDDEN.contains(ch)) {
        return Err(format!(
            "bootstrap {field} must not contain shell metacharacter {bad:?}"
        ));
    }
    Ok(())
}

/// Reject a leading `-` so the value can never be mistaken for a
/// command-line flag where it reaches `join` argument position.
fn check_no_leading_dash(field: &str, value: &str) -> Result<(), String> {
    if value.starts_with('-') {
        return Err(format!("bootstrap {field} must not start with '-'"));
    }
    Ok(())
}

/// Pinned digests are exactly 64 hex chars (either case; the
/// renderer lowercases before embedding so every shell-side
/// verifier compares one canonical form).
fn check_sha256_pin(field: &str, value: &str) -> Result<(), String> {
    let valid = value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit());
    if valid {
        Ok(())
    } else {
        Err(format!("bootstrap {field} must be exactly 64 hex chars"))
    }
}

/// Mirror roots must be shell-safe and either `https://` (any
/// host) or `http://` loopback (tests only). Anything else fails
/// closed so artifacts are never fetched over cleartext WAN.
fn check_artifact_base_url(value: &str) -> Result<(), String> {
    check_shell_safe("artifact_base_url", value)?;
    if let Some(rest) = value.strip_prefix("https://") {
        let host = rest.split(['/', ':']).next().unwrap_or("");
        if host.is_empty() {
            return Err("bootstrap artifact_base_url https:// URL has no host".to_string());
        }
        return Ok(());
    }
    for prefix in ["http://127.0.0.1", "http://localhost"] {
        if let Some(rest) = value.strip_prefix(prefix) {
            if rest.is_empty() || rest.starts_with('/') || rest.starts_with(':') {
                return Ok(());
            }
        }
    }
    Err(
        "bootstrap artifact_base_url must be https:// or loopback http://127.0.0.1|localhost"
            .to_string(),
    )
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
/// (`host:port` or bracketed `[ipv6]:port`, port 1-65535) so a
/// bad endpoint fails here — before billing starts — instead of
/// on the node. Bracketed literals parse on their own path (the
/// brackets are structural, not shell metacharacters);
/// unbracketed values with a colon must use the bracketed form.
fn check_coordinator_url(value: &str) -> Result<(), String> {
    if let Some(rest) = value.strip_prefix('[') {
        let (host, port) = rest.split_once("]:").ok_or_else(|| {
            "bootstrap coordinator_url must be host:port or [ipv6]:port".to_string()
        })?;
        if host.trim().is_empty() {
            return Err("bootstrap coordinator_url host is empty".to_string());
        }
        if !host
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return Err(
                "bootstrap coordinator_url bracketed host must be a literal ip".to_string(),
            );
        }
        return check_coordinator_port(port);
    }
    check_shell_safe("coordinator_url", value)?;
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| "bootstrap coordinator_url must be host:port".to_string())?;
    if host.trim().is_empty() {
        return Err("bootstrap coordinator_url host is empty".to_string());
    }
    if host.contains(':') {
        return Err("bootstrap coordinator_url ipv6 must use [ipv6]:port".to_string());
    }
    check_coordinator_port(port)
}

/// Shared port half of [`check_coordinator_url`]: 1-65535.
fn check_coordinator_port(port: &str) -> Result<(), String> {
    let parsed: u16 = port
        .parse()
        .map_err(|_| "bootstrap coordinator_url port must be 1-65535".to_string())?;
    if parsed == 0 {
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
    check_no_leading_dash("worker_name", worker_name)?;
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
        check_no_leading_dash("extra_labels entry", label)?;
    }
    if let Some(pin) = config.sha256_x86_64.as_deref() {
        check_sha256_pin("sha256_x86_64", pin)?;
    }
    if let Some(pin) = config.sha256_aarch64.as_deref() {
        check_sha256_pin("sha256_aarch64", pin)?;
    }
    if let Some(mirror) = config.artifact_base_url.as_deref() {
        check_artifact_base_url(mirror)?;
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
    // Tarball layout mirrors the release flow: `runner-v<V>-<target>/`
    // stage dir holding the `runner` binary plus docs.
    let base = match config.artifact_base_url.as_deref() {
        Some(mirror) => format!("{}/v{version}", mirror.trim_end_matches('/')),
        None => format!("https://github.com/runnerhq/runner/releases/download/v{version}"),
    };
    // Canonical lowercase so every shell-side verifier compares
    // one form; empty when unpinned (the script then fetches the
    // sidecar checksum file for that arch instead).
    let pin_x86 = config
        .sha256_x86_64
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let pin_aarch = config
        .sha256_aarch64
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    // Hermetic staging: everything below downloads and extracts
    // under `$STAGE_ROOT` (mode 0700 via `umask 077`), and the
    // `trap` wipes that root — tarballs, sidecars, extracted
    // tree, residual binaries — on every exit path, including
    // early failure under `set -e`. Fetch and verify each carry
    // minimal-image fallbacks (`wget`; `shasum`, `openssl`).
    let script = format!(
        "#!/bin/sh\n\
        # runner cloud bootstrap: worker '{worker_name}' ({kind}), release {version}.\n\
        # Labels: {labels}. Idle shutdown after {idle} min without jobs.\n\
        set -eu\n\
        umask 077\n\
        export RUNNER_IDLE_SHUTDOWN_MINS='{idle}'\n\
        export RUNNER_EXTRA_LABELS='{labels}'\n\
        WORKER='{worker_name}'\n\
        VERSION='{version}'\n\
        BASE='{base}'\n\
        STAGE_ROOT=\"$(mktemp -d /tmp/runner-boot.XXXXXX)\"\n\
        cleanup() {{\n\
        \trm -rf \"$STAGE_ROOT\" || true\n\
        }}\n\
        trap cleanup EXIT INT TERM\n\
        fetch() {{\n\
        \tURL=\"$1\"\n\
        \tOUT=\"$2\"\n\
        \tif command -v curl >/dev/null 2>&1; then\n\
        \t\tcurl -fsSL --retry 3 -o \"$OUT\" \"$URL\"\n\
        \telif command -v wget >/dev/null 2>&1; then\n\
        \t\twget -q -O \"$OUT\" \"$URL\"\n\
        \telse\n\
        \t\techo 'runner: need curl or wget to fetch artifacts' >&2\n\
        \t\treturn 1\n\
        \tfi\n\
        }}\n\
        verify() {{\n\
        \tFILE=\"$1\"\n\
        \tWANT=\"$2\"\n\
        \tif command -v sha256sum >/dev/null 2>&1; then\n\
        \t\techo \"$WANT  $FILE\" | sha256sum -c -\n\
        \telif command -v shasum >/dev/null 2>&1; then\n\
        \t\techo \"$WANT  $FILE\" | shasum -a 256 -c -\n\
        \telif command -v openssl >/dev/null 2>&1; then\n\
        \t\tACTUAL=\"$(openssl dgst -sha256 \"$FILE\")\"\n\
        \t\tACTUAL=\"${{ACTUAL##* }}\"\n\
        \t\tif [ \"$ACTUAL\" != \"$WANT\" ]; then\n\
        \t\t\techo 'runner: checksum mismatch' >&2\n\
        \t\t\treturn 1\n\
        \t\tfi\n\
        \telse\n\
        \t\techo 'runner: need sha256sum, shasum, or openssl to verify artifacts' >&2\n\
        \t\treturn 1\n\
        \tfi\n\
        }}\n\
        ARCH=\"$(uname -m)\"\n\
        case \"$ARCH\" in\n\
        \tx86_64) TARGET='x86_64-unknown-linux-gnu'; EXPECTED='{pin_x86}' ;;\n\
        \taarch64|arm64) TARGET='aarch64-unknown-linux-gnu'; EXPECTED='{pin_aarch}' ;;\n\
        \t*) echo \"runner: unsupported arch $ARCH\" >&2; exit 1 ;;\n\
        esac\n\
        STAGE=\"runner-v$VERSION-$TARGET\"\n\
        TARBALL=\"$STAGE.tar.gz\"\n\
        cd \"$STAGE_ROOT\"\n\
        fetch \"$BASE/$TARBALL\" \"$TARBALL\"\n\
        if [ -z \"$EXPECTED\" ]; then\n\
        \tfetch \"$BASE/$TARBALL.sha256\" \"$TARBALL.sha256\"\n\
        \tEXPECTED=\"\"\n\
        \tread -r EXPECTED REST < \"$TARBALL.sha256\" || true\n\
        fi\n\
        verify \"$TARBALL\" \"$EXPECTED\"\n\
        tar --no-same-owner --no-same-permissions -xzf \"$TARBALL\"\n\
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
    );
    if script.len() > MAX_USER_DATA_BYTES {
        return Err(format!(
            "bootstrap rendered script is {} bytes, over the {MAX_USER_DATA_BYTES}-byte cap",
            script.len()
        ));
    }
    Ok(script)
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
            sha256_x86_64: None,
            sha256_aarch64: None,
            artifact_base_url: None,
            require_imdsv2: true,
        }
    }

    #[test]
    fn defaults_are_opt_in_with_five_minute_idle() {
        let parsed: CloudBootstrapConfig = serde_json::from_str("{}").unwrap();
        assert!(!parsed.enabled);
        assert_eq!(parsed.idle_shutdown_mins, 5);
        assert!(parsed.require_imdsv2);
        assert!(parsed.sha256_x86_64.is_none());
        assert!(parsed.sha256_aarch64.is_none());
        assert!(parsed.artifact_base_url.is_none());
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
        assert!(script.contains("umask 077"), "{script}");
        assert!(
            script.contains("STAGE_ROOT=\"$(mktemp -d /tmp/runner-boot.XXXXXX)\""),
            "{script}"
        );
        assert!(script.contains("trap cleanup EXIT INT TERM"), "{script}");
        assert!(
            script.contains("curl -fsSL --retry 3 -o \"$OUT\" \"$URL\""),
            "{script}"
        );
        assert!(script.contains("sha256sum -c -"), "{script}");
        assert!(
            script.contains("tar --no-same-owner --no-same-permissions -xzf \"$TARBALL\""),
            "{script}"
        );
        assert!(!script.contains("cd /tmp"), "{script}");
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
            "a<b", "a>b", "a\\b", "a#b", "a(b", "a)b", "a*b", "a?b", "a[b", "a]b", "a~b", "",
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
        for bad_url in [
            "no-port",
            ":8443",
            "host:0",
            "host:abc",
            "host:99999",
            "fd00::1:8443",
            "[::1]",
            "[::1]:0",
            "[::1]:abc",
            "[]:8443",
            "[not a host]:8443",
            "[::1]:8443:extra",
        ] {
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
    fn cleanup_trap_wipes_the_stage_root_on_every_exit_path() {
        let script = render_cloud_init_script(&config(), "worker-1", "tok", false).unwrap();
        let cleanup = script.find("cleanup() {").expect("cleanup fn");
        let wipe = script.find("rm -rf \"$STAGE_ROOT\"").expect("stage wipe");
        let trap = script.find("trap cleanup EXIT INT TERM").expect("trap");
        let fetch = script
            .find("fetch \"$BASE/$TARBALL\"")
            .expect("first fetch");
        assert!(cleanup < wipe && wipe < trap && trap < fetch, "{script}");
        // No predictable shared dir: staging is hermetic per boot.
        assert!(!script.contains("cd /tmp"), "{script}");
        assert!(script.contains("cd \"$STAGE_ROOT\""), "{script}");
    }

    #[test]
    fn fetch_and_verify_carry_minimal_image_fallbacks() {
        let script = render_cloud_init_script(&config(), "worker-1", "tok", false).unwrap();
        assert!(script.contains("curl -fsSL --retry 3"), "{script}");
        assert!(script.contains("wget -q -O"), "{script}");
        assert!(script.contains("sha256sum -c -"), "{script}");
        assert!(script.contains("shasum -a 256 -c -"), "{script}");
        assert!(script.contains("openssl dgst -sha256"), "{script}");
    }

    #[test]
    fn pinned_hashes_embed_per_arch_and_reject_malformed_pins() {
        let pin_x86 = "a".repeat(64);
        let pin_aarch = "B".repeat(64);
        let mut cfg = config();
        cfg.sha256_x86_64 = Some(pin_x86.clone());
        cfg.sha256_aarch64 = Some(pin_aarch.clone());
        let script = render_cloud_init_script(&cfg, "worker-1", "tok", false).unwrap();
        // Pins render inline (canonical lowercase) per arch branch.
        assert!(
            script.contains(&format!("EXPECTED='{pin_x86}'")),
            "{script}"
        );
        assert!(
            script.contains(&format!("EXPECTED='{}'", pin_aarch.to_lowercase())),
            "{script}"
        );
        let short = "a".repeat(63);
        let long = "a".repeat(65);
        let non_hex = "g".repeat(64);
        for bad_pin in ["", "abc", short.as_str(), long.as_str(), non_hex.as_str()] {
            let mut bad = config();
            bad.sha256_x86_64 = Some(bad_pin.to_string());
            assert!(
                render_cloud_init_script(&bad, "worker-1", "tok", false).is_err(),
                "x86_64 pin {bad_pin:?}"
            );
            let mut bad = config();
            bad.sha256_aarch64 = Some(bad_pin.to_string());
            assert!(
                render_cloud_init_script(&bad, "worker-1", "tok", false).is_err(),
                "aarch64 pin {bad_pin:?}"
            );
        }
    }

    #[test]
    fn custom_mirror_must_be_https_or_loopback() {
        for (mirror, base) in [
            (
                "https://mirror.example/artifacts",
                "BASE='https://mirror.example/artifacts/v2.24.0'",
            ),
            (
                "https://mirror.example:8443/artifacts/",
                "BASE='https://mirror.example:8443/artifacts/v2.24.0'",
            ),
            (
                "http://127.0.0.1:8080/mirror",
                "BASE='http://127.0.0.1:8080/mirror/v2.24.0'",
            ),
            (
                "http://localhost/mirror",
                "BASE='http://localhost/mirror/v2.24.0'",
            ),
        ] {
            let mut cfg = config();
            cfg.release_version = Some("2.24.0".to_string());
            cfg.artifact_base_url = Some(mirror.to_string());
            let script = render_cloud_init_script(&cfg, "worker-1", "tok", false).unwrap();
            assert!(script.contains(base), "{script}");
        }
        for bad_mirror in [
            "http://mirror.example/artifacts",
            "http://127.0.0.1.evil.example/artifacts",
            "http://localhost.evil.example/artifacts",
            "ftp://mirror.example/artifacts",
            "https://",
            "https:///no-host",
            "mirror.example/artifacts",
            "https://mirror.example/a b",
            "https://mirror.example/a$b",
        ] {
            let mut bad = config();
            bad.artifact_base_url = Some(bad_mirror.to_string());
            assert!(
                render_cloud_init_script(&bad, "worker-1", "tok", false).is_err(),
                "mirror {bad_mirror:?}"
            );
        }
    }

    #[test]
    fn leading_dash_is_rejected_in_worker_name_and_labels() {
        let cfg = config();
        assert!(render_cloud_init_script(&cfg, "-worker", "tok", false).is_err());
        assert!(render_cloud_init_script(&cfg, "-", "tok", false).is_err());
        let mut bad = cfg.clone();
        bad.extra_labels = vec!["-gpu".to_string()];
        assert!(render_cloud_init_script(&bad, "worker-1", "tok", false).is_err());
        let mut bad = cfg.clone();
        bad.extra_labels = vec!["gpu".to_string(), "-x".to_string()];
        assert!(render_cloud_init_script(&bad, "worker-1", "tok", false).is_err());
        // Interior dashes are fine.
        let mut ok = cfg.clone();
        ok.extra_labels = vec!["gpu-a100".to_string()];
        assert!(render_cloud_init_script(&ok, "worker-1", "tok", false).is_ok());
    }

    #[test]
    fn bracketed_ipv6_coordinator_renders_verbatim() {
        let mut cfg = config();
        cfg.coordinator_url = "[::1]:8443".to_string();
        let script = render_cloud_init_script(&cfg, "worker-1", "tok", false).unwrap();
        assert!(script.contains("--coordinator '[::1]:8443'"), "{script}");
        let mut cfg = config();
        cfg.coordinator_url = "[fd00::1]:443".to_string();
        let script = render_cloud_init_script(&cfg, "worker-1", "tok", false).unwrap();
        assert!(script.contains("--coordinator '[fd00::1]:443'"), "{script}");
    }

    #[test]
    fn oversize_scripts_fail_before_billing() {
        assert_eq!(MAX_USER_DATA_BYTES, 16_384);
        let baseline = render_cloud_init_script(&config(), "worker-1", "tok", false).unwrap();
        assert!(baseline.len() <= MAX_USER_DATA_BYTES, "{}", baseline.len());
        let mut cfg = config();
        cfg.extra_labels = vec!["label".repeat(3_000)];
        let err = render_cloud_init_script(&cfg, "worker-1", "tok", false).unwrap_err();
        assert!(err.contains("over the 16384-byte cap"), "{err}");
    }

    #[test]
    fn idle_and_labels_are_exported_for_the_worker() {
        let mut cfg = config();
        cfg.idle_shutdown_mins = 12;
        cfg.extra_labels = vec!["gpu".to_string(), "zone-a".to_string()];
        let script = render_cloud_init_script(&cfg, "worker-1", "tok", false).unwrap();
        assert!(
            script.contains("export RUNNER_IDLE_SHUTDOWN_MINS='12'"),
            "{script}"
        );
        assert!(
            script.contains("export RUNNER_EXTRA_LABELS='gpu,zone-a'"),
            "{script}"
        );
        assert!(script.contains("--origin managed-cloud"), "{script}");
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

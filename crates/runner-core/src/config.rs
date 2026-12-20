//! Host configuration, RBAC policies, and spend caps.
//!
//! Super Admin controls live in `~/.config/runner/config.toml` (written
//! with `0600`: it may hold the mesh signing secret and cloud tokens).

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Super Admin cloud spend policy + provider credentials.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CloudPolicy {
    /// Maximum monthly cloud spend in USD (AI agents can never exceed).
    #[serde(default = "default_max_spend")]
    pub max_monthly_spend: f64,
    /// DigitalOcean personal access token (optional: enables DO bursting).
    #[serde(default)]
    pub digitalocean_token: Option<String>,
    /// Render.com API key (optional: enables Render bursting).
    #[serde(default)]
    pub render_token: Option<String>,
    /// Render workspace owner id (required alongside `render_token`).
    #[serde(default)]
    pub render_owner_id: Option<String>,
    /// Hetzner non-secret shape. The token is `RUNNER_HETZNER_TOKEN`.
    #[serde(default)]
    pub hetzner: crate::mesh::cloud::hetzner::HetznerConfig,
    /// AWS non-secret shape. Credentials stay in the environment.
    #[serde(default)]
    pub aws: crate::mesh::cloud::aws::AwsConfig,
    /// GCP non-secret shape. The token is `RUNNER_GCP_ACCESS_TOKEN`.
    #[serde(default)]
    pub gcp: crate::mesh::cloud::gcp::GcpConfig,
    /// Azure non-secret shape. The token is `RUNNER_AZURE_ACCESS_TOKEN`.
    #[serde(default)]
    pub azure: crate::mesh::cloud::azure::AzureConfig,
    /// Generic burst webhook. The secret is `RUNNER_CLOUD_WEBHOOK_SECRET`.
    #[serde(default)]
    pub webhook: crate::mesh::cloud::webhook::WebhookConfig,
    /// Opt in to GPU bursting (default `false`: GPU jobs that
    /// cannot place locally or on peers wait instead of
    /// spending). Even when set, bursting needs configured
    /// `[[cloud.<provider>.gpu_profiles]]` plus pre-approved
    /// spend.
    #[serde(default)]
    pub allow_gpu_burst: bool,
    /// Maximum hourly USD rate for one GPU worker (`None` =
    /// uncapped, the spend cap still binds). Profiles above
    /// this rate never route.
    #[serde(default)]
    pub max_gpu_hourly_rate_usd: Option<f64>,
    /// Opt-in cloud-init auto-join for burst nodes
    /// (`[cloud.bootstrap]`, default disabled).
    #[serde(default)]
    pub bootstrap: crate::mesh::cloud::bootstrap::CloudBootstrapConfig,
}

fn default_max_spend() -> f64 {
    0.0
}

impl Default for CloudPolicy {
    fn default() -> Self {
        Self {
            max_monthly_spend: default_max_spend(),
            digitalocean_token: None,
            render_token: None,
            render_owner_id: None,
            hetzner: crate::mesh::cloud::hetzner::HetznerConfig::default(),
            aws: crate::mesh::cloud::aws::AwsConfig::default(),
            gcp: crate::mesh::cloud::gcp::GcpConfig::default(),
            azure: crate::mesh::cloud::azure::AzureConfig::default(),
            webhook: crate::mesh::cloud::webhook::WebhookConfig::default(),
            allow_gpu_burst: false,
            max_gpu_hourly_rate_usd: None,
            bootstrap: crate::mesh::cloud::bootstrap::CloudBootstrapConfig::default(),
        }
    }
}

/// Mesh identity: HMAC signing secret for invitation tokens.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct MeshConfig {
    /// Hex-encoded 32-byte secret. Generated on first `mesh invite`.
    #[serde(default)]
    pub secret: Option<String>,
    /// This node's WireGuard private key (base64). Generated on first
    /// `mesh invite` (coordinator) or `join` (peer); the 0600 config
    /// file is its only store — it is never printed after generation.
    #[serde(default)]
    pub node_key: Option<String>,
    /// UDP port for the WAN peer transport. `None` (default) disables
    /// the listener entirely; set it to federate (direct/LAN peers).
    #[serde(default)]
    pub peer_port: Option<u16>,
    /// Coordinator `host:port` for join-announce (joiner side, from
    /// `runner join --coordinator`). Unset on pure coordinators.
    #[serde(default)]
    pub coordinator: Option<String>,
    /// Coordinator WireGuard public key (joiner side, from
    /// `runner join --coordinator-pubkey`). Unset on pure coordinators.
    #[serde(default)]
    pub coordinator_pubkey: Option<String>,
    /// Invitation token (joiner side, stored at join for re-announce;
    /// 0600 file). Expires per its TTL; re-join afterwards.
    #[serde(default)]
    pub join_token: Option<String>,
    /// STUN `host:port` servers for NAT reflexive discovery. `None`
    /// (default) uses the built-in Google + Cloudflare pair; an
    /// explicit empty list disables STUN (observed-source routing
    /// still works; same-subnet dialing still works).
    #[serde(default)]
    pub stun_servers: Option<Vec<String>>,
    /// Addresses the SSRF filter must still allow. Empty means no
    /// exceptions. Omitted from serialized config when empty so older
    /// files stay unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stun_allowlist: Vec<String>,
    /// Coordinator HTTP relay bind (`IP:port`). Unset disables the
    /// listener. Cleartext: loopback or a TLS terminator in front.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_listen: Option<String>,
    /// Joiner relay base URL (`http` or `https`, no path). Unset
    /// keeps UDP-only federation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    /// Joiner-side physical-host id override (from
    /// `runner join --attach-host`; a WSL2 guest pins the Windows
    /// host id here so both share one 5-PC slot). Unset means the
    /// OS machine id is sensed at announce time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    /// Joiner-side provenance (from `runner join --origin`;
    /// persisted so restarts keep announcing it). Burst images
    /// join as `ManagedCloud`.
    #[serde(
        default,
        skip_serializing_if = "crate::mesh::proto::NodeOrigin::is_own_hardware"
    )]
    pub node_origin: crate::mesh::proto::NodeOrigin,
    /// Coordinator-side idle eviction: peers (any origin) unseen
    /// for this long are dropped ahead of slot counting, so
    /// replaced laptops free 5-PC slots. `None` (default) never
    /// evicts; evicted peers re-join with a fresh invite.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_idle_ttl_secs: Option<u64>,
}

/// Donor caps applied when this host serves foreign jobs.
/// `max_vram_mb` is optional (absent = unsensed/uncapped legacy
/// configs still parse).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DonorConfig {
    pub max_cores: u32,
    pub max_ram_mb: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_vram_mb: Option<u64>,
}

/// Persisted WAN peer record (written by `runner join`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRecord {
    pub node_id: String,
    pub public_key: String,
    #[serde(default)]
    pub endpoint: Option<String>,
    pub max_cores: u32,
    pub max_ram_mb: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_vram_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    /// Peer-claimed GPU SKU slugs (parsed from `gpu-sku:<slug>`
    /// announce tokens): routing hints for `gpu-<sku>` pins,
    /// re-verified live at admission. Absent on pre-S records.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gpu_skus: Vec<String>,
    /// Peer-claimed discrete card count (parsed from the
    /// `gpu-count:<N>` announce token): routing hint for
    /// `gpu-count-N` pins, re-verified live at admission.
    /// Absent on pre-S records (which route as one card).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_count: Option<u32>,
    #[serde(default = "default_peer_status")]
    pub status: String,
    /// Stable physical-host id for 5-PC slot dedup (shared by a
    /// Windows host and its WSL2 guest via `--attach-host`).
    /// Absent on pre-L2 records, which key by `node_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    /// Burst nodes are `ManagedCloud` (exempt from the personal
    /// cap); everything else is own hardware.
    #[serde(
        default,
        skip_serializing_if = "crate::mesh::proto::NodeOrigin::is_own_hardware"
    )]
    pub node_origin: crate::mesh::proto::NodeOrigin,
    /// Last accepted announce (unix secs); `None` on pre-L2
    /// records, which are never idle-evicted until re-stamped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_unix: Option<u64>,
}

fn default_peer_status() -> String {
    "joining".to_string()
}

/// Coordinator queue polling + dispatch policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CoordinatorConfig {
    /// Repository owner for queue polling (requires `repo_name`).
    #[serde(default)]
    pub repo_owner: Option<String>,
    /// Repository name for queue polling.
    #[serde(default)]
    pub repo_name: Option<String>,
    /// Poll cadence in seconds.
    #[serde(default = "default_poll_secs")]
    pub poll_secs: u64,
    /// Launch sandboxes for routed jobs (off = log routing only).
    #[serde(default)]
    pub auto_dispatch: bool,
    /// GitHub runner group id for JIT issuance (1 = Default).
    #[serde(default = "default_runner_group")]
    pub runner_group_id: u64,
    /// Worker package version to cache.
    #[serde(default = "default_worker_version")]
    pub worker_version: String,
    /// Expected SHA-256 of the worker archive. Also read from
    /// `RUNNER_WORKER_SHA256` when this is empty.
    #[serde(default)]
    pub worker_sha256: Option<String>,
    /// Download a worker version that has no pinned digest. Logs a warning.
    #[serde(default)]
    pub allow_unverified_worker: bool,
    /// Maximum execution duration for a single job before supervisor kill.
    #[serde(default = "default_job_timeout_mins")]
    pub job_timeout_mins: u64,
    /// Fleet-wide job selection default: `best-fit` (lowest-qualifying
    /// node/device first), `max-headroom` (roomiest first), or
    /// `local-first` (local when it qualifies). Per-job `policy-*`
    /// labels override this; unset means `best-fit`.
    #[serde(default)]
    pub selection_policy: crate::mesh::peer::SelectionPolicy,
}

fn default_poll_secs() -> u64 {
    15
}

fn default_runner_group() -> u64 {
    1
}

fn default_worker_version() -> String {
    "2.338.2".to_string()
}

fn default_job_timeout_mins() -> u64 {
    60
}

impl Default for CoordinatorConfig {
    fn default() -> Self {
        Self {
            repo_owner: None,
            repo_name: None,
            poll_secs: default_poll_secs(),
            auto_dispatch: false,
            runner_group_id: default_runner_group(),
            worker_version: default_worker_version(),
            worker_sha256: None,
            allow_unverified_worker: false,
            job_timeout_mins: default_job_timeout_mins(),
            selection_policy: crate::mesh::peer::SelectionPolicy::default(),
        }
    }
}

/// Native GitLab CI runner settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GitlabConfig {
    #[serde(default = "default_false")]
    pub enabled: bool,
    #[serde(default = "default_gitlab_url")]
    pub url: String,
    #[serde(default)]
    pub runner_token: String,
    #[serde(default = "default_gitlab_poll_secs")]
    pub poll_secs: u64,
    #[serde(default = "default_gitlab_tags")]
    pub tags: Vec<String>,
}

fn default_false() -> bool {
    false
}

fn default_true() -> bool {
    true
}

fn default_gitlab_url() -> String {
    "https://gitlab.com".to_string()
}

fn default_gitlab_poll_secs() -> u64 {
    10
}

fn default_gitlab_tags() -> Vec<String> {
    vec![
        "zero-freeze".to_string(),
        "linux".to_string(),
        "runner".to_string(),
    ]
}

impl Default for GitlabConfig {
    fn default() -> Self {
        Self {
            enabled: default_false(),
            url: default_gitlab_url(),
            runner_token: String::new(),
            poll_secs: default_gitlab_poll_secs(),
            tags: default_gitlab_tags(),
        }
    }
}

/// Native Bitbucket Pipelines runner settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BitbucketConfig {
    #[serde(default = "default_false")]
    pub enabled: bool,
    #[serde(default)]
    pub workspace: String,
    #[serde(default)]
    pub repo_slug: String,
    #[serde(default)]
    pub runner_uuid: String,
    #[serde(default)]
    pub oauth_client_id: String,
    #[serde(default)]
    pub oauth_client_secret: String,
    #[serde(default = "default_bitbucket_poll_secs")]
    pub poll_secs: u64,
    #[serde(default = "default_bitbucket_labels")]
    pub labels: Vec<String>,
}

fn default_bitbucket_poll_secs() -> u64 {
    10
}

fn default_bitbucket_labels() -> Vec<String> {
    vec![
        "zero-freeze".to_string(),
        "linux".to_string(),
        "runner".to_string(),
    ]
}

impl Default for BitbucketConfig {
    fn default() -> Self {
        Self {
            enabled: default_false(),
            workspace: String::new(),
            repo_slug: String::new(),
            runner_uuid: String::new(),
            oauth_client_id: String::new(),
            oauth_client_secret: String::new(),
            poll_secs: default_bitbucket_poll_secs(),
            labels: default_bitbucket_labels(),
        }
    }
}

/// Env var carrying the GitHub token (`administration:write` for JIT).
pub const GITHUB_TOKEN_ENV: &str = "RUNNER_GITHUB_TOKEN";
pub const GITLAB_TOKEN_ENV: &str = "RUNNER_GITLAB_TOKEN";
pub const BITBUCKET_CLIENT_ID_ENV: &str = "RUNNER_BITBUCKET_CLIENT_ID";
pub const BITBUCKET_CLIENT_SECRET_ENV: &str = "RUNNER_BITBUCKET_CLIENT_SECRET";

/// Read the GitHub token from the environment (never stored in config).
pub fn github_token_from_env() -> Option<String> {
    token_from_env(GITHUB_TOKEN_ENV)
}

/// Read the GitLab runner token from the environment.
pub fn gitlab_token_from_env() -> Option<String> {
    token_from_env(GITLAB_TOKEN_ENV)
}

/// Read the Bitbucket OAuth client id from the environment.
pub fn bitbucket_client_id_from_env() -> Option<String> {
    token_from_env(BITBUCKET_CLIENT_ID_ENV)
}

/// Read the Bitbucket OAuth client secret from the environment.
pub fn bitbucket_client_secret_from_env() -> Option<String> {
    token_from_env(BITBUCKET_CLIENT_SECRET_ENV)
}

fn token_from_env(var: &str) -> Option<String> {
    std::env::var(var).ok().filter(|t| !t.trim().is_empty())
}

/// Default environment file path (`~/.config/runner/env`,
/// `%APPDATA%\runner\env` on Windows).
pub fn default_env_path() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        std::env::var_os("HOME").map(|home| {
            PathBuf::from(home)
                .join(".config")
                .join("runner")
                .join("env")
        })
    }
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA").map(|dir| PathBuf::from(dir).join("runner").join("env"))
    }
}

/// Parse shell-style `KEY=value` lines (comments, blanks, `export ` prefix,
/// and surrounding single/double quotes handled). Malformed lines are skipped.
pub fn parse_env_file(text: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for raw_line in text.lines() {
        let mut line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line
            .strip_prefix("export ")
            .or_else(|| line.strip_prefix("export\t"))
        {
            line = rest.trim_start();
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() || key.chars().any(char::is_whitespace) {
            continue;
        }
        let mut value = value.trim().to_string();
        if value.len() >= 2 {
            let bytes = value.as_bytes();
            let (first, last) = (bytes[0], bytes[value.len() - 1]);
            if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
                value = value[1..value.len() - 1].to_string();
            }
        }
        pairs.push((key.to_string(), value));
    }
    pairs
}

/// Cap on config/env/profile file reads: configs are small TOML,
/// never megabytes.
pub const MAX_CONFIG_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Guarded config read: the leaf is judged without following links
/// (symlinked ancestors keep working), opened `O_NOFOLLOW` on Unix,
/// re-verified as a regular file, and read bounded. Missing files,
/// symlinks, non-regular files, and oversize files all fail closed.
/// `context` names the file in errors (`read {context}: ...`), so
/// load sites keep their historical shapes by passing either a label
/// (`"profile"`) or the path display.
fn read_regular_config_text(path: &Path, context: &str) -> Result<String, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) => {
            return Err(format!("read {context}: {e}"));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(format!("read {context}: refusing symlink"));
    }
    if !meta.file_type().is_file() {
        return Err(format!("read {context}: refusing non-regular file"));
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| format!("read {context}: {e}"))?
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path).map_err(|e| format!("read {context}: {e}"))?;
    if !file
        .metadata()
        .map_err(|e| format!("read {context}: {e}"))?
        .file_type()
        .is_file()
    {
        return Err(format!("read {context}: refusing non-regular file"));
    }
    use std::io::Read as _;
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {context}: {e}"))?;
    if bytes.len() > MAX_CONFIG_FILE_BYTES {
        return Err(format!(
            "read {context}: file exceeds {MAX_CONFIG_FILE_BYTES} bytes"
        ));
    }
    String::from_utf8(bytes).map_err(|e| format!("read {context}: {e}"))
}

/// Load variables from the given env file, never overwriting variables that
/// are already set. Missing/unreadable files load nothing. Returns the number
/// of variables newly set.
pub fn load_env_file_from(path: &std::path::Path) -> usize {
    // Every refusal (missing, linked, non-regular, oversize) loads
    // nothing: env must never follow a link into the process.
    let text = match read_regular_config_text(path, "env file") {
        Ok(text) => text,
        Err(_) => return 0,
    };
    let mut loaded = 0;
    for (key, value) in parse_env_file(&text) {
        if std::env::var_os(&key).is_none() {
            std::env::set_var(&key, &value);
            loaded += 1;
        }
    }
    loaded
}

/// Load `~/.config/runner/env` on startup when present, without overwriting
/// existing environment variables. Returns the number newly set.
pub fn load_env_file() -> usize {
    default_env_path()
        .map(|path| load_env_file_from(&path))
        .unwrap_or(0)
}

/// Open-core edition selector for `runner.toml` profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProfileMode {
    /// Indie developers & agents: lightweight local execution.
    #[default]
    Local,
    /// Platform teams: hardened multi-provider mesh.
    Enterprise,
}

/// Intuitive governor knobs. `max_cpu_percent` is the CPU pressure level
/// (`some avg10`) at which throttling begins — i.e. the warn threshold.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GovernorProfile {
    #[serde(default)]
    pub max_cpu_percent: Option<f64>,
    #[serde(default)]
    pub crit_cpu_psi: Option<f64>,
}

/// Intuitive sandbox knobs (Tier-1 image paths for `microvm`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SandboxProfile {
    #[serde(default)]
    pub driver: Option<String>,
    #[serde(default)]
    pub kernel_path: Option<PathBuf>,
    #[serde(default)]
    pub rootfs_path: Option<PathBuf>,
    #[serde(default)]
    pub firecracker_bin: Option<PathBuf>,
    #[serde(default)]
    pub strict: Option<bool>,
    /// Actions tool cache (`RUNNER_TOOL_CACHE`).
    #[serde(default)]
    pub tool_cache_dir: Option<PathBuf>,
    /// OCI tier knobs (`[sandbox.container]` in runner.toml).
    #[serde(default)]
    pub container: Option<SandboxContainerProfile>,
    /// MicroVM snapshot knobs (`[sandbox.microvm]` in runner.toml).
    #[serde(default)]
    pub microvm: Option<SandboxMicrovmProfile>,
    /// Predictive git mirror knobs (`[sandbox.mirrors]` in runner.toml).
    #[serde(default)]
    pub mirrors: Option<SandboxMirrorsProfile>,
    /// Pre-warmed workspace pool (`[sandbox.workspaces]` in runner.toml).
    #[serde(default)]
    pub workspaces: Option<SandboxWorkspacesProfile>,
}

/// Intuitive OCI container knobs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SandboxContainerProfile {
    #[serde(default)]
    pub runtime_path: Option<PathBuf>,
    #[serde(default)]
    pub default_image: Option<String>,
    #[serde(default)]
    pub no_network: Option<bool>,
    /// CDI spec search roots (default: `/etc/cdi`, `/var/run/cdi`).
    #[serde(default)]
    pub cdi_dirs: Option<Vec<PathBuf>>,
}

/// Intuitive microVM snapshot knobs (`[sandbox.microvm]`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SandboxMicrovmProfile {
    #[serde(default)]
    pub snapshots: Option<bool>,
    #[serde(default)]
    pub snapshot_dir: Option<PathBuf>,
}

/// Intuitive predictive git-mirror knobs (`[sandbox.mirrors]`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SandboxMirrorsProfile {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub cache_dir: Option<PathBuf>,
    #[serde(default)]
    pub fetch_timeout_secs: Option<u64>,
}

/// Intuitive pre-warmed workspace pool knobs (`[sandbox.workspaces]`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SandboxWorkspacesProfile {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub pool_size: Option<usize>,
    #[serde(default)]
    pub pool_dir: Option<PathBuf>,
}

/// Intuitive security knobs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SecurityProfile {
    #[serde(default)]
    pub air_gapped: Option<bool>,
    #[serde(default)]
    pub network_egress_filtering: Option<bool>,
    #[serde(default)]
    pub egress_offline: Option<bool>,
    #[serde(default)]
    pub egress_allow_domains: Option<Vec<String>>,
    #[serde(default)]
    pub egress_allow_cidrs: Option<Vec<String>>,
}

/// Intuitive `runner.toml` profile. Layering precedence (highest first):
/// `runner.toml` sections, then `config.toml`, then built-in defaults.
/// `mode` selects the sandbox tier default when no explicit `driver` is
/// set (`local` -> `process`, `enterprise` -> `microvm`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RunnerProfile {
    #[serde(default)]
    pub mode: ProfileMode,
    #[serde(default)]
    pub governor: Option<GovernorProfile>,
    #[serde(default)]
    pub sandbox: Option<SandboxProfile>,
    #[serde(default)]
    pub security: Option<SecurityProfile>,
    #[serde(default)]
    pub coordinator: Option<CoordinatorProfile>,
}

/// Intuitive scheduling knobs (`[coordinator]` in runner.toml).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CoordinatorProfile {
    /// Fleet selection default (`best-fit`, `max-headroom`, or
    /// `local-first`); unknown values warn and keep the current
    /// config value.
    #[serde(default)]
    pub selection_policy: Option<String>,
}

/// Default profile path (`~/.config/runner/runner.toml`).
pub fn default_profile_path() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|home| {
        PathBuf::from(home)
            .join(".config")
            .join("runner")
            .join("runner.toml")
    })
}

/// Effective open-core mode: the `runner.toml` mode when a valid profile
/// exists, otherwise [`ProfileMode::Local`]. Never fails.
pub fn effective_mode() -> ProfileMode {
    default_profile_path()
        .filter(|p| p.exists())
        .and_then(|p| load_profile_from(&p).ok())
        .map(|profile| profile.mode)
        .unwrap_or_default()
}

/// Parse a profile file. Unknown `mode` values fail the parse (validated).
/// Symlinked, non-regular, and oversize files fail closed instead of
/// feeding the overlay (callers ignore profile errors with a warning).
pub fn load_profile_from(path: &std::path::Path) -> Result<RunnerProfile, String> {
    let text = read_regular_config_text(path, "profile")?;
    toml::from_str(&text).map_err(|e| format!("parse profile: {e}"))
}

impl RunnerProfile {
    /// Apply this profile onto a config, returning human-readable warnings
    /// for rejected values (previous values are kept on rejection).
    pub fn apply_to(&self, config: &mut RunnerConfig) -> Vec<String> {
        let mut warnings = Vec::new();
        match &self.sandbox {
            Some(sandbox) => {
                if let Some(driver) = &sandbox.driver {
                    match driver.trim().to_ascii_lowercase().as_str() {
                        "process" | "microvm" | "container" => {
                            config.sandbox.driver = driver.trim().to_ascii_lowercase();
                        }
                        other => warnings.push(format!(
                            "runner.toml: ignoring unknown sandbox driver '{other}'"
                        )),
                    }
                }
                if let Some(path) = &sandbox.kernel_path {
                    config.sandbox.kernel_path = Some(path.clone());
                }
                if let Some(path) = &sandbox.rootfs_path {
                    config.sandbox.rootfs_path = Some(path.clone());
                }
                if let Some(path) = &sandbox.firecracker_bin {
                    config.sandbox.firecracker_bin = Some(path.clone());
                }
                if let Some(strict) = sandbox.strict {
                    config.sandbox.strict = strict;
                }
                if let Some(dir) = &sandbox.tool_cache_dir {
                    config.sandbox.tool_cache_dir = Some(dir.clone());
                }
                if let Some(container) = &sandbox.container {
                    if let Some(path) = &container.runtime_path {
                        config.sandbox.container.runtime_path = Some(path.clone());
                    }
                    if let Some(image) = &container.default_image {
                        config.sandbox.container.default_image = Some(image.clone());
                    }
                    if let Some(no_network) = container.no_network {
                        config.sandbox.container.no_network = no_network;
                    }
                    if let Some(dirs) = &container.cdi_dirs {
                        config.sandbox.container.cdi_dirs = Some(dirs.clone());
                    }
                }
                if let Some(microvm) = &sandbox.microvm {
                    if let Some(snapshots) = microvm.snapshots {
                        config.sandbox.microvm.snapshots = snapshots;
                    }
                    if let Some(dir) = &microvm.snapshot_dir {
                        config.sandbox.microvm.snapshot_dir = Some(dir.clone());
                    }
                }
                if let Some(mirrors) = &sandbox.mirrors {
                    if let Some(enabled) = mirrors.enabled {
                        config.sandbox.mirrors.enabled = enabled;
                    }
                    if let Some(dir) = &mirrors.cache_dir {
                        config.sandbox.mirrors.cache_dir = Some(dir.clone());
                    }
                    if let Some(secs) = mirrors.fetch_timeout_secs {
                        config.sandbox.mirrors.fetch_timeout_secs = secs;
                    }
                }
                if let Some(workspaces) = &sandbox.workspaces {
                    if let Some(enabled) = workspaces.enabled {
                        config.sandbox.workspaces.enabled = enabled;
                    }
                    if let Some(size) = workspaces.pool_size {
                        config.sandbox.workspaces.pool_size = size;
                    }
                    if let Some(dir) = &workspaces.pool_dir {
                        config.sandbox.workspaces.pool_dir = Some(dir.clone());
                    }
                }
            }
            None => {
                config.sandbox.driver = match self.mode {
                    ProfileMode::Local => "process".to_string(),
                    ProfileMode::Enterprise => "microvm".to_string(),
                };
            }
        }
        if let Some(governor) = &self.governor {
            if let Some(max) = governor.max_cpu_percent {
                if max > 0.0 && max <= 100.0 {
                    config.governor.warn_cpu_psi = max;
                } else {
                    warnings.push(format!(
                        "runner.toml: ignoring out-of-range governor.max_cpu_percent={max}"
                    ));
                }
            }
            if let Some(crit) = governor.crit_cpu_psi {
                if crit > config.governor.warn_cpu_psi && crit <= 100.0 {
                    config.governor.crit_cpu_psi = crit;
                } else {
                    warnings.push(format!(
                        "runner.toml: ignoring crit_cpu_psi={crit} (must exceed warn {})",
                        config.governor.warn_cpu_psi
                    ));
                }
            }
        }
        if let Some(security) = &self.security {
            if let Some(air_gapped) = security.air_gapped {
                config.security.air_gapped = air_gapped;
            }
            if let Some(filtering) = security.network_egress_filtering {
                config.security.network_egress_filtering = filtering;
            }
            if let Some(offline) = security.egress_offline {
                config.security.egress_offline = offline;
            }
            if let Some(domains) = &security.egress_allow_domains {
                config.security.egress_allow_domains = domains.clone();
            }
            if let Some(cidrs) = &security.egress_allow_cidrs {
                config.security.egress_allow_cidrs = cidrs.clone();
            }
        }
        if let Some(coordinator) = &self.coordinator {
            if let Some(policy) = &coordinator.selection_policy {
                match crate::mesh::peer::SelectionPolicy::parse(policy) {
                    Ok(parsed) => config.coordinator.selection_policy = parsed,
                    Err(_) => warnings.push(format!(
                        "runner.toml: ignoring unknown coordinator selection_policy '{policy}'"
                    )),
                }
            }
        }
        warnings
    }
}

/// Top-level supervisor configuration.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct RunnerConfig {
    #[serde(default)]
    pub org: Option<String>,
    #[serde(default)]
    pub cloud: CloudPolicy,
    #[serde(default)]
    pub mesh: MeshConfig,
    #[serde(default)]
    pub donor: Option<DonorConfig>,
    #[serde(default)]
    pub peers: Vec<PeerRecord>,
    #[serde(default)]
    pub coordinator: CoordinatorConfig,
    #[serde(default)]
    pub gitlab: GitlabConfig,
    #[serde(default)]
    pub bitbucket: BitbucketConfig,
    #[serde(default)]
    pub governor: GovernorConfig,
    #[serde(default)]
    pub sandbox: SandboxConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub cache: CacheConfig,
    #[serde(default)]
    pub power: PowerConfig,
    #[serde(default)]
    pub reservations: ReservationsConfig,
    #[serde(default)]
    pub swarm: SwarmConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub auth: AuthConfig,
    /// OTLP export and the dashboard Prometheus endpoint.
    #[serde(default)]
    pub telemetry: TelemetryConfig,
    /// Active/Standby coordinator. Off unless `[ha] enabled` is set,
    /// so a single-node config keeps today's behavior.
    #[serde(default)]
    pub ha: HaConfig,
}

fn default_ha_role() -> String {
    "standby".to_string()
}

fn default_lease_ttl_ms() -> u64 {
    15_000
}

/// Fenced Active/Standby settings. Every field has a default so an
/// old `config.toml` with no `[ha]` table still parses.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HaConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub node_id: String,
    #[serde(default = "default_ha_role")]
    pub role: String,
    #[serde(default = "default_lease_ttl_ms")]
    pub lease_ttl_ms: u64,
    #[serde(default)]
    pub standby_url: Option<String>,
    #[serde(default)]
    pub checkpoint_path: Option<PathBuf>,
    /// Bearer sent to `POST /api/v1/ha/replicate`. Empty falls back to
    /// `RUNNER_HA_TOKEN`. Never log the value.
    #[serde(default)]
    pub replication_token: Option<String>,
    /// Lease backend selector: `None` keeps the legacy rule
    /// (`checkpoint_path` set = file, else memory); `"http"`,
    /// `"file"`, `"memory"` are explicit; anything else fails
    /// closed at coordinator construction.
    #[serde(default)]
    pub backend: Option<String>,
    /// Control-plane lease endpoint root for `"http"` mode
    /// (requires an `http://`/`https://` URL; refused when the
    /// host is air-gapped).
    #[serde(default)]
    pub lease_url: Option<String>,
    /// Generic object endpoint for `"object"` mode (an
    /// `http(s)` bucket URL; refused when air-gapped).
    #[serde(default)]
    pub object_bucket: Option<String>,
    /// Object key for the lease envelope (`envelope.json`).
    #[serde(default)]
    pub object_key: Option<String>,
    /// Signing region for the object endpoint.
    #[serde(default)]
    pub object_region: Option<String>,
    /// Object access key (empty falls back to
    /// `RUNNER_HA_OBJECT_ACCESS_KEY`). Never log the value.
    #[serde(default)]
    pub object_access_key: Option<String>,
    /// Object secret key (empty falls back to
    /// `RUNNER_HA_OBJECT_SECRET_KEY`). Never log the value.
    #[serde(default)]
    pub object_secret_key: Option<String>,
    /// Fleet bearer-token cluster secret (empty falls back to
    /// `RUNNER_HA_FLEET_SECRET`). Never log the value, never
    /// store it in snapshots or HTTP responses.
    #[serde(default)]
    pub fleet_token_secret: Option<String>,
}

/// Object access key: config first, then `RUNNER_HA_OBJECT_ACCESS_KEY`.
pub fn ha_object_access_key(config: &HaConfig) -> Option<String> {
    non_empty_secret(config.object_access_key.as_deref())
        .or_else(|| env_secret("RUNNER_HA_OBJECT_ACCESS_KEY"))
}

/// Object secret key: config first, then `RUNNER_HA_OBJECT_SECRET_KEY`.
pub fn ha_object_secret_key(config: &HaConfig) -> Option<String> {
    non_empty_secret(config.object_secret_key.as_deref())
        .or_else(|| env_secret("RUNNER_HA_OBJECT_SECRET_KEY"))
}

/// Fleet token secret: config first, then `RUNNER_HA_FLEET_SECRET`.
pub fn ha_fleet_token_secret(config: &HaConfig) -> Option<String> {
    non_empty_secret(config.fleet_token_secret.as_deref())
        .or_else(|| env_secret("RUNNER_HA_FLEET_SECRET"))
}

fn non_empty_secret(configured: Option<&str>) -> Option<String> {
    configured
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn env_secret(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Replication bearer: config first, then `RUNNER_HA_TOKEN`.
pub fn ha_replication_token(config: &HaConfig) -> Option<String> {
    let configured = config
        .replication_token
        .as_deref()
        .map(str::trim)
        .filter(|token| !token.is_empty());
    if let Some(token) = configured {
        return Some(token.to_string());
    }
    std::env::var("RUNNER_HA_TOKEN")
        .ok()
        .map(|token| token.trim().to_string())
        .filter(|token| !token.is_empty())
}

impl Default for HaConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            node_id: String::new(),
            role: default_ha_role(),
            lease_ttl_ms: default_lease_ttl_ms(),
            standby_url: None,
            checkpoint_path: None,
            replication_token: None,
            backend: None,
            lease_url: None,
            object_bucket: None,
            object_key: None,
            object_region: None,
            object_access_key: None,
            object_secret_key: None,
            fleet_token_secret: None,
        }
    }
}

fn default_service_name() -> String {
    "runner".to_string()
}

/// Observability knobs. OTLP stays off until an endpoint is enabled.
/// Prometheus is on so a running dashboard serves `/metrics` unless
/// the operator turns it off.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub otlp_endpoint: Option<String>,
    #[serde(default = "default_service_name")]
    pub service_name: String,
    #[serde(default = "default_true")]
    pub prometheus_enabled: bool,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            otlp_endpoint: None,
            service_name: default_service_name(),
            prometheus_enabled: true,
        }
    }
}

/// Nominal internal transfer rate, USD per core-hour, applied when
/// no rate is configured. Prices agent headroom against the monthly
/// cap; it is not cloud money.
pub const DEFAULT_HOST_CORE_HOUR_USD: f64 = 0.05;

/// Sanity ceilings for one reservation request. These guard against
/// absurd or typo'd requests, not capacity planning — headroom
/// contention is the preemption layer's job.
#[derive(Debug, Clone, PartialEq)]
pub struct ReservationLimits {
    /// Maximum cores per reservation.
    pub max_cores: f64,
    /// Maximum memory per reservation, MiB.
    pub max_memory_mb: u64,
    /// Maximum duration per reservation, seconds.
    pub max_duration_secs: u64,
    /// Maximum simultaneously live reservations.
    pub max_active: usize,
}

impl Default for ReservationLimits {
    fn default() -> Self {
        Self {
            max_cores: 1024.0,
            max_memory_mb: 4_194_304,
            max_duration_secs: 604_800,
            max_active: 256,
        }
    }
}

/// Per-field reservation limit overrides (each `None` keeps the default).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ReservationLimitsConfig {
    #[serde(default)]
    pub max_cores: Option<f64>,
    #[serde(default)]
    pub max_memory_mb: Option<u64>,
    #[serde(default)]
    pub max_duration_secs: Option<u64>,
    #[serde(default)]
    pub max_active: Option<usize>,
}

/// Host reservation budget policy.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ReservationsConfig {
    /// Maximum monthly reservation spend in USD (nominal internal
    /// transfer pricing, not cloud money). Unlike
    /// `cloud.max_monthly_spend` (where 0 denies everything — see
    /// `mesh::cloud::ledger::spend_preapproved`), 0 means
    /// UNENFORCED: budgeting is opt-in restriction on a previously
    /// free feature, so the default must not break existing users.
    #[serde(default)]
    pub monthly_spend_cap_usd: f64,
    /// Transfer rate override, USD per core-hour (`None` keeps the
    /// nominal [`DEFAULT_HOST_CORE_HOUR_USD`]).
    #[serde(default)]
    pub rate_host_core_hour_usd: Option<f64>,
    /// Reservation sanity ceilings override (each `None` keeps the
    /// [`ReservationLimits`] default).
    #[serde(default)]
    pub limits: Option<ReservationLimitsConfig>,
}

impl ReservationsConfig {
    /// Effective transfer rate: configured override or nominal default.
    pub fn effective_rate(&self) -> f64 {
        self.rate_host_core_hour_usd
            .unwrap_or(DEFAULT_HOST_CORE_HOUR_USD)
    }

    /// Effective limits: configured overrides merged over defaults.
    pub fn effective_limits(&self) -> ReservationLimits {
        let defaults = ReservationLimits::default();
        match &self.limits {
            None => defaults,
            Some(limits) => ReservationLimits {
                max_cores: limits.max_cores.unwrap_or(defaults.max_cores),
                max_memory_mb: limits.max_memory_mb.unwrap_or(defaults.max_memory_mb),
                max_duration_secs: limits
                    .max_duration_secs
                    .unwrap_or(defaults.max_duration_secs),
                max_active: limits.max_active.unwrap_or(defaults.max_active),
            },
        }
    }
}

fn default_gc_true() -> bool {
    true
}

fn default_high_watermark_pct() -> u8 {
    90
}

fn default_low_watermark_pct() -> u8 {
    80
}

fn default_gc_min_age_days() -> u64 {
    30
}

/// Layer cache storage governance (`[storage]`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct StorageConfig {
    #[serde(default)]
    pub gc: StorageGcConfig,
}

/// Disk pressure-gated eviction policy (`[storage.gc]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StorageGcConfig {
    /// Run pressure-gated eviction automatically (default true).
    #[serde(default = "default_gc_true")]
    pub auto_evict: bool,
    /// Trigger eviction at or above this utilization percent.
    #[serde(default = "default_high_watermark_pct")]
    pub high_watermark_pct: u8,
    /// Stop evicting below this utilization percent.
    #[serde(default = "default_low_watermark_pct")]
    pub low_watermark_pct: u8,
    /// Only blobs unaccessed this long qualify, days.
    #[serde(default = "default_gc_min_age_days")]
    pub min_age_days: u64,
}

impl Default for StorageGcConfig {
    fn default() -> Self {
        Self {
            auto_evict: true,
            high_watermark_pct: 90,
            low_watermark_pct: 80,
            min_age_days: 30,
        }
    }
}

/// Forge device-flow login (`[auth]`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct AuthConfig {
    /// GitHub OAuth App client id for RFC 8628 device login (empty
    /// fails `auth login` closed with setup guidance; register an
    /// OAuth App and paste its client id here).
    #[serde(default)]
    pub github_client_id: String,
    /// GitLab OAuth application id (same fail-closed contract).
    #[serde(default)]
    pub gitlab_client_id: String,
    /// Self-hosted GitLab base URL override (`None` means
    /// `https://gitlab.com`; `--url` beats this per invocation).
    #[serde(default)]
    pub gitlab_url: Option<String>,
}

impl AuthConfig {
    /// Effective GitLab base URL: configured override or gitlab.com.
    pub fn gitlab_base_url(&self) -> &str {
        self.gitlab_url
            .as_deref()
            .filter(|url| !url.trim().is_empty())
            .unwrap_or("https://gitlab.com")
    }
}

/// Agent swarm budget policy.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct SwarmConfig {
    /// Maximum swarm spend in USD (nominal internal transfer
    /// pricing, not cloud money). 0 means UNENFORCED, mirroring
    /// reservations: budgeting is opt-in restriction.
    #[serde(default)]
    pub monthly_spend_cap_usd: f64,
    /// Transfer rate override, USD per core-hour (`None` keeps the
    /// nominal [`DEFAULT_HOST_CORE_HOUR_USD`]).
    #[serde(default)]
    pub rate_usd_per_core_hour: Option<f64>,
}

impl SwarmConfig {
    /// Effective transfer rate: configured override or nominal default.
    pub fn effective_rate(&self) -> f64 {
        self.rate_usd_per_core_hour
            .unwrap_or(DEFAULT_HOST_CORE_HOUR_USD)
    }
}

/// Power management: clamshell keep-alive while AC-powered jobs run.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct PowerConfig {
    /// Keep the host awake while AC power is connected and active jobs are running.
    #[serde(default)]
    pub prevent_sleep_on_ac: bool,
}

/// Transparent LAN cache proxy (`ACTIONS_CACHE_URL`) settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CacheConfig {
    /// Listen address for the cache proxy (default 127.0.0.1:8787).
    #[serde(default = "default_cache_listen")]
    pub listen: String,
    /// Store directory override (default `~/.runner/cache/`).
    #[serde(default)]
    pub dir: String,
    /// Disk budget in GiB before LRU eviction (default 10).
    #[serde(default = "default_cache_max_size_gb")]
    pub max_size_gb: u64,
    /// Entry age in seconds before the background sweep evicts it
    /// (default 604800 = 7 days; 0 disables the sweep).
    #[serde(default = "default_cache_ttl_secs")]
    pub ttl_secs: u64,
    /// Background TTL sweep cadence in seconds (default 3600,
    /// clamped to a 60s floor).
    #[serde(default = "default_cache_sweep_secs")]
    pub sweep_secs: u64,
    /// LAN federation donor policy (`[cache.federation]`).
    #[serde(default)]
    pub federation: CacheFederationConfig,
    /// Fork and `pull_request_target` jobs use a separate cache scope.
    #[serde(default = "default_true")]
    pub trust_scoped: bool,
}

/// Donor governance for serving archives to LAN peers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CacheFederationConfig {
    /// Max simultaneous archive streams to non-loopback peers
    /// (default 4; excess donors get 429; 0 clamps to 1 — use
    /// `enable_peer_serving = false` to serve none).
    #[serde(default = "default_max_concurrent_peer_streams")]
    pub max_concurrent_peer_streams: usize,
    /// Serve archives to LAN peers at all (default true; false 403s
    /// every non-loopback download while loopback keeps working).
    #[serde(default = "default_enable_peer_serving")]
    pub enable_peer_serving: bool,
    /// Accept a federated hit that has no content digest.
    /// Default refuses those imports.
    #[serde(default)]
    pub allow_unhashed_legacy_imports: bool,
}

fn default_max_concurrent_peer_streams() -> usize {
    4
}

fn default_enable_peer_serving() -> bool {
    true
}

impl Default for CacheFederationConfig {
    fn default() -> Self {
        Self {
            max_concurrent_peer_streams: default_max_concurrent_peer_streams(),
            enable_peer_serving: default_enable_peer_serving(),
            allow_unhashed_legacy_imports: false,
        }
    }
}

fn default_cache_listen() -> String {
    "127.0.0.1:8787".to_string()
}

fn default_cache_max_size_gb() -> u64 {
    10
}

fn default_cache_ttl_secs() -> u64 {
    604_800
}

fn default_cache_sweep_secs() -> u64 {
    3600
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            listen: default_cache_listen(),
            dir: String::new(),
            max_size_gb: default_cache_max_size_gb(),
            ttl_secs: default_cache_ttl_secs(),
            sweep_secs: default_cache_sweep_secs(),
            federation: CacheFederationConfig::default(),
            trust_scoped: true,
        }
    }
}

/// Resolve the cache directory: explicit `[cache] dir` wins, else
/// `~/.runner/cache/` (`%APPDATA%\runner\cache` on Windows, current
/// dir fallback when neither home variable exists).
pub fn resolve_cache_dir(config: &CacheConfig) -> std::path::PathBuf {
    if !config.dir.trim().is_empty() {
        return std::path::PathBuf::from(config.dir.trim());
    }
    #[cfg(unix)]
    let home = std::env::var_os("HOME")
        .map(|home| std::path::PathBuf::from(home).join(".runner").join("cache"));
    #[cfg(windows)]
    let home = std::env::var_os("APPDATA")
        .map(|dir| std::path::PathBuf::from(dir).join("runner").join("cache"));
    home.unwrap_or_else(|| std::path::PathBuf::from(".runner-cache"))
}

/// Resource-governor tuning: CPU PSI `some avg10` bands for the
/// cgroups v2 weight ladder (warning = 25, critical = trickle 1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GovernorConfig {
    /// Pressure at/above which throttling begins (default 20.0;
    /// on Windows this is CPU busy %, default 75.0).
    #[serde(default = "default_warn_cpu_psi")]
    pub warn_cpu_psi: f64,
    /// Pressure above which the trickle throttle applies (default 40.0;
    /// on Windows this is CPU busy %, default 90.0).
    #[serde(default = "default_crit_cpu_psi")]
    pub crit_cpu_psi: f64,
    /// AFK boost mode: `auto`, `always`, or `never` (default `auto`).
    #[serde(default = "default_afk_mode")]
    pub afk_mode: String,
    /// Desktop idle seconds before AFK boost engages (default 300).
    #[serde(default = "default_afk_idle_seconds")]
    pub afk_idle_seconds: u64,
    /// Hard `memory.max` for `runner.slice`, in MiB.
    #[serde(default)]
    pub memory_max_mb: Option<u64>,
    /// Hard `cpu.max` as a percent of one CPU (`1..=1000`).
    #[serde(default)]
    pub cpu_max_percent: Option<u32>,
    /// Soft `memory.high` as a percent (`1..=99`) of
    /// `memory_max_mb`: the reclaim throttle knee below the
    /// hard cap. Requires `memory_max_mb`.
    #[serde(default)]
    pub memory_high_pct: Option<u32>,
    /// Soft `memory.low` protection for `runner.slice` daemon
    /// headroom, in MiB.
    #[serde(default)]
    pub memory_low_mb: Option<u64>,
    /// `memory.swap.max` in MiB (`Some(0)` disables swap for
    /// latency-bound jobs).
    #[serde(default)]
    pub memory_swap_max_mb: Option<u64>,
    /// Atomic cgroup tree termination on OOM
    /// (`memory.oom.group = 1`).
    #[serde(default)]
    pub memory_oom_group: bool,
}

fn default_warn_cpu_psi() -> f64 {
    20.0
}

fn default_crit_cpu_psi() -> f64 {
    40.0
}

fn default_afk_mode() -> String {
    "auto".to_string()
}

fn default_afk_idle_seconds() -> u64 {
    300
}

impl Default for GovernorConfig {
    fn default() -> Self {
        Self {
            warn_cpu_psi: default_warn_cpu_psi(),
            crit_cpu_psi: default_crit_cpu_psi(),
            afk_mode: default_afk_mode(),
            afk_idle_seconds: default_afk_idle_seconds(),
            memory_max_mb: None,
            cpu_max_percent: None,
            memory_high_pct: None,
            memory_low_mb: None,
            memory_swap_max_mb: None,
            memory_oom_group: false,
        }
    }
}

impl GovernorConfig {
    /// Refuse a zero memory cap, a CPU percent outside
    /// `1..=1000`, a `memory.high` percent outside `1..=99`
    /// (or one without `memory_max_mb` to scale against), or a
    /// zero `memory.low` protection.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(mb) = self.memory_max_mb {
            if mb < 1 {
                return Err("governor.memory_max_mb must be >= 1".to_string());
            }
        }
        if let Some(pct) = self.cpu_max_percent {
            if !(1..=1000).contains(&pct) {
                return Err(format!(
                    "governor.cpu_max_percent {pct} must be between 1 and 1000"
                ));
            }
        }
        if let Some(pct) = self.memory_high_pct {
            if !(1..=99).contains(&pct) {
                return Err(format!(
                    "governor.memory_high_pct {pct} must be between 1 and 99"
                ));
            }
            if self.memory_max_mb.is_none() {
                return Err("governor.memory_high_pct requires governor.memory_max_mb".to_string());
            }
        }
        if let Some(mb) = self.memory_low_mb {
            if mb < 1 {
                return Err("governor.memory_low_mb must be >= 1".to_string());
            }
        }
        Ok(())
    }
}

/// Sandbox tier selection + Tier-1 microVM images.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SandboxConfig {
    /// `process` (community namespaces), `microvm` (enterprise
    /// Firecracker), or `container` (OCI runtime tier).
    #[serde(default = "default_sandbox_driver")]
    pub driver: String,
    /// Guest kernel (`vmlinux`) for the microVM tier.
    #[serde(default)]
    pub kernel_path: Option<PathBuf>,
    /// Guest rootfs image for the microVM tier.
    #[serde(default)]
    pub rootfs_path: Option<PathBuf>,
    /// Firecracker binary (default: `firecracker` on PATH).
    #[serde(default)]
    pub firecracker_bin: Option<PathBuf>,
    /// Fail closed instead of running unsandboxed when Tier-2 is
    /// unavailable (see [`is_strict`]). Local `runner exec` stays off
    /// unless the operator sets this.
    #[serde(default)]
    pub strict: bool,
    /// Remote and untrusted jobs (webhooks, fork PRs, WAN) refuse to
    /// run without a live sandbox. Default on.
    #[serde(default = "default_true")]
    pub untrusted_strict: bool,
    /// Actions tool cache directory (`RUNNER_TOOL_CACHE`).
    #[serde(default)]
    pub tool_cache_dir: Option<PathBuf>,
    /// OCI container tier settings (`[sandbox.container]`).
    #[serde(default)]
    pub container: SandboxContainerConfig,
    /// Firecracker snapshot cache (`[sandbox.microvm]`).
    #[serde(default)]
    pub microvm: SandboxMicrovmConfig,
    /// Predictive bare git mirrors (`[sandbox.mirrors]`).
    #[serde(default)]
    pub mirrors: SandboxMirrorsConfig,
    /// Pre-warmed CoW workspace pool (`[sandbox.workspaces]`).
    #[serde(default)]
    pub workspaces: SandboxWorkspacesConfig,
    /// Persistent named sandbox machines (`[sandbox.machines]`).
    #[serde(default)]
    pub machines: SandboxMachinesConfig,
}

fn default_snapshots_true() -> bool {
    true
}

fn default_fetch_timeout_secs() -> u64 {
    20
}

fn default_pool_size() -> usize {
    2
}

/// Firecracker snapshot cache settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SandboxMicrovmConfig {
    /// Capture and restore golden snapshots (default true).
    #[serde(default = "default_snapshots_true")]
    pub snapshots: bool,
    /// Override the snapshot store directory.
    #[serde(default)]
    pub snapshot_dir: Option<PathBuf>,
}

impl Default for SandboxMicrovmConfig {
    fn default() -> Self {
        Self {
            snapshots: true,
            snapshot_dir: None,
        }
    }
}

/// Predictive bare git mirror settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SandboxMirrorsConfig {
    /// Warm a bare mirror before local dispatch (default true).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Override the mirror store directory.
    #[serde(default)]
    pub cache_dir: Option<PathBuf>,
    /// Bound on one git fetch, in seconds (default 20).
    #[serde(default = "default_fetch_timeout_secs")]
    pub fetch_timeout_secs: u64,
}

impl Default for SandboxMirrorsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            cache_dir: None,
            fetch_timeout_secs: default_fetch_timeout_secs(),
        }
    }
}

/// Pre-warmed CoW workspace pool settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SandboxWorkspacesConfig {
    /// Claim from the pool before creating a cold workspace.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Ready slots kept per repository (default 2).
    #[serde(default = "default_pool_size")]
    pub pool_size: usize,
    /// Override the pool directory.
    #[serde(default)]
    pub pool_dir: Option<PathBuf>,
}

impl Default for SandboxWorkspacesConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            pool_size: default_pool_size(),
            pool_dir: None,
        }
    }
}

fn default_auto_pull_true() -> bool {
    true
}

/// OCI container tier settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SandboxContainerConfig {
    /// Explicit OCI runtime binary override (default: probe
    /// `crun`/`runc`/`youki`/`podman`/`docker` on PATH, in order).
    #[serde(default)]
    pub runtime_path: Option<PathBuf>,
    /// Default container image when the workload names none.
    #[serde(default)]
    pub default_image: Option<String>,
    /// Isolate container networking to loopback only by default
    /// (default false; `--no-network` also engages per run).
    #[serde(default)]
    pub no_network: bool,
    /// Layer cache root override (default: platform cache dir).
    #[serde(default)]
    pub cache_dir: Option<PathBuf>,
    /// Pull the image and unpack layers into the bundle rootfs at
    /// launch (default true; `false` keeps the minimal rootfs for
    /// hermetic/test environments).
    #[serde(default = "default_auto_pull_true")]
    pub auto_pull: bool,
    /// CDI spec search roots (default: `/etc/cdi`, `/var/run/cdi`).
    #[serde(default)]
    pub cdi_dirs: Option<Vec<PathBuf>>,
}

impl Default for SandboxContainerConfig {
    fn default() -> Self {
        Self {
            runtime_path: None,
            default_image: None,
            no_network: false,
            cache_dir: None,
            auto_pull: true,
            cdi_dirs: None,
        }
    }
}

fn default_sandbox_driver() -> String {
    "process".to_string()
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            driver: default_sandbox_driver(),
            kernel_path: None,
            rootfs_path: None,
            firecracker_bin: None,
            strict: false,
            untrusted_strict: true,
            tool_cache_dir: None,
            container: SandboxContainerConfig::default(),
            microvm: SandboxMicrovmConfig::default(),
            mirrors: SandboxMirrorsConfig::default(),
            workspaces: SandboxWorkspacesConfig::default(),
            machines: SandboxMachinesConfig::default(),
        }
    }
}

fn default_machines_backend() -> String {
    "auto".to_string()
}

fn default_max_machines() -> usize {
    16
}

fn default_max_fork_depth() -> u32 {
    8
}

fn default_subid_count() -> u32 {
    65536
}

/// Persistent named sandbox machine settings (`[sandbox.machines]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SandboxMachinesConfig {
    /// Enable the machine store (default true).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Override the machine store directory.
    #[serde(default)]
    pub dir: Option<PathBuf>,
    /// Default backend for new machines (`auto`, `microvm`,
    /// `container`, `process`).
    #[serde(default = "default_machines_backend")]
    pub default_backend: String,
    /// Cap on live machine slots (default 16).
    #[serde(default = "default_max_machines")]
    pub max_machines: usize,
    /// Cap on fork generation depth (default 8).
    #[serde(default = "default_max_fork_depth")]
    pub max_fork_depth: u32,
    /// Allow user-namespace root mappings from subordinate ids.
    #[serde(default)]
    pub allow_userns_subids: bool,
    /// Subordinate UID range start (required when
    /// `allow_userns_subids`, must be `>= 1000`).
    #[serde(default)]
    pub subuid_start: Option<u32>,
    /// Subordinate GID range start (required when
    /// `allow_userns_subids`, must be `>= 1000`).
    #[serde(default)]
    pub subgid_start: Option<u32>,
    /// Subordinate id range length (default 65536).
    #[serde(default = "default_subid_count")]
    pub subid_count: u32,
    /// Allow nested-Docker workload profiles (requires
    /// `allow_services`).
    #[serde(default)]
    pub allow_nested_docker: bool,
    /// Allow supervised guest service units.
    #[serde(default)]
    pub allow_services: bool,
    /// Firecracker CPU template token (`T2`, `C3`, `V1N1`,
    /// ...). `None` takes Firecracker's default.
    #[serde(default)]
    pub microvm_cpu_template: Option<String>,
    /// Pin MicroVM vCPUs to host CPUs selected from the
    /// extended topology (performance/standard classes first).
    #[serde(default)]
    pub microvm_pin_vcpus: bool,
    /// Strict hardware-slice gating for slice-constrained
    /// launches: only hardware-isolated slices admit.
    #[serde(default)]
    pub strict_hw_slices: bool,
}

impl Default for SandboxMachinesConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            dir: None,
            default_backend: default_machines_backend(),
            max_machines: default_max_machines(),
            max_fork_depth: default_max_fork_depth(),
            allow_userns_subids: false,
            subuid_start: None,
            subgid_start: None,
            subid_count: default_subid_count(),
            allow_nested_docker: false,
            allow_services: false,
            microvm_cpu_template: None,
            microvm_pin_vcpus: false,
            strict_hw_slices: false,
        }
    }
}

impl SandboxMachinesConfig {
    /// Fail closed on unprivileged-looking subordinate ranges and on
    /// nested Docker without the service supervisor to isolate it.
    pub fn validate(&self) -> Result<(), String> {
        if self.allow_userns_subids {
            for (label, start) in [
                ("subuid_start", self.subuid_start),
                ("subgid_start", self.subgid_start),
            ] {
                let start = start.ok_or_else(|| {
                    format!("sandbox.machines.{label} is required when allow_userns_subids is true")
                })?;
                if start < 1000 {
                    return Err(format!("sandbox.machines.{label} {start} must be >= 1000"));
                }
                start
                    .checked_add(self.subid_count)
                    .ok_or_else(|| format!("sandbox.machines.{label} range overflows u32"))?;
            }
            if self.subid_count == 0 {
                return Err(
                    "sandbox.machines.subid_count must be > 0 when allow_userns_subids is true"
                        .to_string(),
                );
            }
        }
        if self.allow_nested_docker && !self.allow_services {
            return Err("sandbox.machines.allow_nested_docker requires allow_services".to_string());
        }
        if let Some(template) = self.microvm_cpu_template.as_deref() {
            validate_microvm_cpu_template(template)?;
        }
        Ok(())
    }
}

/// Validate a Firecracker CPU template token: `1..=64`
/// ASCII `[A-Za-z0-9_-]` bytes. Mirrors the sandbox
/// `validate_cpu_template` rule (`runner-core` cannot depend
/// on `runner-sandbox`); the parity test below pins the two
/// together.
pub fn validate_microvm_cpu_template(template: &str) -> Result<(), String> {
    if template.is_empty() || template.len() > 64 {
        return Err(format!(
            "sandbox.machines.microvm_cpu_template has invalid length {} (want 1..=64)",
            template.len()
        ));
    }
    if !template
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "sandbox.machines.microvm_cpu_template '{template}' uses characters outside [A-Za-z0-9_-]"
        ));
    }
    Ok(())
}

/// Effective strict mode: the explicit CLI flag, the sandbox config,
/// or the `RUNNER_STRICT` environment override (`1`/`true`).
pub fn is_strict(explicit_flag: bool, config: &RunnerConfig) -> bool {
    explicit_flag
        || config.sandbox.strict
        || std::env::var("RUNNER_STRICT")
            .map(|v| v == "1" || v == "true")
            .unwrap_or(false)
}

/// Remote and untrusted work is strict when the operator asked, or
/// when `[sandbox] untrusted_strict` is on (the default).
pub fn is_untrusted_strict(explicit_flag: bool, config: &RunnerConfig) -> bool {
    is_strict(explicit_flag, config) || config.sandbox.untrusted_strict
}

/// How a queued GitHub run relates to a fork or `pull_request_target`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrRisk {
    Normal,
    ForkPr,
    PullRequestTarget,
    PullRequestTargetFork,
}

impl PrRisk {
    pub fn forces_strict(self) -> bool {
        !matches!(self, Self::Normal)
    }

    /// Operator-facing notice. `None` for ordinary same-repo events.
    pub fn notice(self) -> Option<&'static str> {
        match self {
            Self::Normal => None,
            Self::ForkPr => {
                Some("pwn-request: fork PR checkout; forcing strict sandbox")
            }
            Self::PullRequestTarget => {
                Some("pwn-request: pull_request_target runs in a privileged context; forcing strict sandbox")
            }
            Self::PullRequestTargetFork => {
                Some("pwn-request: pull_request_target from a fork; forcing strict sandbox")
            }
        }
    }
}

/// Cache namespace for one job. Strict fork and `pull_request_target`
/// runs get a sibling scope when `trust_scoped` is set.
pub fn effective_cache_scope(repo_slug: &str, pr_risk: PrRisk, trust_scoped: bool) -> String {
    if trust_scoped && pr_risk.forces_strict() {
        format!("{repo_slug}--untrusted")
    } else {
        repo_slug.to_string()
    }
}

/// Classify a workflow run. A fork is `head` and `base` both present and different.
pub fn classify_pr_risk(
    event: Option<&str>,
    head_repo: Option<&str>,
    base_repo: Option<&str>,
) -> PrRisk {
    let fork = match (head_repo.map(str::trim), base_repo.map(str::trim)) {
        (Some(head), Some(base)) => !head.is_empty() && !base.is_empty() && head != base,
        _ => false,
    };
    let target = event.map(str::trim) == Some("pull_request_target");
    match (target, fork) {
        (true, true) => PrRisk::PullRequestTargetFork,
        (true, false) => PrRisk::PullRequestTarget,
        (false, true) => PrRisk::ForkPr,
        (false, false) => PrRisk::Normal,
    }
}

/// Hex digest configured for the worker archive, if any.
pub fn worker_sha256(config: &CoordinatorConfig) -> Option<String> {
    let configured = config
        .worker_sha256
        .as_deref()
        .map(str::trim)
        .filter(|digest| !digest.is_empty());
    if let Some(digest) = configured {
        return Some(digest.to_string());
    }
    std::env::var("RUNNER_WORKER_SHA256")
        .ok()
        .map(|digest| digest.trim().to_string())
        .filter(|digest| !digest.is_empty())
}

/// Zero-trust security posture.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecurityConfig {
    /// Air-gapped mode: cloud bursting is refused at the pool.
    #[serde(default)]
    pub air_gapped: bool,
    /// Enforce outbound network boundary (block private/metadata, allow DNS/HTTPS).
    #[serde(default = "default_true")]
    pub network_egress_filtering: bool,
    /// Drop all sandbox egress when true. Conflicts with allowlists.
    #[serde(default)]
    pub egress_offline: bool,
    /// Per-sandbox domain allowlist. Empty keeps [`Self::network_egress_filtering`].
    #[serde(default)]
    pub egress_allow_domains: Vec<String>,
    /// Per-sandbox CIDR allowlist. Empty keeps [`Self::network_egress_filtering`].
    #[serde(default)]
    pub egress_allow_cidrs: Vec<String>,
}

impl Default for SecurityConfig {
    /// Secure by default, matching the serde default: filtering is on
    /// unless explicitly disabled in either construction path.
    fn default() -> Self {
        Self {
            air_gapped: false,
            network_egress_filtering: true,
            egress_offline: false,
            egress_allow_domains: Vec::new(),
            egress_allow_cidrs: Vec::new(),
        }
    }
}

/// Embedded webhook listener for instant dispatch.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ServerConfig {
    /// 127.0.0.1 port for the HMAC-verified webhook listener.
    /// `None` (default) disables the embedded listener; the secret always
    /// comes from `RUNNER_WEBHOOK_SECRET`, never from config files.
    #[serde(default)]
    pub listen_port: Option<u16>,
}

impl RunnerConfig {
    /// Default config file path (`%APPDATA%\runner\config.toml` on Windows).
    pub fn default_path() -> Option<PathBuf> {
        #[cfg(unix)]
        {
            std::env::var_os("HOME").map(|home| {
                PathBuf::from(home)
                    .join(".config")
                    .join("runner")
                    .join("config.toml")
            })
        }
        #[cfg(windows)]
        {
            std::env::var_os("APPDATA")
                .map(|dir| PathBuf::from(dir).join("runner").join("config.toml"))
        }
    }

    /// Load from disk, falling back to defaults when missing or
    /// unreadable. Critical CLI paths use [`Self::load_checked`] instead.
    pub fn load_or_default() -> Self {
        match Self::load_checked() {
            Ok(config) => config,
            Err(err) => {
                eprintln!("runner: {err} — falling back to defaults");
                let mut config = Self::default();
                apply_runtime_overlays(&mut config);
                config
            }
        }
    }

    /// Load `config.toml` for process startup.
    ///
    /// A missing file (or a host with no home directory) is
    /// [`RunnerConfig::default`] plus environment overlays. An existing
    /// file that cannot be read or parsed is an error, so callers do
    /// not overwrite it with defaults.
    pub fn load_checked() -> Result<Self, String> {
        Self::load_checked_at(Self::default_path().as_deref())
    }

    /// [`Self::load_checked`] against an explicit path. `None` and a
    /// missing path are defaults. A path that exists must parse; a
    /// symlink (live or dangling) or non-regular file fails closed
    /// instead of silently falling back to defaults.
    pub fn load_checked_at(path: Option<&Path>) -> Result<Self, String> {
        let mut config = match path {
            Some(path) => match std::fs::symlink_metadata(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::default(),
                Err(e) => {
                    return Err(format!("read {}: {e}", path.display()));
                }
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(format!("read {}: refusing symlink", path.display()));
                }
                Ok(meta) if !meta.file_type().is_file() => {
                    return Err(format!(
                        "read {}: refusing non-regular file",
                        path.display()
                    ));
                }
                Ok(_) => Self::load_from(path)?,
            },
            None => Self::default(),
        };
        apply_runtime_overlays(&mut config);
        Ok(config)
    }

    /// Patch `[org]` and `[coordinator]` repository fields on an existing
    /// document. Unknown tables stay. The known schema is validated
    /// before any write, and an unchanged document is left untouched.
    pub fn merge_init_document(
        path: &Path,
        org: Option<&str>,
        repo: Option<(&str, &str)>,
    ) -> Result<Vec<String>, String> {
        let text = read_regular_config_text(path, &path.display().to_string())?;
        let mut table: toml::Table =
            toml::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;
        toml::from_str::<Self>(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;

        let mut changes = Vec::new();
        if let Some(org) = org {
            if table.get("org").and_then(toml::Value::as_str) != Some(org) {
                table.insert("org".to_string(), toml::Value::String(org.to_string()));
                changes.push(format!("set org = {org}"));
            }
        }
        if let Some((owner, name)) = repo {
            let coord = table
                .entry("coordinator")
                .or_insert_with(|| toml::Value::Table(toml::Table::new()));
            let coord = coord.as_table_mut().ok_or_else(|| {
                format!("parse {}: [coordinator] must be a table", path.display())
            })?;
            let same = coord.get("repo_owner").and_then(toml::Value::as_str) == Some(owner)
                && coord.get("repo_name").and_then(toml::Value::as_str) == Some(name);
            if !same {
                coord.insert(
                    "repo_owner".to_string(),
                    toml::Value::String(owner.to_string()),
                );
                coord.insert(
                    "repo_name".to_string(),
                    toml::Value::String(name.to_string()),
                );
                changes.push(format!("set coordinator repository = {owner}/{name}"));
            }
        }
        if changes.is_empty() {
            return Ok(changes);
        }
        let rendered =
            toml::to_string_pretty(&table).map_err(|e| format!("parse {}: {e}", path.display()))?;
        toml::from_str::<Self>(&rendered).map_err(|e| format!("parse {}: {e}", path.display()))?;
        crate::auth::store::atomic_private_write(path, rendered.as_bytes())
            .map_err(|e| format!("write {}: {e}", path.display()))?;
        Ok(changes)
    }

    /// Load from an explicit path (used by `init`; hermetic, no `$HOME`).
    pub fn load_from(path: &Path) -> Result<Self, String> {
        let text = read_regular_config_text(path, &path.display().to_string())?;
        toml::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))
    }

    /// Persist to an explicit path with `0600` permissions
    /// (owner-only DACL on Windows) via [`crate::auth::store::atomic_private_write`].
    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let text = toml::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        crate::auth::store::atomic_private_write(path, text.as_bytes())
    }

    /// Persist to the default path with `0600` permissions.
    pub fn save(&self) -> std::io::Result<()> {
        let path = Self::default_path().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "no HOME for config path")
        })?;
        self.save_to(&path)
    }
}

/// Layer `runner.toml` (warnings only) and blank-token env overlays.
/// A malformed profile never blocks startup. File values win.
fn apply_runtime_overlays(config: &mut RunnerConfig) {
    if let Some(path) = default_profile_path().filter(|p| p.exists()) {
        match load_profile_from(&path) {
            Ok(profile) => {
                for warning in profile.apply_to(config) {
                    eprintln!("runner: {warning}");
                }
            }
            Err(e) => eprintln!("runner: ignoring {} ({e})", path.display()),
        }
    }
    if config.gitlab.runner_token.trim().is_empty() {
        if let Some(token) = gitlab_token_from_env() {
            config.gitlab.runner_token = token;
        }
    }
    if config.bitbucket.oauth_client_id.trim().is_empty() {
        if let Some(id) = bitbucket_client_id_from_env() {
            config.bitbucket.oauth_client_id = id;
        }
    }
    if config.bitbucket.oauth_client_secret.trim().is_empty() {
        if let Some(secret) = bitbucket_client_secret_from_env() {
            config.bitbucket.oauth_client_secret = secret;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_scoped_splits_fork_and_pull_request_target() {
        let slug = "acme/app";
        assert!(RunnerConfig::default().cache.trust_scoped);
        assert!(!CacheFederationConfig::default().allow_unhashed_legacy_imports);
        assert_eq!(
            effective_cache_scope(slug, PrRisk::Normal, true),
            "acme/app"
        );
        assert_eq!(
            effective_cache_scope(slug, PrRisk::ForkPr, true),
            "acme/app--untrusted"
        );
        assert_eq!(
            effective_cache_scope(slug, PrRisk::PullRequestTarget, true),
            "acme/app--untrusted"
        );
        assert_eq!(
            effective_cache_scope(slug, PrRisk::PullRequestTargetFork, true),
            "acme/app--untrusted"
        );
        assert_eq!(
            effective_cache_scope(slug, PrRisk::ForkPr, false),
            "acme/app"
        );
        let repo = "app--untrusted";
        assert!(repo
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '.' || ch == '_' || ch == '-'));
    }

    #[test]
    fn governor_caps_reject_zero_memory_and_out_of_range_cpu() {
        let mut governor = GovernorConfig::default();
        assert!(governor.memory_max_mb.is_none());
        assert!(governor.cpu_max_percent.is_none());
        assert!(governor.validate().is_ok());
        governor.memory_max_mb = Some(0);
        assert!(governor.validate().unwrap_err().contains("memory_max_mb"));
        governor.memory_max_mb = Some(64);
        governor.cpu_max_percent = Some(0);
        assert!(governor.validate().is_err());
        governor.cpu_max_percent = Some(1001);
        assert!(governor.validate().is_err());
        governor.cpu_max_percent = Some(1000);
        assert!(governor.validate().is_ok());
        // Memory QoS knobs default off and validate tightly.
        let mut governor = GovernorConfig::default();
        assert_eq!(governor.memory_high_pct, None);
        assert_eq!(governor.memory_low_mb, None);
        assert_eq!(governor.memory_swap_max_mb, None);
        assert!(!governor.memory_oom_group);
        governor.memory_high_pct = Some(0);
        assert!(governor.validate().unwrap_err().contains("memory_high_pct"));
        governor.memory_high_pct = Some(100);
        assert!(governor.validate().is_err());
        governor.memory_high_pct = Some(80);
        assert!(governor.validate().unwrap_err().contains("memory_max_mb"));
        governor.memory_max_mb = Some(1024);
        assert!(governor.validate().is_ok());
        governor.memory_low_mb = Some(0);
        assert!(governor.validate().unwrap_err().contains("memory_low_mb"));
        governor.memory_low_mb = Some(128);
        governor.memory_swap_max_mb = Some(0);
        governor.memory_oom_group = true;
        assert!(governor.validate().is_ok());
    }

    #[test]
    fn cloud_sections_default_and_parse() {
        let config: RunnerConfig = toml::from_str("[cloud]\nmax_monthly_spend = 12\n").unwrap();
        assert_eq!(config.cloud.max_monthly_spend, 12.0);
        assert_eq!(config.cloud.hetzner.server_type, "cx22");
        assert_eq!(config.cloud.gcp.provisioning_model, "SPOT");
        assert_eq!(config.cloud.azure.priority, "Spot");
        assert!(config.cloud.webhook.endpoint.is_empty());
        let config: RunnerConfig = toml::from_str(
            "[cloud.aws]\nregion = \"eu-west-1\"\nami_id = \"ami-1\"\nhourly_rate_usd = 0.02\n[cloud.webhook]\nendpoint = \"https://burst.example/hook\"\ntimeout_secs = 5\n",
        )
        .unwrap();
        assert_eq!(config.cloud.aws.region, "eu-west-1");
        assert_eq!(config.cloud.aws.hourly_rate_usd, Some(0.02));
        assert_eq!(config.cloud.webhook.endpoint, "https://burst.example/hook");
        assert_eq!(config.cloud.webhook.timeout_secs, 5);
    }

    #[test]
    fn gpu_burst_sections_default_off_and_parse() {
        // Strictly opt-in: bursting off, no profiles, no cap.
        let config: RunnerConfig = toml::from_str("[cloud]\nmax_monthly_spend = 12\n").unwrap();
        assert!(!config.cloud.allow_gpu_burst);
        assert_eq!(config.cloud.max_gpu_hourly_rate_usd, None);
        assert!(config.cloud.aws.gpu_profiles.is_empty());
        assert!(config.cloud.gcp.gpu_profiles.is_empty());
        assert!(config.cloud.azure.gpu_profiles.is_empty());
        assert!(config.cloud.webhook.gpu_profiles.is_empty());
        let config: RunnerConfig = toml::from_str(
            "[cloud]\nallow_gpu_burst = true\nmax_gpu_hourly_rate_usd = 2.5\n\
             [[cloud.aws.gpu_profiles]]\ninstance_sku = \"g5.2xlarge\"\ngpu_sku = \"a10g\"\n\
             gpu_count = 1\nvram_per_gpu_mb = 24576\ncores = 8.0\nram_mb = 32768\n\
             capabilities = [\"gpu\", \"cuda\"]\nhourly_rate_usd = 1.21\n",
        )
        .unwrap();
        assert!(config.cloud.allow_gpu_burst);
        assert_eq!(config.cloud.max_gpu_hourly_rate_usd, Some(2.5));
        assert_eq!(config.cloud.aws.gpu_profiles.len(), 1);
        let profile = &config.cloud.aws.gpu_profiles[0];
        assert_eq!(profile.instance_sku, "g5.2xlarge");
        assert_eq!(profile.gpu_sku.as_deref(), Some("a10g"));
        assert_eq!(profile.vram_per_gpu_mb, 24576);
        assert_eq!(profile.hourly_rate_usd, 1.21);
        // A profile missing required shape fails loudly (strict
        // per-profile, so typos never silently disable bursting).
        let err = toml::from_str::<RunnerConfig>(
            "[[cloud.aws.gpu_profiles]]\ninstance_sku = \"g5.2xlarge\"\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("gpu_count"), "{}", err);
    }

    #[test]
    fn telemetry_defaults_and_parses() {
        let config = RunnerConfig::default();
        assert!(!config.telemetry.enabled);
        assert!(config.telemetry.otlp_endpoint.is_none());
        assert_eq!(config.telemetry.service_name, "runner");
        assert!(config.telemetry.prometheus_enabled);
        let config: RunnerConfig = toml::from_str("[cloud]\n").unwrap();
        assert!(!config.telemetry.enabled);
        let config: RunnerConfig = toml::from_str(
            "[telemetry]\nenabled = true\notlp_endpoint = \"https://otlp.example/v1/traces\"\nservice_name = \"ci\"\nprometheus_enabled = false\n",
        )
        .unwrap();
        assert!(config.telemetry.enabled);
        assert_eq!(
            config.telemetry.otlp_endpoint.as_deref(),
            Some("https://otlp.example/v1/traces")
        );
        assert_eq!(config.telemetry.service_name, "ci");
        assert!(!config.telemetry.prometheus_enabled);
    }

    #[test]
    fn ha_defaults_off_and_parses() {
        let config = RunnerConfig::default();
        assert!(!config.ha.enabled);
        assert!(config.ha.standby_url.is_none());
        assert_eq!(config.ha.role, "standby");
        assert_eq!(config.ha.lease_ttl_ms, 15_000);
        let config: RunnerConfig = toml::from_str("[cloud]\n").unwrap();
        assert!(!config.ha.enabled);
        let config: RunnerConfig = toml::from_str(
            "[ha]\nenabled = true\nnode_id = \"standby-1\"\nrole = \"standby\"\nlease_ttl_ms = 5000\nstandby_url = \"http://10.0.0.8:8080\"\ncheckpoint_path = \"/var/lib/runner/ha\"\n",
        )
        .unwrap();
        assert!(config.ha.enabled);
        assert_eq!(config.ha.node_id, "standby-1");
        assert_eq!(config.ha.lease_ttl_ms, 5_000);
        assert_eq!(
            config.ha.standby_url.as_deref(),
            Some("http://10.0.0.8:8080")
        );
        assert_eq!(
            config.ha.checkpoint_path.as_deref(),
            Some(std::path::Path::new("/var/lib/runner/ha"))
        );
    }

    #[test]
    fn legacy_donor_and_peer_records_parse_without_vram() {
        // Pre-v2.18.0 documents (no vram/capability keys) parse
        // with `None`/empty; serializing omits the keys again.
        let donor: DonorConfig =
            serde_json::from_str(r#"{"max_cores":4,"max_ram_mb":8192}"#).unwrap();
        assert_eq!(donor.max_vram_mb, None);
        let text = serde_json::to_string(&donor).unwrap();
        assert!(!text.contains("vram"), "{text}");
        let peer: PeerRecord = serde_json::from_str(
            r#"{"node_id":"n1","public_key":"k","max_cores":4,"max_ram_mb":8192}"#,
        )
        .unwrap();
        assert_eq!(peer.max_vram_mb, None);
        assert!(peer.capabilities.is_empty());
        let text = serde_json::to_string(&peer).unwrap();
        assert!(!text.contains("vram"), "{text}");
        assert!(!text.contains("capabilities"), "{text}");
    }

    #[test]
    fn save_to_round_trip_is_private() {
        let dir = crate::test_support::TempDir::new("config-save").unwrap();
        let path = dir.path().join("sub").join("config.toml");
        let mut config = RunnerConfig {
            org: Some("acme".to_string()),
            ..RunnerConfig::default()
        };
        config.save_to(&path).unwrap();
        let loaded = RunnerConfig::load_from(&path).unwrap();
        assert_eq!(loaded.org.as_deref(), Some("acme"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // Windows proves the same privacy via DACL, not modes.
        #[cfg(windows)]
        {
            use crate::winacl::{read_dacl_sids, DaclTarget};
            assert_eq!(read_dacl_sids(DaclTarget::File(&path)).unwrap().len(), 2);
        }
        // Re-saving over the file keeps working (the `init` merge path).
        config.coordinator.repo_name = Some("web".to_string());
        config.save_to(&path).unwrap();
        let reloaded = RunnerConfig::load_from(&path).unwrap();
        assert_eq!(reloaded.coordinator.repo_name.as_deref(), Some("web"));
        assert_eq!(reloaded.org.as_deref(), Some("acme"));
    }

    #[test]
    fn load_checked_at_fails_closed_on_existing_garbage() {
        let dir = crate::test_support::TempDir::new("config-checked").unwrap();
        let missing = dir.path().join("missing.toml");
        assert!(RunnerConfig::load_checked_at(Some(&missing)).is_ok());
        assert!(!missing.exists());

        let bad = dir.path().join("config.toml");
        let original = "[[[ not toml\n";
        std::fs::write(&bad, original).unwrap();
        let err = RunnerConfig::load_checked_at(Some(&bad)).unwrap_err();
        assert!(err.contains("parse"), "{err}");
        assert_eq!(std::fs::read_to_string(&bad).unwrap(), original);
    }

    #[cfg(unix)]
    #[test]
    fn load_checked_at_fails_closed_when_unreadable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::test_support::TempDir::new("config-unreadable").unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "org = \"acme\"\n").unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o000);
        std::fs::set_permissions(&path, perms).unwrap();
        let result = RunnerConfig::load_checked_at(Some(&path));
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(&path, perms).unwrap();
        if let Err(err) = result {
            assert!(err.contains("read"), "{err}");
        }
    }

    #[test]
    fn untrusted_strict_defaults_on_and_classifies_forks() {
        let config = RunnerConfig::default();
        assert!(config.sandbox.untrusted_strict);
        assert!(!config.sandbox.strict);
        assert!(is_untrusted_strict(false, &config));
        assert_eq!(
            classify_pr_risk(Some("pull_request"), Some("fork/repo"), Some("acme/repo")),
            PrRisk::ForkPr
        );
        assert!(PrRisk::PullRequestTargetFork.forces_strict());
        assert!(PrRisk::Normal.notice().is_none());
    }

    #[test]
    fn server_listen_port_defaults_off() {
        assert_eq!(RunnerConfig::default().server.listen_port, None);
        let config: RunnerConfig = toml::from_str("[server]\nlisten_port = 9898\n").unwrap();
        assert_eq!(config.server.listen_port, Some(9898));
    }

    #[test]
    fn reservations_effective_limits_merge_over_defaults() {
        // Unset: pure defaults.
        assert_eq!(
            ReservationsConfig::default().effective_limits(),
            ReservationLimits::default()
        );
        // Partial override: set fields win, the rest stay default.
        let config = ReservationsConfig {
            limits: Some(ReservationLimitsConfig {
                max_cores: Some(8.0),
                max_active: Some(4),
                ..ReservationLimitsConfig::default()
            }),
            ..ReservationsConfig::default()
        };
        let limits = config.effective_limits();
        assert_eq!(limits.max_cores, 8.0);
        assert_eq!(limits.max_active, 4);
        assert_eq!(
            limits.max_memory_mb,
            ReservationLimits::default().max_memory_mb
        );
        assert_eq!(
            limits.max_duration_secs,
            ReservationLimits::default().max_duration_secs
        );
    }

    #[test]
    fn sandbox_container_section_defaults_and_parses() {
        // Missing section keeps defaults (auto-pull on, no cache override).
        let config: RunnerConfig = toml::from_str("[sandbox]\n").unwrap();
        assert_eq!(config.sandbox.container, SandboxContainerConfig::default());
        assert_eq!(config.sandbox.container.runtime_path, None);
        assert_eq!(config.sandbox.container.default_image, None);
        assert_eq!(config.sandbox.container.cache_dir, None);
        assert!(config.sandbox.container.auto_pull);
        assert!(config.sandbox.tool_cache_dir.is_none());
        assert!(config.sandbox.microvm.snapshots);
        assert!(config.sandbox.microvm.snapshot_dir.is_none());
        let config: RunnerConfig = toml::from_str(
            "[sandbox.microvm]\nsnapshots = false\nsnapshot_dir = \"/var/cache/runner/fc\"\n",
        )
        .unwrap();
        assert!(!config.sandbox.microvm.snapshots);
        assert_eq!(
            config.sandbox.microvm.snapshot_dir,
            Some(std::path::PathBuf::from("/var/cache/runner/fc"))
        );
        let mut applied = RunnerConfig::default();
        let profile: RunnerProfile =
            toml::from_str("[sandbox.microvm]\nsnapshots = false\nsnapshot_dir = \"/srv/fc\"\n")
                .unwrap();
        let _ = profile.apply_to(&mut applied);
        assert!(!applied.sandbox.microvm.snapshots);
        assert_eq!(
            applied.sandbox.microvm.snapshot_dir,
            Some(std::path::PathBuf::from("/srv/fc"))
        );
        assert!(config.sandbox.mirrors.enabled);
        assert!(config.sandbox.mirrors.cache_dir.is_none());
        assert_eq!(config.sandbox.mirrors.fetch_timeout_secs, 20);
        let config: RunnerConfig = toml::from_str(
            "[sandbox.mirrors]\nenabled = false\ncache_dir = \"/var/cache/runner/mirrors\"\nfetch_timeout_secs = 5\n",
        )
        .unwrap();
        assert!(!config.sandbox.mirrors.enabled);
        assert_eq!(
            config.sandbox.mirrors.cache_dir,
            Some(PathBuf::from("/var/cache/runner/mirrors"))
        );
        assert_eq!(config.sandbox.mirrors.fetch_timeout_secs, 5);
        let mut applied = RunnerConfig::default();
        let profile: RunnerProfile = toml::from_str(
            "[sandbox.mirrors]\nenabled = false\ncache_dir = \"/srv/mirrors\"\nfetch_timeout_secs = 8\n",
        )
        .unwrap();
        let _ = profile.apply_to(&mut applied);
        assert!(!applied.sandbox.mirrors.enabled);
        assert_eq!(
            applied.sandbox.mirrors.cache_dir,
            Some(PathBuf::from("/srv/mirrors"))
        );
        assert_eq!(applied.sandbox.mirrors.fetch_timeout_secs, 8);
        assert!(config.sandbox.workspaces.enabled);
        assert_eq!(config.sandbox.workspaces.pool_size, 2);
        assert!(config.sandbox.workspaces.pool_dir.is_none());
        let config: RunnerConfig = toml::from_str(
            "[sandbox.workspaces]\nenabled = false\npool_size = 4\npool_dir = \"/var/cache/runner/pool\"\n",
        )
        .unwrap();
        assert!(!config.sandbox.workspaces.enabled);
        assert_eq!(config.sandbox.workspaces.pool_size, 4);
        assert_eq!(
            config.sandbox.workspaces.pool_dir,
            Some(PathBuf::from("/var/cache/runner/pool"))
        );
        let mut applied = RunnerConfig::default();
        let profile: RunnerProfile = toml::from_str(
            "[sandbox.workspaces]\nenabled = false\npool_size = 1\npool_dir = \"/srv/pool\"\n",
        )
        .unwrap();
        let _ = profile.apply_to(&mut applied);
        assert!(!applied.sandbox.workspaces.enabled);
        assert_eq!(applied.sandbox.workspaces.pool_size, 1);
        assert_eq!(
            applied.sandbox.workspaces.pool_dir,
            Some(PathBuf::from("/srv/pool"))
        );
        let config: RunnerConfig =
            toml::from_str("[sandbox]\ntool_cache_dir = \"/var/cache/runner/toolcache\"\n")
                .unwrap();
        assert_eq!(
            config.sandbox.tool_cache_dir,
            Some(PathBuf::from("/var/cache/runner/toolcache"))
        );
        let mut applied = RunnerConfig::default();
        let profile: RunnerProfile =
            toml::from_str("[sandbox]\ntool_cache_dir = \"/srv/toolcache\"\n").unwrap();
        let _ = profile.apply_to(&mut applied);
        assert_eq!(
            applied.sandbox.tool_cache_dir,
            Some(PathBuf::from("/srv/toolcache"))
        );
        // Explicit opt-out sticks.
        let config: RunnerConfig =
            toml::from_str("[sandbox.container]\nauto_pull = false\n").unwrap();
        assert!(!config.sandbox.container.auto_pull);
        // Full override.
        let config: RunnerConfig = toml::from_str(
            "[sandbox.container]\nruntime_path = \"/usr/bin/crun\"\ndefault_image = \"ubuntu:24.04\"\nno_network = true\ncache_dir = \"/var/cache/runner/layers\"\n",
        )
        .unwrap();
        assert_eq!(
            config.sandbox.container.runtime_path,
            Some(PathBuf::from("/usr/bin/crun"))
        );
        assert_eq!(
            config.sandbox.container.default_image.as_deref(),
            Some("ubuntu:24.04")
        );
        assert!(config.sandbox.container.no_network);
        assert_eq!(
            config.sandbox.container.cache_dir,
            Some(PathBuf::from("/var/cache/runner/layers"))
        );
        assert!(!SandboxContainerConfig::default().no_network);
        // CDI search roots: default none, explicit list sticks.
        assert_eq!(SandboxContainerConfig::default().cdi_dirs, None);
        let config: RunnerConfig =
            toml::from_str("[sandbox.container]\ncdi_dirs = [\"/etc/cdi\", \"/srv/cdi\"]\n")
                .unwrap();
        assert_eq!(
            config.sandbox.container.cdi_dirs,
            Some(vec![PathBuf::from("/etc/cdi"), PathBuf::from("/srv/cdi")])
        );
        // Profile layer accepts the container driver too.
        let mut config = RunnerConfig::default();
        let profile = RunnerProfile {
            sandbox: Some(SandboxProfile {
                driver: Some("container".to_string()),
                ..SandboxProfile::default()
            }),
            ..RunnerProfile::default()
        };
        let warnings = profile.apply_to(&mut config);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(config.sandbox.driver, "container");
        // Profile layer merges CDI search roots.
        let mut config = RunnerConfig::default();
        let profile = RunnerProfile {
            sandbox: Some(SandboxProfile {
                container: Some(SandboxContainerProfile {
                    cdi_dirs: Some(vec![PathBuf::from("/srv/cdi")]),
                    ..SandboxContainerProfile::default()
                }),
                ..SandboxProfile::default()
            }),
            ..RunnerProfile::default()
        };
        let warnings = profile.apply_to(&mut config);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(
            config.sandbox.container.cdi_dirs,
            Some(vec![PathBuf::from("/srv/cdi")])
        );
    }

    #[test]
    fn selection_policy_defaults_parses_and_layers() {
        use crate::mesh::peer::SelectionPolicy;
        // Unset means best-fit everywhere.
        assert_eq!(
            CoordinatorConfig::default().selection_policy,
            SelectionPolicy::BestFit
        );
        let config: RunnerConfig = toml::from_str("[coordinator]\n").unwrap();
        assert_eq!(
            config.coordinator.selection_policy,
            SelectionPolicy::BestFit
        );
        // Each spelling parses from config.
        for (text, want) in [
            ("best-fit", SelectionPolicy::BestFit),
            ("max-headroom", SelectionPolicy::MaxHeadroom),
            ("local-first", SelectionPolicy::LocalFirst),
        ] {
            let config: RunnerConfig =
                toml::from_str(&format!("[coordinator]\nselection_policy = \"{text}\"\n")).unwrap();
            assert_eq!(config.coordinator.selection_policy, want, "{text}");
        }
        // Unknown config values fail the parse (fail closed).
        assert!(toml::from_str::<RunnerConfig>(
            "[coordinator]\nselection_policy = \"round-robin\"\n"
        )
        .is_err());
        // runner.toml profile layering: valid applies silently.
        let mut config = RunnerConfig::default();
        let profile = RunnerProfile {
            coordinator: Some(CoordinatorProfile {
                selection_policy: Some("max-headroom".to_string()),
            }),
            ..RunnerProfile::default()
        };
        let warnings = profile.apply_to(&mut config);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(
            config.coordinator.selection_policy,
            SelectionPolicy::MaxHeadroom
        );
        // Unknown profile values warn and keep the current value.
        let mut config = RunnerConfig::default();
        let profile = RunnerProfile {
            coordinator: Some(CoordinatorProfile {
                selection_policy: Some("round-robin".to_string()),
            }),
            ..RunnerProfile::default()
        };
        let warnings = profile.apply_to(&mut config);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("selection_policy"), "{warnings:?}");
        assert_eq!(
            config.coordinator.selection_policy,
            SelectionPolicy::BestFit
        );
    }

    #[test]
    fn peer_record_deserializes_pre_sku_files() {
        // Pre-S persisted records carry no gpu_skus key: they parse
        // with an empty inventory instead of failing the load.
        let record: PeerRecord = toml::from_str(
            "node_id = \"n1\"\npublic_key = \"k\"\nmax_cores = 4\nmax_ram_mb = 8192\nstatus = \"active\"\n",
        )
        .unwrap();
        assert!(record.gpu_skus.is_empty());
        assert!(record.capabilities.is_empty());
        // Records with SKU claims round-trip.
        let record: PeerRecord = toml::from_str(
            "node_id = \"n1\"\npublic_key = \"k\"\nmax_cores = 4\nmax_ram_mb = 8192\nstatus = \"active\"\ngpu_skus = [\"h100\", \"t4\"]\n",
        )
        .unwrap();
        assert_eq!(record.gpu_skus, vec!["h100".to_string(), "t4".to_string()]);
        // Empty inventories skip serialization (old readers stay clean).
        let bare = PeerRecord {
            node_id: "n1".to_string(),
            public_key: "k".to_string(),
            endpoint: None,
            max_cores: 4,
            max_ram_mb: 8192,
            max_vram_mb: None,
            capabilities: Vec::new(),
            gpu_skus: Vec::new(),
            gpu_count: None,
            status: "active".to_string(),
            host_id: None,
            node_origin: crate::mesh::proto::NodeOrigin::OwnHardware,
            last_seen_unix: None,
        };
        let text = toml::to_string(&bare).unwrap();
        assert!(!text.contains("gpu_skus"), "{text}");
    }

    #[test]
    fn cache_federation_defaults_and_parses() {
        let defaults = CacheFederationConfig::default();
        assert_eq!(defaults.max_concurrent_peer_streams, 4);
        assert!(defaults.enable_peer_serving);
        // Missing section keeps defaults.
        let config: RunnerConfig = toml::from_str("[cache]\n").unwrap();
        assert_eq!(config.cache.federation, defaults);
        // Partial override keeps the rest.
        let config: RunnerConfig =
            toml::from_str("[cache.federation]\nmax_concurrent_peer_streams = 2\n").unwrap();
        assert_eq!(config.cache.federation.max_concurrent_peer_streams, 2);
        assert!(config.cache.federation.enable_peer_serving);
        // Full override.
        let config: RunnerConfig = toml::from_str(
            "[cache.federation]\nmax_concurrent_peer_streams = 8\nenable_peer_serving = false\n",
        )
        .unwrap();
        assert_eq!(config.cache.federation.max_concurrent_peer_streams, 8);
        assert!(!config.cache.federation.enable_peer_serving);
    }

    #[test]
    fn reservations_effective_rate_defaults_nominal() {
        assert_eq!(
            ReservationsConfig::default().effective_rate(),
            DEFAULT_HOST_CORE_HOUR_USD
        );
        let config = ReservationsConfig {
            rate_host_core_hour_usd: Some(0.12),
            ..ReservationsConfig::default()
        };
        assert_eq!(config.effective_rate(), 0.12);
    }

    #[test]
    fn swarm_budget_defaults_unenforced_and_parses() {
        let config = RunnerConfig::default();
        assert_eq!(config.swarm.monthly_spend_cap_usd, 0.0);
        assert_eq!(config.swarm.effective_rate(), DEFAULT_HOST_CORE_HOUR_USD);
        let config: RunnerConfig = toml::from_str(
            "[swarm]\nmonthly_spend_cap_usd = 25.0\nrate_usd_per_core_hour = 0.12\n",
        )
        .unwrap();
        assert_eq!(config.swarm.monthly_spend_cap_usd, 25.0);
        assert_eq!(config.swarm.effective_rate(), 0.12);
    }

    #[test]
    fn storage_gc_defaults_and_parses() {
        let config = RunnerConfig::default();
        assert!(config.storage.gc.auto_evict);
        assert_eq!(config.storage.gc.high_watermark_pct, 90);
        assert_eq!(config.storage.gc.low_watermark_pct, 80);
        assert_eq!(config.storage.gc.min_age_days, 30);
        let config: RunnerConfig = toml::from_str(
            "[storage.gc]\nauto_evict = false\nhigh_watermark_pct = 95\nlow_watermark_pct = 70\nmin_age_days = 7\n",
        )
        .unwrap();
        assert!(!config.storage.gc.auto_evict);
        assert_eq!(config.storage.gc.high_watermark_pct, 95);
        assert_eq!(config.storage.gc.low_watermark_pct, 70);
        assert_eq!(config.storage.gc.min_age_days, 7);
    }

    #[test]
    fn auth_client_id_defaults_empty_and_parses() {
        assert!(RunnerConfig::default().auth.github_client_id.is_empty());
        let config: RunnerConfig =
            toml::from_str("[auth]\ngithub_client_id = \"Iv1.abc123\"\n").unwrap();
        assert_eq!(config.auth.github_client_id, "Iv1.abc123");
    }

    #[test]
    fn auth_gitlab_url_defaults_to_gitlab_com() {
        let config = RunnerConfig::default();
        assert_eq!(config.auth.gitlab_base_url(), "https://gitlab.com");
        let config: RunnerConfig =
            toml::from_str("[auth]\ngitlab_url = \"https://git.example.com/\"\n").unwrap();
        assert_eq!(config.auth.gitlab_base_url(), "https://git.example.com/");
    }

    #[test]
    fn power_prevent_sleep_defaults_off_and_parses() {
        assert!(!RunnerConfig::default().power.prevent_sleep_on_ac);
        let config: RunnerConfig = toml::from_str("[power]\nprevent_sleep_on_ac = true\n").unwrap();
        assert!(config.power.prevent_sleep_on_ac);
    }

    #[test]
    fn job_timeout_defaults_to_sixty_minutes() {
        assert_eq!(CoordinatorConfig::default().job_timeout_mins, 60);
        // Missing field in existing configs deserializes to the default.
        let config: RunnerConfig = toml::from_str("[coordinator]\nauto_dispatch = true\n").unwrap();
        assert_eq!(config.coordinator.job_timeout_mins, 60);
        assert_eq!(config.coordinator.poll_secs, 15);
    }

    #[test]
    fn env_file_parser_handles_shell_conventions() {
        let text = "# comment\n\nexport RUNNER_GITHUB_TOKEN=\"ghp_secret==\"\nPLAIN=1\nSINGLE='a=b'\nEMPTY=\nBAD LINE\nNOEQUALS\n";
        let pairs = parse_env_file(text);
        assert_eq!(
            pairs,
            vec![
                (
                    "RUNNER_GITHUB_TOKEN".to_string(),
                    "ghp_secret==".to_string()
                ),
                ("PLAIN".to_string(), "1".to_string()),
                ("SINGLE".to_string(), "a=b".to_string()),
                ("EMPTY".to_string(), String::new()),
            ]
        );
    }

    #[test]
    fn profile_modes_select_sandbox_tier_defaults() {
        let local: RunnerProfile = toml::from_str("mode = \"local\"\n").unwrap();
        let mut config = RunnerConfig::default();
        assert!(local.apply_to(&mut config).is_empty());
        assert_eq!(config.sandbox.driver, "process");

        let enterprise: RunnerProfile = toml::from_str("mode = \"enterprise\"\n").unwrap();
        let mut config = RunnerConfig::default();
        assert!(enterprise.apply_to(&mut config).is_empty());
        assert_eq!(config.sandbox.driver, "microvm");

        // Unknown modes fail validation.
        assert!(toml::from_str::<RunnerProfile>("mode = \"turbo\"\n").is_err());
    }

    #[test]
    fn profile_sections_apply_with_rejection_warnings() {
        let profile: RunnerProfile = toml::from_str(
            "[governor]\nmax_cpu_percent = 70\ncrit_cpu_psi = 90\n\
             [sandbox]\ndriver = \"process\"\n\
             [security]\nair_gapped = true\n",
        )
        .unwrap();
        let mut config = RunnerConfig::default();
        assert!(profile.apply_to(&mut config).is_empty());
        assert_eq!(config.governor.warn_cpu_psi, 70.0);
        assert_eq!(config.governor.crit_cpu_psi, 90.0);
        assert_eq!(config.sandbox.driver, "process");
        assert!(config.security.air_gapped);

        // Invalid values warn and keep previous settings.
        let bad: RunnerProfile = toml::from_str(
            "[governor]\nmax_cpu_percent = 500\ncrit_cpu_psi = 10\n[sandbox]\ndriver = \"gvisor\"\n",
        )
        .unwrap();
        let warnings = bad.apply_to(&mut config);
        assert_eq!(warnings.len(), 3);
        assert_eq!(config.governor.warn_cpu_psi, 70.0);
        assert_eq!(config.governor.crit_cpu_psi, 90.0);
        assert_eq!(config.sandbox.driver, "process");
    }

    #[test]
    fn profile_container_section_applies_with_precedence() {
        let profile: RunnerProfile = toml::from_str(
            "[sandbox.container]\nruntime_path = \"/usr/bin/crun\"\ndefault_image = \"ubuntu:24.04\"\nno_network = true\n",
        )
        .unwrap();
        let mut config = RunnerConfig::default();
        assert!(profile.apply_to(&mut config).is_empty());
        assert_eq!(
            config.sandbox.container.runtime_path,
            Some(PathBuf::from("/usr/bin/crun"))
        );
        assert_eq!(
            config.sandbox.container.default_image.as_deref(),
            Some("ubuntu:24.04")
        );
        assert!(config.sandbox.container.no_network);
        // Absent subsection leaves config.toml values alone.
        let bare: RunnerProfile = toml::from_str("[sandbox]\ndriver = \"process\"\n").unwrap();
        let mut config = RunnerConfig::default();
        config.sandbox.container.default_image = Some("alpine:3".to_string());
        assert!(bare.apply_to(&mut config).is_empty());
        assert_eq!(
            config.sandbox.container.default_image.as_deref(),
            Some("alpine:3")
        );
    }

    #[test]
    fn reservation_spend_cap_defaults_unenforced() {
        let missing: RunnerConfig = toml::from_str("").unwrap();
        assert_eq!(missing.reservations.monthly_spend_cap_usd, 0.0);
        let set: RunnerConfig =
            toml::from_str("[reservations]\nmonthly_spend_cap_usd = 25.0\n").unwrap();
        assert_eq!(set.reservations.monthly_spend_cap_usd, 25.0);
    }

    #[test]
    fn egress_filtering_defaults_on_until_disabled() {
        // Missing key and Rust default both enforce (secure default).
        let missing: SecurityConfig = toml::from_str("").unwrap();
        assert!(missing.network_egress_filtering);
        assert!(SecurityConfig::default().network_egress_filtering);
        // Explicit opt-out in either file layer disables.
        let off: SecurityConfig = toml::from_str("network_egress_filtering = false").unwrap();
        assert!(!off.network_egress_filtering);
        let profile: RunnerProfile =
            toml::from_str("[security]\nnetwork_egress_filtering = false\n").unwrap();
        let mut config = RunnerConfig::default();
        assert!(profile.apply_to(&mut config).is_empty());
        assert!(!config.security.network_egress_filtering);
    }

    #[test]
    fn egress_policy_defaults_keep_filtered_public() {
        let missing: SecurityConfig = toml::from_str("").unwrap();
        assert!(missing.network_egress_filtering);
        assert!(!missing.egress_offline);
        assert!(missing.egress_allow_domains.is_empty());
        assert!(missing.egress_allow_cidrs.is_empty());
        let defaults = SecurityConfig::default();
        assert!(defaults.network_egress_filtering);
        assert!(!defaults.egress_offline);
        assert!(defaults.egress_allow_domains.is_empty());
        assert!(defaults.egress_allow_cidrs.is_empty());
    }

    #[test]
    fn env_file_load_never_overwrites_existing_vars() {
        let dir = crate::test_support::TempDir::new("runner-env-load").unwrap();
        let path = dir.path().join("env");
        fs::write(
            &path,
            "RUNNER_TEST_ENV_SENTINEL=from-file\nRUNNER_TEST_ENV_FRESH=from-file\n",
        )
        .unwrap();

        let sentinel_key = "RUNNER_TEST_ENV_SENTINEL";
        let fresh_key = "RUNNER_TEST_ENV_FRESH";
        let prior_sentinel = std::env::var_os(sentinel_key);
        let prior_fresh = std::env::var_os(fresh_key);
        std::env::set_var(sentinel_key, "sentinel");
        std::env::remove_var(fresh_key);

        let loaded = load_env_file_from(&path);
        assert_eq!(loaded, 1);
        assert_eq!(std::env::var(sentinel_key).unwrap(), "sentinel");
        assert_eq!(std::env::var(fresh_key).unwrap(), "from-file");

        // Missing file loads nothing and does not fail.
        assert_eq!(load_env_file_from(&dir.path().join("absent")), 0);

        match prior_sentinel {
            Some(v) => std::env::set_var(sentinel_key, v),
            None => std::env::remove_var(sentinel_key),
        }
        match prior_fresh {
            Some(v) => std::env::set_var(fresh_key, v),
            None => std::env::remove_var(fresh_key),
        }
    }

    #[test]
    fn stun_servers_default_override_and_disable() {
        use crate::mesh::stun::{stun_servers, DEFAULT_STUN_SERVERS};

        // Unset: built-in Google + Cloudflare pair.
        let unset = MeshConfig::default();
        assert_eq!(unset.stun_servers, None);
        let effective = stun_servers(&unset);
        assert_eq!(effective.len(), DEFAULT_STUN_SERVERS.len());
        assert!(effective.iter().any(|s| s.contains("google")));
        assert!(effective.iter().any(|s| s.contains("cloudflare")));

        // Explicit override wins.
        let custom: RunnerConfig =
            toml::from_str("[mesh]\nstun_servers = [\"stun.example.com:3478\"]\n").unwrap();
        assert_eq!(
            stun_servers(&custom.mesh),
            vec!["stun.example.com:3478".to_string()]
        );

        // Explicit empty list disables STUN.
        let off: RunnerConfig = toml::from_str("[mesh]\nstun_servers = []\n").unwrap();
        assert_eq!(off.mesh.stun_servers, Some(vec![]));
        assert!(stun_servers(&off.mesh).is_empty());
        assert!(unset.stun_allowlist.is_empty());
        assert!(custom.mesh.stun_allowlist.is_empty());
    }

    #[test]
    fn l2_identity_fields_default_off_and_parse() {
        use crate::mesh::proto::NodeOrigin;
        let unset = MeshConfig::default();
        assert_eq!(unset.host_id, None);
        assert_eq!(unset.node_origin, NodeOrigin::OwnHardware);
        assert_eq!(unset.peer_idle_ttl_secs, None);
        let custom: RunnerConfig = toml::from_str(
            "[mesh]\nhost_id = \"host-h\"\nnode_origin = \"managed_cloud\"\npeer_idle_ttl_secs = 2592000\n",
        )
        .unwrap();
        assert_eq!(custom.mesh.host_id.as_deref(), Some("host-h"));
        assert_eq!(custom.mesh.node_origin, NodeOrigin::ManagedCloud);
        assert_eq!(custom.mesh.peer_idle_ttl_secs, Some(2592000));
        // Old files without the keys parse identically.
        let legacy: RunnerConfig = toml::from_str("[mesh]\n").unwrap();
        assert_eq!(legacy.mesh.host_id, None);
        assert_eq!(legacy.mesh.node_origin, NodeOrigin::OwnHardware);
        assert_eq!(legacy.mesh.peer_idle_ttl_secs, None);
    }

    #[test]
    fn relay_fields_default_off_and_parse() {
        let unset = MeshConfig::default();
        assert_eq!(unset.relay_listen, None);
        assert_eq!(unset.relay_url, None);
        let custom: RunnerConfig = toml::from_str(
            "[mesh]\nrelay_listen = \"127.0.0.1:48718\"\nrelay_url = \"http://127.0.0.1:48718\"\n",
        )
        .unwrap();
        assert_eq!(custom.mesh.relay_listen.as_deref(), Some("127.0.0.1:48718"));
        assert_eq!(
            custom.mesh.relay_url.as_deref(),
            Some("http://127.0.0.1:48718")
        );
    }

    #[test]
    fn machines_section_defaults_without_table() {
        // Existing config.toml files without [sandbox.machines]
        // parse identically, with secure feature defaults.
        let config: RunnerConfig = toml::from_str("[sandbox]\ndriver = \"process\"\n").unwrap();
        let machines = &config.sandbox.machines;
        assert!(machines.enabled);
        assert_eq!(machines.dir, None);
        assert_eq!(machines.default_backend, "auto");
        assert_eq!(machines.max_machines, 16);
        assert_eq!(machines.max_fork_depth, 8);
        assert!(!machines.allow_userns_subids);
        assert!(!machines.allow_nested_docker);
        assert!(!machines.allow_services);
        assert_eq!(machines.subid_count, 65536);
        assert!(machines.validate().is_ok());
    }

    #[test]
    fn machines_section_parses_explicit_values() {
        let config: RunnerConfig = toml::from_str(
            "[sandbox.machines]\nenabled = false\ndefault_backend = \"microvm\"\nmax_machines = 4\nmax_fork_depth = 2\nallow_services = true\nallow_nested_docker = true\n",
        )
        .unwrap();
        let machines = &config.sandbox.machines;
        assert!(!machines.enabled);
        assert_eq!(machines.default_backend, "microvm");
        assert_eq!(machines.max_machines, 4);
        assert_eq!(machines.max_fork_depth, 2);
        assert!(machines.validate().is_ok());
    }

    #[test]
    fn machines_validate_refuses_bad_subids_and_lone_docker() {
        assert!(SandboxMachinesConfig::default().validate().is_ok());
        // Nested Docker without the service supervisor.
        let lone_docker = SandboxMachinesConfig {
            allow_nested_docker: true,
            ..SandboxMachinesConfig::default()
        };
        assert!(lone_docker.validate().is_err());
        let with_services = SandboxMachinesConfig {
            allow_services: true,
            ..lone_docker
        };
        assert!(with_services.validate().is_ok());
        // Subordinate ids: missing, privileged, zero-length, overflow.
        let base = SandboxMachinesConfig {
            allow_userns_subids: true,
            allow_services: true,
            ..SandboxMachinesConfig::default()
        };
        assert!(base.validate().is_err());
        for (uid, gid, count) in [
            (Some(999), Some(100000), 65536),
            (Some(0), Some(100000), 65536),
            (Some(100000), Some(100000), 0),
            (Some(100000), Some(100000), u32::MAX),
        ] {
            let bad = SandboxMachinesConfig {
                subuid_start: uid,
                subgid_start: gid,
                subid_count: count,
                ..base.clone()
            };
            assert!(bad.validate().is_err(), "{bad:?}");
        }
        let good = SandboxMachinesConfig {
            subuid_start: Some(100000),
            subgid_start: Some(200000),
            ..base
        };
        assert!(good.validate().is_ok());
    }

    #[test]
    fn machines_cpu_template_defaults_and_validation() {
        let defaults = SandboxMachinesConfig::default();
        assert_eq!(defaults.microvm_cpu_template, None);
        assert!(!defaults.microvm_pin_vcpus);
        assert!(!defaults.strict_hw_slices);
        for good in ["T2", "C3", "V1N1", "a-_0", &"x".repeat(64)] {
            let config = SandboxMachinesConfig {
                microvm_cpu_template: Some(good.to_string()),
                ..SandboxMachinesConfig::default()
            };
            assert!(config.validate().is_ok(), "{good}");
        }
        for bad in ["", "has space", "a/b", "a.b", "ünï", &"x".repeat(65)] {
            let config = SandboxMachinesConfig {
                microvm_cpu_template: Some(bad.to_string()),
                ..SandboxMachinesConfig::default()
            };
            assert!(config.validate().is_err(), "{bad}");
        }
    }

    static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn ha_secret_helpers_prefer_config_then_env() {
        let _guard = ENV_MUTEX.lock().unwrap();
        for key in [
            "RUNNER_HA_OBJECT_ACCESS_KEY",
            "RUNNER_HA_OBJECT_SECRET_KEY",
            "RUNNER_HA_FLEET_SECRET",
        ] {
            std::env::remove_var(key);
        }
        let mut config = HaConfig::default();
        assert_eq!(ha_object_access_key(&config), None);
        assert_eq!(ha_object_secret_key(&config), None);
        assert_eq!(ha_fleet_token_secret(&config), None);
        std::env::set_var("RUNNER_HA_OBJECT_ACCESS_KEY", "  env-access  ");
        std::env::set_var("RUNNER_HA_FLEET_SECRET", "env-fleet");
        assert_eq!(ha_object_access_key(&config).as_deref(), Some("env-access"));
        assert_eq!(ha_fleet_token_secret(&config).as_deref(), Some("env-fleet"));
        config.object_access_key = Some("cfg-access".to_string());
        assert_eq!(ha_object_access_key(&config).as_deref(), Some("cfg-access"));
        config.object_secret_key = Some("   ".to_string());
        std::env::set_var("RUNNER_HA_OBJECT_SECRET_KEY", "env-secret");
        assert_eq!(ha_object_secret_key(&config).as_deref(), Some("env-secret"));
        for key in [
            "RUNNER_HA_OBJECT_ACCESS_KEY",
            "RUNNER_HA_OBJECT_SECRET_KEY",
            "RUNNER_HA_FLEET_SECRET",
        ] {
            std::env::remove_var(key);
        }
    }

    #[cfg(unix)]
    #[test]
    fn load_checked_at_refuses_live_and_dangling_symlinks() {
        let dir = crate::test_support::TempDir::new("config-link").unwrap();
        let target = dir.path().join("target.toml");
        fs::write(&target, "org = \"acme\"\n").unwrap();
        // A live link fails closed instead of loading the target ...
        let link = dir.path().join("config.toml");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = RunnerConfig::load_checked_at(Some(&link)).expect_err("link must refuse");
        assert!(err.contains("refusing symlink"), "{err}");
        let err = RunnerConfig::load_from(&link).expect_err("link must refuse");
        assert!(err.contains("refusing symlink"), "{err}");
        // ... as does a dangling link (yesterday: silent defaults).
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(dir.path().join("absent.toml"), &link).unwrap();
        let err = RunnerConfig::load_checked_at(Some(&link)).expect_err("dangling must refuse");
        assert!(err.contains("refusing symlink"), "{err}");
        assert_eq!(std::fs::read(&target).unwrap(), b"org = \"acme\"\n");
    }

    #[test]
    fn config_loads_refuse_non_regular_and_oversize() {
        let dir = crate::test_support::TempDir::new("config-dir").unwrap();
        // A directory at the config path fails closed on both legs.
        let sub = dir.path().join("config.toml");
        std::fs::create_dir(&sub).unwrap();
        let err = RunnerConfig::load_checked_at(Some(&sub)).expect_err("dir must refuse");
        assert!(err.contains("non-regular"), "{err}");
        let err = RunnerConfig::load_from(&sub).expect_err("dir must refuse");
        assert!(err.contains("non-regular"), "{err}");
        let err = RunnerConfig::merge_init_document(&sub, None, None).expect_err("dir must refuse");
        assert!(err.contains("non-regular"), "{err}");
        // An oversize config fails closed before parsing.
        std::fs::remove_dir(&sub).unwrap();
        std::fs::write(&sub, vec![b'#'; MAX_CONFIG_FILE_BYTES + 1]).unwrap();
        let err = RunnerConfig::load_from(&sub).expect_err("oversize must refuse");
        assert!(err.contains("exceeds"), "{err}");
        let err = RunnerConfig::load_checked_at(Some(&sub)).expect_err("oversize must refuse");
        assert!(err.contains("exceeds"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn env_file_ignores_symlinks_without_loading() {
        let dir = crate::test_support::TempDir::new("runner-env-link").unwrap();
        let key = "RUNNER_TEST_ENV_LINKED";
        let prior = std::env::var_os(key);
        std::env::remove_var(key);
        let target = dir.path().join("target");
        fs::write(&target, format!("{key}=from-link\n")).unwrap();
        let link = dir.path().join("env");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(load_env_file_from(&link), 0);
        assert!(std::env::var_os(key).is_none());
        match prior {
            Some(v) => std::env::set_var(key, v),
            None => std::env::remove_var(key),
        }
    }

    #[test]
    fn env_file_ignores_non_regular_and_oversize() {
        let dir = crate::test_support::TempDir::new("runner-env-big").unwrap();
        let sub = dir.path().join("env");
        std::fs::create_dir(&sub).unwrap();
        assert_eq!(load_env_file_from(&sub), 0);
        std::fs::remove_dir(&sub).unwrap();
        std::fs::write(&sub, vec![b'x'; MAX_CONFIG_FILE_BYTES + 1]).unwrap();
        assert_eq!(load_env_file_from(&sub), 0);
    }

    #[cfg(unix)]
    #[test]
    fn profile_refuses_symlinks() {
        let dir = crate::test_support::TempDir::new("profile-link").unwrap();
        let target = dir.path().join("target.toml");
        fs::write(&target, "mode = \"enterprise\"\n").unwrap();
        let link = dir.path().join("runner.toml");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = load_profile_from(&link).expect_err("link must refuse");
        assert!(err.contains("refusing symlink"), "{err}");
        assert!(err.contains("read profile"), "{err}");
    }

    #[test]
    fn profile_refuses_non_regular_and_oversize() {
        let dir = crate::test_support::TempDir::new("profile-big").unwrap();
        let sub = dir.path().join("runner.toml");
        std::fs::create_dir(&sub).unwrap();
        let err = load_profile_from(&sub).expect_err("dir must refuse");
        assert!(err.contains("non-regular"), "{err}");
        std::fs::remove_dir(&sub).unwrap();
        std::fs::write(&sub, vec![b'x'; MAX_CONFIG_FILE_BYTES + 1]).unwrap();
        let err = load_profile_from(&sub).expect_err("oversize must refuse");
        assert!(err.contains("exceeds"), "{err}");
    }
}

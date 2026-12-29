//! Loopback HTTP/CONNECT placeholder proxy.
//!
//! Sandboxes receive high-entropy `runner_ph_` tokens. The host
//! substitutes a bound secret only when the destination host matches
//! the binding. CONNECT tunnels are relayed without TLS termination;
//! HTTPS body rewrite is deferred.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use rand::RngCore;
use runner_core::auth::{ct_eq_secret, SecretString};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

use crate::network::{self, IpCidr, NetworkProfile};

/// Prefix for sandbox-visible placeholder tokens.
pub const PLACEHOLDER_PREFIX: &str = "runner_ph_";
/// Placeholder entropy in bytes (256 bits).
pub const PLACEHOLDER_ENTROPY_BYTES: usize = 32;
/// Basic-auth username presented by the sandbox.
pub const PROXY_AUTH_USER: &str = "runner";
/// Maximum request or response head size.
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Maximum request or response body size.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
/// Maximum concurrent proxy connections.
pub const MAX_CONCURRENT_CONNS: usize = 64;
/// Per-connection I/O budget.
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// Default CONNECT idle timeout.
pub const DEFAULT_TUNNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Default CONNECT lifetime ceiling.
pub const DEFAULT_TUNNEL_MAX_LIFETIME: Duration = Duration::from_secs(3600);
/// Default CONNECT relay byte ceiling.
pub const DEFAULT_TUNNEL_MAX_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum interim 1xx heads skipped before a final response.
const MAX_INTERIM_RESPONSES: usize = 4;
/// Chunk size for bounded header reads.
const HEADER_READ_CHUNK: usize = 4096;

const EXFIL_REFUSED: &str = "placeholder exfiltration refused: wrong destination host";

/// Caller-supplied secret binding before placeholder minting.
#[derive(Clone)]
pub struct SecretBindingSpec {
    /// Environment variable the sandbox sees.
    pub env_name: String,
    /// Exact destination host allowed to receive the secret.
    pub allowed_host: String,
    /// Real secret; never injected into the sandbox.
    pub secret: SecretString,
}

impl std::fmt::Debug for SecretBindingSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretBindingSpec")
            .field("env_name", &self.env_name)
            .field("allowed_host", &self.allowed_host)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Minted binding held by the proxy.
#[derive(Clone)]
pub struct StoredBinding {
    env_name: String,
    allowed_host: String,
    placeholder: String,
    secret: SecretString,
}

impl std::fmt::Debug for StoredBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredBinding")
            .field("env_name", &self.env_name)
            .field("allowed_host", &self.allowed_host)
            .field("placeholder", &"<redacted>")
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Proxy policy: bindings plus optional destination allowlists.
#[derive(Clone)]
pub struct SecretProxyConfig {
    /// Secret bindings minted into placeholders at start.
    pub bindings: Vec<SecretBindingSpec>,
    /// Optional CIDR allowlist applied after DNS.
    pub allowed_cidrs: Vec<IpCidr>,
    /// Optional exact-host allowlist.
    pub allowed_domains: Vec<String>,
    /// CONNECT ports permitted by the proxy. Empty means `[443]`.
    pub allow_connect_ports: Vec<u16>,
    /// Forward-HTTP ports permitted by the proxy. Empty means `[80]`.
    pub allow_http_ports: Vec<u16>,
    /// Close a CONNECT tunnel after this idle period. Zero is rejected.
    pub tunnel_idle_timeout: Duration,
    /// Close a CONNECT tunnel after this total lifetime. Zero is rejected.
    pub tunnel_max_lifetime: Duration,
    /// Close a CONNECT tunnel after this many relayed bytes. Zero is rejected.
    pub tunnel_max_bytes: u64,
    /// Test-only host → loopback override so domain matching works offline.
    #[cfg(test)]
    pub host_override: HashMap<String, SocketAddr>,
    /// Test-only opt-in that permits loopback upstreams.
    #[cfg(test)]
    pub allow_loopback_upstream_for_test: bool,
}

impl Default for SecretProxyConfig {
    fn default() -> Self {
        Self {
            bindings: Vec::new(),
            allowed_cidrs: Vec::new(),
            allowed_domains: Vec::new(),
            allow_connect_ports: vec![443],
            allow_http_ports: vec![80],
            tunnel_idle_timeout: DEFAULT_TUNNEL_IDLE_TIMEOUT,
            tunnel_max_lifetime: DEFAULT_TUNNEL_MAX_LIFETIME,
            tunnel_max_bytes: DEFAULT_TUNNEL_MAX_BYTES,
            #[cfg(test)]
            host_override: HashMap::new(),
            #[cfg(test)]
            allow_loopback_upstream_for_test: false,
        }
    }
}

impl SecretProxyConfig {
    /// Build a proxy config from an AF1 network profile and secret bindings.
    pub fn from_network_profile(
        profile: Option<&NetworkProfile>,
        bindings: Vec<SecretBindingSpec>,
    ) -> Result<Self, String> {
        let mut config = Self {
            bindings,
            ..Self::default()
        };
        match profile {
            Some(NetworkProfile::Offline) if !config.bindings.is_empty() => {
                Err("offline egress cannot carry secret bindings".to_string())
            }
            Some(NetworkProfile::DomainAllowlist(domains)) => {
                let allowed = network::validate_allowlist_domains(domains)?;
                for binding in &config.bindings {
                    if !allowed
                        .iter()
                        .any(|domain| domain.eq_ignore_ascii_case(&binding.allowed_host))
                    {
                        return Err(
                            "binding allowed_host is not in the domain allowlist".to_string()
                        );
                    }
                }
                config.allowed_domains = allowed;
                Ok(config)
            }
            Some(NetworkProfile::CidrAllowlist(cidrs)) => {
                config.allowed_cidrs = network::validate_allowlist_cidrs(cidrs)?;
                Ok(config)
            }
            Some(NetworkProfile::PrivateVnet) => {
                Err("PrivateVnet cannot host the loopback secret proxy".to_string())
            }
            _ => Ok(config),
        }
    }
}

impl std::fmt::Debug for SecretProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretProxyConfig")
            .field("bindings", &self.bindings)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .field("allowed_domains", &self.allowed_domains)
            .field("allow_connect_ports", &self.allow_connect_ports)
            .field("allow_http_ports", &self.allow_http_ports)
            .field("tunnel_idle_timeout", &self.tunnel_idle_timeout)
            .field("tunnel_max_lifetime", &self.tunnel_max_lifetime)
            .field("tunnel_max_bytes", &self.tunnel_max_bytes)
            .finish()
    }
}

/// Integer-only proxy counters. Snapshots never carry secrets or tokens.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyStatsSnapshot {
    pub accepted: u64,
    pub auth_failed: u64,
    pub cross_host_refused: u64,
    pub ssrf_refused: u64,
    pub domain_refused: u64,
    pub port_refused: u64,
    pub substitutions: u64,
    pub redactions: u64,
    pub tunnel_idle_timeouts: u64,
    pub tunnel_byte_limit_hits: u64,
    pub upstream_errors: u64,
    pub bytes_relayed: u64,
}

#[derive(Default)]
struct ProxyStats {
    accepted: AtomicU64,
    auth_failed: AtomicU64,
    cross_host_refused: AtomicU64,
    ssrf_refused: AtomicU64,
    domain_refused: AtomicU64,
    port_refused: AtomicU64,
    substitutions: AtomicU64,
    redactions: AtomicU64,
    tunnel_idle_timeouts: AtomicU64,
    tunnel_byte_limit_hits: AtomicU64,
    upstream_errors: AtomicU64,
    bytes_relayed: AtomicU64,
}

impl ProxyStats {
    fn snapshot(&self) -> ProxyStatsSnapshot {
        ProxyStatsSnapshot {
            accepted: self.accepted.load(Ordering::Relaxed),
            auth_failed: self.auth_failed.load(Ordering::Relaxed),
            cross_host_refused: self.cross_host_refused.load(Ordering::Relaxed),
            ssrf_refused: self.ssrf_refused.load(Ordering::Relaxed),
            domain_refused: self.domain_refused.load(Ordering::Relaxed),
            port_refused: self.port_refused.load(Ordering::Relaxed),
            substitutions: self.substitutions.load(Ordering::Relaxed),
            redactions: self.redactions.load(Ordering::Relaxed),
            tunnel_idle_timeouts: self.tunnel_idle_timeouts.load(Ordering::Relaxed),
            tunnel_byte_limit_hits: self.tunnel_byte_limit_hits.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            bytes_relayed: self.bytes_relayed.load(Ordering::Relaxed),
        }
    }
}

/// Live loopback proxy. Drop or [`Self::shutdown`] stops the accept loop.
pub struct SecretProxyHandle {
    addr: SocketAddr,
    token: String,
    bindings: Vec<StoredBinding>,
    shutdown: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
    state: Arc<ProxyState>,
}

impl std::fmt::Debug for SecretProxyHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretProxyHandle")
            .field("addr", &self.addr)
            .field("token", &"<redacted>")
            .field("bindings", &self.bindings)
            .finish()
    }
}

impl SecretProxyHandle {
    /// Bind `127.0.0.1:0` and start the accept loop.
    pub async fn start(config: SecretProxyConfig) -> Result<Self, String> {
        let (bindings, allowed_domains, allow_connect_ports) = validate_config(&config)?;
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("secret proxy bind failed: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("secret proxy local addr failed: {e}"))?;
        let token = generate_token();
        let (shutdown, shutdown_rx) = watch::channel(false);
        let state = build_proxy_state(
            &config,
            token.clone(),
            bindings.clone(),
            allowed_domains,
            allow_connect_ports,
        );
        let task = tokio::spawn(accept_loop(listener, Arc::clone(&state), shutdown_rx));
        Ok(Self {
            addr,
            token,
            bindings,
            shutdown,
            task: Some(task),
            state,
        })
    }

    /// Bind a private Unix-domain proxy endpoint.
    #[cfg(unix)]
    pub async fn start_uds(config: SecretProxyConfig) -> Result<UdsSecretProxyHandle, String> {
        UdsSecretProxyHandle::start(config).await
    }

    /// Fail closed: Unix-domain proxy endpoints are unavailable here.
    #[cfg(windows)]
    pub async fn start_uds(_config: SecretProxyConfig) -> Result<UdsSecretProxyHandle, String> {
        Err("unix-domain secret proxy is unsupported on this platform".to_string())
    }

    /// Atomic counter snapshot. Contains no secrets, tokens, or URLs.
    pub fn stats(&self) -> ProxyStatsSnapshot {
        self.state.stats.snapshot()
    }

    /// Bound loopback address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Proxy URL including the loopback auth token.
    pub fn proxy_url(&self) -> String {
        format!("http://{PROXY_AUTH_USER}:{}@{}", self.token, self.addr)
    }

    /// Sandbox environment: placeholders and proxy URL only.
    ///
    /// Callers must clear inherited `NO_PROXY`, `no_proxy`, and every
    /// bound real secret env var key before spawning the child.
    pub fn sandbox_env(&self) -> Vec<(String, String)> {
        let url = self.proxy_url();
        let mut env: Vec<(String, String)> = self
            .bindings
            .iter()
            .map(|binding| (binding.env_name.clone(), binding.placeholder.clone()))
            .collect();
        for key in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            env.push((key.to_string(), url.clone()));
        }
        env
    }

    /// Stop the accept loop and wait for it to exit.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for SecretProxyHandle {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

fn build_proxy_state(
    config: &SecretProxyConfig,
    token: String,
    bindings: Vec<StoredBinding>,
    allowed_domains: Vec<String>,
    allow_connect_ports: Vec<u16>,
) -> Arc<ProxyState> {
    Arc::new(ProxyState {
        token,
        bindings,
        allowed_cidrs: config.allowed_cidrs.clone(),
        allowed_domains,
        allow_connect_ports,
        allow_http_ports: if config.allow_http_ports.is_empty() {
            vec![80]
        } else {
            config.allow_http_ports.clone()
        },
        tunnel_idle_timeout: config.tunnel_idle_timeout,
        tunnel_max_lifetime: config.tunnel_max_lifetime,
        tunnel_max_bytes: config.tunnel_max_bytes,
        #[cfg(test)]
        host_override: config.host_override.clone(),
        #[cfg(test)]
        allow_loopback_upstream_for_test: config.allow_loopback_upstream_for_test,
        semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS)),
        stats: ProxyStats::default(),
    })
}

/// Unix-domain secret proxy. Drop or [`Self::shutdown`] removes the socket.
#[cfg_attr(windows, allow(dead_code))]
pub struct UdsSecretProxyHandle {
    socket_path: PathBuf,
    dir_path: Option<PathBuf>,
    token: String,
    bindings: Vec<StoredBinding>,
    shutdown: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
    state: Arc<ProxyState>,
}

impl std::fmt::Debug for UdsSecretProxyHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdsSecretProxyHandle")
            .field("socket_path", &self.socket_path)
            .field("token", &"<redacted>")
            .field("bindings", &self.bindings)
            .finish()
    }
}

impl UdsSecretProxyHandle {
    #[cfg(unix)]
    async fn start(config: SecretProxyConfig) -> Result<Self, String> {
        validate_config(&config)?;
        let dir = create_private_uds_dir()?;
        let socket_path = dir.join("p.sock");
        match bind_unix_listener(&socket_path) {
            Ok(listener) => Self::serve(listener, socket_path, Some(dir), config),
            Err(err) => {
                let _ = std::fs::remove_dir_all(&dir);
                Err(err)
            }
        }
    }

    #[cfg(unix)]
    fn serve(
        listener: UnixListener,
        socket_path: PathBuf,
        dir_path: Option<PathBuf>,
        config: SecretProxyConfig,
    ) -> Result<Self, String> {
        let (bindings, allowed_domains, allow_connect_ports) = validate_config(&config)?;
        let token = generate_token();
        let (shutdown, shutdown_rx) = watch::channel(false);
        let state = build_proxy_state(
            &config,
            token.clone(),
            bindings.clone(),
            allowed_domains,
            allow_connect_ports,
        );
        let task = tokio::spawn(accept_loop(listener, Arc::clone(&state), shutdown_rx));
        Ok(Self {
            socket_path,
            dir_path,
            token,
            bindings,
            shutdown,
            task: Some(task),
            state,
        })
    }

    /// Bound Unix socket path, when this handle owns one.
    pub fn socket_path(&self) -> Option<&Path> {
        Some(self.socket_path.as_path())
    }

    /// Loopback auth token for `Proxy-Authorization`.
    pub fn auth_token(&self) -> &str {
        &self.token
    }

    /// Atomic counter snapshot. Contains no secrets, tokens, or URLs.
    pub fn stats(&self) -> ProxyStatsSnapshot {
        self.state.stats.snapshot()
    }

    /// Sandbox environment: placeholders only. Callers inject the socket path.
    pub fn sandbox_env(&self) -> Vec<(String, String)> {
        self.bindings
            .iter()
            .map(|binding| (binding.env_name.clone(), binding.placeholder.clone()))
            .collect()
    }

    /// Stop the accept loop, drain clients, and remove the socket.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        cleanup_uds_endpoint(&self.socket_path, self.dir_path.as_deref());
    }
}

impl Drop for UdsSecretProxyHandle {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
        cleanup_uds_endpoint(&self.socket_path, self.dir_path.as_deref());
    }
}

/// Bind the guest-dial secret-proxy listener at `<uds_base_path>_5001`.
#[cfg(unix)]
pub async fn serve_vsock_proxy(
    uds_base_path: &Path,
    config: SecretProxyConfig,
) -> Result<UdsSecretProxyHandle, String> {
    validate_config(&config)?;
    let socket_path = vsock_proxy_listen_path(uds_base_path);
    let listener = bind_unix_listener(&socket_path)?;
    UdsSecretProxyHandle::serve(listener, socket_path, None, config)
}

/// Fail closed: the vsock proxy seam is unavailable here.
#[cfg(windows)]
pub async fn serve_vsock_proxy(
    _uds_base_path: &Path,
    _config: SecretProxyConfig,
) -> Result<UdsSecretProxyHandle, String> {
    Err("vsock secret proxy is unsupported on this platform".to_string())
}

#[cfg(unix)]
fn vsock_proxy_listen_path(uds_base_path: &Path) -> PathBuf {
    let mut listen = uds_base_path.as_os_str().to_owned();
    listen.push(format!("_{}", runner_guest_agent::SECRET_PROXY_VSOCK_PORT));
    PathBuf::from(listen)
}

#[cfg(unix)]
const UDS_SOCKET_PATH_LIMIT: usize = 100;

#[cfg(unix)]
fn short_uds_nonce() -> String {
    let mut bytes = [0u8; 9];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(unix)]
fn private_uds_dir_name(pid: u32, nonce: &str) -> String {
    format!("rp-{pid}-{nonce}")
}

#[cfg(unix)]
fn private_uds_socket_path(root: &Path, dir_name: &str) -> PathBuf {
    root.join(dir_name).join("p.sock")
}

#[cfg(unix)]
fn choose_private_uds_root(temp_root: &Path, dir_name: &str) -> PathBuf {
    let candidate = private_uds_socket_path(temp_root, dir_name);
    if candidate.as_os_str().len() >= UDS_SOCKET_PATH_LIMIT {
        PathBuf::from("/tmp")
    } else {
        temp_root.to_path_buf()
    }
}

#[cfg(unix)]
fn create_private_uds_dir() -> Result<PathBuf, String> {
    use std::os::unix::fs::PermissionsExt;
    let dir_name = private_uds_dir_name(std::process::id(), &short_uds_nonce());
    let root = choose_private_uds_root(&std::env::temp_dir(), &dir_name);
    let dir = root.join(&dir_name);
    std::fs::create_dir(&dir).map_err(|e| format!("secret proxy temp dir failed: {e}"))?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("secret proxy temp dir chmod failed: {e}"))?;
    Ok(dir)
}

#[cfg(unix)]
fn bind_unix_listener(socket_path: &Path) -> Result<UnixListener, String> {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::symlink_metadata(socket_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!(
                "refusing symlink secret proxy socket: {}",
                socket_path.display()
            ));
        }
        Ok(_) => {
            return Err(format!(
                "secret proxy socket already exists: {}",
                socket_path.display()
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "stat secret proxy socket {}: {err}",
                socket_path.display()
            ));
        }
    }
    let listener = UnixListener::bind(socket_path)
        .map_err(|e| format!("bind secret proxy socket {}: {e}", socket_path.display()))?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod secret proxy socket {}: {e}", socket_path.display()))?;
    Ok(listener)
}

fn cleanup_uds_endpoint(socket_path: &Path, dir_path: Option<&Path>) {
    let _ = std::fs::remove_file(socket_path);
    if let Some(dir) = dir_path {
        let _ = std::fs::remove_dir(dir);
    }
}

struct ProxyState {
    token: String,
    bindings: Vec<StoredBinding>,
    allowed_cidrs: Vec<IpCidr>,
    allowed_domains: Vec<String>,
    allow_connect_ports: Vec<u16>,
    allow_http_ports: Vec<u16>,
    tunnel_idle_timeout: Duration,
    tunnel_max_lifetime: Duration,
    tunnel_max_bytes: u64,
    #[cfg(test)]
    host_override: HashMap<String, SocketAddr>,
    #[cfg(test)]
    allow_loopback_upstream_for_test: bool,
    semaphore: Arc<Semaphore>,
    stats: ProxyStats,
}

/// Mint a `runner_ph_` token from 32 CSPRNG bytes.
pub fn generate_placeholder() -> String {
    let mut bytes = [0u8; PLACEHOLDER_ENTROPY_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!(
        "{PLACEHOLDER_PREFIX}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    )
}

fn generate_token() -> String {
    let mut bytes = [0u8; PLACEHOLDER_ENTROPY_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Verify `Proxy-Authorization: Basic ...` against the expected token.
pub fn verify_proxy_auth(header_value: Option<&str>, expected_token: &str) -> bool {
    let Some(value) = header_value else {
        return false;
    };
    let Some(encoded) = value.strip_prefix("Basic ") else {
        return false;
    };
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded.trim()) else {
        return false;
    };
    let Ok(text) = String::from_utf8(decoded) else {
        return false;
    };
    let Some((user, password)) = text.split_once(':') else {
        return false;
    };
    ct_eq_secret(user, PROXY_AUTH_USER) && ct_eq_secret(password, expected_token)
}

/// Parse `host`, `host:port`, or `[ipv6]:port`. Rejects userinfo and junk.
pub fn parse_authority(raw: &str, default_port: u16) -> Result<(String, u16), String> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b == b'\r' || b == b'\n')
        || raw.contains('@')
        || raw.contains('/')
        || raw.contains('#')
        || raw.contains('*')
        || raw.contains('?')
    {
        return Err("invalid authority".to_string());
    }
    let (host, port) = if let Some(rest) = raw.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| "invalid authority".to_string())?;
        let port = if tail.is_empty() {
            default_port
        } else {
            let port_text = tail
                .strip_prefix(':')
                .ok_or_else(|| "invalid authority".to_string())?;
            parse_port(port_text)?
        };
        (host.to_string(), port)
    } else if let Some((host, port_text)) = raw.rsplit_once(':') {
        if host.contains(':') {
            return Err("invalid authority".to_string());
        }
        (host.to_string(), parse_port(port_text)?)
    } else {
        (raw.to_string(), default_port)
    };
    if host.is_empty() {
        return Err("invalid authority".to_string());
    }
    Ok((host.to_ascii_lowercase(), port))
}

fn parse_port(text: &str) -> Result<u16, String> {
    let port: u16 = text.parse().map_err(|_| "invalid authority".to_string())?;
    if port == 0 {
        return Err("invalid authority".to_string());
    }
    Ok(port)
}

/// Substitute matching-host placeholders; refuse cross-host use.
pub fn apply_substitutions(
    text: &str,
    dest_host: &str,
    bindings: &[StoredBinding],
) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if text[i..].starts_with(PLACEHOLDER_PREFIX) {
            let start = i;
            i += PLACEHOLDER_PREFIX.len();
            while i < bytes.len() && is_placeholder_byte(bytes[i]) {
                i += 1;
            }
            let token = &text[start..i];
            let mut matched: Option<&StoredBinding> = None;
            for binding in bindings {
                if ct_eq_secret(token, &binding.placeholder) {
                    matched = Some(binding);
                }
            }
            if let Some(binding) = matched {
                if dest_host.eq_ignore_ascii_case(&binding.allowed_host) {
                    out.push_str(binding.secret.expose());
                } else {
                    return Err(EXFIL_REFUSED.to_string());
                }
            } else {
                out.push_str(token);
            }
        } else {
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Ok(out)
}

fn is_placeholder_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

/// Replace real secret values with their placeholders.
pub fn redact_secrets(text: &str, bindings: &[StoredBinding]) -> String {
    let mut out = text.to_string();
    let mut ordered: Vec<&StoredBinding> = bindings.iter().collect();
    ordered.sort_by_key(|binding| std::cmp::Reverse(binding.secret.expose().len()));
    for binding in ordered {
        let secret = binding.secret.expose();
        if !secret.is_empty() {
            out = out.replace(secret, &binding.placeholder);
        }
    }
    out
}

type ValidatedProxyConfig = (Vec<StoredBinding>, Vec<String>, Vec<u16>);

fn validate_config(config: &SecretProxyConfig) -> Result<ValidatedProxyConfig, String> {
    let mut seen = HashMap::new();
    let mut stored = Vec::with_capacity(config.bindings.len());
    for spec in &config.bindings {
        validate_binding(spec)?;
        if seen.insert(spec.env_name.clone(), ()).is_some() {
            return Err("duplicate env_name".to_string());
        }
        stored.push(StoredBinding {
            env_name: spec.env_name.clone(),
            allowed_host: spec.allowed_host.to_ascii_lowercase(),
            placeholder: generate_placeholder(),
            secret: spec.secret.clone(),
        });
    }
    let allowed_domains = if config.allowed_domains.is_empty() {
        Vec::new()
    } else {
        network::validate_allowlist_domains(&config.allowed_domains)?
    };
    let ports = if config.allow_connect_ports.is_empty() {
        vec![443]
    } else {
        config.allow_connect_ports.clone()
    };
    if config.tunnel_idle_timeout.is_zero()
        || config.tunnel_max_lifetime.is_zero()
        || config.tunnel_max_bytes == 0
    {
        return Err("tunnel limits must be nonzero".to_string());
    }
    Ok((stored, allowed_domains, ports))
}

fn validate_binding(spec: &SecretBindingSpec) -> Result<(), String> {
    if spec.env_name.is_empty()
        || !spec
            .env_name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err("invalid env_name".to_string());
    }
    validate_allowed_host(&spec.allowed_host)?;
    if spec.secret.is_empty() {
        return Err("empty secret".to_string());
    }
    if spec
        .secret
        .expose()
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0)
    {
        return Err("secret contains CR, LF, or NUL".to_string());
    }
    Ok(())
}

fn validate_allowed_host(host: &str) -> Result<(), String> {
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b == b'\r' || b == b'\n')
        || host.contains('*')
        || host.contains('/')
        || host.contains(':')
        || host.contains('@')
        || host.contains('#')
        || host.contains('?')
    {
        return Err("invalid allowed_host".to_string());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if network::is_blocked_egress(ip) {
            return Err("invalid allowed_host".to_string());
        }
        return Ok(());
    }
    let canonical = host.to_ascii_lowercase();
    let labels: Vec<&str> = canonical.split('.').collect();
    if labels.len() < 2 {
        return Err("invalid allowed_host".to_string());
    }
    for label in labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("invalid allowed_host".to_string());
        }
    }
    Ok(())
}

trait ProxyAccept: Send + Sync {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    async fn accept(&self) -> std::io::Result<Self::Stream>;
}

impl ProxyAccept for TcpListener {
    type Stream = TcpStream;
    async fn accept(&self) -> std::io::Result<Self::Stream> {
        TcpListener::accept(self).await.map(|(stream, _)| stream)
    }
}

#[cfg(unix)]
impl ProxyAccept for UnixListener {
    type Stream = UnixStream;
    async fn accept(&self) -> std::io::Result<Self::Stream> {
        UnixListener::accept(self).await.map(|(stream, _)| stream)
    }
}

async fn accept_loop<L>(listener: L, state: Arc<ProxyState>, mut shutdown: watch::Receiver<bool>)
where
    L: ProxyAccept,
{
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok(stream) = accepted else { continue };
                state.stats.accepted.fetch_add(1, Ordering::Relaxed);
                let Ok(permit) = state.semaphore.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let state = Arc::clone(&state);
                let shutdown = shutdown.clone();
                clients.spawn(async move {
                    let _permit = permit;
                    let _ = handle_client(stream, state, shutdown).await;
                });
            }
            Some(_) = clients.join_next(), if !clients.is_empty() => {}
        }
    }
    while clients.join_next().await.is_some() {}
}

async fn handle_client<S>(
    stream: S,
    state: Arc<ProxyState>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    if *shutdown.borrow() {
        return Ok(());
    }
    let mut client = BufferedStream::new(stream);
    let head = match timeout_or_shutdown(IO_TIMEOUT, client.read_head(), &mut shutdown).await {
        Ok(Ok(head)) => head,
        Ok(Err(HeadError::TooLarge)) => {
            write_status(&mut client, 431, "Request Header Fields Too Large").await;
            return Ok(());
        }
        Err(_) if *shutdown.borrow() => {
            return Ok(());
        }
        Ok(Err(HeadError::Malformed)) | Err(_) => {
            write_status(&mut client, 400, "Bad Request").await;
            return Ok(());
        }
    };
    let parsed = match parse_request_head(&head) {
        Ok(parsed) => parsed,
        Err(_) => {
            write_status(&mut client, 400, "Bad Request").await;
            return Ok(());
        }
    };
    if !verify_proxy_auth(parsed.proxy_authorization.as_deref(), &state.token) {
        state.stats.auth_failed.fetch_add(1, Ordering::Relaxed);
        write_proxy_auth_required(&mut client).await;
        return Ok(());
    }
    if parsed.method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(client, &state, &parsed, shutdown).await
    } else {
        match timeout_or_shutdown(
            IO_TIMEOUT,
            handle_forward(client, &state, &parsed),
            &mut shutdown,
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Ok(()),
        }
    }
}

async fn timeout_or_shutdown<T>(
    budget: Duration,
    fut: impl std::future::Future<Output = T>,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<T, ()> {
    tokio::select! {
        _ = wait_for_shutdown(shutdown) => Err(()),
        result = tokio::time::timeout(budget, fut) => result.map_err(|_| ()),
    }
}

async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown.borrow() {
            return;
        }
        if shutdown.changed().await.is_err() {
            return;
        }
    }
}

#[derive(Debug)]
enum HeadError {
    TooLarge,
    Malformed,
}

struct ParsedRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    proxy_authorization: Option<String>,
    host: Option<String>,
    content_length: Option<usize>,
    chunked: bool,
}

struct BufferedStream<S> {
    stream: S,
    pending: Vec<u8>,
}

impl<S> BufferedStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn new(stream: S) -> Self {
        Self {
            stream,
            pending: Vec::new(),
        }
    }

    async fn fill(&mut self) -> std::io::Result<usize> {
        let mut chunk = [0u8; HEADER_READ_CHUNK];
        let n = self.stream.read(&mut chunk).await?;
        if n > 0 {
            self.pending.extend_from_slice(&chunk[..n]);
        }
        Ok(n)
    }

    async fn read_head(&mut self) -> Result<Vec<u8>, HeadError> {
        loop {
            if let Some(idx) = find_header_end(&self.pending) {
                let head_len = idx + 4;
                if head_len > MAX_HEADER_BYTES {
                    return Err(HeadError::TooLarge);
                }
                let head = self.pending[..head_len].to_vec();
                self.pending.drain(..head_len);
                return Ok(head);
            }
            if self.pending.len() > MAX_HEADER_BYTES {
                return Err(HeadError::TooLarge);
            }
            let n = self.fill().await.map_err(|_| HeadError::Malformed)?;
            if n == 0 {
                return Err(HeadError::Malformed);
            }
        }
    }

    async fn read_exact_pending(&mut self, len: usize) -> Result<Vec<u8>, String> {
        while self.pending.len() < len {
            let n = self.fill().await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("unexpected eof".to_string());
            }
        }
        Ok(self.pending.drain(..len).collect())
    }

    async fn read_to_limit(&mut self, max: usize) -> Result<Vec<u8>, String> {
        let mut body = std::mem::take(&mut self.pending);
        if body.len() > max {
            return Err("upstream body too large".to_string());
        }
        let mut chunk = [0u8; HEADER_READ_CHUNK];
        loop {
            let n = self
                .stream
                .read(&mut chunk)
                .await
                .map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            if body.len() + n > max {
                return Err("upstream body too large".to_string());
            }
            body.extend_from_slice(&chunk[..n]);
        }
        Ok(body)
    }

    fn take_pending(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.pending)
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

fn parse_request_head(head: &[u8]) -> Result<ParsedRequest, String> {
    let text = std::str::from_utf8(head).map_err(|_| "malformed".to_string())?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().ok_or_else(|| "malformed".to_string())?;
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let version = parts.next().unwrap_or("");
    if method.is_empty()
        || !is_http_token(&method)
        || target.is_empty()
        || version != "HTTP/1.1"
        || parts.next().is_some()
    {
        return Err("malformed".to_string());
    }
    let mut headers = Vec::new();
    let mut proxy_authorization = None;
    let mut host = None;
    let mut host_count = 0usize;
    let mut content_length = None;
    let mut content_length_count = 0usize;
    let mut chunked = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| "malformed".to_string())?;
        if name.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err("malformed".to_string());
        }
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("Host") {
            host_count += 1;
            host = Some(value.to_string());
        }
        if name.eq_ignore_ascii_case("Proxy-Authorization") {
            if proxy_authorization.is_some() {
                return Err("malformed".to_string());
            }
            proxy_authorization = Some(value.to_string());
        }
        if name.eq_ignore_ascii_case("Content-Length") {
            content_length_count += 1;
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err("malformed".to_string());
            }
            content_length = Some(value.parse().map_err(|_| "malformed".to_string())?);
        }
        if name.eq_ignore_ascii_case("Transfer-Encoding") && !value.is_empty() {
            chunked = true;
        }
        headers.push((name.to_string(), value.to_string()));
    }
    if host_count > 1 || content_length_count > 1 {
        return Err("malformed".to_string());
    }
    Ok(ParsedRequest {
        method,
        target,
        headers,
        proxy_authorization,
        host,
        content_length,
        chunked,
    })
}

async fn handle_connect<S>(
    mut client: BufferedStream<S>,
    state: &ProxyState,
    parsed: &ParsedRequest,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    if parsed.chunked || parsed.content_length.unwrap_or(0) != 0 {
        write_status(&mut client, 400, "Bad Request").await;
        return Ok(());
    }
    let (host, port) = match parse_authority(&parsed.target, 443) {
        Ok(value) => value,
        Err(_) => {
            write_status(&mut client, 400, "Bad Request").await;
            return Ok(());
        }
    };
    if let Some(host_header) = &parsed.host {
        let (header_host, header_port) = parse_authority(host_header, port).unwrap_or_default();
        if !header_host.eq_ignore_ascii_case(&host)
            || (host_specifies_port(host_header) && header_port != port)
        {
            write_status(&mut client, 400, "Bad Request").await;
            return Ok(());
        }
    }
    if !state.allow_connect_ports.contains(&port) {
        state.stats.port_refused.fetch_add(1, Ordering::Relaxed);
        write_status(&mut client, 403, "Forbidden").await;
        return Ok(());
    }
    let dest = match timeout_or_shutdown(
        IO_TIMEOUT,
        resolve_destination(state, &host, port),
        &mut shutdown,
    )
    .await
    {
        Ok(Ok(dest)) => dest,
        Ok(Err(err)) => {
            note_resolve_refusal(state, &err);
            write_status(&mut client, 403, "Forbidden").await;
            return Ok(());
        }
        Err(_) => return Ok(()),
    };
    let mut upstream =
        match timeout_or_shutdown(IO_TIMEOUT, TcpStream::connect(dest), &mut shutdown).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(_)) => {
                state.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                write_status(&mut client, 502, "Bad Gateway").await;
                return Ok(());
            }
            Err(_) => return Ok(()),
        };
    client
        .stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    let mut initial_relayed = 0u64;
    if !state.allowed_domains.is_empty() {
        match guard_connect_sni(&mut client, state, &host, &mut shutdown).await {
            Ok(Some(initial)) => {
                if !initial.is_empty() {
                    if initial.len() as u64 > state.tunnel_max_bytes {
                        state
                            .stats
                            .tunnel_byte_limit_hits
                            .fetch_add(1, Ordering::Relaxed);
                        return Ok(());
                    }
                    upstream
                        .write_all(&initial)
                        .await
                        .map_err(|e| e.to_string())?;
                    initial_relayed = initial.len() as u64;
                    state
                        .stats
                        .bytes_relayed
                        .fetch_add(initial_relayed, Ordering::Relaxed);
                }
            }
            Ok(None) => {}
            Err(_) => {
                state.stats.domain_refused.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
        }
    }
    relay_tunnel(
        &mut client,
        &mut upstream,
        state,
        &mut shutdown,
        initial_relayed,
    )
    .await
}

const MAX_TLS_RECORD_BYTES: usize = 16384;
const MAX_TLS_INSPECT_BYTES: usize = MAX_TLS_RECORD_BYTES + 5;

/// Parse a single TLS ClientHello record and return the SNI host when present.
pub fn parse_tls_client_hello_sni(buf: &[u8]) -> Result<Option<String>, String> {
    if buf.len() < 5 {
        return Err("truncated tls record".to_string());
    }
    if buf[0] != 0x16 || buf[1] != 0x03 {
        return Err("malformed tls record".to_string());
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if record_len > MAX_TLS_RECORD_BYTES {
        return Err("tls record too large".to_string());
    }
    if buf.len() < 5 + record_len {
        return Err("truncated tls record".to_string());
    }
    let handshake = &buf[5..5 + record_len];
    if handshake.len() < 4 || handshake[0] != 0x01 {
        return Err("malformed tls client hello".to_string());
    }
    let hello_len =
        ((handshake[1] as usize) << 16) | ((handshake[2] as usize) << 8) | (handshake[3] as usize);
    if hello_len > handshake.len().saturating_sub(4) {
        return Err("truncated tls client hello".to_string());
    }
    let hello = &handshake[4..4 + hello_len];
    parse_client_hello_sni(hello)
}

fn parse_client_hello_sni(hello: &[u8]) -> Result<Option<String>, String> {
    let mut offset = 0usize;
    offset = skip_bytes(hello, offset, 2 + 32)?;
    let session_len = read_u8(hello, &mut offset)? as usize;
    offset = skip_bytes(hello, offset, session_len)?;
    let cipher_len = read_u16(hello, &mut offset)? as usize;
    offset = skip_bytes(hello, offset, cipher_len)?;
    let compression_len = read_u8(hello, &mut offset)? as usize;
    offset = skip_bytes(hello, offset, compression_len)?;
    if offset == hello.len() {
        return Ok(None);
    }
    let extensions_len = read_u16(hello, &mut offset)? as usize;
    let extensions_end = offset
        .checked_add(extensions_len)
        .ok_or_else(|| "malformed tls extensions".to_string())?;
    if extensions_end > hello.len() {
        return Err("truncated tls extensions".to_string());
    }
    while offset < extensions_end {
        let ext_type = read_u16(hello, &mut offset)?;
        let ext_len = read_u16(hello, &mut offset)? as usize;
        let ext_end = offset
            .checked_add(ext_len)
            .ok_or_else(|| "malformed tls extension".to_string())?;
        if ext_end > extensions_end {
            return Err("truncated tls extension".to_string());
        }
        if ext_type == 0x0000 {
            return parse_server_name_extension(&hello[offset..ext_end]);
        }
        offset = ext_end;
    }
    Ok(None)
}

fn parse_server_name_extension(data: &[u8]) -> Result<Option<String>, String> {
    if data.len() < 2 {
        return Err("malformed sni extension".to_string());
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if list_len + 2 > data.len() {
        return Err("truncated sni extension".to_string());
    }
    let mut offset = 2usize;
    let list_end = 2 + list_len;
    while offset < list_end {
        if offset + 3 > list_end {
            return Err("truncated sni name".to_string());
        }
        let name_type = data[offset];
        let name_len = u16::from_be_bytes([data[offset + 1], data[offset + 2]]) as usize;
        offset += 3;
        let name_end = offset
            .checked_add(name_len)
            .ok_or_else(|| "malformed sni name".to_string())?;
        if name_end > list_end {
            return Err("truncated sni name".to_string());
        }
        if name_type == 0x00 {
            let name = std::str::from_utf8(&data[offset..name_end])
                .map_err(|_| "malformed sni name".to_string())?;
            if name.is_empty() {
                return Err("malformed sni name".to_string());
            }
            return Ok(Some(name.to_string()));
        }
        offset = name_end;
    }
    Ok(None)
}

fn read_u8(buf: &[u8], offset: &mut usize) -> Result<u8, String> {
    let value = *buf
        .get(*offset)
        .ok_or_else(|| "truncated tls client hello".to_string())?;
    *offset += 1;
    Ok(value)
}

fn read_u16(buf: &[u8], offset: &mut usize) -> Result<u16, String> {
    if *offset + 2 > buf.len() {
        return Err("truncated tls client hello".to_string());
    }
    let value = u16::from_be_bytes([buf[*offset], buf[*offset + 1]]);
    *offset += 2;
    Ok(value)
}

fn skip_bytes(buf: &[u8], offset: usize, count: usize) -> Result<usize, String> {
    let next = offset
        .checked_add(count)
        .ok_or_else(|| "malformed tls client hello".to_string())?;
    if next > buf.len() {
        return Err("truncated tls client hello".to_string());
    }
    Ok(next)
}

/// Enforce CONNECT SNI against the tunnel host and optional domain allowlist.
pub fn check_connect_sni(
    sni: Option<&str>,
    connect_host: &str,
    allowed_domains: &[String],
) -> Result<(), String> {
    let Some(sni) = sni else {
        return Ok(());
    };
    if !sni.eq_ignore_ascii_case(connect_host) {
        return Err("domain refused".to_string());
    }
    if !allowed_domains.is_empty()
        && !allowed_domains
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(sni))
    {
        return Err("domain refused".to_string());
    }
    Ok(())
}

async fn guard_connect_sni<S>(
    client: &mut BufferedStream<S>,
    state: &ProxyState,
    connect_host: &str,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<Option<Vec<u8>>, String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let started = Instant::now();
    let mut last_activity = Instant::now();
    if !fill_connect_pending(client, state, started, &mut last_activity, shutdown, 1).await? {
        return Ok(None);
    }
    if client.pending[0] != 0x16 {
        return Ok(None);
    }
    if !fill_connect_pending(client, state, started, &mut last_activity, shutdown, 5).await? {
        return Err("domain refused".to_string());
    }
    let record_len = u16::from_be_bytes([client.pending[3], client.pending[4]]) as usize;
    let need = 5usize
        .checked_add(record_len)
        .ok_or_else(|| "domain refused".to_string())?;
    if need > MAX_TLS_INSPECT_BYTES {
        return Err("domain refused".to_string());
    }
    if !fill_connect_pending(client, state, started, &mut last_activity, shutdown, need).await? {
        return Err("domain refused".to_string());
    }
    let record = client.pending[..need].to_vec();
    client.pending.drain(..need);
    let sni = parse_tls_client_hello_sni(&record).map_err(|_| "domain refused".to_string())?;
    check_connect_sni(sni.as_deref(), connect_host, &state.allowed_domains)?;
    Ok(Some(record))
}

/// Read CONNECT preface bytes into `client.pending` until `need` bytes
/// are buffered. Trailing bytes stay in `pending` for the tunnel relay.
/// Returns `Ok(false)` on EOF, idle timeout, lifetime expiry, or shutdown.
async fn fill_connect_pending<S>(
    client: &mut BufferedStream<S>,
    state: &ProxyState,
    started: Instant,
    last_activity: &mut Instant,
    shutdown: &mut watch::Receiver<bool>,
    need: usize,
) -> Result<bool, String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    while client.pending.len() < need {
        let lifetime_left = state.tunnel_max_lifetime.saturating_sub(started.elapsed());
        let idle_left = state
            .tunnel_idle_timeout
            .saturating_sub(last_activity.elapsed());
        if lifetime_left.is_zero() || idle_left.is_zero() {
            return Ok(false);
        }
        let mut chunk = [0u8; HEADER_READ_CHUNK];
        tokio::select! {
            _ = wait_for_shutdown(shutdown) => return Ok(false),
            _ = tokio::time::sleep(idle_left.min(lifetime_left)) => return Ok(false),
            read = client.stream.read(&mut chunk) => {
                match read {
                    Ok(0) | Err(_) => return Ok(false),
                    Ok(n) => {
                        client.pending.extend_from_slice(&chunk[..n]);
                        *last_activity = Instant::now();
                    }
                }
            }
        }
    }
    Ok(true)
}

async fn relay_tunnel<S>(
    client: &mut BufferedStream<S>,
    upstream: &mut TcpStream,
    state: &ProxyState,
    shutdown: &mut watch::Receiver<bool>,
    initial_relayed: u64,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let leftover = client.take_pending();
    let mut relayed = initial_relayed;
    if !leftover.is_empty() {
        if relayed.saturating_add(leftover.len() as u64) > state.tunnel_max_bytes {
            state
                .stats
                .tunnel_byte_limit_hits
                .fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        upstream
            .write_all(&leftover)
            .await
            .map_err(|e| e.to_string())?;
        relayed = relayed.saturating_add(leftover.len() as u64);
        state
            .stats
            .bytes_relayed
            .fetch_add(leftover.len() as u64, Ordering::Relaxed);
    }
    let started = Instant::now();
    let mut last_activity = Instant::now();
    let mut client_buf = [0u8; 8192];
    let mut upstream_buf = [0u8; 8192];
    loop {
        if *shutdown.borrow() {
            break;
        }
        if started.elapsed() >= state.tunnel_max_lifetime {
            break;
        }
        let idle_left = state
            .tunnel_idle_timeout
            .saturating_sub(last_activity.elapsed());
        let lifetime_left = state.tunnel_max_lifetime.saturating_sub(started.elapsed());
        if lifetime_left.is_zero() {
            break;
        }
        if idle_left.is_zero() {
            state
                .stats
                .tunnel_idle_timeouts
                .fetch_add(1, Ordering::Relaxed);
            break;
        }
        let sleep_for = idle_left.min(lifetime_left);
        tokio::select! {
            _ = wait_for_shutdown(shutdown) => break,
            _ = tokio::time::sleep(sleep_for) => {
                if idle_left <= lifetime_left {
                    state.stats.tunnel_idle_timeouts.fetch_add(1, Ordering::Relaxed);
                }
                break;
            }
            read = client.stream.read(&mut client_buf) => {
                match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if relayed.saturating_add(n as u64) > state.tunnel_max_bytes {
                            state.stats.tunnel_byte_limit_hits.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                        if upstream.write_all(&client_buf[..n]).await.is_err() {
                            break;
                        }
                        relayed = relayed.saturating_add(n as u64);
                        state.stats.bytes_relayed.fetch_add(n as u64, Ordering::Relaxed);
                        last_activity = Instant::now();
                    }
                }
            }
            read = upstream.read(&mut upstream_buf) => {
                match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if relayed.saturating_add(n as u64) > state.tunnel_max_bytes {
                            state.stats.tunnel_byte_limit_hits.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                        if client.stream.write_all(&upstream_buf[..n]).await.is_err() {
                            break;
                        }
                        relayed = relayed.saturating_add(n as u64);
                        state.stats.bytes_relayed.fetch_add(n as u64, Ordering::Relaxed);
                        last_activity = Instant::now();
                    }
                }
            }
        }
    }
    Ok(())
}

fn note_resolve_refusal(state: &ProxyState, err: &str) {
    match err {
        "domain refused" => {
            state.stats.domain_refused.fetch_add(1, Ordering::Relaxed);
        }
        "blocked destination" | "cidr refused" => {
            state.stats.ssrf_refused.fetch_add(1, Ordering::Relaxed);
        }
        _ => {
            state.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn substitute_counted(text: &str, dest_host: &str, state: &ProxyState) -> Result<String, String> {
    match apply_substitutions(text, dest_host, &state.bindings) {
        Ok(out) => {
            if out != text {
                state.stats.substitutions.fetch_add(1, Ordering::Relaxed);
            }
            Ok(out)
        }
        Err(err) => {
            if err == EXFIL_REFUSED {
                state
                    .stats
                    .cross_host_refused
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(err)
        }
    }
}

async fn handle_forward<S>(
    mut client: BufferedStream<S>,
    state: &ProxyState,
    parsed: &ParsedRequest,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    if parsed.chunked {
        write_status(&mut client, 501, "Not Implemented").await;
        return Ok(());
    }
    if parsed.content_length.unwrap_or(0) > MAX_BODY_BYTES {
        write_status(&mut client, 413, "Payload Too Large").await;
        return Ok(());
    }
    let Some(rest) = parsed.target.strip_prefix("http://") else {
        write_status(&mut client, 400, "Bad Request").await;
        return Ok(());
    };
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match parse_authority(authority, 80) {
        Ok(value) => value,
        Err(_) => {
            write_status(&mut client, 400, "Bad Request").await;
            return Ok(());
        }
    };
    if let Some(host_header) = &parsed.host {
        let (header_host, header_port) = match parse_authority(host_header, port) {
            Ok(value) => value,
            Err(_) => {
                write_status(&mut client, 400, "Bad Request").await;
                return Ok(());
            }
        };
        if !header_host.eq_ignore_ascii_case(&host)
            || (host_specifies_port(host_header) && header_port != port)
        {
            write_status(&mut client, 400, "Bad Request").await;
            return Ok(());
        }
    } else {
        write_status(&mut client, 400, "Bad Request").await;
        return Ok(());
    }
    if !state.allow_http_ports.contains(&port) {
        state.stats.port_refused.fetch_add(1, Ordering::Relaxed);
        write_status(&mut client, 403, "Forbidden").await;
        return Ok(());
    }
    let body = if parsed.content_length.unwrap_or(0) == 0 {
        Vec::new()
    } else {
        client
            .read_exact_pending(parsed.content_length.unwrap_or(0))
            .await?
    };
    let path = match substitute_counted(&path, &host, state) {
        Ok(path) => path,
        Err(_) => {
            write_status(&mut client, 403, "Forbidden").await;
            return Ok(());
        }
    };
    let mut outbound_headers = Vec::new();
    for (name, value) in &parsed.headers {
        if name.eq_ignore_ascii_case("Proxy-Authorization")
            || name.eq_ignore_ascii_case("Proxy-Connection")
            || name.eq_ignore_ascii_case("Connection")
        {
            continue;
        }
        match substitute_counted(value, &host, state) {
            Ok(substituted) => outbound_headers.push((name.clone(), substituted)),
            Err(_) => {
                write_status(&mut client, 403, "Forbidden").await;
                return Ok(());
            }
        }
    }
    let body = if contains_bytes(&body, PLACEHOLDER_PREFIX.as_bytes()) {
        let Ok(body_text) = std::str::from_utf8(&body) else {
            write_status(&mut client, 400, "Bad Request").await;
            return Ok(());
        };
        match substitute_counted(body_text, &host, state) {
            Ok(substituted) => substituted.into_bytes(),
            Err(_) => {
                write_status(&mut client, 403, "Forbidden").await;
                return Ok(());
            }
        }
    } else {
        body
    };
    let dest = match resolve_destination(state, &host, port).await {
        Ok(dest) => dest,
        Err(err) => {
            note_resolve_refusal(state, &err);
            write_status(&mut client, 403, "Forbidden").await;
            return Ok(());
        }
    };
    let mut upstream = match TcpStream::connect(dest).await {
        Ok(stream) => stream,
        Err(_) => {
            state.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            write_status(&mut client, 502, "Bad Gateway").await;
            return Ok(());
        }
    };
    let mut request = format!("{} {path} HTTP/1.1\r\n", parsed.method);
    for (name, value) in &outbound_headers {
        if name.eq_ignore_ascii_case("Content-Length") {
            continue;
        }
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    request.push_str("Connection: close\r\n\r\n");
    upstream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    if !body.is_empty() {
        upstream.write_all(&body).await.map_err(|e| e.to_string())?;
    }
    let skip_body = parsed.method.eq_ignore_ascii_case("HEAD");
    let mut upstream = BufferedStream::new(upstream);
    let response = match read_http_message(&mut upstream, skip_body).await {
        Ok(response) => response,
        Err(_) => {
            state.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            write_status(&mut client, 502, "Bad Gateway").await;
            return Ok(());
        }
    };
    let redacted = redact_http_response(&response, &state.bindings);
    if redacted != response {
        state.stats.redactions.fetch_add(1, Ordering::Relaxed);
    }
    client
        .stream
        .write_all(&redacted)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

async fn resolve_destination(
    state: &ProxyState,
    host: &str,
    port: u16,
) -> Result<SocketAddr, String> {
    if !state.allowed_domains.is_empty()
        && !state
            .allowed_domains
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(host))
    {
        return Err("domain refused".to_string());
    }
    #[cfg(test)]
    if let Some(addr) = state.host_override.get(&host.to_ascii_lowercase()) {
        check_ip_allowed(state, addr.ip())?;
        return Ok(*addr);
    }
    let mut resolved = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| "resolve failed".to_string())?;
    let mut chosen = None;
    let mut saw_any = false;
    for addr in resolved.by_ref() {
        saw_any = true;
        check_ip_allowed(state, addr.ip())?;
        if chosen.is_none() {
            chosen = Some(addr);
        }
    }
    if !saw_any {
        return Err("resolve failed".to_string());
    }
    chosen.ok_or_else(|| "resolve failed".to_string())
}

fn check_ip_allowed(state: &ProxyState, ip: IpAddr) -> Result<(), String> {
    let blocked = network::is_blocked_egress(ip);
    #[cfg(test)]
    let blocked = blocked && !(state.allow_loopback_upstream_for_test && ip.is_loopback());
    if blocked {
        return Err("blocked destination".to_string());
    }
    if !state.allowed_cidrs.is_empty() && !network::cidr_allowlist_permits(&state.allowed_cidrs, ip)
    {
        #[cfg(test)]
        if state.allow_loopback_upstream_for_test && ip.is_loopback() {
            return Ok(());
        }
        return Err("cidr refused".to_string());
    }
    Ok(())
}

async fn read_http_message<S>(
    stream: &mut BufferedStream<S>,
    skip_body: bool,
) -> Result<Vec<u8>, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut interim = 0usize;
    loop {
        let mut buf = stream.read_head().await.map_err(|err| match err {
            HeadError::TooLarge => "upstream head too large".to_string(),
            HeadError::Malformed => "upstream closed".to_string(),
        })?;
        let header_text =
            std::str::from_utf8(&buf).map_err(|_| "upstream malformed".to_string())?;
        let status = header_text
            .split("\r\n")
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .unwrap_or(0);
        let mut content_length = None;
        let mut content_length_count = 0usize;
        for line in header_text.split("\r\n").skip(1) {
            if line.is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.bytes().any(|b| b.is_ascii_whitespace()) {
                    return Err("upstream malformed".to_string());
                }
                if name.trim().eq_ignore_ascii_case("Content-Length") {
                    content_length_count += 1;
                    let value = value.trim();
                    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                        return Err("upstream malformed".to_string());
                    }
                    content_length = Some(
                        value
                            .parse::<usize>()
                            .map_err(|_| "upstream malformed".to_string())?,
                    );
                }
                if name.trim().eq_ignore_ascii_case("Transfer-Encoding") && !value.trim().is_empty()
                {
                    return Err("upstream transfer-encoding refused".to_string());
                }
            }
        }
        if content_length_count > 1 {
            return Err("upstream malformed".to_string());
        }
        let interim_1xx = (100..200).contains(&status) && status != 101;
        if interim_1xx {
            interim += 1;
            if interim > MAX_INTERIM_RESPONSES {
                return Err("upstream malformed".to_string());
            }
            if content_length.unwrap_or(0) != 0 {
                return Err("upstream malformed".to_string());
            }
            continue;
        }
        let skip_final = skip_body || status == 204 || status == 304;
        if skip_final {
            return Ok(buf);
        }
        if let Some(len) = content_length {
            if len > MAX_BODY_BYTES {
                return Err("upstream body too large".to_string());
            }
            let body = stream.read_exact_pending(len).await?;
            buf.extend_from_slice(&body);
        } else {
            let body = stream.read_to_limit(MAX_BODY_BYTES).await?;
            buf.extend_from_slice(&body);
        }
        return Ok(buf);
    }
}

fn redact_http_response(response: &[u8], bindings: &[StoredBinding]) -> Vec<u8> {
    let Some(split) = response.windows(4).position(|window| window == b"\r\n\r\n") else {
        return redact_secret_bytes(response, bindings);
    };
    let (head, body) = response.split_at(split + 4);
    let Ok(head_text) = std::str::from_utf8(head) else {
        return redact_secret_bytes(response, bindings);
    };
    let mut had_content_length = false;
    let mut rebuilt = String::new();
    let mut lines = head_text.split("\r\n");
    if let Some(status) = lines.next() {
        rebuilt.push_str(status);
        rebuilt.push_str("\r\n");
    }
    for line in lines {
        if line.is_empty() {
            rebuilt.push_str("\r\n");
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("Content-Length") {
                had_content_length = true;
            }
            rebuilt.push_str(name);
            rebuilt.push(':');
            if name.trim().eq_ignore_ascii_case("Content-Length") {
                rebuilt.push_str(value);
            } else {
                rebuilt.push_str(&redact_secrets(value, bindings));
            }
            rebuilt.push_str("\r\n");
        } else {
            rebuilt.push_str(line);
            rebuilt.push_str("\r\n");
        }
    }
    let body_has_secret = bindings.iter().any(|binding| {
        let secret = binding.secret.expose().as_bytes();
        !secret.is_empty() && contains_bytes(body, secret)
    });
    let body = if body_has_secret {
        redact_secret_bytes(body, bindings)
    } else {
        body.to_vec()
    };
    if had_content_length && body_has_secret {
        rebuilt = rewrite_content_length(&rebuilt, body.len());
    }
    let mut out = rebuilt.into_bytes();
    out.extend_from_slice(&body);
    out
}

fn rewrite_content_length(head: &str, body_len: usize) -> String {
    let mut out = String::new();
    for line in head.split_inclusive("\r\n") {
        let trimmed = line.trim_end_matches("\r\n");
        if let Some((name, _)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("Content-Length") {
                out.push_str(name);
                out.push_str(": ");
                out.push_str(&body_len.to_string());
                out.push_str("\r\n");
                continue;
            }
        }
        out.push_str(line);
    }
    out
}

fn redact_secret_bytes(body: &[u8], bindings: &[StoredBinding]) -> Vec<u8> {
    let mut out = body.to_vec();
    let mut ordered: Vec<&StoredBinding> = bindings.iter().collect();
    ordered.sort_by_key(|binding| std::cmp::Reverse(binding.secret.expose().len()));
    for binding in ordered {
        let secret = binding.secret.expose().as_bytes();
        if secret.is_empty() {
            continue;
        }
        let placeholder = binding.placeholder.as_bytes();
        let mut next = Vec::with_capacity(out.len());
        let mut i = 0;
        while i < out.len() {
            if out[i..].starts_with(secret) {
                next.extend_from_slice(placeholder);
                i += secret.len();
            } else {
                next.push(out[i]);
                i += 1;
            }
        }
        out = next;
    }
    out
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn is_http_token(method: &str) -> bool {
    !method.is_empty()
        && method.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn host_specifies_port(host: &str) -> bool {
    if let Some(rest) = host.strip_prefix('[') {
        rest.contains("]:")
    } else {
        host.contains(':')
    }
}

async fn write_status<S>(client: &mut BufferedStream<S>, code: u16, reason: &str)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let body = reason.as_bytes();
    let msg = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = client.stream.write_all(msg.as_bytes()).await;
    let _ = client.stream.write_all(body).await;
    lingering_close(client).await;
}

async fn write_proxy_auth_required<S>(client: &mut BufferedStream<S>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let msg = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"runner\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let _ = client.stream.write_all(msg.as_bytes()).await;
    lingering_close(client).await;
}

/// RFC 9112 lingering close: finish the write half, then drain unread
/// request bytes so a close does not reset the peer.
async fn lingering_close<S>(client: &mut BufferedStream<S>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut total = client.pending.len().min(65536);
    client.pending.clear();
    let _ = client.stream.flush().await;
    let _ = client.stream.shutdown().await;
    let mut buf = [0u8; 4096];
    let _ = tokio::time::timeout(Duration::from_millis(50), async {
        while total < 65536 {
            match client.stream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    total = total.saturating_add(n);
                }
            }
        }
    })
    .await;
}

/// Time loopback cross-host placeholder refusals against a live proxy.
pub async fn bench_proxy_refusal(
    options: runner_core::bench::BenchOptions,
) -> Result<runner_core::bench::BenchResult, String> {
    let handle = SecretProxyHandle::start(SecretProxyConfig {
        bindings: vec![SecretBindingSpec {
            env_name: "API_TOKEN".to_string(),
            allowed_host: "api.example.com".to_string(),
            secret: SecretString::new("bench-dummy-secret"),
        }],
        ..SecretProxyConfig::default()
    })
    .await?;
    let result = sample_proxy_refusal(&handle, options).await;
    handle.shutdown().await;
    result
}

async fn sample_proxy_refusal(
    handle: &SecretProxyHandle,
    options: runner_core::bench::BenchOptions,
) -> Result<runner_core::bench::BenchResult, String> {
    let placeholder = handle
        .sandbox_env()
        .into_iter()
        .find(|(key, _)| key == "API_TOKEN")
        .map(|(_, value)| value)
        .ok_or_else(|| "proxy bench missing API_TOKEN placeholder".to_string())?;
    let token = handle
        .proxy_url()
        .split('@')
        .next()
        .and_then(|auth| auth.rsplit(':').next())
        .ok_or_else(|| "proxy bench missing auth token".to_string())?
        .to_string();
    let encoded =
        base64::engine::general_purpose::STANDARD.encode(format!("{PROXY_AUTH_USER}:{token}"));
    let request = format!(
        "GET http://evil.example.com/v1 HTTP/1.1\r\nHost: evil.example.com\r\nAuthorization: Bearer {placeholder}\r\nProxy-Authorization: Basic {encoded}\r\nConnection: close\r\n\r\n"
    );
    for _ in 0..options.warmup {
        proxy_refusal_once(handle.addr(), &request).await?;
    }
    let mut samples = Vec::new();
    let soak_started = std::time::Instant::now();
    loop {
        let enough = samples.len() as u32 >= options.iterations.max(1);
        let soaked = options.soak_secs == 0
            || soak_started.elapsed() >= Duration::from_secs(options.soak_secs);
        if enough && soaked {
            break;
        }
        let started = std::time::Instant::now();
        proxy_refusal_once(handle.addr(), &request).await?;
        samples.push(started.elapsed());
    }
    Ok(runner_core::bench::summarize("proxy", &samples, 0))
}

async fn proxy_refusal_once(addr: SocketAddr, request: &str) -> Result<(), String> {
    let mut stream = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("proxy bench connect failed: {e}"))?;
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| format!("proxy bench write failed: {e}"))?;
    stream
        .shutdown()
        .await
        .map_err(|e| format!("proxy bench shutdown failed: {e}"))?;
    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .await
        .map_err(|e| format!("proxy bench read failed: {e}"))?;
    let text = String::from_utf8_lossy(&buf);
    if !text.contains("403") {
        return Err(format!("proxy bench expected 403, got {text}"));
    }
    Ok(())
}

/// Dummy secret used only by the fuzz driver. Production redaction is unchanged.
pub(crate) const FUZZ_DUMMY_SECRET: &str = "fuzz-dummy-secret-value";

/// Exercise the private request-head parser without widening the public API.
pub(crate) fn fuzz_parse_request_head(head: &[u8]) {
    let _ = parse_request_head(head);
}

/// Run substitution and redaction against one fixed dummy binding.
pub(crate) fn fuzz_exercise_dummy_binding(text: &str) {
    let bindings = [StoredBinding {
        env_name: "API_TOKEN".to_string(),
        allowed_host: "api.example.com".to_string(),
        placeholder: "runner_ph_fuzzdummy01".to_string(),
        secret: SecretString::new(FUZZ_DUMMY_SECRET),
    }];
    let _ = apply_substitutions(text, "api.example.com", &bindings);
    let _ = apply_substitutions(text, "evil.example.com", &bindings);
    let redacted = redact_secrets(text, &bindings);
    assert!(
        !redacted.contains(FUZZ_DUMMY_SECRET),
        "redact_secrets left the dummy secret in the output"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[cfg(unix)]
    struct ShortTmpDir {
        path: PathBuf,
    }

    #[cfg(unix)]
    impl ShortTmpDir {
        fn new() -> Self {
            use std::os::unix::fs::PermissionsExt;
            use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let mix = (std::process::id() as u64)
                ^ COUNTER.fetch_add(1, AtomicOrdering::SeqCst)
                ^ std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos() as u64;
            for attempt in 0..32u64 {
                let path = PathBuf::from(format!("/tmp/{:08x}", (mix ^ attempt) as u32));
                match std::fs::create_dir(&path) {
                    Ok(()) => {
                        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                            .unwrap();
                        return Self { path };
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(err) => panic!("short tmp dir: {err}"),
                }
            }
            panic!("short tmp dir retries exhausted");
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    #[cfg(unix)]
    impl Drop for ShortTmpDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn basic_auth(token: &str) -> String {
        let raw = format!("{PROXY_AUTH_USER}:{token}");
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(raw)
        )
    }

    fn token_from_url(url: &str) -> String {
        url.split('@')
            .next()
            .unwrap()
            .rsplit(':')
            .next()
            .unwrap()
            .to_string()
    }

    async fn start_proxy(config: SecretProxyConfig) -> SecretProxyHandle {
        SecretProxyHandle::start(config).await.unwrap()
    }

    async fn proxy_exchange(proxy: SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut buf)).await;
        String::from_utf8_lossy(&buf).into_owned()
    }

    async fn spawn_http_mock(hits: Arc<AtomicUsize>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let auth = req
                    .lines()
                    .find(|line| line.to_ascii_lowercase().starts_with("authorization:"))
                    .unwrap_or("Authorization: missing")
                    .to_string();
                let proxy_auth_present = req.to_ascii_lowercase().contains("proxy-authorization:");
                let body = format!("auth={auth};proxy={proxy_auth_present}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        (addr, task)
    }

    fn binding(host: &str, secret: &str) -> SecretBindingSpec {
        SecretBindingSpec {
            env_name: "API_TOKEN".to_string(),
            allowed_host: host.to_string(),
            secret: SecretString::new(secret),
        }
    }

    #[test]
    fn placeholder_has_256_bit_entropy_and_uniqueness() {
        let a = generate_placeholder();
        let b = generate_placeholder();
        assert_ne!(a, b);
        assert!(a.starts_with(PLACEHOLDER_PREFIX));
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(a.trim_start_matches(PLACEHOLDER_PREFIX))
            .unwrap();
        assert_eq!(decoded.len(), 32);
    }

    #[tokio::test]
    async fn debug_impls_redact_secrets_and_proxy_token() {
        let handle = start_proxy(SecretProxyConfig {
            bindings: vec![binding("api.example.com", "super-secret-value")],
            ..SecretProxyConfig::default()
        })
        .await;
        let debug = format!("{handle:?}");
        assert!(!debug.contains("super-secret-value"), "{debug}");
        assert!(
            !debug.contains(&token_from_url(&handle.proxy_url())),
            "{debug}"
        );
        let spec_debug = format!("{:?}", binding("api.example.com", "super-secret-value"));
        assert!(!spec_debug.contains("super-secret-value"), "{spec_debug}");
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn binding_validation_rejects_bad_hosts_dups_and_private_ips() {
        for host in [
            "*",
            "localhost",
            "169.254.169.254",
            "10.0.0.1",
            "api.example.com\r\n",
        ] {
            let err = SecretProxyHandle::start(SecretProxyConfig {
                bindings: vec![binding(host, "secret")],
                ..SecretProxyConfig::default()
            })
            .await
            .unwrap_err();
            assert!(
                err.contains("invalid") || err.contains("allowed_host"),
                "{err}"
            );
        }
        let err = SecretProxyHandle::start(SecretProxyConfig {
            bindings: vec![binding("api.example.com", "")],
            ..SecretProxyConfig::default()
        })
        .await
        .unwrap_err();
        assert!(err.contains("empty secret"), "{err}");
        let err = SecretProxyHandle::start(SecretProxyConfig {
            bindings: vec![
                binding("api.example.com", "one"),
                SecretBindingSpec {
                    env_name: "API_TOKEN".to_string(),
                    allowed_host: "other.example.com".to_string(),
                    secret: SecretString::new("two"),
                },
            ],
            ..SecretProxyConfig::default()
        })
        .await
        .unwrap_err();
        assert!(err.contains("duplicate"), "{err}");
    }

    #[test]
    fn verify_proxy_auth_constant_time_and_fail_closed() {
        let token = "abc123token";
        assert!(!verify_proxy_auth(None, token));
        assert!(!verify_proxy_auth(Some("Bearer nope"), token));
        assert!(!verify_proxy_auth(Some("Basic !!!"), token));
        let wrong_user = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("other:abc123token")
        );
        assert!(!verify_proxy_auth(Some(&wrong_user), token));
        assert!(verify_proxy_auth(Some(&basic_auth(token)), token));
        assert!(!verify_proxy_auth(Some(&basic_auth("nope")), token));
    }

    #[tokio::test]
    async fn http_proxy_substitutes_matching_host_only_and_strips_proxy_auth() {
        let hits = Arc::new(AtomicUsize::new(0));
        let (mock, _task) = spawn_http_mock(Arc::clone(&hits)).await;
        let mut override_map = HashMap::new();
        override_map.insert("api.example.com".to_string(), mock);
        let handle = start_proxy(SecretProxyConfig {
            bindings: vec![binding("api.example.com", "real-secret-xyz")],
            host_override: override_map,
            allow_loopback_upstream_for_test: true,
            ..SecretProxyConfig::default()
        })
        .await;
        let placeholder = handle
            .sandbox_env()
            .into_iter()
            .find(|(k, _)| k == "API_TOKEN")
            .unwrap()
            .1;
        let token = token_from_url(&handle.proxy_url());
        let req = format!(
            "GET http://api.example.com/v1 HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {placeholder}\r\nProxy-Authorization: {}\r\n\r\n",
            basic_auth(&token)
        );
        let resp = proxy_exchange(handle.addr(), &req).await;
        assert!(resp.contains("200"), "{resp}");
        assert!(resp.contains(&placeholder), "{resp}");
        assert!(!resp.contains("real-secret-xyz"), "{resp}");
        assert!(resp.contains("proxy=false"), "{resp}");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn http_proxy_refuses_cross_host_placeholder_exfiltration() {
        let hits = Arc::new(AtomicUsize::new(0));
        let (mock, _task) = spawn_http_mock(Arc::clone(&hits)).await;
        let mut override_map = HashMap::new();
        override_map.insert("evil.example.com".to_string(), mock);
        override_map.insert("api.example.com".to_string(), mock);
        let handle = start_proxy(SecretProxyConfig {
            bindings: vec![binding("api.example.com", "real-secret-xyz")],
            host_override: override_map,
            allow_loopback_upstream_for_test: true,
            ..SecretProxyConfig::default()
        })
        .await;
        let placeholder = handle
            .sandbox_env()
            .into_iter()
            .find(|(k, _)| k == "API_TOKEN")
            .unwrap()
            .1;
        let token = token_from_url(&handle.proxy_url());
        let auth = basic_auth(&token);
        for req in [
            format!(
                "GET http://evil.example.com/v1 HTTP/1.1\r\nHost: evil.example.com\r\nAuthorization: Bearer {placeholder}\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
            format!(
                "POST http://evil.example.com/v1 HTTP/1.1\r\nHost: evil.example.com\r\nContent-Length: {}\r\nProxy-Authorization: {auth}\r\n\r\n{placeholder}",
                placeholder.len()
            ),
            format!(
                "GET http://evil.example.com/v1?token={placeholder} HTTP/1.1\r\nHost: evil.example.com\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        ] {
            let resp = proxy_exchange(handle.addr(), &req).await;
            assert!(resp.contains("403"), "{resp}");
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn http_proxy_refuses_ssrf_blocked_destinations_and_host_mismatch() {
        let handle = start_proxy(SecretProxyConfig::default()).await;
        let token = token_from_url(&handle.proxy_url());
        let auth = basic_auth(&token);
        for target in [
            "http://169.254.169.254/",
            "http://127.0.0.1/",
            "http://[::ffff:10.0.0.1]/",
        ] {
            let host = target.trim_start_matches("http://").trim_end_matches('/');
            let req = format!(
                "GET {target} HTTP/1.1\r\nHost: {host}\r\nProxy-Authorization: {auth}\r\n\r\n"
            );
            let resp = proxy_exchange(handle.addr(), &req).await;
            assert!(resp.contains("403"), "{target}: {resp}");
        }
        let mismatch = format!(
            "GET http://api.example.com/ HTTP/1.1\r\nHost: evil.example.com\r\nProxy-Authorization: {auth}\r\n\r\n"
        );
        let resp = proxy_exchange(handle.addr(), &mismatch).await;
        assert!(resp.contains("400"), "{resp}");
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn connect_enforces_port_auth_and_blocks_private_targets() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 16];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let _ = stream.write_all(&buf[..n]).await;
            }
        });
        let handle = start_proxy(SecretProxyConfig::default()).await;
        let unauth = proxy_exchange(
            handle.addr(),
            "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n",
        )
        .await;
        assert!(unauth.contains("407"), "{unauth}");
        let token = token_from_url(&handle.proxy_url());
        let auth = basic_auth(&token);
        let port22 = proxy_exchange(
            handle.addr(),
            &format!(
                "CONNECT api.example.com:22 HTTP/1.1\r\nHost: api.example.com:22\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        )
        .await;
        assert!(port22.contains("403"), "{port22}");
        let loopback = proxy_exchange(
            handle.addr(),
            &format!(
                "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        )
        .await;
        assert!(loopback.contains("403"), "{loopback}");
        let link_local = proxy_exchange(
            handle.addr(),
            &format!(
                "CONNECT [fe80::1]:443 HTTP/1.1\r\nHost: [fe80::1]:443\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        )
        .await;
        assert!(link_local.contains("403"), "{link_local}");
        handle.shutdown().await;

        let mut override_map = HashMap::new();
        override_map.insert("api.example.com".to_string(), mock);
        let handle = start_proxy(SecretProxyConfig {
            host_override: override_map,
            allow_loopback_upstream_for_test: true,
            allow_connect_ports: vec![mock.port(), 443],
            ..SecretProxyConfig::default()
        })
        .await;
        let token = token_from_url(&handle.proxy_url());
        let auth = basic_auth(&token);
        let mut stream = TcpStream::connect(handle.addr()).await.unwrap();
        let req = format!(
            "CONNECT api.example.com:{} HTTP/1.1\r\nHost: api.example.com:{}\r\nProxy-Authorization: {auth}\r\n\r\n",
            mock.port(),
            mock.port()
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut head = vec![0u8; 128];
        let n = stream.read(&mut head).await.unwrap();
        let text = String::from_utf8_lossy(&head[..n]);
        assert!(text.contains("200"), "{text}");
        stream.write_all(b"ping").await.unwrap();
        let mut echoed = [0u8; 4];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping");
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn http_proxy_rejects_oversize_body_and_chunked_smuggling() {
        let handle = start_proxy(SecretProxyConfig::default()).await;
        let token = token_from_url(&handle.proxy_url());
        let auth = basic_auth(&token);
        let oversize = format!(
            "POST http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: {}\r\nProxy-Authorization: {auth}\r\n\r\n",
            MAX_BODY_BYTES + 1
        );
        let resp = proxy_exchange(handle.addr(), &oversize).await;
        assert!(resp.contains("413"), "{resp}");
        let chunked = format!(
            "POST http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\nProxy-Authorization: {auth}\r\n\r\n0\r\n\r\n"
        );
        let resp = proxy_exchange(handle.addr(), &chunked).await;
        assert!(resp.contains("501"), "{resp}");
        handle.shutdown().await;
    }

    #[test]
    fn redact_http_response_updates_length_and_keeps_binary_bodies() {
        let binding = StoredBinding {
            env_name: "API_TOKEN".to_string(),
            allowed_host: "api.example.com".to_string(),
            placeholder: "runner_ph_longerplaceholder".to_string(),
            secret: SecretString::new("short"),
        };
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nshort";
        let redacted = redact_http_response(response, &[binding]);
        let text = String::from_utf8(redacted).unwrap();
        assert!(text.contains("Content-Length: 27"), "{text}");
        assert!(text.ends_with("runner_ph_longerplaceholder"), "{text}");

        let binary = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n\xff\xfe\xfd\xfc";
        let untouched = redact_http_response(binary, &[]);
        assert_eq!(untouched, binary);
    }

    #[test]
    fn redact_http_response_scrubs_non_utf8_and_unterminated_heads() {
        let binding = StoredBinding {
            env_name: "API_TOKEN".to_string(),
            allowed_host: "api.example.com".to_string(),
            placeholder: "runner_ph_placeholder".to_string(),
            secret: SecretString::new("s3cret"),
        };
        let mut non_utf8 = b"HTTP/1.1 200 OK\r\nX-Echo: ".to_vec();
        non_utf8.push(0xff);
        non_utf8.extend_from_slice(b"\r\n\r\ns3cret");
        let redacted = redact_http_response(&non_utf8, std::slice::from_ref(&binding));
        assert!(
            !contains_bytes(&redacted, b"s3cret"),
            "{}",
            String::from_utf8_lossy(&redacted)
        );
        assert!(contains_bytes(&redacted, b"runner_ph_placeholder"));

        let unterminated = b"HTTP/1.1 200 OK\r\nX-Echo: s3cret";
        let redacted = redact_http_response(unterminated, &[binding]);
        assert!(
            !contains_bytes(&redacted, b"s3cret"),
            "{}",
            String::from_utf8_lossy(&redacted)
        );
        assert!(contains_bytes(&redacted, b"runner_ph_placeholder"));
    }

    #[tokio::test]
    async fn binding_validation_rejects_crlf_and_nul_secrets() {
        for secret in ["ab\rc", "ab\nc", "ab\0c"] {
            let err = SecretProxyHandle::start(SecretProxyConfig {
                bindings: vec![binding("api.example.com", secret)],
                ..SecretProxyConfig::default()
            })
            .await
            .unwrap_err();
            assert!(err.contains("CR, LF, or NUL"), "{err}");
        }
    }

    #[tokio::test]
    async fn proxy_rejects_smuggling_and_authority_mismatches() {
        let handle = start_proxy(SecretProxyConfig::default()).await;
        let token = token_from_url(&handle.proxy_url());
        let auth = basic_auth(&token);
        let dup = format!(
            "POST http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 1\r\nContent-Length: 1\r\nProxy-Authorization: {auth}\r\n\r\nx"
        );
        let resp = proxy_exchange(handle.addr(), &dup).await;
        assert!(resp.contains("400"), "{resp}");
        let gzip = format!(
            "POST http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: gzip\r\nProxy-Authorization: {auth}\r\n\r\n"
        );
        let resp = proxy_exchange(handle.addr(), &gzip).await;
        assert!(resp.contains("501"), "{resp}");
        let port_mismatch = format!(
            "GET http://api.example.com:80/ HTTP/1.1\r\nHost: api.example.com:81\r\nProxy-Authorization: {auth}\r\n\r\n"
        );
        let resp = proxy_exchange(handle.addr(), &port_mismatch).await;
        assert!(resp.contains("400"), "{resp}");
        let bad_connect = format!(
            "CONNECT bad host HTTP/1.1\r\nHost: api.example.com:443\r\nProxy-Authorization: {auth}\r\n\r\n"
        );
        let resp = proxy_exchange(handle.addr(), &bad_connect).await;
        assert!(resp.contains("400"), "{resp}");
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn proxy_polish_rejects_smuggling_and_skips_head_bodies() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 256];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });
        let mut override_map = HashMap::new();
        override_map.insert("api.example.com".to_string(), mock);
        let handle = start_proxy(SecretProxyConfig {
            host_override: override_map,
            allow_loopback_upstream_for_test: true,
            ..SecretProxyConfig::default()
        })
        .await;
        let token = token_from_url(&handle.proxy_url());
        let auth = basic_auth(&token);
        let head = format!(
            "HEAD http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\nProxy-Authorization: {auth}\r\n\r\n"
        );
        let started = std::time::Instant::now();
        let resp = proxy_exchange(handle.addr(), &head).await;
        assert!(resp.contains("200"), "{resp}");
        assert!(started.elapsed() < Duration::from_secs(5), "HEAD stalled");
        let spaced = format!(
            "GET http://api.example.com/ HTTP/1.1\r\nHost : api.example.com\r\nProxy-Authorization: {auth}\r\n\r\n"
        );
        assert!(proxy_exchange(handle.addr(), &spaced).await.contains("400"));
        let plus = format!(
            "POST http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: +1\r\nProxy-Authorization: {auth}\r\n\r\nx"
        );
        assert!(proxy_exchange(handle.addr(), &plus).await.contains("400"));
        let dup_auth = format!(
            "GET http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\nProxy-Authorization: {auth}\r\nProxy-Authorization: {auth}\r\n\r\n"
        );
        assert!(proxy_exchange(handle.addr(), &dup_auth)
            .await
            .contains("400"));
        let connect_body = format!(
            "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\nContent-Length: 1\r\nProxy-Authorization: {auth}\r\n\r\nx"
        );
        assert!(proxy_exchange(handle.addr(), &connect_body)
            .await
            .contains("400"));
        handle.shutdown().await;
    }

    #[test]
    fn redact_skips_numeric_content_length_when_body_has_no_secret() {
        let binding = StoredBinding {
            env_name: "API_TOKEN".to_string(),
            allowed_host: "api.example.com".to_string(),
            placeholder: "runner_ph_placeholder".to_string(),
            secret: SecretString::new("5"),
        };
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let redacted = redact_http_response(response, &[binding]);
        let text = String::from_utf8(redacted).unwrap();
        assert!(text.contains("Content-Length: 5"), "{text}");
        assert!(text.ends_with("hello"), "{text}");
    }

    #[tokio::test]
    async fn allow_http_ports_rejects_disallowed_forward_port() {
        let handle = start_proxy(SecretProxyConfig {
            allow_http_ports: vec![80],
            ..SecretProxyConfig::default()
        })
        .await;
        let token = token_from_url(&handle.proxy_url());
        let auth = basic_auth(&token);
        let req = format!(
            "GET http://api.example.com:8080/ HTTP/1.1\r\nHost: api.example.com:8080\r\nProxy-Authorization: {auth}\r\n\r\n"
        );
        let resp = proxy_exchange(handle.addr(), &req).await;
        assert!(resp.contains("403"), "{resp}");
        handle.shutdown().await;
    }

    #[test]
    fn from_network_profile_bridges_af1_allowlists() {
        let binding = binding("api.example.com", "secret");
        let offline = SecretProxyConfig::from_network_profile(
            Some(&NetworkProfile::Offline),
            vec![binding.clone()],
        )
        .unwrap_err();
        assert!(offline.contains("offline"), "{offline}");
        let denied = SecretProxyConfig::from_network_profile(
            Some(&NetworkProfile::DomainAllowlist(vec![
                "other.example.com".to_string()
            ])),
            vec![binding.clone()],
        )
        .unwrap_err();
        assert!(denied.contains("allowlist"), "{denied}");
        let domains = SecretProxyConfig::from_network_profile(
            Some(&NetworkProfile::DomainAllowlist(vec![
                "api.example.com".to_string()
            ])),
            vec![binding.clone()],
        )
        .unwrap();
        assert_eq!(domains.allowed_domains, vec!["api.example.com".to_string()]);
        let cidrs = SecretProxyConfig::from_network_profile(
            Some(&NetworkProfile::CidrAllowlist(vec![
                "1.1.1.0/24".to_string()
            ])),
            vec![binding],
        )
        .unwrap();
        assert_eq!(cidrs.allowed_cidrs.len(), 1);
        let open = SecretProxyConfig::from_network_profile(None, Vec::new()).unwrap();
        assert!(open.allowed_domains.is_empty());
        assert!(open.allowed_cidrs.is_empty());
    }

    #[tokio::test]
    async fn bench_proxy_refusal_completes_two_iterations() {
        let result = bench_proxy_refusal(runner_core::bench::BenchOptions {
            iterations: 2,
            warmup: 0,
            soak_secs: 0,
        })
        .await
        .unwrap();
        assert_eq!(result.name, "proxy");
        assert_eq!(result.iterations, 2);
    }

    async fn connected_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    async fn spawn_echo_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    fn connect_config(mock: SocketAddr) -> SecretProxyConfig {
        let mut override_map = HashMap::new();
        override_map.insert("api.example.com".to_string(), mock);
        SecretProxyConfig {
            host_override: override_map,
            allow_loopback_upstream_for_test: true,
            allow_connect_ports: vec![mock.port(), 443],
            ..SecretProxyConfig::default()
        }
    }

    async fn open_connect_tunnel(handle: &SecretProxyHandle, mock: SocketAddr) -> TcpStream {
        let token = token_from_url(&handle.proxy_url());
        let auth = basic_auth(&token);
        let mut stream = TcpStream::connect(handle.addr()).await.unwrap();
        let req = format!(
            "CONNECT api.example.com:{} HTTP/1.1\r\nHost: api.example.com:{}\r\nProxy-Authorization: {auth}\r\n\r\n",
            mock.port(),
            mock.port()
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut head = vec![0u8; 128];
        let n = stream.read(&mut head).await.unwrap();
        let text = String::from_utf8_lossy(&head[..n]);
        assert!(text.contains("200"), "{text}");
        stream
    }

    #[tokio::test]
    async fn buffered_reads_preserve_pipelined_body_bytes() {
        let (mut client, server) = connected_pair().await;
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\nBODY")
            .await
            .unwrap();
        let mut buffered = BufferedStream::new(server);
        let head = buffered.read_head().await.unwrap();
        assert!(head.ends_with(b"\r\n\r\n"));
        assert_eq!(buffered.read_exact_pending(4).await.unwrap(), b"BODY");

        let (mut client, server) = connected_pair().await;
        client
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nBODY")
            .await
            .unwrap();
        let mut buffered = BufferedStream::new(server);
        let message = read_http_message(&mut buffered, false).await.unwrap();
        assert!(message.ends_with(b"BODY"), "{message:?}");
    }

    #[tokio::test]
    async fn interim_continue_then_ok_succeeds_and_fifth_interim_fails() {
        let (mut client, server) = connected_pair().await;
        client
            .write_all(
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            )
            .await
            .unwrap();
        let mut buffered = BufferedStream::new(server);
        let message = read_http_message(&mut buffered, false).await.unwrap();
        let text = String::from_utf8_lossy(&message);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(text.ends_with("ok"), "{text}");

        let (mut client, server) = connected_pair().await;
        let mut payload = Vec::new();
        for _ in 0..5 {
            payload.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        payload.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        client.write_all(&payload).await.unwrap();
        let mut buffered = BufferedStream::new(server);
        let err = read_http_message(&mut buffered, false).await.unwrap_err();
        assert!(err.contains("malformed"), "{err}");
    }

    #[tokio::test]
    async fn connect_tunnel_idle_bytes_and_shutdown_limits() {
        let mock = spawn_echo_server().await;
        let mut config = connect_config(mock);
        config.tunnel_idle_timeout = Duration::from_millis(250);
        let handle = start_proxy(config).await;
        let mut stream = open_connect_tunnel(&handle, mock).await;
        for _ in 0..4 {
            stream.write_all(b"x").await.unwrap();
            let mut echoed = [0u8; 1];
            stream.read_exact(&mut echoed).await.unwrap();
            assert_eq!(&echoed, b"x");
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(n, 0);
        assert!(handle.stats().tunnel_idle_timeouts >= 1);
        handle.shutdown().await;

        let mock = spawn_echo_server().await;
        let mut config = connect_config(mock);
        config.tunnel_max_bytes = 4;
        let handle = start_proxy(config).await;
        let mut stream = open_connect_tunnel(&handle, mock).await;
        stream.write_all(b"abcdef").await.unwrap();
        let mut buf = [0u8; 16];
        let _ = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf)).await;
        assert!(handle.stats().tunnel_byte_limit_hits >= 1);
        handle.shutdown().await;

        let mock = spawn_echo_server().await;
        let handle = start_proxy(connect_config(mock)).await;
        let mut stream = open_connect_tunnel(&handle, mock).await;
        stream.write_all(b"ping").await.unwrap();
        let mut echoed = [0u8; 4];
        stream.read_exact(&mut echoed).await.unwrap();
        let started = Instant::now();
        handle.shutdown().await;
        assert!(started.elapsed() < Duration::from_secs(2));
        let n = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut echoed))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn proxy_stats_count_refusals_substitutions_and_hide_secrets() {
        let hits = Arc::new(AtomicUsize::new(0));
        let (mock, _task) = spawn_http_mock(Arc::clone(&hits)).await;
        let mut override_map = HashMap::new();
        override_map.insert("api.example.com".to_string(), mock);
        override_map.insert("evil.example.com".to_string(), mock);
        let handle = start_proxy(SecretProxyConfig {
            bindings: vec![binding("api.example.com", "stats-secret-value")],
            host_override: override_map,
            allow_loopback_upstream_for_test: true,
            allow_http_ports: vec![80],
            ..SecretProxyConfig::default()
        })
        .await;
        let placeholder = handle
            .sandbox_env()
            .into_iter()
            .find(|(key, _)| key == "API_TOKEN")
            .unwrap()
            .1;
        let token = token_from_url(&handle.proxy_url());
        let auth = basic_auth(&token);

        let unauth = proxy_exchange(
            handle.addr(),
            "GET http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
        )
        .await;
        assert!(unauth.contains("407"), "{unauth}");

        let cross = proxy_exchange(
            handle.addr(),
            &format!(
                "GET http://evil.example.com/v1 HTTP/1.1\r\nHost: evil.example.com\r\nAuthorization: Bearer {placeholder}\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        )
        .await;
        assert!(cross.contains("403"), "{cross}");

        let ssrf = proxy_exchange(
            handle.addr(),
            &format!(
                "GET http://169.254.169.254/ HTTP/1.1\r\nHost: 169.254.169.254\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        )
        .await;
        assert!(ssrf.contains("403"), "{ssrf}");

        let port = proxy_exchange(
            handle.addr(),
            &format!(
                "CONNECT api.example.com:22 HTTP/1.1\r\nHost: api.example.com:22\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        )
        .await;
        assert!(port.contains("403"), "{port}");

        let ok = proxy_exchange(
            handle.addr(),
            &format!(
                "GET http://api.example.com/v1 HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {placeholder}\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        )
        .await;
        assert!(ok.contains("200"), "{ok}");
        assert!(!ok.contains("stats-secret-value"), "{ok}");

        let stats = handle.stats();
        assert!(stats.auth_failed >= 1, "{stats:?}");
        assert!(stats.cross_host_refused >= 1, "{stats:?}");
        assert!(stats.ssrf_refused >= 1, "{stats:?}");
        assert!(stats.port_refused >= 1, "{stats:?}");
        assert!(stats.substitutions >= 1, "{stats:?}");
        assert!(stats.redactions >= 1, "{stats:?}");
        let debug = format!("{stats:?}");
        let json = serde_json::to_string(&stats).unwrap();
        for leaked in [
            "stats-secret-value",
            placeholder.as_str(),
            token.as_str(),
            "api.example.com",
        ] {
            assert!(!debug.contains(leaked), "{debug}");
            assert!(!json.contains(leaked), "{json}");
        }
        handle.shutdown().await;

        let domain_handle = start_proxy(SecretProxyConfig {
            allowed_domains: vec!["api.example.com".to_string()],
            ..SecretProxyConfig::default()
        })
        .await;
        let domain_token = token_from_url(&domain_handle.proxy_url());
        let domain_auth = basic_auth(&domain_token);
        let domain = proxy_exchange(
            domain_handle.addr(),
            &format!(
                "GET http://other.example.com/ HTTP/1.1\r\nHost: other.example.com\r\nProxy-Authorization: {domain_auth}\r\n\r\n"
            ),
        )
        .await;
        assert!(domain.contains("403"), "{domain}");
        assert!(domain_handle.stats().domain_refused >= 1);
        domain_handle.shutdown().await;

        let mock = spawn_echo_server().await;
        let mut config = connect_config(mock);
        config.tunnel_idle_timeout = Duration::from_millis(150);
        config.tunnel_max_bytes = 8;
        let handle = start_proxy(config).await;
        let mut stream = open_connect_tunnel(&handle, mock).await;
        stream.write_all(b"abcd").await.unwrap();
        let mut echoed = [0u8; 4];
        stream.read_exact(&mut echoed).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let stats = handle.stats();
        assert!(stats.tunnel_idle_timeouts >= 1, "{stats:?}");
        assert!(stats.bytes_relayed >= 8, "{stats:?}");
        handle.shutdown().await;

        let mock = spawn_echo_server().await;
        let mut config = connect_config(mock);
        config.tunnel_max_bytes = 4;
        let handle = start_proxy(config).await;
        let mut stream = open_connect_tunnel(&handle, mock).await;
        let _ = stream.write_all(b"abcdef").await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(handle.stats().tunnel_byte_limit_hits >= 1);
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn zero_tunnel_limits_fail_closed() {
        let err = SecretProxyHandle::start(SecretProxyConfig {
            tunnel_max_bytes: 0,
            ..SecretProxyConfig::default()
        })
        .await
        .unwrap_err();
        assert!(err.contains("tunnel limits"), "{err}");
    }

    #[tokio::test]
    async fn tunnel_lifetime_shorter_than_idle_closes_without_idle_count() {
        let mock = spawn_echo_server().await;
        let mut config = connect_config(mock);
        config.tunnel_idle_timeout = Duration::from_secs(2);
        config.tunnel_max_lifetime = Duration::from_millis(150);
        let handle = start_proxy(config).await;
        let mut stream = open_connect_tunnel(&handle, mock).await;
        let started = Instant::now();
        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(n, 0);
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(handle.stats().tunnel_idle_timeouts, 0);
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn interim_continue_with_nonzero_content_length_fails_closed() {
        let (mut client, server) = connected_pair().await;
        client
            .write_all(b"HTTP/1.1 100 Continue\r\nContent-Length: 1\r\n\r\nxHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        let mut buffered = BufferedStream::new(server);
        let err = read_http_message(&mut buffered, false).await.unwrap_err();
        assert!(err.contains("malformed"), "{err}");
    }

    #[tokio::test]
    async fn shutdown_during_pending_read_head_emits_no_bad_request() {
        let handle = start_proxy(SecretProxyConfig::default()).await;
        let mut stream = TcpStream::connect(handle.addr()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let shutdown = tokio::spawn(handle.shutdown());
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(1), stream.read_to_end(&mut buf)).await;
        shutdown.await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(!text.contains("400"), "{text}");
    }

    #[cfg(unix)]
    async fn uds_exchange(path: &std::path::Path, request: &str) -> String {
        let mut stream = UnixStream::connect(path).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut buf)).await;
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn uds_proxy_enforces_auth_substitution_stats_and_cleanup() {
        use std::os::unix::fs::PermissionsExt;
        let hits = Arc::new(AtomicUsize::new(0));
        let (mock, _task) = spawn_http_mock(Arc::clone(&hits)).await;
        let mut override_map = HashMap::new();
        override_map.insert("api.example.com".to_string(), mock);
        override_map.insert("evil.example.com".to_string(), mock);
        let handle = SecretProxyHandle::start_uds(SecretProxyConfig {
            bindings: vec![binding("api.example.com", "uds-secret-value")],
            host_override: override_map,
            allow_loopback_upstream_for_test: true,
            ..SecretProxyConfig::default()
        })
        .await
        .unwrap();
        let socket = handle.socket_path().unwrap().to_path_buf();
        assert!(
            socket.as_os_str().len() < 100,
            "start_uds socket path must stay under 100 bytes: {}",
            socket.display()
        );
        let dir = socket.parent().unwrap().to_path_buf();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let placeholder = handle
            .sandbox_env()
            .into_iter()
            .find(|(key, _)| key == "API_TOKEN")
            .unwrap()
            .1;
        let auth = basic_auth(handle.auth_token());

        let missing = uds_exchange(
            &socket,
            "GET http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
        )
        .await;
        assert!(missing.contains("407"), "{missing}");
        let bad = uds_exchange(
            &socket,
            "GET http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\nProxy-Authorization: Basic nope\r\n\r\n",
        )
        .await;
        assert!(bad.contains("407"), "{bad}");

        let ok = uds_exchange(
            &socket,
            &format!(
                "GET http://api.example.com/v1 HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {placeholder}\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        )
        .await;
        assert!(ok.contains("200"), "{ok}");
        assert!(!ok.contains("uds-secret-value"), "{ok}");

        let cross = uds_exchange(
            &socket,
            &format!(
                "GET http://evil.example.com/v1 HTTP/1.1\r\nHost: evil.example.com\r\nAuthorization: Bearer {placeholder}\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        )
        .await;
        assert!(cross.contains("403"), "{cross}");

        let stats = handle.stats();
        assert!(stats.auth_failed >= 2, "{stats:?}");
        assert!(stats.substitutions >= 1, "{stats:?}");
        assert!(stats.cross_host_refused >= 1, "{stats:?}");
        handle.shutdown().await;
        assert!(!socket.exists());
        assert!(!dir.exists());

        let handle = SecretProxyHandle::start_uds(SecretProxyConfig::default())
            .await
            .unwrap();
        let socket = handle.socket_path().unwrap().to_path_buf();
        let dir = socket.parent().unwrap().to_path_buf();
        drop(handle);
        assert!(!socket.exists());
        assert!(!dir.exists());
    }

    #[cfg(unix)]
    #[test]
    fn private_uds_paths_stay_under_sun_len() {
        let nonce = "abcdefghijkl";
        let dir_name = private_uds_dir_name(5132, nonce);
        assert_eq!(dir_name, "rp-5132-abcdefghijkl");

        let macos_prefix = PathBuf::from(format!("/{}", "m".repeat(59)));
        assert_eq!(macos_prefix.as_os_str().len(), 60);
        let macos_root = choose_private_uds_root(&macos_prefix, &dir_name);
        let macos_socket = private_uds_socket_path(&macos_root, &dir_name);
        assert!(
            macos_socket.as_os_str().len() < 100,
            "simulated macOS temp prefix produced {}",
            macos_socket.display()
        );

        let long_prefix = PathBuf::from(format!("/{}", "n".repeat(89)));
        assert_eq!(long_prefix.as_os_str().len(), 90);
        let fallback_root = choose_private_uds_root(&long_prefix, &dir_name);
        assert_eq!(fallback_root, PathBuf::from("/tmp"));
        let fallback_socket = private_uds_socket_path(&fallback_root, &dir_name);
        assert!(fallback_socket.as_os_str().len() < 100);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn start_uds_socket_path_stays_under_100_bytes() {
        let handle = SecretProxyHandle::start_uds(SecretProxyConfig::default())
            .await
            .unwrap();
        let socket = handle.socket_path().unwrap().to_path_buf();
        assert!(
            socket.as_os_str().len() < 100,
            "start_uds socket path must stay under 100 bytes: {}",
            socket.display()
        );
        assert_eq!(socket.file_name().unwrap(), "p.sock");
        handle.shutdown().await;
        assert!(!socket.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn vsock_proxy_seam_serves_forward_connect_and_cleans_up() {
        let dir = ShortTmpDir::new();
        let base = dir.path().join("vsock");
        assert!(
            vsock_proxy_listen_path(&base).as_os_str().len() < 40,
            "vsock socket path must stay under 40 bytes"
        );
        let hits = Arc::new(AtomicUsize::new(0));
        let (http_mock, _http) = spawn_http_mock(Arc::clone(&hits)).await;
        let echo = spawn_echo_server().await;
        let mut override_map = HashMap::new();
        override_map.insert("api.example.com".to_string(), http_mock);
        override_map.insert("evil.example.com".to_string(), http_mock);
        let handle = serve_vsock_proxy(
            &base,
            SecretProxyConfig {
                bindings: vec![binding("api.example.com", "vsock-secret-value")],
                host_override: override_map,
                allow_loopback_upstream_for_test: true,
                allow_connect_ports: vec![echo.port(), 443],
                ..SecretProxyConfig::default()
            },
        )
        .await
        .unwrap();
        let socket = handle.socket_path().unwrap().to_path_buf();
        assert_eq!(socket.file_name().unwrap().to_string_lossy(), "vsock_5001");
        assert!(socket.exists());
        let placeholder = handle
            .sandbox_env()
            .into_iter()
            .find(|(key, _)| key == "API_TOKEN")
            .unwrap()
            .1;
        let auth = basic_auth(handle.auth_token());
        let ok = uds_exchange(
            &socket,
            &format!(
                "GET http://api.example.com/v1 HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {placeholder}\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        )
        .await;
        assert!(ok.contains("200"), "{ok}");
        assert!(!ok.contains("vsock-secret-value"), "{ok}");
        let cross = uds_exchange(
            &socket,
            &format!(
                "GET http://evil.example.com/v1 HTTP/1.1\r\nHost: evil.example.com\r\nAuthorization: Bearer {placeholder}\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        )
        .await;
        assert!(cross.contains("403"), "{cross}");

        let mut override_map = HashMap::new();
        override_map.insert("api.example.com".to_string(), echo);
        let connect_handle = serve_vsock_proxy(
            &dir.path().join("vc"),
            SecretProxyConfig {
                host_override: override_map,
                allow_loopback_upstream_for_test: true,
                allow_connect_ports: vec![echo.port(), 443],
                ..SecretProxyConfig::default()
            },
        )
        .await
        .unwrap();
        let connect_socket = connect_handle.socket_path().unwrap().to_path_buf();
        let mut stream = UnixStream::connect(&connect_socket).await.unwrap();
        let req = format!(
            "CONNECT api.example.com:{} HTTP/1.1\r\nHost: api.example.com:{}\r\nProxy-Authorization: {}\r\n\r\n",
            echo.port(),
            echo.port(),
            basic_auth(connect_handle.auth_token())
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut head = vec![0u8; 128];
        let n = stream.read(&mut head).await.unwrap();
        let text = String::from_utf8_lossy(&head[..n]);
        assert!(text.contains("200"), "{text}");
        stream.write_all(b"ping").await.unwrap();
        let mut echoed = [0u8; 4];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping");
        let started = Instant::now();
        connect_handle.shutdown().await;
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(!connect_socket.exists());

        handle.shutdown().await;
        assert!(!socket.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn serve_vsock_proxy_invalid_config_leaves_no_socket() {
        let dir = ShortTmpDir::new();
        let base = dir.path().join("vsock");
        let socket = vsock_proxy_listen_path(&base);
        assert!(
            socket.as_os_str().len() < 40,
            "vsock socket path must stay under 40 bytes: {}",
            socket.display()
        );
        let err = serve_vsock_proxy(
            &base,
            SecretProxyConfig {
                tunnel_max_bytes: 0,
                ..SecretProxyConfig::default()
            },
        )
        .await
        .unwrap_err();
        assert!(err.contains("tunnel limits"), "{err}");
        assert!(!socket.exists());

        let err = serve_vsock_proxy(
            &base,
            SecretProxyConfig {
                bindings: vec![SecretBindingSpec {
                    env_name: "API_TOKEN".to_string(),
                    allowed_host: "not a host".to_string(),
                    secret: SecretString::new("secret"),
                }],
                ..SecretProxyConfig::default()
            },
        )
        .await
        .unwrap_err();
        assert!(err.contains("invalid allowed_host"), "{err}");
        assert!(!socket.exists());
    }

    fn client_hello_with_sni(host: &str) -> Vec<u8> {
        let name = host.as_bytes();
        let mut list = vec![0x00];
        list.extend_from_slice(&(name.len() as u16).to_be_bytes());
        list.extend_from_slice(name);
        let mut ext = Vec::new();
        ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
        ext.extend_from_slice(&list);
        let mut exts = Vec::new();
        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&ext);
        let mut hello = Vec::new();
        hello.extend_from_slice(&[0x03, 0x03]);
        hello.extend_from_slice(&[0u8; 32]);
        hello.push(0);
        hello.extend_from_slice(&2u16.to_be_bytes());
        hello.extend_from_slice(&[0x00, 0x2f]);
        hello.push(1);
        hello.push(0);
        hello.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hello.extend_from_slice(&exts);
        let mut handshake = vec![0x01];
        let hello_len = hello.len();
        handshake.push(((hello_len >> 16) & 0xff) as u8);
        handshake.push(((hello_len >> 8) & 0xff) as u8);
        handshake.push((hello_len & 0xff) as u8);
        handshake.extend_from_slice(&hello);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    async fn spawn_capture_server() -> (SocketAddr, Arc<std::sync::Mutex<Vec<u8>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&captured);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let sink = Arc::clone(&sink);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                sink.lock().unwrap().extend_from_slice(&buf[..n]);
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        (addr, captured)
    }

    fn sni_connect_config(mock: SocketAddr) -> SecretProxyConfig {
        let mut config = connect_config(mock);
        config.allowed_domains = vec!["api.example.com".to_string()];
        config
    }

    #[test]
    fn parse_tls_client_hello_sni_extracts_host_and_rejects_truncation() {
        let hello = client_hello_with_sni("api.example.com");
        assert_eq!(
            parse_tls_client_hello_sni(&hello).unwrap().as_deref(),
            Some("api.example.com")
        );
        assert!(parse_tls_client_hello_sni(&hello[..hello.len() - 1]).is_err());
        assert!(parse_tls_client_hello_sni(&[0x16, 0x03, 0x01, 0x00]).is_err());
        assert!(check_connect_sni(
            Some("API.EXAMPLE.COM"),
            "api.example.com",
            &["api.example.com".to_string()]
        )
        .is_ok());
        assert_eq!(
            check_connect_sni(Some("evil.example.com"), "api.example.com", &[]).unwrap_err(),
            "domain refused"
        );
    }

    #[tokio::test]
    async fn connect_sni_guard_forwards_match_and_refuses_mismatch() {
        let (mock, captured) = spawn_capture_server().await;
        let handle = start_proxy(sni_connect_config(mock)).await;
        let hello = client_hello_with_sni("api.example.com");
        let mut stream = open_connect_tunnel(&handle, mock).await;
        stream.write_all(&hello).await.unwrap();
        let mut echoed = vec![0u8; hello.len()];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echoed, hello);
        assert_eq!(&*captured.lock().unwrap(), &hello);
        handle.shutdown().await;

        let (mock, captured) = spawn_capture_server().await;
        let handle = start_proxy(sni_connect_config(mock)).await;
        let hello = client_hello_with_sni("evil.example.com");
        let mut stream = open_connect_tunnel(&handle, mock).await;
        stream.write_all(&hello).await.unwrap();
        let mut buf = [0u8; 8];
        let _ = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(captured.lock().unwrap().is_empty());
        assert!(handle.stats().domain_refused >= 1);
        handle.shutdown().await;

        let (mock, captured) = spawn_capture_server().await;
        let mut config = sni_connect_config(mock);
        config.allowed_domains = vec![
            "api.example.com".to_string(),
            "other.example.com".to_string(),
        ];
        let handle = start_proxy(config).await;
        let hello = client_hello_with_sni("other.example.com");
        let mut stream = open_connect_tunnel(&handle, mock).await;
        stream.write_all(&hello).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut [0u8; 8])).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(captured.lock().unwrap().is_empty());
        assert!(handle.stats().domain_refused >= 1);
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn connect_sni_guard_rejects_malformed_and_accepts_fragments_and_plain_echo() {
        let (mock, captured) = spawn_capture_server().await;
        let mut config = sni_connect_config(mock);
        config.tunnel_idle_timeout = Duration::from_millis(200);
        let handle = start_proxy(config).await;
        let mut stream = open_connect_tunnel(&handle, mock).await;
        stream
            .write_all(&[0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00])
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut [0u8; 8])).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(captured.lock().unwrap().is_empty());
        assert!(handle.stats().domain_refused >= 1);
        handle.shutdown().await;

        let (mock, captured) = spawn_capture_server().await;
        let handle = start_proxy(sni_connect_config(mock)).await;
        let hello = client_hello_with_sni("api.example.com");
        let mut stream = open_connect_tunnel(&handle, mock).await;
        let mid = hello.len() / 2;
        stream.write_all(&hello[..mid]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        stream.write_all(&hello[mid..]).await.unwrap();
        let mut echoed = vec![0u8; hello.len()];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echoed, hello);
        assert_eq!(&*captured.lock().unwrap(), &hello);
        handle.shutdown().await;

        let (mock, captured) = spawn_capture_server().await;
        let handle = start_proxy(sni_connect_config(mock)).await;
        let mut stream = open_connect_tunnel(&handle, mock).await;
        stream.write_all(b"ping").await.unwrap();
        let mut echoed = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&echoed, b"ping");
        assert_eq!(&*captured.lock().unwrap(), b"ping");
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn connect_sni_guard_enforces_byte_cap_and_keeps_trailing_bytes() {
        let hello = client_hello_with_sni("api.example.com");
        assert!(hello.len() > 8, "hello len {}", hello.len());

        let (mock, captured) = spawn_capture_server().await;
        let mut config = sni_connect_config(mock);
        config.tunnel_max_bytes = 8;
        let handle = start_proxy(config).await;
        let mut stream = open_connect_tunnel(&handle, mock).await;
        stream.write_all(&hello).await.unwrap();
        let mut buf = [0u8; 8];
        let _ = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(captured.lock().unwrap().is_empty());
        assert!(handle.stats().tunnel_byte_limit_hits >= 1);
        handle.shutdown().await;

        let (mock, captured) = spawn_capture_server().await;
        let mut config = sni_connect_config(mock);
        // The relay counts both directions, so the ceiling covers the
        // ClientHello, the trailing bytes, and the echoed copy.
        config.tunnel_max_bytes = ((hello.len() + 4) * 2) as u64;
        let handle = start_proxy(config).await;
        let mut stream = open_connect_tunnel(&handle, mock).await;
        let mut packet = hello.clone();
        packet.extend_from_slice(b"PING");
        stream.write_all(&packet).await.unwrap();
        let mut echoed = vec![0u8; packet.len()];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echoed, packet);
        assert_eq!(&*captured.lock().unwrap(), &packet);
        handle.shutdown().await;
    }
}

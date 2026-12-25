//! Loopback HTTP/CONNECT placeholder proxy.
//!
//! Sandboxes receive high-entropy `runner_ph_` tokens. The host
//! substitutes a bound secret only when the destination host matches
//! the binding. CONNECT tunnels are relayed without TLS termination;
//! HTTPS body rewrite is deferred.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use rand::RngCore;
use runner_core::auth::{ct_eq_secret, SecretString};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};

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
            .finish()
    }
}

/// Live loopback proxy. Drop or [`Self::shutdown`] stops the accept loop.
pub struct SecretProxyHandle {
    addr: SocketAddr,
    token: String,
    bindings: Vec<StoredBinding>,
    shutdown: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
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
        let state = Arc::new(ProxyState {
            token: token.clone(),
            bindings: bindings.clone(),
            allowed_cidrs: config.allowed_cidrs.clone(),
            allowed_domains,
            allow_connect_ports,
            allow_http_ports: if config.allow_http_ports.is_empty() {
                vec![80]
            } else {
                config.allow_http_ports.clone()
            },
            #[cfg(test)]
            host_override: config.host_override.clone(),
            #[cfg(test)]
            allow_loopback_upstream_for_test: config.allow_loopback_upstream_for_test,
            semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS)),
        });
        let task = tokio::spawn(accept_loop(listener, state, shutdown_rx));
        Ok(Self {
            addr,
            token,
            bindings,
            shutdown,
            task: Some(task),
        })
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

struct ProxyState {
    token: String,
    bindings: Vec<StoredBinding>,
    allowed_cidrs: Vec<IpCidr>,
    allowed_domains: Vec<String>,
    allow_connect_ports: Vec<u16>,
    allow_http_ports: Vec<u16>,
    #[cfg(test)]
    host_override: HashMap<String, SocketAddr>,
    #[cfg(test)]
    allow_loopback_upstream_for_test: bool,
    semaphore: Arc<Semaphore>,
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

async fn accept_loop(
    listener: TcpListener,
    state: Arc<ProxyState>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { continue };
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(IO_TIMEOUT, handle_client(stream, state)).await;
                });
            }
        }
    }
}

async fn handle_client(mut client: TcpStream, state: Arc<ProxyState>) -> Result<(), String> {
    let permit = state
        .semaphore
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| "proxy busy".to_string())?;
    let _permit = permit;
    let head = match read_head(&mut client).await {
        Ok(head) => head,
        Err(HeadError::TooLarge) => {
            write_status(&mut client, 431, "Request Header Fields Too Large").await;
            return Ok(());
        }
        Err(HeadError::Malformed) => {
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
        write_proxy_auth_required(&mut client).await;
        return Ok(());
    }
    if parsed.method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(client, &state, &parsed).await
    } else {
        handle_forward(client, &state, &parsed).await
    }
}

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

async fn read_head(stream: &mut TcpStream) -> Result<Vec<u8>, HeadError> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stream
            .read(&mut byte)
            .await
            .map_err(|_| HeadError::Malformed)?;
        if n == 0 {
            return Err(HeadError::Malformed);
        }
        buf.push(byte[0]);
        if buf.len() > MAX_HEADER_BYTES {
            return Err(HeadError::TooLarge);
        }
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(buf);
        }
    }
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

async fn handle_connect(
    mut client: TcpStream,
    state: &ProxyState,
    parsed: &ParsedRequest,
) -> Result<(), String> {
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
        write_status(&mut client, 403, "Forbidden").await;
        return Ok(());
    }
    let dest = match resolve_destination(state, &host, port).await {
        Ok(dest) => dest,
        Err(_) => {
            write_status(&mut client, 403, "Forbidden").await;
            return Ok(());
        }
    };
    let mut upstream = match TcpStream::connect(dest).await {
        Ok(stream) => stream,
        Err(_) => {
            write_status(&mut client, 502, "Bad Gateway").await;
            return Ok(());
        }
    };
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

async fn handle_forward(
    mut client: TcpStream,
    state: &ProxyState,
    parsed: &ParsedRequest,
) -> Result<(), String> {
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
        write_status(&mut client, 403, "Forbidden").await;
        return Ok(());
    }
    let mut body = vec![0u8; parsed.content_length.unwrap_or(0)];
    if !body.is_empty() {
        client
            .read_exact(&mut body)
            .await
            .map_err(|e| e.to_string())?;
    }
    let path = match apply_substitutions(&path, &host, &state.bindings) {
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
        match apply_substitutions(value, &host, &state.bindings) {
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
        match apply_substitutions(body_text, &host, &state.bindings) {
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
        Err(_) => {
            write_status(&mut client, 403, "Forbidden").await;
            return Ok(());
        }
    };
    let mut upstream = match TcpStream::connect(dest).await {
        Ok(stream) => stream,
        Err(_) => {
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
    let response = match read_http_message(&mut upstream, skip_body).await {
        Ok(response) => response,
        Err(_) => {
            write_status(&mut client, 502, "Bad Gateway").await;
            return Ok(());
        }
    };
    let redacted = redact_http_response(&response, &state.bindings);
    client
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

async fn read_http_message(stream: &mut TcpStream, skip_body: bool) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("upstream closed".to_string());
        }
        buf.push(byte[0]);
        if buf.len() > MAX_HEADER_BYTES {
            return Err("upstream head too large".to_string());
        }
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let header_text = std::str::from_utf8(&buf).map_err(|_| "upstream malformed".to_string())?;
    let status = header_text
        .split("\r\n")
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    let skip_body = skip_body || (100..200).contains(&status) || status == 204 || status == 304;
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
            if name.trim().eq_ignore_ascii_case("Transfer-Encoding") && !value.trim().is_empty() {
                return Err("upstream transfer-encoding refused".to_string());
            }
        }
    }
    if content_length_count > 1 {
        return Err("upstream malformed".to_string());
    }
    if skip_body {
        return Ok(buf);
    }
    if let Some(len) = content_length {
        if len > MAX_BODY_BYTES {
            return Err("upstream body too large".to_string());
        }
        let mut body = vec![0u8; len];
        stream
            .read_exact(&mut body)
            .await
            .map_err(|e| e.to_string())?;
        buf.extend_from_slice(&body);
    } else {
        let mut body = Vec::new();
        let mut chunk = [0u8; 8 * 1024];
        loop {
            let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            if body.len() + n > MAX_BODY_BYTES {
                return Err("upstream body too large".to_string());
            }
            body.extend_from_slice(&chunk[..n]);
        }
        buf.extend_from_slice(&body);
    }
    Ok(buf)
}

fn redact_http_response(response: &[u8], bindings: &[StoredBinding]) -> Vec<u8> {
    let Some(split) = response.windows(4).position(|window| window == b"\r\n\r\n") else {
        return response.to_vec();
    };
    let (head, body) = response.split_at(split + 4);
    let Ok(head_text) = std::str::from_utf8(head) else {
        return response.to_vec();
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

async fn write_status(stream: &mut TcpStream, code: u16, reason: &str) {
    let body = reason.as_bytes();
    let msg = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(msg.as_bytes()).await;
    let _ = stream.write_all(body).await;
    lingering_close(stream).await;
}

async fn write_proxy_auth_required(stream: &mut TcpStream) {
    let msg = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"runner\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let _ = stream.write_all(msg.as_bytes()).await;
    lingering_close(stream).await;
}

/// RFC 9112 lingering close: finish the write half, then drain unread
/// request bytes so a close does not reset the peer.
async fn lingering_close(stream: &mut TcpStream) {
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
    let mut buf = [0u8; 4096];
    let mut total = 0usize;
    let _ = tokio::time::timeout(Duration::from_millis(50), async {
        while total < 65536 {
            match stream.read(&mut buf).await {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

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
}

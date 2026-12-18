//! Coordinator-hosted HTTP relay for Noise datagrams.
//!
//! Direct UDP stays the first path. When that handshake does not
//! establish, the joiner posts the same opaque datagrams (plaintext
//! `JoinAnnounce`, then boringtun frames) to the coordinator's
//! HTTP/1.1 listener. The relay never decrypts. TLS is the caller's
//! `https` URL in front of this cleartext listener; the binary does
//! not terminate TLS.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::Router;
use rand::RngCore;
use tokio::sync::mpsc;

use super::invite::{InviteAuthority, InviteCheck};
use super::transport::PeerTransport;

/// POST path. The configured base URL must not already include it.
pub const RELAY_PATH: &str = "/v1/mesh/relay";
/// Client-chosen association id (32 bytes, lowercase hex).
pub const HEADER_SESSION: &str = "x-runner-relay-session";
/// Strictly increasing per-session admission counter.
pub const HEADER_SEQ: &str = "x-runner-relay-seq";
/// SHA-256 of the next reveal preimage, 64 lowercase hex characters.
pub const HEADER_RELAY_COMMIT: &str = "x-runner-relay-commit";
/// Previous preimage, 64 lowercase hex characters.
pub const HEADER_RELAY_REVEAL: &str = "x-runner-relay-reveal";
/// One datagram, matching the UDP receive cap.
pub const MAX_DATAGRAM: usize = 65535;
/// Live associations on one coordinator.
pub const MAX_SESSIONS: usize = 64;
/// Frames returned in one response.
pub const MAX_RESPONSE_FRAMES: usize = 8;
/// Encoded response cap.
pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;
/// Overflow frames kept across polls. Oldest frames are shed past this.
pub const MAX_PENDING_BYTES: usize = MAX_RESPONSE_BYTES;
/// How long a response waits for a reverse datagram.
pub const LONG_POLL: Duration = Duration::from_secs(1);
/// Idle association lifetime.
pub const IDLE_TTL: Duration = Duration::from_secs(90);
/// Client connect budget.
pub const CLIENT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Client request budget (covers the server long-poll).
pub const CLIENT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a joiner waits for UDP establishment before falling back.
pub const RELAY_FALLBACK_AFTER: Duration = Duration::from_secs(8);
/// Outbound queue depth per association (handshake + a few messages).
const RELAY_QUEUE: usize = 32;

/// Where a configured `relay_listen` binds, for doctor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayBind {
    /// `127.0.0.1` or `::1`.
    Loopback,
    /// RFC 1918, link-local, or IPv6 unique-local.
    Private,
    /// Public, or unspecified (`0.0.0.0` / `::`).
    Public,
    /// Not `IP:port`.
    Invalid,
}

/// Fall back only after UDP failed and a relay URL is configured.
/// Symmetric NAT classification is not an input.
pub fn should_fall_back(udp_established: bool, relay_configured: bool) -> bool {
    relay_configured && !udp_established
}

/// Classify `IP:port` for the cleartext-listener warning.
pub fn classify_relay_listen(text: &str) -> RelayBind {
    let Ok(addr) = text.parse::<SocketAddr>() else {
        return RelayBind::Invalid;
    };
    let ip = addr.ip();
    if ip.is_loopback() {
        RelayBind::Loopback
    } else if is_private(ip) {
        RelayBind::Private
    } else {
        RelayBind::Public
    }
}

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => is_ipv6_private(&v6),
    }
}

fn is_ipv6_private(ip: &Ipv6Addr) -> bool {
    let octets = ip.octets();
    // fc00::/7 unique local, fe80::/10 link local.
    (octets[0] & 0xfe) == 0xfc || (octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80)
}

/// Accept an absolute `http` or `https` URL with a host and no
/// userinfo, path, query, or fragment.
pub fn parse_relay_url(text: &str) -> Result<reqwest::Url, String> {
    let url = reqwest::Url::parse(text).map_err(|e| format!("relay url: {e}"))?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err("relay url scheme must be http or https".to_string());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("relay url must not include userinfo".to_string());
    }
    if url.host_str().unwrap_or("").is_empty() {
        return Err("relay url host is required".to_string());
    }
    if url.path() != "/" && !url.path().is_empty() {
        return Err("relay url must not include a path".to_string());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("relay url must not include a query or fragment".to_string());
    }
    Ok(url)
}

/// Lowercase hex, 64 chars.
pub fn encode_session_id(id: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in id {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Reject anything other than 64 lowercase hex chars.
pub fn parse_session_id(text: &str) -> Result<[u8; 32], String> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return Err("session id must be 64 lowercase hex chars".to_string());
    }
    let mut out = [0u8; 32];
    for (index, chunk) in bytes.chunks(2).enumerate() {
        let hi = hex_val(chunk[0])?;
        let lo = hex_val(chunk[1])?;
        out[index] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_val(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err("session id must be 64 lowercase hex chars".to_string()),
    }
}

/// Length-prefixed frames. Empty input is an empty list. A zero
/// length or a short buffer fails closed.
pub fn encode_frames(frames: &[Vec<u8>]) -> Result<Vec<u8>, String> {
    if frames.len() > MAX_RESPONSE_FRAMES {
        return Err(format!("too many relay frames: {}", frames.len()));
    }
    let mut out = Vec::new();
    for frame in frames {
        if frame.is_empty() || frame.len() > MAX_DATAGRAM {
            return Err("relay frame length out of range".to_string());
        }
        let len = frame.len() as u32;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(frame);
        if out.len() > MAX_RESPONSE_BYTES {
            return Err("relay response too large".to_string());
        }
    }
    Ok(out)
}

/// Inverse of [`encode_frames`].
pub fn decode_frames(mut bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut frames = Vec::new();
    while !bytes.is_empty() {
        if bytes.len() < 4 {
            return Err("truncated relay frame".to_string());
        }
        let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        bytes = &bytes[4..];
        if len == 0 || len > MAX_DATAGRAM {
            return Err("relay frame length out of range".to_string());
        }
        if bytes.len() < len {
            return Err("truncated relay frame".to_string());
        }
        frames.push(bytes[..len].to_vec());
        bytes = &bytes[len..];
        if frames.len() > MAX_RESPONSE_FRAMES {
            return Err("too many relay frames".to_string());
        }
    }
    Ok(frames)
}

/// `true` for IPv4 and IPv6 literals, including bracketed `[::1]`.
/// Domain names are `false` and must be resolved.
pub fn host_is_ip_literal(host: &str) -> bool {
    let bare = match host.as_bytes() {
        [b'[', middle @ .., b']'] if !middle.is_empty() => {
            std::str::from_utf8(middle).unwrap_or(host)
        }
        _ => host,
    };
    bare.parse::<IpAddr>().is_ok()
}

/// Failure from [`RelayClient::exchange`]. Terminal statuses close
/// the uplink; everything else is retried.
#[derive(Debug)]
pub enum RelayExchangeError {
    /// 401 or 403. The association will not recover.
    Terminal { status: u16, message: String },
    /// Timeouts, redirects, and other refusals.
    Transient(String),
}

impl std::fmt::Display for RelayExchangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Terminal { message, .. } | Self::Transient(message) => f.write_str(message),
        }
    }
}

impl RelayExchangeError {
    fn from_status(status: StatusCode) -> Self {
        let message = format!("relay status {status}");
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            Self::Terminal {
                status: status.as_u16(),
                message,
            }
        } else {
            Self::Transient(message)
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Terminal { .. })
    }
}

/// `next` must be strictly greater than `last` (zero means none yet).
pub fn admit_seq(last: u64, next: u64) -> Result<(), String> {
    if next > last {
        Ok(())
    } else {
        Err(format!("relay seq {next} is not after {last}"))
    }
}

/// Joiner-side association. One client owns the seq counter.
pub struct RelayClient {
    http: reqwest::Client,
    endpoint: reqwest::Url,
    session: [u8; 32],
    session_hex: String,
    next_seq: AtomicU64,
    token: String,
    /// Reveal chain. Never held across `.await`.
    continuity: Mutex<RelayContinuity>,
}

struct RelayContinuity {
    prev: Option<[u8; 32]>,
}

impl RelayClient {
    /// Pin the first DNS answer for the life of the client and
    /// refuse redirects and proxies.
    pub async fn connect(base: &str, token: &str) -> Result<Self, String> {
        if token.trim().is_empty() {
            return Err("relay token must not be empty".to_string());
        }
        let url = parse_relay_url(base)?;
        let host = url
            .host_str()
            .ok_or_else(|| "relay url host is required".to_string())?
            .to_string();
        let port = url
            .port_or_known_default()
            .ok_or_else(|| "relay url port is required".to_string())?;
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(CLIENT_CONNECT_TIMEOUT)
            .timeout(CLIENT_REQUEST_TIMEOUT);
        // `host_str` keeps the brackets on `[::1]`. Strip them before
        // `IpAddr` so a literal never reaches `lookup_host`.
        if !host_is_ip_literal(&host) {
            let addr = tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_err(|e| format!("relay dns: {e}"))?
                .next()
                .ok_or_else(|| format!("relay host {host} resolved to nothing"))?;
            builder = builder.resolve(&host, addr);
        }
        let http = builder.build().map_err(|e| format!("relay client: {e}"))?;
        let mut endpoint = url;
        endpoint.set_path(RELAY_PATH);
        let mut session = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut session);
        let session_hex = encode_session_id(&session);
        Ok(Self {
            http,
            endpoint,
            session,
            session_hex,
            next_seq: AtomicU64::new(0),
            token: token.to_string(),
            continuity: Mutex::new(RelayContinuity { prev: None }),
        })
    }

    pub fn session_id(&self) -> [u8; 32] {
        self.session
    }

    /// POST one datagram (empty is a poll). 3xx is an error and is
    /// not followed. 401 and 403 are terminal.
    pub async fn exchange(&self, datagram: &[u8]) -> Result<Vec<Vec<u8>>, RelayExchangeError> {
        if datagram.len() > MAX_DATAGRAM {
            return Err(RelayExchangeError::Transient(format!(
                "relay datagram is {} bytes (max {MAX_DATAGRAM})",
                datagram.len()
            )));
        }
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let (reveal, commit, next) = {
            let guard = self
                .continuity
                .lock()
                .unwrap_or_else(|err| err.into_inner());
            let mut next = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut next);
            let reveal = guard.prev.map(|prev| encode_session_id(&prev));
            let commit = encode_session_id(&sha256_32(&next));
            (reveal, commit, next)
        };
        let mut request = self
            .http
            .post(self.endpoint.clone())
            .header(header::AUTHORIZATION, format!("Bearer {}", self.token))
            .header(HEADER_SESSION, &self.session_hex)
            .header(HEADER_SEQ, seq.to_string())
            .header(HEADER_RELAY_COMMIT, commit)
            .header(header::CONTENT_TYPE, "application/octet-stream");
        if let Some(reveal) = reveal {
            request = request.header(HEADER_RELAY_REVEAL, reveal);
        }
        let response = request
            .body(datagram.to_vec())
            .send()
            .await
            .map_err(|e| RelayExchangeError::Transient(format!("relay exchange: {e}")))?;
        let status = response.status();
        if status.is_redirection() {
            return Err(RelayExchangeError::Transient(format!(
                "relay refused redirect ({status})"
            )));
        }
        if !status.is_success() {
            return Err(RelayExchangeError::from_status(status));
        }
        {
            let mut guard = self
                .continuity
                .lock()
                .unwrap_or_else(|err| err.into_inner());
            guard.prev = Some(next);
        }
        let bytes = response
            .bytes()
            .await
            .map_err(|e| RelayExchangeError::Transient(format!("relay body: {e}")))?;
        decode_frames(&bytes).map_err(RelayExchangeError::Transient)
    }
}

/// Read pump egress and application datagrams, post them, and
/// inject whatever comes back. The first iteration waits for the
/// application (the join announce) so an empty poll cannot race it.
pub async fn run_relay_uplink(
    client: RelayClient,
    transport: PeerTransport,
    mut from_pump: mpsc::Receiver<Vec<u8>>,
    mut from_app: mpsc::UnboundedReceiver<Vec<u8>>,
) {
    let session = client.session_id();
    let mut primed = false;
    loop {
        let datagram = if !primed {
            match from_app.recv().await {
                Some(bytes) => {
                    primed = true;
                    bytes
                }
                None => break,
            }
        } else {
            let sleep = tokio::time::sleep(Duration::from_secs(1));
            tokio::pin!(sleep);
            tokio::select! {
                Some(bytes) = from_pump.recv() => bytes,
                Some(bytes) = from_app.recv() => bytes,
                _ = &mut sleep => Vec::new(),
                else => break,
            }
        };
        match client.exchange(&datagram).await {
            Ok(frames) => {
                for frame in frames {
                    if let Err(e) = transport.inject_relay(session, frame).await {
                        eprintln!("runner: relay inject failed: {e}");
                    }
                }
            }
            Err(e) => {
                eprintln!("runner: relay exchange failed: {e}");
                if e.is_terminal() {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

struct SessionSlot {
    nonce: String,
    last_seq: u64,
    last_seen: Instant,
    rx: Option<mpsc::Receiver<Vec<u8>>>,
    /// Frames that did not fit the previous response, oldest first.
    pending: VecDeque<Vec<u8>>,
    pending_bytes: usize,
    /// SHA-256 the next reveal must match. `None` is a legacy session.
    commit: Option<[u8; 32]>,
    /// `register_relay` is in flight and `rx` is not installed yet.
    opening: bool,
}

struct AuthWindow {
    hits: Vec<Instant>,
    blocked_until: Option<Instant>,
}

struct RelayState {
    authority: InviteAuthority,
    transport: PeerTransport,
    sessions: Mutex<HashMap<[u8; 32], SessionSlot>>,
    /// Per-IP auth failures. At most 4096 rows.
    auth: Mutex<HashMap<IpAddr, AuthWindow>>,
}

const AUTH_LIMIT: usize = 10;
const AUTH_WINDOW: Duration = Duration::from_secs(60);
const AUTH_TABLE_CAP: usize = 4096;

fn lock_sessions(
    sessions: &Mutex<HashMap<[u8; 32], SessionSlot>>,
) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], SessionSlot>> {
    sessions.lock().unwrap_or_else(|err| err.into_inner())
}

/// Puts the session receiver back on every exit, including
/// cancellation of the long-poll. The lock is `std::sync::Mutex`
/// and is never held across `.await`.
struct RestoreRxOnDrop {
    state: Arc<RelayState>,
    session_id: [u8; 32],
    rx: Option<mpsc::Receiver<Vec<u8>>>,
    overflow: VecDeque<Vec<u8>>,
}

impl Drop for RestoreRxOnDrop {
    fn drop(&mut self) {
        let Some(rx) = self.rx.take() else {
            return;
        };
        let mut sessions = lock_sessions(&self.state.sessions);
        if let Some(slot) = sessions.get_mut(&self.session_id) {
            for frame in self.overflow.drain(..) {
                push_pending(&mut slot.pending, &mut slot.pending_bytes, frame);
            }
            slot.rx = Some(rx);
            slot.last_seen = Instant::now();
        }
    }
}

/// Cleartext HTTP relay bound on the coordinator.
pub struct RelayServer {
    state: Arc<RelayState>,
    local_addr: SocketAddr,
    reaper: tokio::task::JoinHandle<()>,
    serve: tokio::task::JoinHandle<()>,
}

impl Drop for RelayServer {
    fn drop(&mut self) {
        self.reaper.abort();
        self.serve.abort();
    }
}

impl RelayServer {
    /// Bind and serve until the process exits. `listen` port 0
    /// selects an ephemeral port (tests).
    pub async fn spawn(
        listen: SocketAddr,
        authority: InviteAuthority,
        transport: PeerTransport,
    ) -> Result<Self, String> {
        let listener = tokio::net::TcpListener::bind(listen)
            .await
            .map_err(|e| format!("bind relay {listen}: {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("relay addr: {e}"))?;
        let state = Arc::new(RelayState {
            authority,
            transport,
            sessions: Mutex::new(HashMap::new()),
            auth: Mutex::new(HashMap::new()),
        });
        let app = router(Arc::clone(&state));
        let reaper_state = Arc::clone(&state);
        let reaper = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(15)).await;
                reaper_state.reap_idle().await;
            }
        });
        let serve = tokio::spawn(async move {
            let app = app.into_make_service_with_connect_info::<SocketAddr>();
            if let Err(e) = axum::serve(listener, app).await {
                eprintln!("runner: mesh relay stopped: {e}");
            }
        });
        Ok(Self {
            state,
            local_addr,
            reaper,
            serve,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn session_count(&self) -> usize {
        lock_sessions(&self.state.sessions).len()
    }
}

fn router(state: Arc<RelayState>) -> Router {
    Router::new()
        .route(RELAY_PATH, post(handle_relay))
        .layer(DefaultBodyLimit::max(MAX_DATAGRAM))
        .with_state(state)
}

impl RelayState {
    async fn reap_idle(&self) {
        let expired = {
            let mut sessions = lock_sessions(&self.sessions);
            let now = Instant::now();
            let mut expired = Vec::new();
            sessions.retain(|id, slot| {
                let live = now.saturating_duration_since(slot.last_seen) < IDLE_TTL;
                if !live {
                    expired.push(*id);
                }
                live
            });
            expired
        };
        for id in expired {
            self.transport.unregister_relay(id).await;
        }
    }
}

async fn handle_relay(
    State(state): State<Arc<RelayState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let ip = peer.ip();
    if state.auth_blocked(ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "60")],
            Vec::<u8>::new(),
        )
            .into_response();
    }
    if body.len() > MAX_DATAGRAM {
        return (StatusCode::PAYLOAD_TOO_LARGE, Vec::new()).into_response();
    }
    let Some(token) = bearer(&headers) else {
        let _ = state.note_auth_failure(ip);
        return (StatusCode::UNAUTHORIZED, Vec::new()).into_response();
    };
    let Ok(session_id) = headers
        .get(HEADER_SESSION)
        .and_then(|value| value.to_str().ok())
        .ok_or(())
        .and_then(|text| parse_session_id(text).map_err(|_| ()))
    else {
        return (StatusCode::BAD_REQUEST, Vec::new()).into_response();
    };
    let Some(seq) = headers
        .get(HEADER_SEQ)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.parse::<u64>().ok())
    else {
        return (StatusCode::BAD_REQUEST, Vec::new()).into_response();
    };
    let commit_hdr = header_id(&headers, HEADER_RELAY_COMMIT);
    let reveal_hdr = header_id(&headers, HEADER_RELAY_REVEAL);
    let advance = {
        let sessions = lock_sessions(&state.sessions);
        match sessions.get(&session_id).and_then(|slot| slot.commit) {
            Some(expected) => {
                let ok = reveal_hdr.is_some_and(|reveal| sha256_32(&reveal) == expected)
                    && commit_hdr.is_some();
                if !ok {
                    return (StatusCode::FORBIDDEN, Vec::new()).into_response();
                }
                commit_hdr
            }
            None => None,
        }
    };
    let payload = match state.authority.check_token(token) {
        InviteCheck::Valid(payload) => {
            state.note_auth_ok(ip);
            payload
        }
        InviteCheck::Expired(_) => {
            let _ = state.note_auth_failure(ip);
            let removed = {
                let mut sessions = lock_sessions(&state.sessions);
                sessions.remove(&session_id).is_some()
            };
            if removed {
                state.transport.unregister_relay(session_id).await;
            }
            return (StatusCode::UNAUTHORIZED, Vec::new()).into_response();
        }
        InviteCheck::Rejected => {
            let _ = state.note_auth_failure(ip);
            return (StatusCode::UNAUTHORIZED, Vec::new()).into_response();
        }
    };
    let initial_commit = if state
        .sessions
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .contains_key(&session_id)
    {
        None
    } else {
        commit_hdr
    };
    let admitted = admit_session(&state, session_id, &payload.nonce, seq, initial_commit).await;
    let (rx, pending) = match admitted {
        Admit::Ready(rx, pending) => (rx, pending),
        Admit::Conflict => return (StatusCode::CONFLICT, Vec::new()).into_response(),
        Admit::TooMany => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [(header::RETRY_AFTER, "1")],
                Vec::<u8>::new(),
            )
                .into_response();
        }
        Admit::Failed => return (StatusCode::INTERNAL_SERVER_ERROR, Vec::new()).into_response(),
    };
    let mut held = RestoreRxOnDrop {
        state: Arc::clone(&state),
        session_id,
        rx: Some(rx),
        overflow: VecDeque::new(),
    };
    if !body.is_empty()
        && state
            .transport
            .inject_relay(session_id, body.to_vec())
            .await
            .is_err()
    {
        return (StatusCode::INTERNAL_SERVER_ERROR, Vec::new()).into_response();
    }
    let Some(rx) = held.rx.as_mut() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, Vec::new()).into_response();
    };
    let (frames, overflow) = drain_for(rx, LONG_POLL, pending).await;
    held.overflow = overflow;
    if let Some(next) = advance {
        let mut sessions = lock_sessions(&state.sessions);
        if let Some(slot) = sessions.get_mut(&session_id) {
            if slot.commit.is_some() {
                slot.commit = Some(next);
            }
        }
    }
    match encode_frames(&frames) {
        Ok(bytes) => (StatusCode::OK, bytes).into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, Vec::new()).into_response(),
    }
}

impl RelayState {
    fn auth_blocked(&self, ip: IpAddr) -> bool {
        let mut table = self.auth.lock().unwrap_or_else(|err| err.into_inner());
        let now = Instant::now();
        let Some(window) = table.get(&ip) else {
            return false;
        };
        if let Some(until) = window.blocked_until {
            if now < until {
                return true;
            }
            // Expired block: purge this row so dead entries cannot
            // pin the table.
            table.remove(&ip);
            return false;
        }
        false
    }

    /// Record one auth failure. Returns true when the IP is now blocked.
    fn note_auth_failure(&self, ip: IpAddr) -> bool {
        let mut table = self.auth.lock().unwrap_or_else(|err| err.into_inner());
        let now = Instant::now();
        // Purge expired blocks and decayed windows before enforcing
        // the cap, so dead rows never squeeze out live tracking.
        table.retain(|_, window| {
            if let Some(until) = window.blocked_until {
                return now < until;
            }
            window
                .hits
                .retain(|hit| now.saturating_duration_since(*hit) < AUTH_WINDOW);
            !window.hits.is_empty()
        });
        if table.len() >= AUTH_TABLE_CAP && !table.contains_key(&ip) {
            // Evict tracking windows before live blocks (evicting a
            // live block would unblock an attacker early): oldest
            // first hit first, then earliest-expiring block.
            let oldest = table
                .iter()
                .min_by_key(|(_, window)| match window.blocked_until {
                    Some(until) if now < until => (1, until),
                    _ => (0, window.hits.first().copied().unwrap_or(now)),
                })
                .map(|(ip, _)| *ip);
            if let Some(old) = oldest {
                table.remove(&old);
            }
        }
        let window = table.entry(ip).or_insert_with(|| AuthWindow {
            hits: Vec::new(),
            blocked_until: None,
        });
        window
            .hits
            .retain(|hit| now.saturating_duration_since(*hit) < AUTH_WINDOW);
        window.hits.push(now);
        if window.hits.len() >= AUTH_LIMIT {
            window.blocked_until = Some(now + AUTH_WINDOW);
            window.hits.clear();
            return true;
        }
        false
    }

    fn note_auth_ok(&self, ip: IpAddr) {
        let mut table = self.auth.lock().unwrap_or_else(|err| err.into_inner());
        table.remove(&ip);
    }
}

enum Admit {
    Ready(mpsc::Receiver<Vec<u8>>, VecDeque<Vec<u8>>),
    Conflict,
    TooMany,
    Failed,
}

/// Take the session receiver. The mutex is not held across the
/// register await. A new session is reserved with `opening` so a
/// second request cannot install a different receiver.
async fn admit_session(
    state: &Arc<RelayState>,
    session_id: [u8; 32],
    nonce: &str,
    seq: u64,
    initial_commit: Option<[u8; 32]>,
) -> Admit {
    {
        let mut sessions = lock_sessions(&state.sessions);
        if let Some(slot) = sessions.get_mut(&session_id) {
            if slot.opening || slot.rx.is_none() {
                return Admit::Conflict;
            }
            if !nonce_eq(&slot.nonce, nonce) {
                return Admit::Conflict;
            }
            if admit_seq(slot.last_seq, seq).is_err() {
                return Admit::Conflict;
            }
            let Some(rx) = slot.rx.take() else {
                return Admit::Conflict;
            };
            let pending = std::mem::take(&mut slot.pending);
            slot.pending_bytes = 0;
            slot.last_seq = seq;
            slot.last_seen = Instant::now();
            return Admit::Ready(rx, pending);
        }
        if sessions.len() >= MAX_SESSIONS {
            return Admit::TooMany;
        }
        sessions.insert(
            session_id,
            SessionSlot {
                nonce: nonce.to_string(),
                last_seq: seq,
                last_seen: Instant::now(),
                rx: None,
                pending: VecDeque::new(),
                pending_bytes: 0,
                commit: initial_commit,
                opening: true,
            },
        );
    }
    let (tx, rx) = mpsc::channel(RELAY_QUEUE);
    if state
        .transport
        .register_relay(session_id, tx)
        .await
        .is_err()
    {
        lock_sessions(&state.sessions).remove(&session_id);
        return Admit::Failed;
    }
    let mut sessions = lock_sessions(&state.sessions);
    let Some(slot) = sessions.get_mut(&session_id) else {
        return Admit::Failed;
    };
    slot.opening = false;
    slot.rx = Some(rx);
    let Some(rx) = slot.rx.take() else {
        return Admit::Failed;
    };
    let pending = std::mem::take(&mut slot.pending);
    slot.pending_bytes = 0;
    Admit::Ready(rx, pending)
}

/// Pull queued datagrams until the long-poll ends, the frame cap
/// is hit, or the next frame would exceed [`MAX_RESPONSE_BYTES`].
/// That next frame is returned as overflow and must be stored.
async fn drain_for(
    rx: &mut mpsc::Receiver<Vec<u8>>,
    budget: Duration,
    mut pending: VecDeque<Vec<u8>>,
) -> (Vec<Vec<u8>>, VecDeque<Vec<u8>>) {
    let mut frames = Vec::new();
    let mut used = 0usize;
    let mut overflow = VecDeque::new();
    while let Some(frame) = pending.pop_front() {
        match accept_frame(&mut frames, &mut used, frame) {
            Ok(()) => {}
            Err(frame) => {
                overflow.push_back(frame);
                overflow.append(&mut pending);
                while let Ok(extra) = rx.try_recv() {
                    overflow.push_back(extra);
                }
                return (frames, overflow);
            }
        }
    }
    let deadline = Instant::now() + budget;
    loop {
        if frames.len() >= MAX_RESPONSE_FRAMES || Instant::now() >= deadline {
            break;
        }
        // Empty queue waits out the long-poll. Once a datagram
        // arrives, keep only a short grace for a burst so a
        // handshake is not held for the whole second.
        let wait = if frames.is_empty() {
            deadline.saturating_duration_since(Instant::now())
        } else {
            Duration::from_millis(30).min(deadline.saturating_duration_since(Instant::now()))
        };
        match tokio::time::timeout(wait, rx.recv()).await {
            Ok(Some(frame)) => match accept_frame(&mut frames, &mut used, frame) {
                Ok(()) => {}
                Err(frame) => {
                    overflow.push_back(frame);
                    while let Ok(extra) = rx.try_recv() {
                        overflow.push_back(extra);
                    }
                    return (frames, overflow);
                }
            },
            Ok(None) | Err(_) => break,
        }
    }
    while let Ok(extra) = rx.try_recv() {
        overflow.push_back(extra);
    }
    (frames, overflow)
}

fn push_pending(queue: &mut VecDeque<Vec<u8>>, pending_bytes: &mut usize, frame: Vec<u8>) {
    *pending_bytes = pending_bytes.saturating_add(frame.len());
    queue.push_back(frame);
    while *pending_bytes > MAX_PENDING_BYTES {
        let Some(old) = queue.pop_front() else {
            break;
        };
        *pending_bytes = pending_bytes.saturating_sub(old.len());
    }
}

fn sha256_32(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn header_id(headers: &HeaderMap, name: &str) -> Option<[u8; 32]> {
    let text = headers.get(name)?.to_str().ok()?;
    parse_session_id(text).ok()
}

/// `Ok` keeps the frame. `Err` returns it untouched because it
/// would pass the byte or frame cap.
fn accept_frame(
    frames: &mut Vec<Vec<u8>>,
    used: &mut usize,
    frame: Vec<u8>,
) -> Result<(), Vec<u8>> {
    let wire = 4 + frame.len();
    if frames.len() >= MAX_RESPONSE_FRAMES || used.saturating_add(wire) > MAX_RESPONSE_BYTES {
        return Err(frame);
    }
    *used = used.saturating_add(wire);
    frames.push(frame);
    Ok(())
}

/// Constant-time nonce comparison: length and content fold
/// into one accumulator with no short-circuit, so mismatches
/// reveal neither where nor how the nonces differ (only the
/// iteration count, bounded by the longer input).
fn nonce_eq(expected: &str, presented: &str) -> bool {
    let a = expected.as_bytes();
    let b = presented.as_bytes();
    let mut diff = a.len() ^ b.len();
    for index in 0..a.len().max(b.len()) {
        diff |= (a.get(index).unwrap_or(&0) ^ b.get(index).unwrap_or(&0)) as usize;
    }
    diff == 0
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))?;
    if token.is_empty() || super::invite::check_token_shape(token).is_err() {
        None
    } else {
        Some(token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip_and_reject_malformed() {
        let frames = vec![b"abc".to_vec(), vec![1, 2, 3, 4]];
        let encoded = encode_frames(&frames).unwrap();
        assert_eq!(decode_frames(&encoded).unwrap(), frames);
        assert!(decode_frames(&[]).unwrap().is_empty());
        assert!(decode_frames(&[0, 0, 0, 1]).is_err());
        assert!(decode_frames(&[0, 0, 0, 0]).is_err());
        assert!(decode_frames(&[0, 0, 0, 2, 1]).is_err());
        let mut huge = vec![0u8; 4];
        huge[2] = 0xff;
        huge[3] = 0xff;
        assert!(decode_frames(&huge).is_err());
    }

    #[test]
    fn session_id_is_lowercase_hex_only() {
        let id = [0xab; 32];
        let text = encode_session_id(&id);
        assert_eq!(text.len(), 64);
        assert_eq!(parse_session_id(&text).unwrap(), id);
        assert!(parse_session_id(&text.to_ascii_uppercase()).is_err());
        assert!(parse_session_id("abcd").is_err());
        assert!(parse_session_id(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn seq_must_move_forward() {
        assert!(admit_seq(0, 1).is_ok());
        assert!(admit_seq(1, 2).is_ok());
        assert!(admit_seq(4, 9).is_ok());
        assert!(admit_seq(4, 4).is_err());
        assert!(admit_seq(4, 3).is_err());
    }

    #[test]
    fn urls_reject_userinfo_paths_and_odd_schemes() {
        assert!(parse_relay_url("http://127.0.0.1:9").is_ok());
        assert!(parse_relay_url("https://coord.example/").is_ok());
        assert!(parse_relay_url("https://coord.example").is_ok());
        assert!(parse_relay_url("http://user:pass@127.0.0.1:9").is_err());
        assert!(parse_relay_url("http://127.0.0.1:9/relay").is_err());
        assert!(parse_relay_url("file:///tmp/x").is_err());
        assert!(parse_relay_url("ftp://coord.example").is_err());
        assert!(parse_relay_url("http://").is_err());
    }

    #[test]
    fn listen_class_splits_loopback_private_and_public() {
        assert_eq!(
            classify_relay_listen("127.0.0.1:48718"),
            RelayBind::Loopback
        );
        assert_eq!(classify_relay_listen("[::1]:9"), RelayBind::Loopback);
        assert_eq!(classify_relay_listen("192.168.1.9:9"), RelayBind::Private);
        assert_eq!(classify_relay_listen("10.1.2.3:9"), RelayBind::Private);
        assert_eq!(classify_relay_listen("0.0.0.0:9"), RelayBind::Public);
        assert_eq!(classify_relay_listen("1.2.3.4:9"), RelayBind::Public);
        assert_eq!(classify_relay_listen("coordinator:9"), RelayBind::Invalid);
    }

    #[test]
    fn fallback_ignores_symmetric_nat_and_requires_a_url() {
        assert!(!should_fall_back(true, true));
        assert!(!should_fall_back(false, false));
        assert!(should_fall_back(false, true));
    }

    #[test]
    fn bracketed_ipv6_is_a_literal_and_names_are_not() {
        assert!(host_is_ip_literal("[::1]"));
        assert!(host_is_ip_literal("::1"));
        assert!(host_is_ip_literal("127.0.0.1"));
        assert!(!host_is_ip_literal("coord.example"));
        assert!(!host_is_ip_literal("[not-an-ip]"));
        // `url.host_str()` keeps the brackets. The literal check must
        // accept that form or connect falls through to DNS.
        let url = parse_relay_url("http://[::1]:9").unwrap();
        let host = url.host_str().unwrap();
        assert_eq!(host, "[::1]");
        assert!(host_is_ip_literal(host));
    }

    #[tokio::test]
    async fn five_large_frames_split_without_loss() {
        let frame = vec![0xabu8; 60 * 1024];
        let (tx, mut rx) = mpsc::channel(8);
        for _ in 0..5 {
            tx.send(frame.clone()).await.unwrap();
        }
        drop(tx);
        let (first, overflow) =
            drain_for(&mut rx, Duration::from_millis(200), VecDeque::new()).await;
        assert_eq!(first.len(), 4, "first response should stop before 256 KiB");
        assert_eq!(overflow.len(), 1, "fifth frame is held");
        assert_eq!(overflow[0], frame);
        assert!(encode_frames(&first).is_ok());
        let (second, rest) = drain_for(&mut rx, Duration::from_millis(50), overflow).await;
        assert!(rest.is_empty());
        assert_eq!(second, vec![frame]);
    }

    #[tokio::test]
    async fn ten_small_frames_return_the_tail_in_order() {
        let (tx, mut rx) = mpsc::channel(16);
        for index in 0..10u8 {
            tx.send(vec![index; 8]).await.unwrap();
        }
        drop(tx);
        let (first, overflow) =
            drain_for(&mut rx, Duration::from_millis(50), VecDeque::new()).await;
        assert_eq!(first.len(), MAX_RESPONSE_FRAMES);
        assert_eq!(overflow.len(), 10 - MAX_RESPONSE_FRAMES);
        let (second, rest) = drain_for(&mut rx, Duration::from_millis(20), overflow).await;
        assert!(rest.is_empty());
        let mut ids: Vec<u8> = first.iter().map(|frame| frame[0]).collect();
        ids.extend(second.iter().map(|frame| frame[0]));
        assert_eq!(ids, (0..10).collect::<Vec<_>>());
    }

    #[test]
    fn pending_queue_sheds_the_oldest_frames() {
        let mut queue = VecDeque::new();
        let mut pending_bytes = 0usize;
        for index in 0..8u8 {
            push_pending(&mut queue, &mut pending_bytes, vec![index; 50_000]);
        }
        assert!(pending_bytes <= MAX_PENDING_BYTES);
        let ids: Vec<u8> = queue.iter().map(|frame| frame[0]).collect();
        assert!(ids[0] > 0, "the oldest frame must be shed");
        let mut ordered = ids.clone();
        ordered.sort();
        assert_eq!(ids, ordered);
    }

    struct Quiet;

    impl crate::mesh::transport::PeerHandler for Quiet {
        fn on_announce<'a>(
            &'a self,
            _tx: &'a PeerTransport,
            _announce: crate::mesh::proto::JoinAnnounce,
            _src: crate::mesh::transport::Endpoint,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
            Box::pin(async {})
        }
        fn on_established<'a>(
            &'a self,
            _tx: &'a PeerTransport,
            _node_id: &'a str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
            Box::pin(async {})
        }
        fn on_message<'a>(
            &'a self,
            _tx: &'a PeerTransport,
            _node_id: &'a str,
            _msg: crate::mesh::proto::PeerMessage,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
            Box::pin(async {})
        }
    }

    async fn quiet_transport() -> PeerTransport {
        PeerTransport::spawn(
            crate::mesh::transport::TransportConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                keys: crate::mesh::peer::generate_keypair(),
            },
            Arc::new(Quiet),
        )
        .await
        .unwrap()
    }

    fn minted(name: &str) -> (InviteAuthority, String) {
        let authority = InviteAuthority::new(vec![7u8; 32]).unwrap();
        let token = authority
            .mint(&crate::mesh::invite::InviteToken {
                role: crate::mesh::invite::InviteRole::Donor,
                caps: crate::mesh::invite::InviteCaps {
                    max_cores: 1,
                    max_ram_mb: 512,
                },
                ttl_secs: 3600,
                name: name.to_string(),
            })
            .unwrap();
        (authority, token)
    }

    fn relay_headers(token: &str, session: &str, seq: u64) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        headers.insert(HEADER_SESSION, session.parse().unwrap());
        headers.insert(HEADER_SEQ, seq.to_string().parse().unwrap());
        headers
    }

    /// Aborting the handler while it is inside the long-poll must put
    /// the receiver back. The next exchange is admitted at once.
    #[tokio::test]
    async fn dropped_long_poll_handler_restores_the_receiver() {
        let (authority, token) = minted("drop");
        let state = Arc::new(RelayState {
            authority,
            transport: quiet_transport().await,
            sessions: Mutex::new(HashMap::new()),
            auth: Mutex::new(HashMap::new()),
        });
        let session_id = [9u8; 32];
        let session = encode_session_id(&session_id);
        let state_for_handler = Arc::clone(&state);
        let headers = relay_headers(&token, &session, 1);
        let inflight = tokio::spawn(async move {
            handle_relay(
                State(state_for_handler),
                ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 9))),
                headers,
                axum::body::Bytes::new(),
            )
            .await
        });
        let mut took_rx = false;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let sessions = lock_sessions(&state.sessions);
            if let Some(slot) = sessions.get(&session_id) {
                if !slot.opening && slot.rx.is_none() {
                    took_rx = true;
                    break;
                }
            }
        }
        assert!(took_rx, "handler never reached the long-poll");
        inflight.abort();
        let _ = inflight.await;
        {
            let sessions = lock_sessions(&state.sessions);
            let slot = sessions.get(&session_id).expect("session survived cancel");
            assert!(slot.rx.is_some(), "cancel dropped the session receiver");
        }
        let started = Instant::now();
        let admitted = tokio::spawn(handle_relay(
            State(Arc::clone(&state)),
            ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 9))),
            relay_headers(&token, &session, 2),
            axum::body::Bytes::new(),
        ));
        let mut admitted_ok = false;
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let sessions = lock_sessions(&state.sessions);
            if sessions
                .get(&session_id)
                .is_some_and(|slot| !slot.opening && slot.rx.is_none())
            {
                admitted_ok = true;
                break;
            }
        }
        admitted.abort();
        let _ = admitted.await;
        assert!(
            admitted_ok,
            "next exchange was not admitted after cancel ({:?})",
            started.elapsed()
        );
        assert!(
            started.elapsed() < LONG_POLL,
            "admission waited out the previous long-poll ({:?})",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn unauthorized_exchange_is_terminal() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
                let _ = tokio::io::AsyncWriteExt::write_all(
                    &mut sock,
                    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            }
        });
        let client = RelayClient::connect(&format!("http://{addr}"), "runner1.x.sig")
            .await
            .unwrap();
        let err = client.exchange(b"hi").await.unwrap_err();
        assert!(err.is_terminal(), "{err}");
    }

    #[tokio::test]
    async fn unauthorized_posts_trip_429_and_note_auth_ok_resets() {
        let (authority, _token) = minted("rate");
        let server = RelayServer::spawn(
            "127.0.0.1:0".parse().unwrap(),
            authority,
            quiet_transport().await,
        )
        .await
        .unwrap();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let url = format!("http://{}{}", server.local_addr(), RELAY_PATH);
        for n in 0..AUTH_LIMIT {
            let response = client.post(&url).send().await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "attempt {n} should still be unauthorized"
            );
        }
        let blocked = client.post(&url).send().await.unwrap();
        assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            blocked
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some("60")
        );
        server.state.note_auth_ok(IpAddr::from([127, 0, 0, 1]));
        let reset = client.post(&url).send().await.unwrap();
        assert_eq!(reset.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn note_auth_ok_clears_one_ip_and_the_table_stays_capped() {
        let state = RelayState {
            authority: InviteAuthority::new(vec![7u8; 32]).unwrap(),
            transport: quiet_transport().await,
            sessions: Mutex::new(HashMap::new()),
            auth: Mutex::new(HashMap::new()),
        };
        let ip = IpAddr::from([10, 1, 2, 3]);
        for _ in 0..AUTH_LIMIT {
            state.note_auth_failure(ip);
        }
        assert!(state.auth_blocked(ip));
        state.note_auth_ok(ip);
        assert!(!state.auth_blocked(ip));
        for n in 0..(AUTH_TABLE_CAP + 8) {
            let addr = IpAddr::from(std::net::Ipv4Addr::from((n as u32).saturating_add(1)));
            state.note_auth_failure(addr);
        }
        let table = state.auth.lock().unwrap_or_else(|err| err.into_inner());
        assert_eq!(table.len(), AUTH_TABLE_CAP);
    }

    #[test]
    fn nonce_comparison_matches_only_identical_nonces() {
        assert!(nonce_eq("abc", "abc"));
        assert!(nonce_eq("", ""));
        assert!(!nonce_eq("abc", "abd"));
        assert!(!nonce_eq("abc", "ab"));
        assert!(!nonce_eq("ab", "abc"));
        assert!(!nonce_eq("abc", ""));
        assert!(!nonce_eq("", "abc"));
        assert!(!nonce_eq("a", "b"));
    }

    #[tokio::test]
    async fn admit_session_rejects_nonce_mismatch_regardless_of_length() {
        let state = Arc::new(RelayState {
            authority: InviteAuthority::new(vec![7u8; 32]).unwrap(),
            transport: quiet_transport().await,
            sessions: Mutex::new(HashMap::new()),
            auth: Mutex::new(HashMap::new()),
        });
        let session_id = [3u8; 32];
        // First admission installs the nonce; put the receiver back
        // so later attempts reach the nonce check.
        let rx = match admit_session(&state, session_id, "correct-nonce-001", 1, None).await {
            Admit::Ready(rx, _) => rx,
            _ => panic!("first admission must succeed"),
        };
        lock_sessions(&state.sessions)
            .get_mut(&session_id)
            .unwrap()
            .rx = Some(rx);
        // Equal-length mismatch.
        assert!(matches!(
            admit_session(&state, session_id, "correct-nonce-002", 2, None).await,
            Admit::Conflict
        ));
        // Mismatched-length mismatch.
        assert!(matches!(
            admit_session(&state, session_id, "short", 2, None).await,
            Admit::Conflict
        ));
        // Matching nonce still admits with a higher seq.
        assert!(matches!(
            admit_session(&state, session_id, "correct-nonce-001", 2, None).await,
            Admit::Ready(_, _)
        ));
    }

    #[tokio::test]
    async fn auth_table_purges_expired_rows_before_eviction() {
        let state = RelayState {
            authority: InviteAuthority::new(vec![7u8; 32]).unwrap(),
            transport: quiet_transport().await,
            sessions: Mutex::new(HashMap::new()),
            auth: Mutex::new(HashMap::new()),
        };
        let addr = |n: u32| IpAddr::from(std::net::Ipv4Addr::from(n));
        // Full table: one expired block (empty hits, as cleared at
        // block time) plus live tracking windows.
        let expired: IpAddr = [10, 9, 9, 9].into();
        {
            let mut table = state.auth.lock().unwrap_or_else(|err| err.into_inner());
            table.insert(
                expired,
                AuthWindow {
                    hits: Vec::new(),
                    blocked_until: Some(Instant::now() - Duration::from_secs(1)),
                },
            );
            for n in 0..(AUTH_TABLE_CAP - 1) {
                table.insert(
                    addr((n as u32).saturating_add(1)),
                    AuthWindow {
                        hits: vec![Instant::now()],
                        blocked_until: None,
                    },
                );
            }
        }
        let fresh: IpAddr = [10, 9, 9, 10].into();
        assert!(!state.note_auth_failure(fresh));
        {
            let table = state.auth.lock().unwrap_or_else(|err| err.into_inner());
            assert!(table.contains_key(&fresh));
            assert!(
                !table.contains_key(&expired),
                "expired block squeezed out live tracking"
            );
            assert_eq!(table.len(), AUTH_TABLE_CAP);
        }
        // A queried expired block unblocks and leaves the table.
        {
            let mut table = state.auth.lock().unwrap_or_else(|err| err.into_inner());
            table.insert(
                expired,
                AuthWindow {
                    hits: Vec::new(),
                    blocked_until: Some(Instant::now() - Duration::from_secs(1)),
                },
            );
        }
        assert!(!state.auth_blocked(expired));
        {
            let table = state.auth.lock().unwrap_or_else(|err| err.into_inner());
            assert!(!table.contains_key(&expired));
        }
        // Full table of live blocks: the earliest-expiring block
        // yields to the newcomer; live blocks still outrank nothing
        // because no tracking windows remain.
        {
            let mut table = state.auth.lock().unwrap_or_else(|err| err.into_inner());
            table.clear();
            for n in 0..AUTH_TABLE_CAP {
                table.insert(
                    addr((n as u32).saturating_add(1)),
                    AuthWindow {
                        hits: Vec::new(),
                        blocked_until: Some(Instant::now() + Duration::from_secs(60 + n as u64)),
                    },
                );
            }
        }
        state.note_auth_failure(fresh);
        {
            let table = state.auth.lock().unwrap_or_else(|err| err.into_inner());
            assert_eq!(table.len(), AUTH_TABLE_CAP);
            assert!(table.contains_key(&fresh));
            assert!(
                !table.contains_key(&addr(1)),
                "earliest-expiring live block was not evicted first"
            );
        }
    }

    #[tokio::test]
    async fn handle_relay_rejects_malformed_bearers() {
        let (authority, token) = minted("bearer-guard");
        let state = Arc::new(RelayState {
            authority,
            transport: quiet_transport().await,
            sessions: Mutex::new(HashMap::new()),
            auth: Mutex::new(HashMap::new()),
        });
        let post = |headers: HeaderMap| {
            handle_relay(
                State(Arc::clone(&state)),
                ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 9))),
                headers,
                axum::body::Bytes::new(),
            )
        };
        let bearer_headers = |token: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::AUTHORIZATION,
                format!("Bearer {token}").parse().unwrap(),
            );
            headers
        };
        // Oversized bearer: rejected before any HMAC work.
        let huge = format!("runner1.{}.{}", "a".repeat(2048), "b".repeat(2048));
        let denied = post(bearer_headers(&huge)).await;
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        // Embedded whitespace: rejected the same way.
        let mut spaced = token.clone();
        spaced.insert(20, ' ');
        let denied = post(bearer_headers(&spaced)).await;
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        // A well-formed token passes the bearer gate (it fails later
        // on the missing session headers instead).
        let gated = post(bearer_headers(&token)).await;
        assert_eq!(gated.status(), StatusCode::BAD_REQUEST);
    }
}

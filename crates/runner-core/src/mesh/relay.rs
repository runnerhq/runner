//! Coordinator-hosted HTTP relay for Noise datagrams.
//!
//! Direct UDP stays the first path. When that handshake does not
//! establish, the joiner posts the same opaque datagrams (plaintext
//! `JoinAnnounce`, then boringtun frames) to the coordinator's
//! HTTP/1.1 listener. The relay never decrypts. TLS is the caller's
//! `https` URL in front of this cleartext listener; the binary does
//! not terminate TLS.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::routing::post;
use axum::Router;
use rand::RngCore;
use tokio::sync::{mpsc, Mutex};

use super::invite::InviteAuthority;
use super::transport::PeerTransport;

/// POST path. The configured base URL must not already include it.
pub const RELAY_PATH: &str = "/v1/mesh/relay";
/// Client-chosen association id (32 bytes, lowercase hex).
pub const HEADER_SESSION: &str = "x-runner-relay-session";
/// Strictly increasing per-session admission counter.
pub const HEADER_SEQ: &str = "x-runner-relay-seq";
/// One datagram, matching the UDP receive cap.
pub const MAX_DATAGRAM: usize = 65535;
/// Live associations on one coordinator.
pub const MAX_SESSIONS: usize = 64;
/// Frames returned in one response.
pub const MAX_RESPONSE_FRAMES: usize = 8;
/// Encoded response cap.
pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;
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
        if host.parse::<IpAddr>().is_err() {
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
        })
    }

    pub fn session_id(&self) -> [u8; 32] {
        self.session
    }

    /// POST one datagram (empty is a poll). 3xx is an error and is
    /// not followed.
    pub async fn exchange(&self, datagram: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        if datagram.len() > MAX_DATAGRAM {
            return Err(format!(
                "relay datagram is {} bytes (max {MAX_DATAGRAM})",
                datagram.len()
            ));
        }
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let response = self
            .http
            .post(self.endpoint.clone())
            .header(header::AUTHORIZATION, format!("Bearer {}", self.token))
            .header(HEADER_SESSION, &self.session_hex)
            .header(HEADER_SEQ, seq.to_string())
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(datagram.to_vec())
            .send()
            .await
            .map_err(|e| format!("relay exchange: {e}"))?;
        let status = response.status();
        if status.is_redirection() {
            return Err(format!("relay refused redirect ({status})"));
        }
        if !status.is_success() {
            return Err(format!("relay status {status}"));
        }
        let bytes = response
            .bytes()
            .await
            .map_err(|e| format!("relay body: {e}"))?;
        decode_frames(&bytes)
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
}

struct RelayState {
    authority: InviteAuthority,
    transport: PeerTransport,
    sessions: Mutex<HashMap<[u8; 32], SessionSlot>>,
}

/// Cleartext HTTP relay bound on the coordinator.
pub struct RelayServer {
    state: Arc<RelayState>,
    local_addr: SocketAddr,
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
        });
        let app = router(Arc::clone(&state));
        let reaper = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(15)).await;
                reaper.reap_idle().await;
            }
        });
        tokio::spawn(async move {
            if let Err(e) = axum::serve(listener, app).await {
                eprintln!("runner: mesh relay stopped: {e}");
            }
        });
        Ok(Self { state, local_addr })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn session_count(&self) -> usize {
        self.state.sessions.lock().await.len()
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
        let mut expired = Vec::new();
        {
            let mut sessions = self.sessions.lock().await;
            let now = Instant::now();
            sessions.retain(|id, slot| {
                let live = now.saturating_duration_since(slot.last_seen) < IDLE_TTL;
                if !live {
                    expired.push(*id);
                }
                live
            });
        }
        for id in expired {
            self.transport.unregister_relay(id).await;
        }
    }
}

async fn handle_relay(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> (StatusCode, Vec<u8>) {
    if body.len() > MAX_DATAGRAM {
        return (StatusCode::PAYLOAD_TOO_LARGE, Vec::new());
    }
    let Some(token) = bearer(&headers) else {
        return (StatusCode::UNAUTHORIZED, Vec::new());
    };
    let Ok(session_id) = headers
        .get(HEADER_SESSION)
        .and_then(|value| value.to_str().ok())
        .ok_or(())
        .and_then(|text| parse_session_id(text).map_err(|_| ()))
    else {
        return (StatusCode::BAD_REQUEST, Vec::new());
    };
    let Some(seq) = headers
        .get(HEADER_SEQ)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.parse::<u64>().ok())
    else {
        return (StatusCode::BAD_REQUEST, Vec::new());
    };
    let payload = match state.authority.verify(token) {
        Ok(payload) => payload,
        Err(_) => {
            let mut sessions = state.sessions.lock().await;
            if sessions.remove(&session_id).is_some() {
                drop(sessions);
                state.transport.unregister_relay(session_id).await;
            }
            return (StatusCode::UNAUTHORIZED, Vec::new());
        }
    };
    let mut rx = {
        let mut sessions = state.sessions.lock().await;
        if sessions.len() >= MAX_SESSIONS && !sessions.contains_key(&session_id) {
            return (StatusCode::TOO_MANY_REQUESTS, Vec::new());
        }
        let slot = match sessions.get_mut(&session_id) {
            Some(slot) => {
                if slot.nonce != payload.nonce {
                    return (StatusCode::CONFLICT, Vec::new());
                }
                if admit_seq(slot.last_seq, seq).is_err() {
                    return (StatusCode::CONFLICT, Vec::new());
                }
                if slot.rx.is_none() {
                    return (StatusCode::CONFLICT, Vec::new());
                }
                slot.last_seq = seq;
                slot.last_seen = Instant::now();
                slot
            }
            None => {
                let (tx, rx) = mpsc::channel(RELAY_QUEUE);
                if state
                    .transport
                    .register_relay(session_id, tx)
                    .await
                    .is_err()
                {
                    return (StatusCode::INTERNAL_SERVER_ERROR, Vec::new());
                }
                sessions.insert(
                    session_id,
                    SessionSlot {
                        nonce: payload.nonce.clone(),
                        last_seq: seq,
                        last_seen: Instant::now(),
                        rx: Some(rx),
                    },
                );
                match sessions.get_mut(&session_id) {
                    Some(slot) => slot,
                    None => return (StatusCode::INTERNAL_SERVER_ERROR, Vec::new()),
                }
            }
        };
        match slot.rx.take() {
            Some(rx) => rx,
            None => return (StatusCode::CONFLICT, Vec::new()),
        }
    };
    if !body.is_empty()
        && state
            .transport
            .inject_relay(session_id, body.to_vec())
            .await
            .is_err()
    {
        restore_rx(&state, session_id, rx).await;
        return (StatusCode::INTERNAL_SERVER_ERROR, Vec::new());
    }
    let frames = drain_for(&mut rx, LONG_POLL).await;
    restore_rx(&state, session_id, rx).await;
    match encode_frames(&frames) {
        Ok(bytes) => (StatusCode::OK, bytes),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, Vec::new()),
    }
}

async fn restore_rx(state: &RelayState, session_id: [u8; 32], rx: mpsc::Receiver<Vec<u8>>) {
    let mut sessions = state.sessions.lock().await;
    if let Some(slot) = sessions.get_mut(&session_id) {
        slot.rx = Some(rx);
        slot.last_seen = Instant::now();
    }
}

async fn drain_for(rx: &mut mpsc::Receiver<Vec<u8>>, budget: Duration) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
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
            Ok(Some(bytes)) => frames.push(bytes),
            Ok(None) | Err(_) => break,
        }
    }
    frames
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))?;
    if token.is_empty() {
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
}

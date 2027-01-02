//! WAN peer transport: Noise-encrypted UDP datagrams between mesh nodes.
//!
//! One pump task owns the socket and all Noise sessions; everything else
//! talks to it over a channel. Job payloads ride framed inside boringtun
//! data messages; join-announces alone travel plaintext (recognized by
//! the leading `{`, since WireGuard datagrams start with bytes 1-4).
//!
//! Routing: datagrams from known addresses feed their session; unknown
//! addresses trial every session in node-id order and adopt on the
//! first non-`Invalid` result — except handshake initiations (0x01),
//! which are dropped unless the sender is already known. Initiations
//! are structurally accepted by any session by Noise design, so
//! trialing them would misattribute peers; unknown nodes must announce
//! first (plaintext, token-verified). STUN Binding Responses share the
//! socket (only the mapped source port sees the reply), so the pump
//! intercepts them by shape + transaction id before WireGuard routing:
//! a response's leading `0x01` would otherwise read as a handshake
//! initiation. Reflexive discovery is diagnostic/candidate input only;
//! the return path is always the observed source. Roaming re-adopts on
//! data, and a 60s re-announce loop heals the rest. Trusted small
//! meshes only; boringtun's internal rate limiter is the DoS backstop,
//! and there is deliberately no TUN — the daemon stays unprivileged.
//!
//! Delivery is at-least-once with dedup windows, mirroring the cloud
//! burst path (which likewise gets no completion signal): offers await
//! an accept with timeout, results complete jobs, and expired leases
//! re-dispatch. A lost accept/result after the peer started executing
//! can duplicate work; single-use JITs bound the blast radius.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};

/// Where a session's datagrams travel. Relay ids never share the
/// UDP address map, so a relay association cannot be adopted as
/// some other peer's socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Endpoint {
    /// Direct UDP, including the observed NAT source.
    Udp(SocketAddr),
    /// Coordinator-hosted HTTP relay association.
    Relay([u8; 32]),
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Udp(addr) => write!(f, "{addr}"),
            Self::Relay(id) => {
                write!(f, "relay:")?;
                for byte in id {
                    write!(f, "{byte:02x}")?;
                }
                Ok(())
            }
        }
    }
}

impl Endpoint {
    fn source_ip(self) -> Option<std::net::IpAddr> {
        match self {
            Self::Udp(addr) => Some(addr.ip()),
            Self::Relay(_) => None,
        }
    }
}

use super::peer::{Keypair, SessionEvent, WireGuardSession, DEFAULT_KEEPALIVE_SECS};
use super::proto::{
    decode_message, decode_plaintext, encode_message, encode_plaintext, JobAccept, JoinAnnounce,
    PeerMessage,
};
use super::stun::{
    build_binding_request, looks_like_stun_response, parse_binding_response, random_txid,
    PathMetrics, STUN_HEADER_LEN,
};

/// Role callbacks for inbound traffic. Manual futures (no async-trait
/// macro) so integration tests can implement roles without it.
/// Callbacks run detached from the pump task: they may call back into
/// [`PeerTransport`] (which round-trips the pump) without deadlocking,
/// but must be internally synchronized.
pub trait PeerHandler: Send + Sync {
    fn on_announce<'a>(
        &'a self,
        tx: &'a PeerTransport,
        announce: JoinAnnounce,
        src: Endpoint,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>>;
    fn on_established<'a>(
        &'a self,
        tx: &'a PeerTransport,
        node_id: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>>;
    fn on_message<'a>(
        &'a self,
        tx: &'a PeerTransport,
        node_id: &'a str,
        msg: PeerMessage,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>>;
}

/// Transport endpoint identity + bind address.
pub struct TransportConfig {
    pub listen: SocketAddr,
    pub keys: Keypair,
}

/// Pump tick: Noise timers + queue drain + waiter pruning.
const PUMP_TICK: Duration = Duration::from_secs(1);
/// Minimum gap between authenticated path switches after the first roam.
const ROAM_HOLDDOWN: Duration = Duration::from_millis(500);
/// How long packets from the previous UDP path are still delivered.
const PREV_UDP_TTL: Duration = Duration::from_secs(2);
/// Relay frames at or below this size are keepalives and are shed first.
const RELAY_KEEPALIVE_MAX: usize = 32;
/// Max inbound UDP datagram (plaintext announces stay far below).
const MAX_DATAGRAM: usize = 64 * 1024;
/// Backstop lifetime for pump-routed STUN transactions (callers time
/// out sooner; this only bounds leaks when a caller vanishes).
const STUN_PENDING_TTL: Duration = Duration::from_secs(5);

enum Cmd {
    AddSession {
        node_id: String,
        pubkey_b64: String,
        endpoint: Endpoint,
        reply: oneshot::Sender<Result<(), String>>,
    },
    AttachRelay {
        node_id: String,
        session: [u8; 32],
        egress: mpsc::Sender<Vec<u8>>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    RegisterRelay {
        session: [u8; 32],
        egress: mpsc::Sender<Vec<u8>>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    UnregisterRelay {
        session: [u8; 32],
    },
    InjectRelay {
        session: [u8; 32],
        bytes: Vec<u8>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    Established {
        node_id: String,
        reply: oneshot::Sender<Result<bool, String>>,
    },
    Send {
        node_id: String,
        msg: PeerMessage,
        reply: oneshot::Sender<Result<(), String>>,
    },
    Offer {
        node_id: String,
        offer: super::proto::JobOffer,
        timeout: Duration,
        reply: oneshot::Sender<Result<JobAccept, String>>,
    },
    Announce {
        target: SocketAddr,
        announce: JoinAnnounce,
        reply: oneshot::Sender<Result<(), String>>,
    },
    Initiate {
        node_id: String,
        reply: oneshot::Sender<Result<(), String>>,
    },
    DiscoverStun {
        server: SocketAddr,
        reply: oneshot::Sender<Result<SocketAddr, String>>,
    },
    ProbeCandidate {
        node_id: String,
        endpoint: SocketAddr,
        reply: oneshot::Sender<Result<(), String>>,
    },
    ActiveUdpEndpoint {
        node_id: String,
        reply: oneshot::Sender<Result<Option<SocketAddr>, String>>,
    },
    ReadPathMetrics {
        node_id: String,
        reply: oneshot::Sender<Result<Option<PathMetrics>, String>>,
    },
    SessionMtu {
        node_id: String,
        reply: oneshot::Sender<Result<Option<u16>, String>>,
    },
    RelayDrops {
        node_id: String,
        reply: oneshot::Sender<Result<Option<u64>, String>>,
    },
}

struct SessionEntry {
    session: WireGuardSession,
    endpoint: Endpoint,
    established: bool,
    metrics: Option<PathMetrics>,
    relay_drops: u64,
    last_adopt: Option<Instant>,
    pending_roam: Option<(Endpoint, u8)>,
    prev_udp: Option<(SocketAddr, Instant)>,
}

struct Waiter {
    reply: Option<oneshot::Sender<Result<JobAccept, String>>>,
    deadline: Instant,
}

/// One in-flight STUN transaction (matched by transaction id).
struct StunPending {
    txid: [u8; super::stun::STUN_TXID_LEN],
    reply: Option<oneshot::Sender<Result<SocketAddr, String>>>,
    deadline: Instant,
}

/// Cloneable handle to a running pump task.
#[derive(Debug, Clone)]
pub struct PeerTransport {
    cmd: mpsc::UnboundedSender<Cmd>,
    local_addr: SocketAddr,
}

impl PeerTransport {
    /// Bind and spawn the pump. `handler` receives announces,
    /// establishment notices, and inbound messages on detached tasks.
    pub async fn spawn(
        config: TransportConfig,
        handler: Arc<dyn PeerHandler>,
    ) -> Result<Self, String> {
        let socket = UdpSocket::bind(config.listen)
            .await
            .map_err(|e| format!("bind peer transport {}: {e}", config.listen))?;
        let local_addr = socket
            .local_addr()
            .map_err(|e| format!("peer transport addr: {e}"))?;
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let this = Self {
            cmd: cmd_tx.clone(),
            local_addr,
        };
        tokio::spawn(pump(Pump {
            socket,
            keys: config.keys,
            handler,
            cmd_rx,
            tx: this.clone(),
            sessions: BTreeMap::new(),
            addr_to_node: HashMap::new(),
            relay_tx: HashMap::new(),
            relay_to_node: HashMap::new(),
            waiters: HashMap::new(),
            stun_pending: Vec::new(),
            probe_starts: HashMap::new(),
        }));
        Ok(this)
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    async fn roundtrip<T>(
        cmd: &mpsc::UnboundedSender<Cmd>,
        make: impl FnOnce(oneshot::Sender<Result<T, String>>) -> Cmd,
    ) -> Result<T, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        cmd.send(make(reply_tx))
            .map_err(|_| "peer transport task is gone".to_string())?;
        reply_rx
            .await
            .map_err(|_| "peer transport task is gone".to_string())?
    }

    /// Register (or replace) a peer session on UDP. Replaces any
    /// session for the node: re-announces re-key cleanly.
    pub async fn add_session(
        &self,
        node_id: &str,
        pubkey_b64: &str,
        endpoint: SocketAddr,
    ) -> Result<(), String> {
        self.add_session_endpoint(node_id, pubkey_b64, Endpoint::Udp(endpoint))
            .await
    }

    /// Register (or replace) a peer session on UDP or the relay.
    pub async fn add_session_endpoint(
        &self,
        node_id: &str,
        pubkey_b64: &str,
        endpoint: Endpoint,
    ) -> Result<(), String> {
        let node_id = node_id.to_string();
        let pubkey_b64 = pubkey_b64.to_string();
        Self::roundtrip(&self.cmd, |reply| Cmd::AddSession {
            node_id,
            pubkey_b64,
            endpoint,
            reply,
        })
        .await
    }

    /// Point an existing session at a relay association and deliver
    /// its outgoing datagrams on `egress`.
    pub async fn attach_relay(
        &self,
        node_id: &str,
        session: [u8; 32],
        egress: mpsc::Sender<Vec<u8>>,
    ) -> Result<(), String> {
        let node_id = node_id.to_string();
        Self::roundtrip(&self.cmd, |reply| Cmd::AttachRelay {
            node_id,
            session,
            egress,
            reply,
        })
        .await
    }

    /// Remember where to enqueue datagrams for a relay association
    /// that has not been bound to a node yet.
    pub async fn register_relay(
        &self,
        session: [u8; 32],
        egress: mpsc::Sender<Vec<u8>>,
    ) -> Result<(), String> {
        Self::roundtrip(&self.cmd, |reply| Cmd::RegisterRelay {
            session,
            egress,
            reply,
        })
        .await
    }

    /// Drop a relay association's egress queue.
    pub async fn unregister_relay(&self, session: [u8; 32]) {
        let _ = self.cmd.send(Cmd::UnregisterRelay { session });
    }

    /// Feed one datagram that arrived on a relay association.
    /// Unbound ciphertext is dropped. Plaintext announces are
    /// delivered with [`Endpoint::Relay`] and are not trial-routed.
    pub async fn inject_relay(&self, session: [u8; 32], bytes: Vec<u8>) -> Result<(), String> {
        Self::roundtrip(&self.cmd, |reply| Cmd::InjectRelay {
            session,
            bytes,
            reply,
        })
        .await
    }

    /// Whether `node_id` has completed a Noise handshake.
    pub async fn established(&self, node_id: &str) -> Result<bool, String> {
        let node_id = node_id.to_string();
        Self::roundtrip(&self.cmd, |reply| Cmd::Established { node_id, reply }).await
    }

    /// Send one message on an established-or-not session (pre-handshake
    /// payloads queue inside boringtun and flush on completion).
    pub async fn send(&self, node_id: &str, msg: PeerMessage) -> Result<(), String> {
        let node_id = node_id.to_string();
        Self::roundtrip(&self.cmd, |reply| Cmd::Send {
            node_id,
            msg,
            reply,
        })
        .await
    }

    /// Send an offer and await its accept (caller times out; the pump
    /// also prunes the waiter past `timeout`).
    pub async fn offer(
        &self,
        node_id: &str,
        offer: super::proto::JobOffer,
        timeout: Duration,
    ) -> Result<JobAccept, String> {
        let node_id = node_id.to_string();
        let fut = Self::roundtrip(&self.cmd, |reply| Cmd::Offer {
            node_id,
            offer,
            timeout,
            reply,
        });
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| format!("offer accept timed out after {}s", timeout.as_secs()))?
    }

    /// Send a plaintext join-announce (no session needed).
    pub async fn announce(&self, target: SocketAddr, announce: JoinAnnounce) -> Result<(), String> {
        Self::roundtrip(&self.cmd, |reply| Cmd::Announce {
            target,
            announce,
            reply,
        })
        .await
    }

    /// Bind one more UDP candidate without dropping the others, and
    /// transmit a forced handshake initiation.
    pub async fn probe_candidate(&self, node_id: &str, endpoint: SocketAddr) -> Result<(), String> {
        let node_id = node_id.to_string();
        Self::roundtrip(&self.cmd, |reply| Cmd::ProbeCandidate {
            node_id,
            endpoint,
            reply,
        })
        .await
    }

    /// UDP endpoint currently selected for `node_id`.
    pub async fn active_udp_endpoint(&self, node_id: &str) -> Result<Option<SocketAddr>, String> {
        let node_id = node_id.to_string();
        Self::roundtrip(&self.cmd, |reply| Cmd::ActiveUdpEndpoint { node_id, reply }).await
    }

    /// Metrics recorded when a probe won, if any.
    pub async fn path_metrics(&self, node_id: &str) -> Result<Option<PathMetrics>, String> {
        let node_id = node_id.to_string();
        Self::roundtrip(&self.cmd, |reply| Cmd::ReadPathMetrics { node_id, reply }).await
    }

    /// Confirmed userspace PMTU for `node_id`, if the session exists.
    pub async fn session_mtu(&self, node_id: &str) -> Result<Option<u16>, String> {
        let node_id = node_id.to_string();
        Self::roundtrip(&self.cmd, |reply| Cmd::SessionMtu { node_id, reply }).await
    }

    /// Relay egress frames dropped because the uplink queue was full.
    pub async fn relay_drops(&self, node_id: &str) -> Result<Option<u64>, String> {
        let node_id = node_id.to_string();
        Self::roundtrip(&self.cmd, |reply| Cmd::RelayDrops { node_id, reply }).await
    }

    /// Proactively start the Noise handshake (post-announce on the
    /// coordinator side, so activation doesn't wait for an offer).
    pub async fn initiate(&self, node_id: &str) -> Result<(), String> {
        let node_id = node_id.to_string();
        Self::roundtrip(&self.cmd, |reply| Cmd::Initiate { node_id, reply }).await
    }

    /// One STUN Binding transaction over the shared socket (single
    /// attempt; callers retry with timeout bounds, e.g. via
    /// [`super::stun::discover_via_transport`]).
    pub async fn discover_stun(&self, server: SocketAddr) -> Result<SocketAddr, String> {
        Self::roundtrip(&self.cmd, |reply| Cmd::DiscoverStun { server, reply }).await
    }
}

struct Pump {
    socket: UdpSocket,
    keys: Keypair,
    handler: Arc<dyn PeerHandler>,
    cmd_rx: mpsc::UnboundedReceiver<Cmd>,
    tx: PeerTransport,
    sessions: BTreeMap<String, SessionEntry>,
    addr_to_node: HashMap<SocketAddr, String>,
    relay_tx: HashMap<[u8; 32], mpsc::Sender<Vec<u8>>>,
    relay_to_node: HashMap<[u8; 32], String>,
    waiters: HashMap<(String, u64), Waiter>,
    stun_pending: Vec<StunPending>,
    probe_starts: HashMap<SocketAddr, Instant>,
}

async fn pump(mut p: Pump) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    let mut tick = tokio::time::interval(PUMP_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            result = p.socket.recv_from(&mut buf) => {
                match result {
                    Ok((n, src)) => p.on_datagram(src, &buf[..n]).await,
                    Err(e) => eprintln!("runner: peer transport recv: {e}"),
                }
            }
            cmd = p.cmd_rx.recv() => {
                let Some(cmd) = cmd else { break };
                p.on_cmd(cmd).await;
            }
            _ = tick.tick() => {
                p.on_tick().await;
            }
        }
    }
}

/// `EMSGSIZE` / `WSAEMSGSIZE`. `ErrorKind::MessageTooLarge` is unstable.
fn is_emsgsize(err: &std::io::Error) -> bool {
    match err.raw_os_error() {
        #[cfg(unix)]
        Some(code) if code == libc::EMSGSIZE => true,
        #[cfg(windows)]
        Some(10040) => true,
        _ => false,
    }
}

impl Pump {
    async fn transmit(&mut self, endpoint: Endpoint, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        match endpoint {
            Endpoint::Udp(addr) => {
                if let Err(e) = self.socket.send_to(bytes, addr).await {
                    if is_emsgsize(&e) {
                        if let Some(node_id) = self.addr_to_node.get(&addr).cloned() {
                            if let Some(entry) = self.sessions.get_mut(&node_id) {
                                entry.session.pmtud_mut().on_emtu_too_big(Instant::now());
                            }
                        }
                    }
                    eprintln!("runner: peer transport send to {addr}: {e}");
                }
            }
            Endpoint::Relay(id) => {
                let queued = self
                    .relay_tx
                    .get(&id)
                    .map(|egress| egress.try_send(bytes.to_vec()));
                match queued {
                    Some(Ok(())) => {}
                    Some(Err(_)) => {
                        self.note_relay_drop(id, bytes.len());
                        eprintln!("runner: relay egress for {endpoint} is full or gone");
                    }
                    None => eprintln!("runner: relay egress for {endpoint} is not registered"),
                }
            }
        }
    }

    /// Count a saturated relay send. Keepalives (`len <= 32`) are the
    /// frames shed when the queue is already full; data frames are
    /// counted on the same failure.
    fn note_relay_drop(&mut self, id: [u8; 32], len: usize) {
        let Some(node_id) = self.relay_to_node.get(&id).cloned() else {
            return;
        };
        if let Some(entry) = self.sessions.get_mut(&node_id) {
            entry.relay_drops = entry.relay_drops.saturating_add(1);
        }
        if len > RELAY_KEEPALIVE_MAX {
            eprintln!("runner: relay egress dropped a data frame ({len} bytes)");
        }
    }

    /// Flush one session's queued handshake/data packets, one datagram each.
    async fn flush(&mut self, node_id: &str) {
        let endpoint = match self.sessions.get(node_id) {
            Some(entry) => entry.endpoint,
            None => return,
        };
        loop {
            let next = self
                .sessions
                .get_mut(node_id)
                .and_then(|entry| entry.session.poll_outgoing());
            match next {
                Some(bytes) => self.transmit(endpoint, &bytes).await,
                None => break,
            }
        }
    }

    async fn on_cmd(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::AddSession {
                node_id,
                pubkey_b64,
                endpoint,
                reply,
            } => {
                let result = WireGuardSession::new(
                    &self.keys.private_b64,
                    &pubkey_b64,
                    DEFAULT_KEEPALIVE_SECS,
                );
                match result {
                    Ok(session) => {
                        self.unbind_node(&node_id);
                        self.bind_endpoint(&node_id, endpoint);
                        self.sessions.insert(
                            node_id,
                            SessionEntry {
                                session,
                                endpoint,
                                established: false,
                                metrics: None,
                                relay_drops: 0,
                                last_adopt: None,
                                pending_roam: None,
                                prev_udp: None,
                            },
                        );
                        let _ = reply.send(Ok(()));
                    }
                    Err(e) => {
                        let _ = reply.send(Err(format!("bad peer key: {e}")));
                    }
                }
            }
            Cmd::Send {
                node_id,
                msg,
                reply,
            } => {
                let result = self.send_message(&node_id, &msg).await;
                let _ = reply.send(result);
            }
            Cmd::Offer {
                node_id,
                offer,
                timeout,
                reply,
            } => {
                let result = self
                    .send_message(&node_id, &PeerMessage::JobOffer(offer.clone()))
                    .await;
                if let Err(e) = result {
                    let _ = reply.send(Err(e));
                    return;
                }
                self.waiters.insert(
                    (node_id.clone(), offer.job_id),
                    Waiter {
                        reply: Some(reply),
                        deadline: Instant::now() + timeout,
                    },
                );
            }
            Cmd::AttachRelay {
                node_id,
                session,
                egress,
                reply,
            } => {
                let result = if self.sessions.contains_key(&node_id) {
                    self.unbind_node(&node_id);
                    self.relay_tx.insert(session, egress);
                    self.bind_endpoint(&node_id, Endpoint::Relay(session));
                    if let Some(entry) = self.sessions.get_mut(&node_id) {
                        entry.endpoint = Endpoint::Relay(session);
                    }
                    Ok(())
                } else {
                    Err(format!("unknown peer node: {node_id}"))
                };
                let _ = reply.send(result);
            }
            Cmd::RegisterRelay {
                session,
                egress,
                reply,
            } => {
                self.relay_tx.insert(session, egress);
                let _ = reply.send(Ok(()));
            }
            Cmd::UnregisterRelay { session } => {
                self.relay_tx.remove(&session);
                self.relay_to_node.remove(&session);
            }
            Cmd::InjectRelay {
                session,
                bytes,
                reply,
            } => {
                self.on_relay(session, &bytes).await;
                let _ = reply.send(Ok(()));
            }
            Cmd::Established { node_id, reply } => {
                let established = self
                    .sessions
                    .get(&node_id)
                    .is_some_and(|entry| entry.established);
                let _ = reply.send(Ok(established));
            }
            Cmd::Announce {
                target,
                announce,
                reply,
            } => match encode_plaintext(&PeerMessage::JoinAnnounce(announce)) {
                Ok(bytes) => {
                    self.transmit(Endpoint::Udp(target), &bytes).await;
                    let _ = reply.send(Ok(()));
                }
                Err(e) => {
                    let _ = reply.send(Err(e));
                }
            },
            Cmd::Initiate { node_id, reply } => {
                let result = match self.sessions.get_mut(&node_id) {
                    Some(entry) => match entry.session.initiate_handshake() {
                        Ok(bytes) => {
                            let endpoint = entry.endpoint;
                            self.transmit(endpoint, &bytes).await;
                            Ok(())
                        }
                        Err(e) => Err(e),
                    },
                    None => Err(format!("unknown peer node: {node_id}")),
                };
                let _ = reply.send(result);
            }
            Cmd::DiscoverStun { server, reply } => {
                let txid = random_txid();
                let request = build_binding_request(&txid);
                // Return send failures to the discovery caller for aggregation.
                if let Err(error) = self.socket.send_to(&request, server).await {
                    let _ = reply.send(Err(error.to_string()));
                    return;
                }
                self.stun_pending.push(StunPending {
                    txid,
                    reply: Some(reply),
                    deadline: Instant::now() + STUN_PENDING_TTL,
                });
            }
            Cmd::ProbeCandidate {
                node_id,
                endpoint,
                reply,
            } => {
                let result = self.probe_candidate(&node_id, endpoint).await;
                let _ = reply.send(result);
            }
            Cmd::ActiveUdpEndpoint { node_id, reply } => {
                let endpoint = self
                    .sessions
                    .get(&node_id)
                    .and_then(|entry| match entry.endpoint {
                        Endpoint::Udp(addr) => Some(addr),
                        Endpoint::Relay(_) => None,
                    });
                let _ = reply.send(Ok(endpoint));
            }
            Cmd::ReadPathMetrics { node_id, reply } => {
                let metrics = self.sessions.get(&node_id).and_then(|entry| entry.metrics);
                let _ = reply.send(Ok(metrics));
            }
            Cmd::SessionMtu { node_id, reply } => {
                let mtu = self
                    .sessions
                    .get(&node_id)
                    .map(|entry| entry.session.pmtud().confirmed_mtu());
                let _ = reply.send(Ok(mtu));
            }
            Cmd::RelayDrops { node_id, reply } => {
                let drops = self.sessions.get(&node_id).map(|entry| entry.relay_drops);
                let _ = reply.send(Ok(drops));
            }
        }
    }

    /// Bind `endpoint` alongside any in-flight candidates and transmit
    /// a forced initiation. Does not clear earlier bindings.
    async fn probe_candidate(&mut self, node_id: &str, endpoint: SocketAddr) -> Result<(), String> {
        if !self.sessions.contains_key(node_id) {
            return Err(format!("unknown peer node: {node_id}"));
        }
        if let Some(entry) = self.sessions.get_mut(node_id) {
            if !entry.established {
                entry.endpoint = Endpoint::Udp(endpoint);
            }
        }
        self.addr_to_node.insert(endpoint, node_id.to_string());
        self.probe_starts.insert(endpoint, Instant::now());
        let bytes = self
            .sessions
            .get_mut(node_id)
            .ok_or_else(|| format!("unknown peer node: {node_id}"))?
            .session
            .force_initiate_handshake()?;
        if !bytes.is_empty() {
            self.transmit(Endpoint::Udp(endpoint), &bytes).await;
        }
        Ok(())
    }

    /// Encode + encrypt + transmit one message on a known session.
    async fn send_message(&mut self, node_id: &str, msg: &PeerMessage) -> Result<(), String> {
        let frame = encode_message(msg)?;
        let entry = self
            .sessions
            .get_mut(node_id)
            .ok_or_else(|| format!("unknown peer node: {node_id}"))?;
        let bytes = entry.session.encrypt(&frame)?;
        let endpoint = entry.endpoint;
        self.transmit(endpoint, &bytes).await;
        self.flush(node_id).await;
        Ok(())
    }

    async fn on_datagram(&mut self, src: SocketAddr, bytes: &[u8]) {
        // STUN responses ride the same socket: intercept first, before
        // the leading-`0x01` initiation guard below can eat them.
        if looks_like_stun_response(bytes) {
            self.on_stun_response(bytes);
            return;
        }
        // Plaintext path: join-announces only (leading `{` can never be
        // a WireGuard datagram, whose first byte is 1-4).
        if bytes.first() == Some(&b'{') {
            match decode_plaintext(bytes) {
                Ok(announce) => {
                    let (handler, tx) = (Arc::clone(&self.handler), self.tx.clone());
                    tokio::spawn(async move {
                        handler.on_announce(&tx, announce, Endpoint::Udp(src)).await;
                    });
                }
                Err(e) => eprintln!("runner: bad plaintext datagram from {src}: {e}"),
            }
            return;
        }
        // Known address: feed its session directly.
        if let Some(node_id) = self.addr_to_node.get(&src).cloned() {
            self.feed(&node_id, Endpoint::Udp(src), bytes).await;
            return;
        }
        // Unknown address: never trial handshake initiations (any
        // session accepts them structurally, which would misattribute
        // peers); unknown nodes must announce first.
        if bytes.first() == Some(&1) {
            return;
        }
        // Trial across sessions in node-id order for roaming/data.
        // The decrypted event is delivered; it is not discarded.
        let first = bytes.first().copied().unwrap_or(0);
        for node_id in self.sessions.keys().cloned().collect::<Vec<_>>() {
            if let Some(event) = self.try_roam_datagram(&node_id, Endpoint::Udp(src), bytes) {
                self.handle_session_event(&node_id, Endpoint::Udp(src), first, event, bytes.len())
                    .await;
                return;
            }
        }
        // Undecryptable by every session: drop silently (probing noise).
    }

    /// Route a STUN response to its pending transaction (matched by
    /// transaction id; stray or late replies are dropped silently).
    fn on_stun_response(&mut self, bytes: &[u8]) {
        let pos = self
            .stun_pending
            .iter()
            .position(|pending| bytes.len() >= STUN_HEADER_LEN && bytes[8..20] == pending.txid);
        let Some(pos) = pos else {
            return;
        };
        let pending = self.stun_pending.remove(pos);
        if let Some(reply) = pending.reply {
            let _ = reply.send(parse_binding_response(bytes, &pending.txid));
        }
    }

    /// Feed one relay datagram. Bound sessions go straight to their
    /// node. Unbound plaintext is an announce. Unbound ciphertext
    /// is dropped without trial-routing.
    async fn on_relay(&mut self, session: [u8; 32], bytes: &[u8]) {
        let endpoint = Endpoint::Relay(session);
        if let Some(node_id) = self.relay_to_node.get(&session).cloned() {
            self.feed(&node_id, endpoint, bytes).await;
            return;
        }
        if bytes.first() == Some(&b'{') {
            match decode_plaintext(bytes) {
                Ok(announce) => {
                    let (handler, tx) = (Arc::clone(&self.handler), self.tx.clone());
                    tokio::spawn(async move {
                        handler.on_announce(&tx, announce, endpoint).await;
                    });
                }
                Err(e) => eprintln!("runner: bad relay announce: {e}"),
            }
        }
    }

    fn unbind_node(&mut self, node_id: &str) {
        self.addr_to_node.retain(|_, bound| bound != node_id);
        self.relay_to_node.retain(|_, bound| bound != node_id);
    }

    fn bind_endpoint(&mut self, node_id: &str, endpoint: Endpoint) {
        match endpoint {
            Endpoint::Udp(addr) => {
                self.addr_to_node.insert(addr, node_id.to_string());
            }
            Endpoint::Relay(id) => {
                self.relay_to_node.insert(id, node_id.to_string());
            }
        }
    }

    /// Decrypt one datagram for a roam trial. `Invalid` means "not this session".
    fn try_roam_datagram(
        &mut self,
        node_id: &str,
        src: Endpoint,
        bytes: &[u8],
    ) -> Option<SessionEvent> {
        let entry = self.sessions.get_mut(node_id)?;
        match entry.session.handle_datagram(src.source_ip(), bytes) {
            SessionEvent::Invalid => None,
            event => Some(event),
        }
    }

    async fn feed(&mut self, node_id: &str, src: Endpoint, bytes: &[u8]) {
        let first = bytes.first().copied().unwrap_or(0);
        let event = match self.sessions.get_mut(node_id) {
            Some(entry) => entry.session.handle_datagram(src.source_ip(), bytes),
            None => return,
        };
        self.handle_session_event(node_id, src, first, event, bytes.len())
            .await;
    }

    /// Deliver one decrypted event and, when the rules allow, move the path.
    async fn handle_session_event(
        &mut self,
        node_id: &str,
        src: Endpoint,
        first: u8,
        event: SessionEvent,
        outer_len: usize,
    ) {
        let established = self
            .sessions
            .get(node_id)
            .is_some_and(|entry| entry.established);
        let migrate = match (&event, established) {
            (SessionEvent::ToTunnel(_), true) => true,
            (SessionEvent::Quiet | SessionEvent::Invalid, _) => false,
            (_, false) => first == 1 || first == 2,
            _ => false,
        };
        self.consider_roam(node_id, src, established, migrate);
        if matches!(event, SessionEvent::ToTunnel(_)) && matches!(src, Endpoint::Udp(_)) {
            self.note_udp_progress(node_id, outer_len);
        }
        match event {
            SessionEvent::Reply(out) => {
                if !established && (first == 1 || first == 2) {
                    self.note_path_win(node_id, src);
                }
                let endpoint = self.sessions[node_id].endpoint;
                self.transmit(endpoint, &out).await;
                self.flush(node_id).await;
                // A answered handshake (either direction) proves the
                // session: response received (initiator) or initiation
                // answered (responder).
                if first == 1 || first == 2 {
                    self.mark_established(node_id).await;
                }
            }
            SessionEvent::ToTunnel(packet) => {
                self.note_path_win(node_id, src);
                self.mark_established(node_id).await;
                match decode_message(&packet) {
                    Ok(PeerMessage::JobAccept(accept)) => {
                        // Keyed by sender AND job: one peer's accept
                        // can never resolve another peer's waiter.
                        let key = (node_id.to_string(), accept.job_id);
                        if let Some(waiter) = self.waiters.remove(&key) {
                            if let Some(reply) = waiter.reply {
                                let _ = reply.send(Ok(accept));
                            }
                        }
                        // Late/duplicate accepts (no waiter) are dropped:
                        // the coordinator already fell back on timeout.
                    }
                    Ok(msg) => {
                        let (handler, tx) = (Arc::clone(&self.handler), self.tx.clone());
                        let node_id = node_id.to_string();
                        tokio::spawn(async move {
                            handler.on_message(&tx, &node_id, msg).await;
                        });
                    }
                    Err(e) => eprintln!("runner: bad peer message from {node_id}: {e}"),
                }
                self.flush(node_id).await;
            }
            SessionEvent::Quiet => {
                self.flush(node_id).await;
            }
            SessionEvent::Invalid => {}
        }
    }

    /// Record the first winning probe. Later packets keep that sample.
    fn note_path_win(&mut self, node_id: &str, src: Endpoint) {
        let Endpoint::Udp(addr) = src else {
            return;
        };
        let already = self
            .sessions
            .get(node_id)
            .is_some_and(|entry| entry.metrics.is_some());
        if already {
            return;
        }
        let rtt = self
            .probe_starts
            .get(&addr)
            .map(|started| started.elapsed().as_secs_f64() * 1000.0)
            .unwrap_or(0.0);
        if let Some(entry) = self.sessions.get_mut(node_id) {
            entry.metrics = Some(PathMetrics {
                rtt_ewma_ms: rtt,
                loss_1k: 0,
                last_ok: Instant::now(),
                wins: 1,
            });
        }
    }

    /// Move to `src` when the hold-down allows it. The caller still delivers the event.
    fn consider_roam(&mut self, node_id: &str, src: Endpoint, established: bool, migrate: bool) {
        if !migrate {
            return;
        }
        let Endpoint::Udp(addr) = src else {
            if !established {
                self.adopt(src, node_id);
            }
            return;
        };
        let now = Instant::now();
        let current = self.sessions.get(node_id).map(|entry| entry.endpoint);
        if current == Some(src) {
            if let Some(entry) = self.sessions.get_mut(node_id) {
                entry.pending_roam = None;
            }
            return;
        }
        if let Some(entry) = self.sessions.get(node_id) {
            if let Some((prev, at)) = entry.prev_udp {
                if prev == addr && now.saturating_duration_since(at) <= PREV_UDP_TTL {
                    return;
                }
            }
        }
        if !established {
            self.adopt(src, node_id);
            return;
        }
        let last_adopt = self
            .sessions
            .get(node_id)
            .and_then(|entry| entry.last_adopt);
        let held = last_adopt.is_some_and(|at| now.saturating_duration_since(at) < ROAM_HOLDDOWN);
        if last_adopt.is_none() || !held {
            self.adopt(src, node_id);
            if let Some(entry) = self.sessions.get_mut(node_id) {
                entry.last_adopt = Some(now);
                entry.pending_roam = None;
            }
            return;
        }
        let pending = self
            .sessions
            .get(node_id)
            .and_then(|entry| entry.pending_roam);
        match pending {
            Some((endpoint, count)) if endpoint == src => {
                let count = count.saturating_add(1);
                if count >= 2 {
                    self.adopt(src, node_id);
                    if let Some(entry) = self.sessions.get_mut(node_id) {
                        entry.last_adopt = Some(now);
                        entry.pending_roam = None;
                    }
                } else if let Some(entry) = self.sessions.get_mut(node_id) {
                    entry.pending_roam = Some((src, count));
                }
            }
            _ => {
                if let Some(entry) = self.sessions.get_mut(node_id) {
                    entry.pending_roam = Some((src, 1));
                }
            }
        }
    }

    /// Acknowledge the current probe when a UDP payload is at least that size.
    fn note_udp_progress(&mut self, node_id: &str, outer_len: usize) {
        let Some(probe) = self
            .sessions
            .get(node_id)
            .map(|entry| entry.session.pmtud().next_probe_size())
        else {
            return;
        };
        if outer_len < usize::from(probe) {
            return;
        }
        if let Some(entry) = self.sessions.get_mut(node_id) {
            entry
                .session
                .pmtud_mut()
                .on_probe_ack(probe, Instant::now());
        }
    }

    /// Adopt a roaming source for a session.
    fn adopt(&mut self, src: Endpoint, node_id: &str) {
        let previous = self.sessions.get(node_id).map(|entry| entry.endpoint);
        if let (Some(Endpoint::Udp(prev)), Endpoint::Udp(next)) = (previous, src) {
            if prev != next {
                if let Some(entry) = self.sessions.get_mut(node_id) {
                    entry.prev_udp = Some((prev, Instant::now()));
                }
            }
        }
        if self.sessions.contains_key(node_id) {
            self.unbind_node(node_id);
            self.bind_endpoint(node_id, src);
            if let Some(entry) = self.sessions.get_mut(node_id) {
                entry.endpoint = src;
            }
            if let Some((prev, _)) = self.sessions.get(node_id).and_then(|entry| entry.prev_udp) {
                self.addr_to_node.insert(prev, node_id.to_string());
            }
        }
    }

    async fn mark_established(&mut self, node_id: &str) {
        let newly = match self.sessions.get_mut(node_id) {
            Some(entry) if !entry.established => {
                entry.established = true;
                true
            }
            _ => false,
        };
        if newly {
            let (handler, tx) = (Arc::clone(&self.handler), self.tx.clone());
            let node_id = node_id.to_string();
            tokio::spawn(async move {
                handler.on_established(&tx, &node_id).await;
            });
        }
    }

    async fn on_tick(&mut self) {
        let now = Instant::now();
        // Noise timers + queue drain per session.
        for node_id in self.sessions.keys().cloned().collect::<Vec<_>>() {
            if let Some(entry) = self.sessions.get_mut(&node_id) {
                entry.session.pmtud_mut().maybe_raise(now);
            }
            if let Some((prev, at)) = self.sessions.get(&node_id).and_then(|entry| entry.prev_udp) {
                if now.saturating_duration_since(at) > PREV_UDP_TTL {
                    let current = self.sessions.get(&node_id).map(|entry| entry.endpoint);
                    if current != Some(Endpoint::Udp(prev)) {
                        self.addr_to_node.remove(&prev);
                    }
                    if let Some(entry) = self.sessions.get_mut(&node_id) {
                        entry.prev_udp = None;
                    }
                }
            }
            let timer_bytes = self
                .sessions
                .get_mut(&node_id)
                .and_then(|entry| entry.session.update_timers());
            if let Some(bytes) = timer_bytes {
                let endpoint = self.sessions[&node_id].endpoint;
                self.transmit(endpoint, &bytes).await;
            }
            self.flush(&node_id).await;
        }
        // Expire STUN transactions whose caller vanished (live
        // callers time out sooner and retry with a fresh id).
        self.stun_pending.retain_mut(|pending| {
            if pending.deadline <= now {
                if let Some(reply) = pending.reply.take() {
                    let _ = reply.send(Err("STUN discovery timed out".to_string()));
                }
                false
            } else {
                true
            }
        });
        // Expire offer waiters (the handle side also times out; the
        // second completion is silently dropped by the oneshot).
        let mut expired = Vec::new();
        self.waiters.retain(|(node_id, job_id), waiter| {
            if waiter.deadline <= now {
                expired.push((node_id.clone(), *job_id));
                if let Some(reply) = waiter.reply.take() {
                    let _ = reply.send(Err(format!(
                        "offer accept timed out for job {job_id} on {node_id}"
                    )));
                }
                false
            } else {
                true
            }
        });
        for (node_id, job_id) in expired {
            eprintln!("runner: dropped expired offer waiter for job {job_id} on {node_id}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Recording handler for pump mechanics (roles are covered by the
    /// loopback integration test with real roles).
    struct Recorder {
        announces: std::sync::Mutex<Vec<(JoinAnnounce, Endpoint)>>,
        messages: std::sync::Mutex<Vec<(String, PeerMessage)>>,
    }

    impl PeerHandler for Recorder {
        fn on_announce<'a>(
            &'a self,
            _tx: &'a PeerTransport,
            announce: JoinAnnounce,
            src: Endpoint,
        ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
            Box::pin(async move {
                self.announces.lock().unwrap().push((announce, src));
            })
        }

        fn on_established<'a>(
            &'a self,
            _tx: &'a PeerTransport,
            _node_id: &'a str,
        ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
            Box::pin(async move {})
        }

        fn on_message<'a>(
            &'a self,
            _tx: &'a PeerTransport,
            node_id: &'a str,
            msg: PeerMessage,
        ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
            let node_id = node_id.to_string();
            Box::pin(async move {
                self.messages.lock().unwrap().push((node_id, msg));
            })
        }
    }

    fn test_keys() -> super::super::peer::Keypair {
        super::super::peer::generate_keypair()
    }

    async fn spawn_recorder() -> (PeerTransport, Arc<Recorder>, SocketAddr) {
        spawn_recorder_with(test_keys()).await
    }

    async fn spawn_recorder_with(
        keys: super::super::peer::Keypair,
    ) -> (PeerTransport, Arc<Recorder>, SocketAddr) {
        let recorder = Arc::new(Recorder {
            announces: std::sync::Mutex::new(Vec::new()),
            messages: std::sync::Mutex::new(Vec::new()),
        });
        let tx = PeerTransport::spawn(
            TransportConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                keys,
            },
            recorder.clone(),
        )
        .await
        .unwrap();
        let addr = tx.local_addr();
        (tx, recorder, addr)
    }

    #[tokio::test]
    async fn unknown_node_sends_fail_closed() {
        let (tx, _, _) = spawn_recorder().await;
        let err = tx
            .send(
                "ghost",
                PeerMessage::JobAccept(super::super::proto::JobAccept {
                    proto: super::super::proto::PROTO_TAG.to_string(),
                    job_id: 1,
                    accepted: true,
                    reason: String::new(),
                }),
            )
            .await
            .unwrap_err();
        assert!(err.contains("unknown peer node"), "{err}");
        let err = tx.initiate("ghost").await.unwrap_err();
        assert!(err.contains("unknown peer node"), "{err}");
    }

    #[tokio::test]
    async fn announce_reaches_handler_plaintext() {
        let (tx, recorder, addr) = spawn_recorder().await;
        let announce = JoinAnnounce {
            proto: super::super::proto::PROTO_TAG.to_string(),
            node_id: "bob".to_string(),
            pubkey_b64: "KEY".to_string(),
            token: "runner1.e30.sig".to_string(),
            listen_port: 40001,
            max_cores: 4,
            max_ram_mb: 8192,
            max_vram_mb: None,
            capabilities: vec![],
            reflexive: None,
            lan: None,
            host_id: None,
            node_origin: super::super::proto::NodeOrigin::OwnHardware,
        };
        tx.announce(addr, announce.clone()).await.unwrap();
        for _ in 0..100 {
            if !recorder.announces.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let got = recorder.announces.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0.node_id, "bob");
    }

    #[tokio::test]
    async fn offer_to_silent_peer_times_out() {
        let (tx, _, _) = spawn_recorder().await;
        // Session exists but nobody listens there: handshake never
        // completes, so the waiter must expire (not hang).
        tx.add_session(
            "ghost",
            &test_keys().public_b64,
            "127.0.0.1:9".parse().unwrap(),
        )
        .await
        .unwrap();
        let err = tx
            .offer(
                "ghost",
                super::super::proto::JobOffer {
                    proto: super::super::proto::PROTO_TAG.to_string(),
                    provider: "github".to_string(),
                    job_id: 3,
                    run_id: 100,
                    name: "t".to_string(),
                    labels: vec![],
                    jit_blob: "B".to_string(),
                    worker_version: "2.338.2".to_string(),
                    timeout_secs: 60,
                    repo: None,
                },
                Duration::from_millis(150),
            )
            .await
            .unwrap_err();
        assert!(err.contains("timed out"), "{err}");
    }

    #[tokio::test]
    async fn accepts_resolve_only_their_own_peer_waiter() {
        use super::super::proto::{JobAccept, JobOffer, PeerMessage, PROTO_TAG};
        // Three live transports; A offers the SAME job id to B and C.
        let keys_a = test_keys();
        let (tx_a, _, addr_a) = spawn_recorder_with(keys_a.clone()).await;
        let keys_b = test_keys();
        let (tx_b, _, addr_b) = spawn_recorder_with(keys_b.clone()).await;
        let keys_c = test_keys();
        let (tx_c, _, addr_c) = spawn_recorder_with(keys_c.clone()).await;
        tx_a.add_session("b", &keys_b.public_b64, addr_b)
            .await
            .unwrap();
        tx_a.add_session("c", &keys_c.public_b64, addr_c)
            .await
            .unwrap();
        tx_b.add_session("a", &keys_a.public_b64, addr_a)
            .await
            .unwrap();
        tx_c.add_session("a", &keys_a.public_b64, addr_a)
            .await
            .unwrap();
        tx_a.initiate("b").await.unwrap();
        tx_a.initiate("c").await.unwrap();
        let offer = JobOffer {
            proto: PROTO_TAG.to_string(),
            provider: "github".to_string(),
            job_id: 42,
            run_id: 100,
            name: "t".to_string(),
            labels: vec![],
            jit_blob: "B".to_string(),
            worker_version: "2.338.2".to_string(),
            timeout_secs: 60,
            repo: None,
        };
        let (tx_a_b, tx_a_c) = (tx_a.clone(), tx_a.clone());
        let (offer_b, offer_c) = (offer.clone(), offer);
        let handle_b =
            tokio::spawn(async move { tx_a_b.offer("b", offer_b, Duration::from_secs(10)).await });
        let handle_c =
            tokio::spawn(async move { tx_a_c.offer("c", offer_c, Duration::from_secs(10)).await });
        // Both waiters must exist before any accept flies (offer
        // payloads and accepts queue behind the handshake anyway).
        tokio::time::sleep(Duration::from_millis(300)).await;
        // B accepts: only B's waiter resolves.
        tx_b.send(
            "a",
            PeerMessage::JobAccept(JobAccept {
                proto: PROTO_TAG.to_string(),
                job_id: 42,
                accepted: true,
                reason: String::new(),
            }),
        )
        .await
        .unwrap();
        let accept_b = tokio::time::timeout(Duration::from_secs(10), handle_b)
            .await
            .expect("join b")
            .expect("b unanswered")
            .expect("b offer failed");
        assert!(accept_b.accepted);
        // C's waiter is untouched by B's accept (with job-id-only
        // keying it would already hold B's accept — or B's offer
        // would have errored on eviction). The pause lets a
        // wrongly-resolved C task wake before the assertion.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!handle_c.is_finished(), "c resolved from b's accept");
        // C accepts: its own waiter resolves.
        tx_c.send(
            "a",
            PeerMessage::JobAccept(JobAccept {
                proto: PROTO_TAG.to_string(),
                job_id: 42,
                accepted: true,
                reason: String::new(),
            }),
        )
        .await
        .unwrap();
        let accept_c = tokio::time::timeout(Duration::from_secs(10), handle_c)
            .await
            .expect("join c")
            .expect("c unanswered")
            .expect("c offer failed");
        assert!(accept_c.accepted);
    }

    fn job_result(job_id: u64) -> PeerMessage {
        PeerMessage::JobResult(super::super::proto::JobResult {
            proto: super::super::proto::PROTO_TAG.to_string(),
            provider: "mesh".to_string(),
            job_id,
            exit_code: Some(0),
            killed: false,
        })
    }

    #[tokio::test]
    async fn roaming_delivers_the_first_payload_and_holds_down_flaps() {
        use super::super::peer::{SessionEvent, WireGuardSession};
        let bob_keys = test_keys();
        let alice_keys = test_keys();
        let (bob, recorder, bob_addr) = spawn_recorder_with(bob_keys.clone()).await;
        let mut alice =
            WireGuardSession::new(&alice_keys.private_b64, &bob_keys.public_b64, 0).unwrap();
        let sock_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        bob.add_session(
            "alice",
            &alice_keys.public_b64,
            sock_a.local_addr().unwrap(),
        )
        .await
        .unwrap();
        let mut outbound = alice.initiate_handshake().unwrap();
        let mut buf = vec![0u8; 64 * 1024];
        for _ in 0..6 {
            if outbound.is_empty() {
                break;
            }
            sock_a.send_to(&outbound, bob_addr).await.unwrap();
            let received =
                tokio::time::timeout(Duration::from_millis(200), sock_a.recv_from(&mut buf)).await;
            let Ok(Ok((n, _))) = received else {
                break;
            };
            outbound = match alice.handle_datagram(None, &buf[..n]) {
                SessionEvent::Reply(bytes) => bytes,
                _ => Vec::new(),
            };
        }
        for _ in 0..50 {
            if bob.established("alice").await.unwrap() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(bob.established("alice").await.unwrap());

        let sock_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let frame = super::super::proto::encode_message(&job_result(1)).unwrap();
        let sealed = alice.encrypt(&frame).unwrap();
        assert_eq!(
            sealed.first().copied(),
            Some(4),
            "expected a transport data packet"
        );
        sock_b.send_to(&sealed, bob_addr).await.unwrap();
        for _ in 0..50 {
            if !recorder.messages.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let got = recorder.messages.lock().unwrap().len();
        assert_eq!(
            got,
            1,
            "endpoint {:?}",
            bob.active_udp_endpoint("alice").await
        );
        assert_eq!(
            bob.active_udp_endpoint("alice").await.unwrap(),
            Some(sock_b.local_addr().unwrap())
        );

        let sock_c = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sealed_c = alice
            .encrypt(&super::super::proto::encode_message(&job_result(2)).unwrap())
            .unwrap();
        sock_c.send_to(&sealed_c, bob_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            bob.active_udp_endpoint("alice").await.unwrap(),
            Some(sock_b.local_addr().unwrap()),
            "one frame inside the hold-down must not switch"
        );
        let sealed_c2 = alice
            .encrypt(&super::super::proto::encode_message(&job_result(3)).unwrap())
            .unwrap();
        sock_c.send_to(&sealed_c2, bob_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            bob.active_udp_endpoint("alice").await.unwrap(),
            Some(sock_c.local_addr().unwrap())
        );

        let spoof = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        spoof.send_to(&[1, 0, 0, 0], bob_addr).await.unwrap();
        spoof.send_to(&[9, 9, 9, 9], bob_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            bob.active_udp_endpoint("alice").await.unwrap(),
            Some(sock_c.local_addr().unwrap())
        );
    }
}

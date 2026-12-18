//! WAN mesh roles: coordinator (dispatch + results) and peer (execute).
//!
//! Both roles implement [`PeerHandler`]; daemons combine them with
//! [`MeshRoles`] so one node can coordinate and donate at once.
//! Fail-closed throughout: unknown tokens, replayed nonces, missing
//! donor caps, full slots, and oversized messages all refuse loudly.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use tokio::sync::Mutex;

use super::invite::{InviteAuthority, InvitePayload};
use super::peer::parse_job_requirements;
use super::proto::{
    JobAccept, JobOffer, JobResult, JoinAccept, JoinAnnounce, NodeOrigin, PeerMessage, PROTO_TAG,
};
use super::stun::{
    collect_dial_candidates, local_addr_for, race_candidates, select_endpoint, StunCandidateFilter,
};
use super::transport::{Endpoint, PeerHandler, PeerTransport};
use crate::config::{PeerRecord, RunnerConfig};
use crate::governor::supervisor::SharedState;

/// Peer-side job executor (real worker in providers, stub in tests).
pub trait PeerExecutor: Send + Sync {
    fn execute<'a>(
        &'a self,
        offer: &'a JobOffer,
    ) -> Pin<Box<dyn std::future::Future<Output = JobResult> + Send + 'a>>;

    /// Execute with GPU identity sinks for VRAM hold attribution
    /// (default: unattributed, as before — stubs inherit this).
    fn execute_with_pid<'a>(
        &'a self,
        offer: &'a JobOffer,
        sinks: Option<crate::governor::vram::SpawnPidSinks>,
    ) -> Pin<Box<dyn std::future::Future<Output = JobResult> + Send + 'a>> {
        let _ = sinks;
        self.execute(offer)
    }

    /// Execute with GPU placement env for the child (default:
    /// unpinned, as before — stubs inherit this).
    fn execute_with_env<'a>(
        &'a self,
        offer: &'a JobOffer,
        sinks: Option<crate::governor::vram::SpawnPidSinks>,
        gpu_env: Vec<(String, String)>,
    ) -> Pin<Box<dyn std::future::Future<Output = JobResult> + Send + 'a>> {
        let _ = gpu_env;
        self.execute_with_pid(offer, sinks)
    }
}

/// Coordinator side: verifies joins, activates peers, applies results.
pub struct CoordinatorRole {
    authority: InviteAuthority,
    state: SharedState,
    persist_path: Option<PathBuf>,
    /// Sibling `invite-nonces.json`. `None` keeps nonces in memory (tests).
    nonce_path: Option<PathBuf>,
    /// Set when the nonce file exists but cannot be parsed.
    nonce_error: Option<String>,
    /// Optional cap on unknown WAN peers.
    max_nodes: Option<usize>,
    /// Idle eviction: peers unseen this long are dropped ahead of
    /// slot counting (`None` never evicts).
    peer_idle_ttl_secs: Option<u64>,
    /// Consumed invitation nonces → token expiry (pruned, so the set
    /// stays bounded by the live TTL window, not history).
    used_nonces: Mutex<HashMap<String, u64>>,
    /// This coordinator's STUN-discovered reflexive address, published
    /// in JoinAccept replies (`None` until daemon self-discovery runs).
    reflexive: Mutex<Option<String>>,
}

impl CoordinatorRole {
    pub fn new(
        authority: InviteAuthority,
        state: SharedState,
        persist_path: Option<PathBuf>,
    ) -> Self {
        let (nonce_path, used, nonce_error) = load_nonce_state(persist_path.as_deref());
        Self {
            authority,
            state,
            persist_path,
            nonce_path,
            nonce_error,
            max_nodes: None,
            peer_idle_ttl_secs: None,
            used_nonces: Mutex::new(used),
            reflexive: Mutex::new(None),
        }
    }

    pub fn with_max_nodes(mut self, limit: Option<usize>) -> Self {
        self.max_nodes = limit;
        self
    }

    /// Idle-peer TTL in seconds (`None` never evicts).
    pub fn with_peer_idle_ttl_secs(mut self, ttl: Option<u64>) -> Self {
        self.peer_idle_ttl_secs = ttl;
        self
    }

    /// Point nonce persistence at an explicit file (tests).
    pub fn with_nonce_path(mut self, path: PathBuf) -> Self {
        match load_invite_nonces(&path) {
            Ok(map) => {
                self.used_nonces = Mutex::new(map);
                self.nonce_error = None;
            }
            Err(err) => {
                self.used_nonces = Mutex::new(HashMap::new());
                self.nonce_error = Some(err);
            }
        }
        self.nonce_path = Some(path);
        self
    }

    /// Record this coordinator's reflexive address for JoinAccept replies.
    pub async fn set_reflexive(&self, addr: std::net::SocketAddr) {
        *self.reflexive.lock().await = Some(addr.to_string());
    }

    /// Verify an announce: token signature + TTL always; nonce
    /// single-use only for unknown nodes (known node+pubkey pairs
    /// re-announce freely, e.g. after coordinator restart). Announced
    /// caps must match the signed token exactly (tamper evidence).
    async fn verify_announce(&self, announce: &JoinAnnounce) -> Result<InvitePayload, String> {
        let payload = self.authority.verify(&announce.token)?;
        if payload.max_cores != announce.max_cores || payload.max_ram_mb != announce.max_ram_mb {
            return Err("announced caps differ from invitation".to_string());
        }
        if let Some(reflexive) = &announce.reflexive {
            reflexive
                .parse::<std::net::SocketAddr>()
                .map_err(|_| "announced reflexive is not a socket address".to_string())?;
        }
        if let Some(lan) = &announce.lan {
            lan.parse::<std::net::SocketAddr>()
                .map_err(|_| "announced lan is not a socket address".to_string())?;
        }
        let known = self
            .state
            .read()
            .await
            .peers()
            .iter()
            .any(|p| p.node_id == announce.node_id && p.public_key == announce.pubkey_b64);
        if !known {
            if let Some(err) = &self.nonce_error {
                return Err(err.clone());
            }
            // Idle eviction runs ahead of slot counting so replaced
            // laptops free 5-PC slots on the next join.
            self.evict_idle_peers().await;
            if let Some(limit) = self.max_nodes {
                // Managed burst nodes never consume personal slots;
                // own hardware keys by host (shared by a Windows host
                // and its WSL2 guest) with node fallback.
                if announce.node_origin == NodeOrigin::OwnHardware {
                    let peers = self.state.read().await.peers();
                    let slots = super::peer::own_hardware_slots(&peers);
                    let slot = announce
                        .host_id
                        .as_deref()
                        .unwrap_or(announce.node_id.as_str());
                    if !slots.contains(slot) && slots.len() >= limit {
                        return Err(format!(
                            "max_nodes {limit} reached ({} own-hardware slots in use)",
                            slots.len()
                        ));
                    }
                }
            }
            let mut nonces = self.used_nonces.lock().await;
            let now = unix_secs();
            nonces.retain(|_, expires_at| *expires_at > now);
            if nonces.contains_key(&payload.nonce) {
                return Err("invitation token already used".to_string());
            }
            nonces.insert(payload.nonce.clone(), payload.expires_at);
            if let Some(path) = &self.nonce_path {
                if let Err(err) = persist_invite_nonces(path, &nonces) {
                    nonces.remove(&payload.nonce);
                    return Err(err);
                }
            }
        }
        Ok(payload)
    }

    /// Persist a peer record (best effort; `None` path skips, for tests).
    /// Records persist as `joining` forever: only a live handshake proves
    /// liveness, so restarts re-prove it and `active` never goes stale.
    fn persist_peer(&self, record: &PeerRecord) {
        let Some(path) = &self.persist_path else {
            return;
        };
        persist_peer_at(path, record);
    }

    /// Drop peers idle past the TTL from live state and the
    /// persisted config. Unknown `last_seen` (pre-L2 records)
    /// never evicts; evicted peers re-join with a fresh invite.
    /// Best effort throughout (a no-op when no TTL is set).
    async fn evict_idle_peers(&self) {
        let Some(ttl) = self.peer_idle_ttl_secs else {
            return;
        };
        let now = unix_secs();
        let idle: Vec<String> = self
            .state
            .read()
            .await
            .peers()
            .iter()
            .filter(|p| {
                p.last_seen_unix
                    .is_some_and(|seen| now.saturating_sub(seen) > ttl)
            })
            .map(|p| p.node_id.clone())
            .collect();
        if idle.is_empty() {
            return;
        }
        {
            let mut state = self.state.write().await;
            for node_id in &idle {
                state.remove_peer(node_id);
            }
        }
        if let Some(path) = &self.persist_path {
            let mut stored = match RunnerConfig::load_from(path) {
                Ok(config) => config,
                Err(e) => {
                    eprintln!("runner: load config for peer eviction failed: {e}");
                    return;
                }
            };
            stored.peers.retain(|p| !idle.contains(&p.node_id));
            if let Err(e) = stored.save_to(path) {
                eprintln!("runner: persist peer eviction failed: {e}");
            }
        }
        for node_id in &idle {
            eprintln!("runner: evicted idle peer {node_id} (past TTL)");
        }
    }
}

fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

fn nonce_path_for(persist: &Path) -> PathBuf {
    persist.with_file_name("invite-nonces.json")
}

fn load_nonce_state(
    persist: Option<&Path>,
) -> (Option<PathBuf>, HashMap<String, u64>, Option<String>) {
    let Some(persist) = persist else {
        return (None, HashMap::new(), None);
    };
    let path = nonce_path_for(persist);
    match load_invite_nonces(&path) {
        Ok(map) => (Some(path), map, None),
        Err(err) => (Some(path), HashMap::new(), Some(err)),
    }
}

fn load_invite_nonces(path: &Path) -> Result<HashMap<String, u64>, String> {
    if !path.is_file() {
        return Ok(HashMap::new());
    }
    let text = std::fs::read_to_string(path)
        .map_err(|err| format!("invite nonce store unreadable: {err}"))?;
    if text.trim().is_empty() {
        return Ok(HashMap::new());
    }
    let map: HashMap<String, u64> =
        serde_json::from_str(&text).map_err(|err| format!("invite nonce store corrupt: {err}"))?;
    let now = unix_secs();
    Ok(map
        .into_iter()
        .filter(|(_, expires_at)| *expires_at > now)
        .collect())
}

fn persist_peer_at(path: &Path, record: &PeerRecord) {
    let mut stored = match RunnerConfig::load_from(path) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("runner: load config for peer persist failed: {e}");
            return;
        }
    };
    if let Some(existing) = stored
        .peers
        .iter_mut()
        .find(|peer| peer.node_id == record.node_id)
    {
        *existing = record.clone();
    } else {
        stored.peers.push(record.clone());
    }
    if let Err(e) = stored.save_to(path) {
        eprintln!("runner: persist peer {} failed: {e}", record.node_id);
    }
}

fn persist_invite_nonces(path: &Path, nonces: &HashMap<String, u64>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|err| format!("invite nonce dir: {err}"))?;
        }
    }
    let bytes = serde_json::to_vec(nonces).map_err(|err| format!("invite nonce encode: {err}"))?;
    let _lock = crate::auth::store::StoreLock::acquire(&crate::auth::store::lock_path_for(path))
        .map_err(|err| format!("invite nonce lock: {err}"))?;
    crate::auth::store::atomic_private_write(path, &bytes)
        .map_err(|err| format!("invite nonce write: {err}"))
}

impl PeerHandler for CoordinatorRole {
    fn on_announce<'a>(
        &'a self,
        tx: &'a PeerTransport,
        announce: JoinAnnounce,
        src: Endpoint,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            let payload = match self.verify_announce(&announce).await {
                Ok(payload) => payload,
                Err(e) => {
                    eprintln!("runner: rejected join-announce from {src}: {e}");
                    return;
                }
            };
            // UDP: the joiner's LAN address when it shares our subnet,
            // else the observed source. Relay: stay on that association.
            // The advertised reflexive address is diagnostic only.
            let endpoint = match src {
                Endpoint::Udp(addr) => {
                    let local_ip = local_addr_for(addr).unwrap_or_else(|| addr.ip());
                    let (chosen, via) = select_endpoint(addr, &announce, local_ip);
                    eprintln!(
                        "runner: join-announce from {} at {addr} (reflexive {:?}, route via {via} to {chosen})",
                        announce.node_id, announce.reflexive
                    );
                    Endpoint::Udp(chosen)
                }
                Endpoint::Relay(id) => {
                    eprintln!(
                        "runner: join-announce from {} via relay {id:02x?}",
                        announce.node_id
                    );
                    Endpoint::Relay(id)
                }
            };
            let record = PeerRecord {
                gpu_skus: super::peer::skus_from_tokens(&announce.capabilities),
                gpu_count: super::peer::gpu_count_from_tokens(&announce.capabilities),
                node_id: announce.node_id.clone(),
                public_key: announce.pubkey_b64.clone(),
                endpoint: Some(endpoint.to_string()),
                max_cores: payload.max_cores,
                max_ram_mb: payload.max_ram_mb,
                // Peer-claimed routing hints (invites carry no VRAM):
                // matching uses them, enforcement re-senses live.
                max_vram_mb: announce.max_vram_mb,
                capabilities: announce.capabilities.clone(),
                status: "joining".to_string(),
                host_id: announce.host_id.clone(),
                node_origin: announce.node_origin,
                last_seen_unix: Some(unix_secs()),
            };
            self.state.write().await.add_peer(record.clone());
            self.persist_peer(&record);
            if let Err(e) = tx
                .add_session_endpoint(&record.node_id, &record.public_key, endpoint)
                .await
            {
                eprintln!("runner: peer session for {} failed: {e}", record.node_id);
                return;
            }
            // Initiate immediately so activation doesn't wait for an offer.
            if let Err(e) = tx.initiate(&record.node_id).await {
                eprintln!("runner: peer handshake with {} failed: {e}", record.node_id);
            }
            // A single candidate is the immediate path above. Extra UDP
            // candidates race; a backup win replaces the stored endpoint.
            if let Endpoint::Udp(observed) = src {
                let local_ip = local_addr_for(observed).unwrap_or_else(|| observed.ip());
                let cands = collect_dial_candidates(
                    observed,
                    &announce,
                    local_ip,
                    None,
                    &StunCandidateFilter::default(),
                );
                if cands.len() > 1 {
                    let tx = tx.clone();
                    let node_id = record.node_id.clone();
                    let chosen = endpoint.to_string();
                    let state = self.state.clone();
                    let persist_path = self.persist_path.clone();
                    tokio::spawn(async move {
                        match race_candidates(&tx, &node_id, &cands).await {
                            Ok((winner, _)) if winner.to_string() != chosen => {
                                let mut guard = state.write().await;
                                let Some(mut updated) = guard
                                    .peers()
                                    .into_iter()
                                    .find(|peer| peer.node_id == node_id)
                                else {
                                    return;
                                };
                                updated.endpoint = Some(winner.to_string());
                                guard.add_peer(updated.clone());
                                drop(guard);
                                if let Some(path) = persist_path {
                                    persist_peer_at(&path, &updated);
                                }
                            }
                            Ok(_) => {}
                            Err(e) => {
                                eprintln!("runner: candidate race for {node_id} failed: {e}")
                            }
                        }
                    });
                }
            }
        })
    }

    fn on_established<'a>(
        &'a self,
        tx: &'a PeerTransport,
        node_id: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        let node_id = node_id.to_string();
        Box::pin(async move {
            let mut guard = self.state.write().await;
            if let Some(mut record) = guard.peers().into_iter().find(|p| p.node_id == node_id) {
                if record.status != "active" {
                    record.status = "active".to_string();
                    guard.add_peer(record);
                    eprintln!("runner: peer {node_id} active");
                }
            }
            drop(guard);
            // Acceptance notice + our reflexive address (diagnostics for
            // the joiner; idempotent across re-establishment).
            let accept = PeerMessage::JoinAccept(JoinAccept {
                proto: PROTO_TAG.to_string(),
                accepted: true,
                reason: String::new(),
                reflexive: self.reflexive.lock().await.clone(),
            });
            if let Err(e) = tx.send(&node_id, accept).await {
                eprintln!("runner: join-accept to {node_id} failed: {e}");
            }
        })
    }

    fn on_message<'a>(
        &'a self,
        _tx: &'a PeerTransport,
        node_id: &'a str,
        msg: PeerMessage,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        let node_id = node_id.to_string();
        Box::pin(async move {
            // Accepts route to offer waiters inside the pump; anything
            // else here is unexpected and ignored.
            let PeerMessage::JobResult(result) = msg else {
                eprintln!("runner: unexpected {node_id} message ignored");
                return;
            };
            let id = result.job_id.to_string();
            let mut guard = self.state.write().await;
            guard.release_peer_lease(&result.provider, &id);
            let succeeded = result.exit_code == Some(0) && !result.killed;
            guard.job_finished_with_outcome(&result.provider, &id, succeeded);
            eprintln!(
                "runner: peer job {id} finished: exit={:?} killed={}",
                result.exit_code, result.killed
            );
        })
    }
}

/// Peer side: validates offers against donor caps and slots, executes
/// accepted jobs through the injected executor, reports results.
pub struct PeerRole {
    executor: Arc<dyn PeerExecutor>,
    state: SharedState,
}

/// Combined donor-admission budget: measure + probe + reserve
/// must complete inside 4s, strictly below the coordinator's
/// 5s offer timeout (see `OFFER_TIMEOUT_SECS`), so a slow donor
/// refuses instead of wedging the offer.
pub const DONOR_ADMISSION_BUDGET: std::time::Duration = std::time::Duration::from_secs(4);

impl PeerRole {
    pub fn new(executor: Arc<dyn PeerExecutor>, state: SharedState) -> Self {
        Self { executor, state }
    }

    /// Reply to one offer; true when the reply was sent. A failed
    /// accept-send rolls the reservation back at the call site.
    async fn accept(
        tx: &PeerTransport,
        node_id: &str,
        job_id: u64,
        accepted: bool,
        reason: &str,
    ) -> bool {
        let msg = PeerMessage::JobAccept(JobAccept {
            proto: PROTO_TAG.to_string(),
            job_id,
            accepted,
            reason: reason.to_string(),
        });
        if let Err(e) = tx.send(node_id, msg).await {
            eprintln!("runner: accept reply to {node_id} failed: {e}");
            return false;
        }
        true
    }
}

/// Undo a committed admission whose accept reply never sent:
/// release the hold (or slot-only reserve) and drop the job row
/// so no worker runs untracked. Pure state op for table tests.
fn rollback_admission(
    guard: &mut crate::governor::supervisor::SupervisorState,
    held: Option<u64>,
    provider: &str,
    id: &str,
) {
    match held {
        Some(hold) => guard.release_gpu_hold(hold),
        None => guard.release_slot_reservation(),
    }
    guard.job_finished(provider, id);
}

/// Pure donor-ceiling fit: cores/RAM floors plus the donor VRAM
/// quota (dual-vendor jobs charge 2x) against the operator
/// triple, with zero hardware cost (shared by the cheap
/// prefilter and full admission so the two cannot drift).
fn donor_ceiling_fits(donor: (u32, u64, Option<u64>), req: &super::peer::JobRequirements) -> bool {
    let (cores, ram, vram) = donor;
    f64::from(cores) >= req.min_cores
        && ram >= req.min_ram_mb
        && vram.unwrap_or(0) >= req.donor_quota_vram_mb()
}

/// Pure capacity fit: donor ceilings plus live host sensing
/// against job requirements. GPU jobs need donor VRAM, sensed
/// VRAM, matching tokens, AND free-VRAM headroom; CPU jobs
/// (zero VRAM floor, no tokens) pass on cores/RAM alone even
/// with fully unknown accelerators.
fn offer_fits_capacity(
    donor: (u32, u64, Option<u64>),
    host: &crate::governor::vram::HostCapabilities,
    req: &super::peer::JobRequirements,
) -> bool {
    // Satisfied_by covers tokens, totals, and free-VRAM
    // backpressure; the donor triple adds the operator ceilings.
    donor_ceiling_fits(donor, req) && req.satisfied_by(host)
}

/// Zero-hardware-cost admission prefilter: rejects non-donors,
/// duplicates, cooling jobs, full slots, exhausted donor VRAM
/// quota, and donor-ceiling mismatches before any probe runs.
/// Returns the refusal reason, or `None` when a probe is
/// warranted. Sound: every refusal here implies the write-locked
/// admission below refuses too, and admission re-verifies
/// everything after the probe.
fn admission_prefilter(
    donor: Option<(u32, u64, Option<u64>)>,
    slots_free: u32,
    already_running: bool,
    cooling: bool,
    donor_reserved_vram_mb: u64,
    req: &super::peer::JobRequirements,
) -> Option<&'static str> {
    let triple = match donor {
        Some(triple) => triple,
        None => return Some("not a donor"),
    };
    if already_running {
        return Some("already running");
    }
    if cooling {
        return Some("recently cancelled");
    }
    if slots_free == 0 {
        return Some("no free slots");
    }
    if !donor_ceiling_fits(triple, req) {
        return Some("below donor minimums");
    }
    // Committed donor quota binds before any probe, for offers that
    // fit the ceiling but not the currently free quota (CPU jobs,
    // with zero need, always pass through; multi-card jobs charge
    // Nx, dual-vendor 2Nx).
    let quota = req.donor_quota_vram_mb();
    if quota > 0 && triple.2.unwrap_or(0).saturating_sub(donor_reserved_vram_mb) < quota {
        return Some("no free slots");
    }
    None
}

impl PeerHandler for PeerRole {
    fn on_announce<'a>(
        &'a self,
        _tx: &'a PeerTransport,
        announce: JoinAnnounce,
        src: Endpoint,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            eprintln!(
                "runner: ignoring join-announce from {} at {src} (peers don't accept joins)",
                announce.node_id
            );
        })
    }

    fn on_established<'a>(
        &'a self,
        _tx: &'a PeerTransport,
        node_id: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        let node_id = node_id.to_string();
        Box::pin(async move {
            eprintln!("runner: peer session with {node_id} established");
        })
    }

    fn on_message<'a>(
        &'a self,
        tx: &'a PeerTransport,
        node_id: &'a str,
        msg: PeerMessage,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        let node_id = node_id.to_string();
        let received_at = std::time::Instant::now();
        Box::pin(async move {
            let PeerMessage::JobOffer(offer) = msg else {
                if let PeerMessage::JoinAccept(accept) = msg {
                    eprintln!(
                        "runner: join accepted by {node_id} (coordinator reflexive {:?})",
                        accept.reflexive
                    );
                }
                return;
            };
            let id = offer.job_id.to_string();
            // Strict requirements parse up front: malformed
            // resource tokens refuse without touching donor state.
            let req = match parse_job_requirements(&offer.labels) {
                Ok(req) => req,
                Err(reason) => {
                    Self::accept(tx, &node_id, offer.job_id, false, &reason).await;
                    return;
                }
            };
            // VRAM to hold from commit to completion (0 for CPU).
            let needed = req.effective_min_vram_mb();
            // Cheap gates first, under a read lock: flooded offers
            // die here at zero hardware cost, before any probe.
            let early = {
                let guard = self.state.read().await;
                admission_prefilter(
                    guard.donor_caps(),
                    guard.last_slots.saturating_sub(guard.in_flight()),
                    guard
                        .in_flight_jobs()
                        .iter()
                        .any(|j| j.provider == "wan" && j.id == id),
                    guard.is_cancelled_cooling("wan", &id),
                    guard.donor_reserved_vram_mb(),
                    &req,
                )
            };
            if let Some(reason) = early {
                Self::accept(tx, &node_id, offer.job_id, false, reason).await;
                return;
            }
            // Hardware work off-lock, budgeted inside the 4s
            // admission deadline: settle FIRST so new allocations
            // between settle and probe cannot double-credit
            // against a stale `free_mb` sample, then probe under
            // whatever budget remains (CPU/KVM-only jobs skip
            // both: ceilings and the driver-free KVM probe decide
            // them alone).
            let settled = if req.requires_accelerator() {
                let snapshot = self.state.read().await.hold_measure_snapshot();
                crate::governor::vram::measure_holds_bounded_with_timeout(
                    crate::governor::vram::probe_semaphore(),
                    snapshot,
                    DONOR_ADMISSION_BUDGET.saturating_sub(received_at.elapsed()),
                )
                .await
            } else {
                None
            };
            let host = if req.requires_accelerator() {
                crate::governor::vram::detect_host_capabilities_bounded_with_timeout(
                    crate::governor::vram::probe_semaphore(),
                    DONOR_ADMISSION_BUDGET.saturating_sub(received_at.elapsed()),
                )
                .await
            } else if req.capabilities.iter().any(|t| t == "kvm") {
                crate::governor::vram::detect_kvm_capability()
            } else {
                crate::governor::vram::HostCapabilities::default()
            };
            // Donor + capacity gates under one write lock (full
            // re-verification: state may have moved under the probe).
            // The admission deadline aborts first: slow work past
            // 4s refuses instead of wedging the 5s offer.
            let decision = {
                let mut guard = self.state.write().await;
                if received_at.elapsed() >= DONOR_ADMISSION_BUDGET {
                    Err("admission deadline exceeded".to_string())
                } else if !guard.is_donor() {
                    Err("not a donor".to_string())
                } else if guard
                    .in_flight_jobs()
                    .iter()
                    .any(|j| j.provider == "wan" && j.id == id)
                {
                    Err("already running".to_string())
                } else if guard.is_cancelled_cooling("wan", &id) {
                    Err("recently cancelled".to_string())
                } else {
                    let caps_ok = guard
                        .donor_caps()
                        .is_some_and(|triple| offer_fits_capacity(triple, &host, &req));
                    if !caps_ok {
                        Err("below donor minimums".to_string())
                    } else if needed == 0 {
                        // CPU/KVM-only: slot-only reserve, never
                        // touching GPU holds.
                        if !guard.try_reserve_slot() {
                            Err("no free slots".to_string())
                        } else {
                            guard.job_started("wan", &id, &offer.name);
                            Ok((None, None, Vec::new()))
                        }
                    } else {
                        // Donor quota + per-device availability,
                        // pinned atomically (the reserve is atomic
                        // with the slot under this same lock).
                        let cap = guard
                            .donor_caps()
                            .and_then(|(_, _, vram)| vram)
                            .unwrap_or(0);
                        // Settle first, then pick on the settled
                        // view (mirrors the coordinator): raw picks
                        // would pin the committed card and refuse
                        // instead of placing onto an idle sibling.
                        guard.apply_settled_holds(settled.as_deref());
                        // Placement honors the job's policy, SKU pin,
                        // and card count, mirroring admission
                        // (`satisfied_by`) so the pinned cards are
                        // the placed cards.
                        let (picks, gpu_env) = host.placed_picks_with_count(
                            &guard.device_liabilities(),
                            &req.capabilities,
                            needed,
                            req.effective_gpu_count(),
                            req.selection_policy
                                .unwrap_or(super::peer::SelectionPolicy::BestFit),
                            req.gpu_sku.as_deref(),
                        );
                        let sinks = crate::governor::vram::SpawnPidSinks::new();
                        match guard.try_reserve_gpu_donor_slot(&picks, needed, cap, &sinks) {
                            Some(hold) => {
                                guard.job_started("wan", &id, &offer.name);
                                Ok((Some(hold), Some(sinks), gpu_env))
                            }
                            None => Err("no free slots".to_string()),
                        }
                    }
                }
            };
            match decision {
                Err(reason) => {
                    Self::accept(tx, &node_id, offer.job_id, false, &reason).await;
                }
                Ok((held, sinks, gpu_env)) => {
                    if !Self::accept(tx, &node_id, offer.job_id, true, "").await {
                        eprintln!(
                            "runner: accept reply to {node_id} failed; rolling back admission"
                        );
                        let mut guard = self.state.write().await;
                        rollback_admission(&mut guard, held, "wan", &id);
                        return;
                    }
                    let (executor, state, tx, offer) = (
                        Arc::clone(&self.executor),
                        self.state.clone(),
                        tx.clone(),
                        offer.clone(),
                    );
                    tokio::spawn(async move {
                        let result = executor.execute_with_env(&offer, sinks, gpu_env).await;
                        let mut guard = state.write().await;
                        match held {
                            Some(hold) => guard.release_gpu_hold(hold),
                            None => guard.release_slot_reservation(),
                        }
                        let succeeded = result.exit_code == Some(0) && !result.killed;
                        guard.job_finished_with_outcome(
                            &result.provider,
                            &result.job_id.to_string(),
                            succeeded,
                        );
                        drop(guard);
                        if let Err(e) = tx
                            .send(&node_id, PeerMessage::JobResult(result.clone()))
                            .await
                        {
                            eprintln!("runner: result reply to {node_id} failed: {e}");
                        }
                    });
                }
            }
        })
    }
}

/// One node acting as both coordinator and donor (the standard daemon).
pub struct MeshRoles {
    pub coordinator: CoordinatorRole,
    pub peer: PeerRole,
}

impl MeshRoles {
    pub fn new(coordinator: CoordinatorRole, peer: PeerRole) -> Self {
        Self { coordinator, peer }
    }
}

impl PeerHandler for MeshRoles {
    fn on_announce<'a>(
        &'a self,
        tx: &'a PeerTransport,
        announce: JoinAnnounce,
        src: Endpoint,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            self.coordinator.on_announce(tx, announce, src).await;
        })
    }

    fn on_established<'a>(
        &'a self,
        tx: &'a PeerTransport,
        node_id: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            self.coordinator.on_established(tx, node_id).await;
            self.peer.on_established(tx, node_id).await;
        })
    }

    fn on_message<'a>(
        &'a self,
        tx: &'a PeerTransport,
        node_id: &'a str,
        msg: PeerMessage,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            match &msg {
                PeerMessage::JobOffer(_) => self.peer.on_message(tx, node_id, msg).await,
                PeerMessage::JobResult(_) => self.coordinator.on_message(tx, node_id, msg).await,
                _ => {}
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::offer_fits_capacity;
    use crate::governor::vram::HostCapabilities;
    use crate::mesh::peer::{parse_job_requirements, JobRequirements};

    fn labels(ls: &[&str]) -> Vec<String> {
        ls.iter().map(|s| s.to_string()).collect()
    }

    fn gpu_host() -> HostCapabilities {
        HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(24576),
            vram_free_mb: Some(20000),
            cuda_devices: vec![crate::governor::vram::VramSample {
                id: crate::governor::vram::DeviceId::Cuda(0),
                total_mb: 24576,
                free_mb: Some(20000),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            }],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        }
    }

    #[test]
    fn admission_matrix_covers_cpu_gpu_and_backpressure() {
        let donor = (16u32, 65536u64, Some(24576u64));
        // Plain CPU job fits anywhere with cores/RAM.
        let cpu = parse_job_requirements(&labels(&["cpu-2"])).unwrap();
        assert!(offer_fits_capacity(donor, &gpu_host(), &cpu));
        assert!(offer_fits_capacity(
            donor,
            &HostCapabilities::default(),
            &cpu
        ));
        assert_eq!(
            cpu,
            JobRequirements {
                min_cores: 2.0,
                ..JobRequirements::default()
            }
        );
        // GPU job fits a capable donor, refused without VRAM,
        // tokens, or donor cap.
        let gpu = parse_job_requirements(&labels(&["gpu", "cuda", "vram-8gb"])).unwrap();
        assert!(offer_fits_capacity(donor, &gpu_host(), &gpu));
        assert!(!offer_fits_capacity(
            donor,
            &HostCapabilities::default(),
            &gpu
        ));
        let no_cap_donor = (16u32, 65536u64, None);
        assert!(!offer_fits_capacity(no_cap_donor, &gpu_host(), &gpu));
        // Free-VRAM backpressure: plenty total, little free.
        let tight = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(24576),
            vram_free_mb: Some(1024),
            cuda_devices: vec![crate::governor::vram::VramSample {
                id: crate::governor::vram::DeviceId::Cuda(0),
                total_mb: 24576,
                free_mb: Some(1024),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            }],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        assert!(!offer_fits_capacity(donor, &tight, &gpu));
        // Wrong vendor refuses despite VRAM.
        let rocm_job = parse_job_requirements(&labels(&["rocm"])).unwrap();
        assert!(!offer_fits_capacity(donor, &gpu_host(), &rocm_job));
        // Cores/RAM floors still bind.
        let big = parse_job_requirements(&labels(&["cpu-64", "vram-1gb"])).unwrap();
        assert!(!offer_fits_capacity(donor, &gpu_host(), &big));
        // Vendor mismatch refuses despite donor VRAM and matching
        // tokens: cuda memory never authorizes a rocm job.
        let rocm_big = parse_job_requirements(&labels(&["rocm", "vram-8gb"])).unwrap();
        let cuda_only = HostCapabilities {
            generic_devices: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string(), "rocm".to_string()],
            ..gpu_host()
        };
        assert!(!offer_fits_capacity(donor, &cuda_only, &rocm_big));
    }

    #[test]
    fn admission_enforces_sku_pins_live() {
        use crate::governor::vram::{DeviceId, VramSample};
        let donor = (16u32, 65536u64, Some(81920u64));
        let card = |id: u32, total: u64, sku: &str| VramSample {
            id: DeviceId::Cuda(id),
            total_mb: total,
            free_mb: Some(total),
            product_name: None,
            gpu_sku: Some(sku.to_string()),
            compute_cap: None,
        };
        let h100_host = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(81920),
            vram_free_mb: Some(81920),
            cuda_devices: vec![card(0, 81920, "h100")],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        // Matching pin admits; mismatched pin refuses even with
        // ample VRAM (the coordinator's claim re-verifies here).
        let pinned = parse_job_requirements(&labels(&["gpu", "vram-8gb", "gpu-h100"])).unwrap();
        assert!(offer_fits_capacity(donor, &h100_host, &pinned));
        let wrong = parse_job_requirements(&labels(&["gpu", "vram-8gb", "gpu-t4"])).unwrap();
        assert!(!offer_fits_capacity(donor, &h100_host, &wrong));
        // Policy and node labels never gate admission (routing-only).
        let routed = parse_job_requirements(&labels(&[
            "gpu",
            "vram-8gb",
            "policy-max-headroom",
            "node-h100",
        ]))
        .unwrap();
        assert!(offer_fits_capacity(donor, &h100_host, &routed));
        // Placement mirrors admission: the pinned card is the
        // placed card, and a miss places nothing.
        use crate::mesh::peer::SelectionPolicy;
        let liabilities = std::collections::HashMap::new();
        let (picks, env) = h100_host.placed_picks_with_policy(
            &liabilities,
            &pinned.capabilities,
            8192,
            SelectionPolicy::BestFit,
            pinned.gpu_sku.as_deref(),
        );
        assert_eq!(picks.len(), 1);
        assert_eq!(picks[0].device_id, DeviceId::Cuda(0));
        assert!(!env.is_empty());
        let (picks, env) = h100_host.placed_picks_with_policy(
            &liabilities,
            &wrong.capabilities,
            8192,
            SelectionPolicy::BestFit,
            wrong.gpu_sku.as_deref(),
        );
        assert!(picks.is_empty());
        assert!(env.is_empty());
    }

    #[test]
    fn prefilter_refuses_cheaply_and_passes_cleanly() {
        use super::admission_prefilter;
        let donor = Some((16u32, 65536u64, Some(24576u64)));
        let cpu = parse_job_requirements(&labels(&["cpu-2"])).unwrap();
        let gpu = parse_job_requirements(&labels(&["gpu", "cuda", "vram-8gb"])).unwrap();
        // Clean offers pass (probe warranted).
        assert_eq!(admission_prefilter(donor, 4, false, false, 0, &cpu), None);
        assert_eq!(admission_prefilter(donor, 4, false, false, 0, &gpu), None);
        // Each cheap gate refuses with the admission reason.
        assert_eq!(
            admission_prefilter(None, 4, false, false, 0, &cpu),
            Some("not a donor")
        );
        assert_eq!(
            admission_prefilter(donor, 4, true, false, 0, &cpu),
            Some("already running")
        );
        assert_eq!(
            admission_prefilter(donor, 4, false, true, 0, &cpu),
            Some("recently cancelled")
        );
        assert_eq!(
            admission_prefilter(donor, 0, false, false, 0, &cpu),
            Some("no free slots")
        );
        // Committed donor quota binds before any probe: 20GB of a
        // 24GB donor cap is gone, so an 8GB GPU offer refuses...
        assert_eq!(
            admission_prefilter(donor, 4, false, false, 20480, &gpu),
            Some("no free slots")
        );
        // ...while a fitting offer and CPU jobs still pass.
        assert_eq!(
            admission_prefilter(donor, 4, false, false, 4096, &gpu),
            None
        );
        assert_eq!(
            admission_prefilter(donor, 4, false, false, 24576, &cpu),
            None
        );
        // Donor ceilings bind without hardware: oversized cores,
        // RAM, and VRAM each refuse.
        let big_cores = parse_job_requirements(&labels(&["cpu-64"])).unwrap();
        assert_eq!(
            admission_prefilter(donor, 4, false, false, 0, &big_cores),
            Some("below donor minimums")
        );
        let big_ram = parse_job_requirements(&labels(&["ram-256gb"])).unwrap();
        assert_eq!(
            admission_prefilter(donor, 4, false, false, 0, &big_ram),
            Some("below donor minimums")
        );
        let big_vram = parse_job_requirements(&labels(&["vram-48gb"])).unwrap();
        assert_eq!(
            admission_prefilter(donor, 4, false, false, 0, &big_vram),
            Some("below donor minimums")
        );
        let no_cap_donor = Some((16u32, 65536u64, None));
        assert_eq!(
            admission_prefilter(no_cap_donor, 4, false, false, 0, &gpu),
            Some("below donor minimums")
        );
        // ...while CPU jobs pass a VRAM-less donor.
        assert_eq!(
            admission_prefilter(no_cap_donor, 4, false, false, 0, &cpu),
            None
        );
    }

    /// Handler double for the transport side of admission tests
    /// (replies to unknown sessions fail closed inside `send`).
    struct NullHandler;

    impl super::super::transport::PeerHandler for NullHandler {
        fn on_announce<'a>(
            &'a self,
            _tx: &'a super::super::transport::PeerTransport,
            _announce: super::super::proto::JoinAnnounce,
            _src: super::super::transport::Endpoint,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
            Box::pin(async move {})
        }

        fn on_established<'a>(
            &'a self,
            _tx: &'a super::super::transport::PeerTransport,
            _node_id: &'a str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
            Box::pin(async move {})
        }

        fn on_message<'a>(
            &'a self,
            _tx: &'a super::super::transport::PeerTransport,
            _node_id: &'a str,
            _msg: super::super::proto::PeerMessage,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
            Box::pin(async move {})
        }
    }

    struct CountingExecutor {
        ran: std::sync::Mutex<u32>,
    }

    impl super::PeerExecutor for CountingExecutor {
        fn execute<'a>(
            &'a self,
            offer: &'a super::super::proto::JobOffer,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = super::super::proto::JobResult> + Send + 'a>,
        > {
            *self.ran.lock().unwrap() += 1;
            let (provider, job_id) = (offer.provider.clone(), offer.job_id);
            Box::pin(async move {
                super::super::proto::JobResult {
                    proto: super::super::proto::PROTO_TAG.to_string(),
                    provider,
                    job_id,
                    exit_code: Some(0),
                    killed: false,
                }
            })
        }
    }

    /// CPU offers run end to end through slot-only reserves: the
    /// job executes exactly once and no GPU hold ever exists.
    #[tokio::test]
    async fn cpu_offer_creates_no_gpu_hold() {
        use crate::config::{DonorConfig, RunnerConfig};
        use crate::governor::supervisor::new_shared_state;
        use crate::mesh::transport::PeerHandler;
        let state = new_shared_state();
        state.write().await.seed_from_config(&RunnerConfig {
            donor: Some(DonorConfig {
                max_cores: 4,
                max_ram_mb: 8192,
                max_vram_mb: None,
            }),
            ..RunnerConfig::default()
        });
        let executor = std::sync::Arc::new(CountingExecutor {
            ran: std::sync::Mutex::new(0),
        });
        let role = super::PeerRole::new(executor.clone(), state.clone());
        let keys = super::super::peer::generate_keypair();
        let tx = super::super::transport::PeerTransport::spawn(
            super::super::transport::TransportConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                keys: keys.clone(),
            },
            std::sync::Arc::new(NullHandler),
        )
        .await
        .unwrap();
        // Registered (pre-handshake) sessions queue sends
        // successfully; without this the accept reply fails and
        // the admission rolls back (see below).
        tx.add_session("coord", &keys.public_b64, "127.0.0.1:9".parse().unwrap())
            .await
            .unwrap();
        role.on_message(
            &tx,
            "coord",
            super::super::proto::PeerMessage::JobOffer(super::super::proto::JobOffer {
                proto: super::super::proto::PROTO_TAG.to_string(),
                provider: "wan".to_string(),
                job_id: 7,
                run_id: 100,
                name: "cpu-job".to_string(),
                labels: vec!["cpu-2".to_string()],
                jit_blob: "BLOB".to_string(),
                worker_version: "2.338.2".to_string(),
                timeout_secs: 60,
                repo: None,
            }),
        )
        .await;
        // Completion runs detached: poll for the release, then pin
        // slot-only accounting (no holds, no VRAM committed).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let guard = state.read().await;
            if guard.in_flight_jobs().is_empty() && guard.in_flight() == 0 {
                break;
            }
            drop(guard);
            assert!(
                std::time::Instant::now() < deadline,
                "cpu completion never released"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(*executor.ran.lock().unwrap(), 1);
        let guard = state.read().await;
        assert_eq!(guard.committed_vram_mb(), 0);
        assert!(guard.device_liabilities().is_empty());
    }

    #[test]
    fn prefilter_charges_dual_vendor_quota_before_probing() {
        use super::super::peer::parse_job_requirements;
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let donor = Some((16u32, 65536u64, Some(8192u64)));
        // Single-vendor 8GB fits the 8GB quota...
        let single = parse_job_requirements(&labels(&["cuda", "vram-8gb"])).unwrap();
        assert_eq!(
            super::admission_prefilter(donor, 4, false, false, 0, &single),
            None
        );
        // ...while a dual-vendor 8GB floor charges 16GB and refuses.
        let dual = parse_job_requirements(&labels(&["cuda", "rocm", "vram-8gb"])).unwrap();
        assert_eq!(
            super::admission_prefilter(donor, 4, false, false, 0, &dual),
            Some("below donor minimums")
        );
        // Reserved quota binds the same way: a 16GB cap with 8GB
        // already committed refuses another dual 8GB floor.
        let roomy = Some((16u32, 65536u64, Some(16384u64)));
        assert_eq!(
            super::admission_prefilter(roomy, 4, false, false, 8192, &dual),
            Some("no free slots")
        );
    }

    #[tokio::test]
    async fn rollback_admission_releases_hold_slot_and_job_row() {
        use crate::governor::supervisor::new_shared_state;
        use crate::governor::vram::{DeviceId, DevicePick, SpawnPidSinks};
        // GPU hold rollback: allocations, slot, and job row freed.
        let state = new_shared_state();
        let hold = {
            let mut guard = state.write().await;
            guard.last_slots = 8;
            let pick = DevicePick {
                device_id: DeviceId::Cuda(0),
                total_mb: 16384,
                live_free_mb: 16384,
            };
            let hold = guard
                .try_reserve_gpu_slot(std::slice::from_ref(&pick), 8192, &SpawnPidSinks::new())
                .expect("seed hold fits");
            guard.job_started("wan", "7", "gpu-job");
            hold
        };
        {
            let mut guard = state.write().await;
            super::rollback_admission(&mut guard, Some(hold), "wan", "7");
        }
        let guard = state.read().await;
        assert_eq!(guard.committed_vram_mb(), 0);
        assert_eq!(guard.in_flight(), 0);
        assert!(guard.in_flight_jobs().is_empty());
        // Slot-only rollback: no hold id, same release.
        drop(guard);
        {
            let mut guard = state.write().await;
            assert!(guard.try_reserve_slot());
            guard.job_started("wan", "8", "cpu-job");
            super::rollback_admission(&mut guard, None, "wan", "8");
            assert_eq!(guard.in_flight(), 0);
            assert!(guard.in_flight_jobs().is_empty());
        }
    }

    /// Accept-send failure rolls the admission back: an unknown
    /// session runs nothing and leaks no slot or job row.
    #[tokio::test]
    async fn unknown_session_rolls_back_without_executing() {
        use crate::config::{DonorConfig, RunnerConfig};
        use crate::governor::supervisor::new_shared_state;
        use crate::mesh::transport::PeerHandler;
        let state = new_shared_state();
        state.write().await.seed_from_config(&RunnerConfig {
            donor: Some(DonorConfig {
                max_cores: 4,
                max_ram_mb: 8192,
                max_vram_mb: None,
            }),
            ..RunnerConfig::default()
        });
        let executor = std::sync::Arc::new(CountingExecutor {
            ran: std::sync::Mutex::new(0),
        });
        let role = super::PeerRole::new(executor.clone(), state.clone());
        let tx = super::super::transport::PeerTransport::spawn(
            super::super::transport::TransportConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                keys: super::super::peer::generate_keypair(),
            },
            std::sync::Arc::new(NullHandler),
        )
        .await
        .unwrap();
        // No session for "ghost": the accept reply fails closed.
        role.on_message(
            &tx,
            "ghost",
            super::super::proto::PeerMessage::JobOffer(super::super::proto::JobOffer {
                proto: super::super::proto::PROTO_TAG.to_string(),
                provider: "wan".to_string(),
                job_id: 9,
                run_id: 100,
                name: "cpu-job".to_string(),
                labels: vec!["cpu-2".to_string()],
                jit_blob: "BLOB".to_string(),
                worker_version: "2.338.2".to_string(),
                timeout_secs: 60,
                repo: None,
            }),
        )
        .await;
        assert_eq!(*executor.ran.lock().unwrap(), 0);
        let guard = state.read().await;
        assert_eq!(guard.in_flight(), 0);
        assert_eq!(guard.committed_vram_mb(), 0);
        assert!(guard.in_flight_jobs().is_empty());
    }

    #[tokio::test]
    async fn persisted_nonces_reject_replay_and_max_nodes_keeps_known_peers() {
        use crate::config::PeerRecord;
        use crate::governor::supervisor::new_shared_state;
        use crate::mesh::invite::{InviteAuthority, InviteCaps, InviteRole, InviteToken};
        use crate::mesh::peer::generate_keypair;
        use crate::mesh::proto::{JoinAnnounce, PROTO_TAG};

        let dir = std::env::temp_dir().join(format!(
            "runner-nonces-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let authority = InviteAuthority::new(vec![11u8; 32]).unwrap();
        let mint = |name: &str| {
            authority
                .mint(&InviteToken {
                    role: InviteRole::Donor,
                    caps: InviteCaps {
                        max_cores: 2,
                        max_ram_mb: 256,
                    },
                    ttl_secs: 3600,
                    name: name.to_string(),
                })
                .unwrap()
        };
        let announce = |node: &str, token: &str, pubkey: &str| JoinAnnounce {
            proto: PROTO_TAG.to_string(),
            node_id: node.to_string(),
            pubkey_b64: pubkey.to_string(),
            token: token.to_string(),
            listen_port: 9,
            max_cores: 2,
            max_ram_mb: 256,
            max_vram_mb: None,
            capabilities: Vec::new(),
            reflexive: None,
            lan: None,
            host_id: None,
            node_origin: crate::mesh::proto::NodeOrigin::OwnHardware,
        };
        let persist = dir.join("config.toml");
        let keys_a = generate_keypair();
        let token_a = mint("a");
        let first = announce("peer-a", &token_a, &keys_a.public_b64);
        let role = super::CoordinatorRole::new(
            InviteAuthority::new(vec![11u8; 32]).unwrap(),
            new_shared_state(),
            Some(persist.clone()),
        );
        role.verify_announce(&first).await.unwrap();
        drop(role);
        let role = super::CoordinatorRole::new(
            InviteAuthority::new(vec![11u8; 32]).unwrap(),
            new_shared_state(),
            Some(persist),
        );
        let err = role.verify_announce(&first).await.unwrap_err();
        assert!(err.contains("invitation token already used"), "{err}");
        assert!(dir.join("invite-nonces.json").is_file());

        let explicit = dir.join("explicit-nonces.json");
        let keys_b = generate_keypair();
        let token_b = mint("b");
        let second = announce("peer-b", &token_b, &keys_b.public_b64);
        let role = super::CoordinatorRole::new(
            InviteAuthority::new(vec![11u8; 32]).unwrap(),
            new_shared_state(),
            None,
        )
        .with_nonce_path(explicit.clone());
        role.verify_announce(&second).await.unwrap();
        drop(role);
        let role = super::CoordinatorRole::new(
            InviteAuthority::new(vec![11u8; 32]).unwrap(),
            new_shared_state(),
            None,
        )
        .with_nonce_path(explicit);
        let err = role.verify_announce(&second).await.unwrap_err();
        assert!(err.contains("invitation token already used"), "{err}");

        let pruned = dir.join("pruned-nonces.json");
        std::fs::write(&pruned, r#"{"gone":1,"kept":4000000000}"#).unwrap();
        let role = super::CoordinatorRole::new(
            InviteAuthority::new(vec![11u8; 32]).unwrap(),
            new_shared_state(),
            None,
        )
        .with_nonce_path(pruned);
        {
            let map = role.used_nonces.lock().await;
            assert!(!map.contains_key("gone"));
            assert_eq!(map.get("kept").copied(), Some(4_000_000_000));
        }

        let corrupt = dir.join("corrupt-nonces.json");
        std::fs::write(&corrupt, b"{not-json").unwrap();
        let keys_c = generate_keypair();
        let token_c = mint("c");
        let role = super::CoordinatorRole::new(
            InviteAuthority::new(vec![11u8; 32]).unwrap(),
            new_shared_state(),
            None,
        )
        .with_nonce_path(corrupt);
        let err = role
            .verify_announce(&announce("peer-c", &token_c, &keys_c.public_b64))
            .await
            .unwrap_err();
        assert!(err.contains("corrupt"), "{err}");

        let state = new_shared_state();
        let role = super::CoordinatorRole::new(
            InviteAuthority::new(vec![11u8; 32]).unwrap(),
            state.clone(),
            None,
        )
        .with_max_nodes(Some(1));
        let keys_d = generate_keypair();
        let token_d = mint("d");
        let known = announce("peer-d", &token_d, &keys_d.public_b64);
        role.verify_announce(&known).await.unwrap();
        state.write().await.add_peer(PeerRecord {
            gpu_skus: Vec::new(),
            gpu_count: None,
            node_id: "peer-d".to_string(),
            public_key: keys_d.public_b64.clone(),
            endpoint: None,
            max_cores: 2,
            max_ram_mb: 256,
            max_vram_mb: None,
            capabilities: Vec::new(),
            status: "active".to_string(),
            host_id: None,
            node_origin: crate::mesh::proto::NodeOrigin::OwnHardware,
            last_seen_unix: None,
        });
        role.verify_announce(&known).await.unwrap();
        let keys_e = generate_keypair();
        let token_e = mint("e");
        let err = role
            .verify_announce(&announce("peer-e", &token_e, &keys_e.public_b64))
            .await
            .unwrap_err();
        assert!(err.contains("max_nodes"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Unique temp dir for role tests (parallel-safe).
    fn role_temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "runner-role-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn slots_share_host_and_exempt_managed_cloud() {
        use crate::config::PeerRecord;
        use crate::governor::supervisor::new_shared_state;
        use crate::mesh::invite::{InviteAuthority, InviteCaps, InviteRole, InviteToken};
        use crate::mesh::peer::generate_keypair;
        use crate::mesh::proto::{JoinAnnounce, NodeOrigin, PROTO_TAG};

        let dir = role_temp_dir("slots");
        let authority = InviteAuthority::new(vec![12u8; 32]).unwrap();
        let mint = |name: &str| {
            authority
                .mint(&InviteToken {
                    role: InviteRole::Donor,
                    caps: InviteCaps {
                        max_cores: 2,
                        max_ram_mb: 256,
                    },
                    ttl_secs: 3600,
                    name: name.to_string(),
                })
                .unwrap()
        };
        let state = new_shared_state();
        let role = super::CoordinatorRole::new(
            InviteAuthority::new(vec![12u8; 32]).unwrap(),
            state.clone(),
            Some(dir.join("config.toml")),
        )
        .with_max_nodes(Some(1));
        let announce =
            |node: &str, token: &str, pubkey: &str, host: Option<&str>, origin: NodeOrigin| {
                JoinAnnounce {
                    proto: PROTO_TAG.to_string(),
                    node_id: node.to_string(),
                    pubkey_b64: pubkey.to_string(),
                    token: token.to_string(),
                    listen_port: 9,
                    max_cores: 2,
                    max_ram_mb: 256,
                    max_vram_mb: None,
                    capabilities: Vec::new(),
                    reflexive: None,
                    lan: None,
                    host_id: host.map(str::to_string),
                    node_origin: origin,
                }
            };
        let seed = |node: &str, pubkey: &str, host: Option<&str>| PeerRecord {
            gpu_skus: Vec::new(),
            gpu_count: None,
            node_id: node.to_string(),
            public_key: pubkey.to_string(),
            endpoint: None,
            max_cores: 2,
            max_ram_mb: 256,
            max_vram_mb: None,
            capabilities: Vec::new(),
            status: "active".to_string(),
            host_id: host.map(str::to_string),
            node_origin: NodeOrigin::OwnHardware,
            last_seen_unix: None,
        };

        // First physical host takes the single slot.
        let keys_a = generate_keypair();
        role.verify_announce(&announce(
            "peer-a",
            &mint("a"),
            &keys_a.public_b64,
            Some("host-h"),
            NodeOrigin::OwnHardware,
        ))
        .await
        .unwrap();
        state
            .write()
            .await
            .add_peer(seed("peer-a", &keys_a.public_b64, Some("host-h")));
        // Same host (Windows + WSL2, independent keys) shares it.
        let keys_b = generate_keypair();
        role.verify_announce(&announce(
            "peer-b",
            &mint("b"),
            &keys_b.public_b64,
            Some("host-h"),
            NodeOrigin::OwnHardware,
        ))
        .await
        .unwrap();
        // A second physical host is refused.
        let keys_c = generate_keypair();
        let err = role
            .verify_announce(&announce(
                "peer-c",
                &mint("c"),
                &keys_c.public_b64,
                Some("host-other"),
                NodeOrigin::OwnHardware,
            ))
            .await
            .unwrap_err();
        assert!(err.contains("max_nodes 1 reached"), "{err}");
        assert!(err.contains("own-hardware slots"), "{err}");
        // Burst nodes skip the cap entirely (no slot consumed).
        for node in ["cloud-1", "cloud-2", "cloud-3"] {
            let keys = generate_keypair();
            role.verify_announce(&announce(
                node,
                &mint(node),
                &keys.public_b64,
                None,
                NodeOrigin::ManagedCloud,
            ))
            .await
            .unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn idle_ttl_evicts_stale_peers_before_counting() {
        use crate::config::{PeerRecord, RunnerConfig};
        use crate::governor::supervisor::new_shared_state;
        use crate::mesh::invite::{InviteAuthority, InviteCaps, InviteRole, InviteToken};
        use crate::mesh::peer::generate_keypair;
        use crate::mesh::proto::{JoinAnnounce, NodeOrigin, PROTO_TAG};

        let dir = role_temp_dir("evict");
        let persist = dir.join("config.toml");
        let authority = InviteAuthority::new(vec![13u8; 32]).unwrap();
        let mint = |name: &str| {
            authority
                .mint(&InviteToken {
                    role: InviteRole::Donor,
                    caps: InviteCaps {
                        max_cores: 2,
                        max_ram_mb: 256,
                    },
                    ttl_secs: 3600,
                    name: name.to_string(),
                })
                .unwrap()
        };
        let now = crate::mesh::roles::unix_secs();
        let record = |node: &str, pubkey: &str, seen: Option<u64>| PeerRecord {
            gpu_skus: Vec::new(),
            gpu_count: None,
            node_id: node.to_string(),
            public_key: pubkey.to_string(),
            endpoint: None,
            max_cores: 2,
            max_ram_mb: 256,
            max_vram_mb: None,
            capabilities: Vec::new(),
            status: "active".to_string(),
            host_id: None,
            node_origin: NodeOrigin::OwnHardware,
            last_seen_unix: seen,
        };
        // Seed state + file with a stale peer and a legacy (unstamped) one.
        let keys_old = generate_keypair();
        let stale = record("peer-old", &keys_old.public_b64, Some(now - 7200));
        let keys_legacy = generate_keypair();
        let legacy = record("peer-legacy", &keys_legacy.public_b64, None);
        let state = new_shared_state();
        state.write().await.add_peer(stale.clone());
        state.write().await.add_peer(legacy.clone());
        let stored = RunnerConfig {
            peers: vec![stale, legacy],
            ..RunnerConfig::default()
        };
        stored.save_to(&persist).unwrap();

        let role = super::CoordinatorRole::new(
            InviteAuthority::new(vec![13u8; 32]).unwrap(),
            state.clone(),
            Some(persist.clone()),
        )
        .with_max_nodes(Some(1))
        .with_peer_idle_ttl_secs(Some(60));
        // The join below first evicts peer-old (idle 2h > 60s TTL),
        // freeing the single slot; the unstamped legacy peer (same
        // count pressure, node-keyed) survives eviction but still
        // holds the slot, so the newcomer is refused...
        let keys_new = generate_keypair();
        let token_new = mint("new");
        let err = role
            .verify_announce(&JoinAnnounce {
                proto: PROTO_TAG.to_string(),
                node_id: "peer-new".to_string(),
                pubkey_b64: keys_new.public_b64.clone(),
                token: token_new,
                listen_port: 9,
                max_cores: 2,
                max_ram_mb: 256,
                max_vram_mb: None,
                capabilities: Vec::new(),
                reflexive: None,
                lan: None,
                host_id: None,
                node_origin: NodeOrigin::OwnHardware,
            })
            .await
            .unwrap_err();
        assert!(err.contains("max_nodes"), "{err}");
        // ...while eviction really dropped the stale peer from both
        // live state and the persisted config.
        let live: Vec<String> = state
            .read()
            .await
            .peers()
            .iter()
            .map(|p| p.node_id.clone())
            .collect();
        assert!(!live.contains(&"peer-old".to_string()), "{live:?}");
        assert!(live.contains(&"peer-legacy".to_string()), "{live:?}");
        let file = RunnerConfig::load_from(&persist).unwrap();
        assert_eq!(file.peers.len(), 1);
        assert_eq!(file.peers[0].node_id, "peer-legacy");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

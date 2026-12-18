//! WireGuard P2P overlay for trusted peer nodes (friends & family).
//!
//! Embedded userspace WireGuard via `boringtun`: x25519 identities,
//! Noise handshake sessions with NAT-traversal keepalive, and standard
//! `[Interface]/[Peer]` config rendering.
//!
//! Phase 3 delivers session crypto (handshake + transport encryption +
//! keepalive timers, all exercised in-memory in tests). The UDP socket
//! pump and TUN device wiring need `CAP_NET_ADMIN` and land in
//! production hardening.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use base64::Engine;
use serde::{Deserialize, Serialize};

use boringtun::noise::{Tunn, TunnResult};

/// Default keepalive for NAT traversal.
pub const DEFAULT_KEEPALIVE_SECS: u16 = 25;
/// Maximum WireGuard datagram scratch space.
pub const WG_BUF_SIZE: usize = 2048;
/// RFC 8899 BASE_PLPMTU. Also the first confirmed size.
pub const PMTU_BASE: u16 = 1200;
/// First probe size. Equal to the base so the search starts confirmed.
pub const PMTU_START: u16 = 1200;
/// Search ceiling for the userspace probe.
pub const PMTU_CEIL: u16 = 1420;
/// Failed probes before the search falls back to the confirmed size.
pub const MAX_PMTU_PROBES: u8 = 3;
/// How long a completed search waits before raising the ceiling again.
pub const PMTU_RAISE_INTERVAL: Duration = Duration::from_secs(600);

/// RFC 8899 packetization-layer PMTUD phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlpmtuPhase {
    /// Confirmed at the base size. No larger probe has been acked.
    Base,
    /// A probe larger than `confirmed` is in flight or ready.
    Searching,
    /// The ceiling has been confirmed, or the search fell back.
    SearchComplete,
    /// The base size itself was rejected.
    Error,
}

/// Userspace DPLPMTUD. No kernel PMTU discovery and no extra crates.
#[derive(Debug, Clone)]
pub struct DplpmtudState {
    phase: PlpmtuPhase,
    confirmed: u16,
    probe: u16,
    ceiling: u16,
    timeouts: u8,
    last_raise: Instant,
}

impl Default for DplpmtudState {
    fn default() -> Self {
        Self::new()
    }
}

impl DplpmtudState {
    /// Start confirmed at [`PMTU_BASE`] with the ceiling open.
    pub fn new() -> Self {
        Self {
            phase: PlpmtuPhase::Base,
            confirmed: PMTU_BASE,
            probe: PMTU_START,
            ceiling: PMTU_CEIL,
            timeouts: 0,
            last_raise: Instant::now(),
        }
    }

    /// Largest size acknowledged so far.
    pub fn confirmed_mtu(&self) -> u16 {
        self.confirmed
    }

    /// Current search phase.
    pub fn phase(&self) -> PlpmtuPhase {
        self.phase
    }

    /// Size to probe next. Completed and error phases report `confirmed`.
    pub fn next_probe_size(&self) -> u16 {
        match self.phase {
            PlpmtuPhase::Base | PlpmtuPhase::Searching => self.probe,
            PlpmtuPhase::SearchComplete | PlpmtuPhase::Error => self.confirmed,
        }
    }

    /// A probe of `size` was acknowledged.
    pub fn on_probe_ack(&mut self, size: u16, _now: Instant) {
        self.confirmed = size;
        self.timeouts = 0;
        if size >= self.ceiling {
            self.confirmed = self.ceiling.min(size);
            self.probe = self.ceiling;
            self.phase = PlpmtuPhase::SearchComplete;
            return;
        }
        self.phase = PlpmtuPhase::Searching;
        let next = size.saturating_add(1);
        let span = self.ceiling.saturating_sub(next);
        self.probe = next.saturating_add(span / 2).max(next).min(self.ceiling);
    }

    /// A probe was not acknowledged. The third failure falls back.
    pub fn on_probe_timeout(&mut self, _now: Instant) {
        self.timeouts = self.timeouts.saturating_add(1);
        if self.timeouts < MAX_PMTU_PROBES {
            return;
        }
        self.probe = self.confirmed;
        self.ceiling = self.confirmed;
        self.phase = if self.confirmed >= PMTU_BASE {
            PlpmtuPhase::SearchComplete
        } else {
            PlpmtuPhase::Error
        };
    }

    /// The network rejected the probed size (`EMSGSIZE` or equivalent).
    pub fn on_emtu_too_big(&mut self, _now: Instant) {
        self.timeouts = 0;
        self.probe = self.confirmed;
        self.ceiling = self.confirmed;
        self.phase = if self.confirmed <= PMTU_BASE {
            PlpmtuPhase::Error
        } else {
            PlpmtuPhase::Searching
        };
    }

    /// After [`PMTU_RAISE_INTERVAL`], a completed search may climb again.
    pub fn maybe_raise(&mut self, now: Instant) {
        if self.phase != PlpmtuPhase::SearchComplete {
            return;
        }
        if now.saturating_duration_since(self.last_raise) < PMTU_RAISE_INTERVAL {
            return;
        }
        self.last_raise = now;
        self.ceiling = PMTU_CEIL;
        self.timeouts = 0;
        self.probe = self.confirmed.saturating_add(1).min(self.ceiling);
        self.phase = PlpmtuPhase::Searching;
    }
}

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

/// x25519 WireGuard identity (base64 standard encoding, like `wg`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keypair {
    pub private_b64: String,
    pub public_b64: String,
}

/// Stable physical-host id for 5-PC slot dedup: the OS machine
/// id where readable (`/etc/machine-id` on Linux,
/// `IOPlatformUUID` on macOS, `MachineGuid` on Windows),
/// else `HOSTNAME`/`COMPUTERNAME`, else a fixed sentinel.
/// Best effort by design — callers treat it as a hint, and WSL2
/// guests override it with `--attach-host` (the distro id is
/// per-install, so without the override the guest takes its own
/// slot instead of sharing the Windows host's).
pub fn stable_host_id() -> String {
    if let Some(id) = os_machine_id() {
        return id;
    }
    for var in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(name) = std::env::var(var) {
            let name = name.trim().to_string();
            if !name.is_empty() {
                return format!("hostname:{name}");
            }
        }
    }
    "hostname:unknown-host".to_string()
}

/// First non-empty trimmed line of the first readable file.
#[cfg(target_os = "linux")]
fn machine_id_from_files(paths: &[&std::path::Path]) -> Option<String> {
    for path in paths {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        let id = text.lines().next().unwrap_or_default().trim();
        if !id.is_empty() {
            return Some(id.to_string());
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn os_machine_id() -> Option<String> {
    machine_id_from_files(&[
        std::path::Path::new("/etc/machine-id"),
        std::path::Path::new("/var/lib/dbus/machine-id"),
    ])
}

#[cfg(target_os = "macos")]
fn os_machine_id() -> Option<String> {
    let out = std::process::Command::new("ioreg")
        .args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(rest) = line.split("\"IOPlatformUUID\"").nth(1) {
            let uuid = rest
                .trim()
                .trim_start_matches('=')
                .trim()
                .trim_matches('"')
                .trim();
            if !uuid.is_empty() {
                return Some(uuid.to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn os_machine_id() -> Option<String> {
    let out = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "(Get-ItemProperty HKLM:\\SOFTWARE\\Microsoft\\Cryptography).MachineGuid",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let guid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if guid.is_empty() {
        return None;
    }
    Some(guid)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn os_machine_id() -> Option<String> {
    None
}

/// Distinct physical-PC slots across own-hardware peers: each
/// peer keys by `host_id`, falling back to `node_id` for
/// pre-L2 records. Managed-cloud peers never consume slots.
pub fn own_hardware_slots(
    peers: &[crate::config::PeerRecord],
) -> std::collections::HashSet<String> {
    peers
        .iter()
        .filter(|p| p.node_origin == crate::mesh::proto::NodeOrigin::OwnHardware)
        .map(|p| {
            p.host_id
                .as_deref()
                .unwrap_or(p.node_id.as_str())
                .to_string()
        })
        .collect()
}

/// Generate a fresh identity from the OS RNG.
pub fn generate_keypair() -> Keypair {
    let secret = boringtun::x25519::StaticSecret::random_from_rng(rand::rngs::OsRng);
    let public = boringtun::x25519::PublicKey::from(&secret);
    Keypair {
        private_b64: b64().encode(secret.as_bytes()),
        public_b64: b64().encode(public.as_bytes()),
    }
}

/// Whether the text parses as a 32-byte base64 WireGuard key.
pub fn valid_public_key(text: &str) -> bool {
    decode_key(text).is_ok()
}

fn decode_key(text: &str) -> Result<[u8; 32], String> {
    let bytes = b64()
        .decode(text)
        .map_err(|_| "malformed base64 key".to_string())?;
    bytes
        .try_into()
        .map_err(|_| "wireguard keys must be 32 bytes".to_string())
}

/// Load this node's WireGuard identity from mesh config, generating and
/// storing one (in memory; the caller persists) when absent. A stored
/// malformed key is a hard error, never silently replaced.
pub fn ensure_node_keypair(config: &mut crate::config::RunnerConfig) -> Result<Keypair, String> {
    if let Some(private_b64) = config.mesh.node_key.clone() {
        let secret = decode_key(&private_b64)?;
        let secret_key = boringtun::x25519::StaticSecret::from(secret);
        let public = boringtun::x25519::PublicKey::from(&secret_key);
        return Ok(Keypair {
            private_b64,
            public_b64: b64().encode(public.as_bytes()),
        });
    }
    let keys = generate_keypair();
    config.mesh.node_key = Some(keys.private_b64.clone());
    Ok(keys)
}

/// Render a `wg-quick`-style config for this host's interface + one peer.
pub fn render_config(
    local_private_b64: &str,
    peer_public_b64: &str,
    allowed_ips: &[&str],
    endpoint: Option<&str>,
    keepalive_secs: u16,
) -> String {
    let mut config = format!(
        "[Interface]\nPrivateKey = {local_private_b64}\n\n\
         [Peer]\nPublicKey = {peer_public_b64}\n\
         AllowedIPs = {}\nPersistentKeepalive = {keepalive_secs}\n",
        allowed_ips.join(", "),
    );
    if let Some(endpoint) = endpoint {
        config.push_str(&format!("Endpoint = {endpoint}\n"));
    }
    config
}

/// Outcome of feeding one network datagram to a session.
#[derive(Debug, PartialEq, Eq)]
pub enum SessionEvent {
    /// Nothing to do.
    Quiet,
    /// Exactly one datagram to send back (handshake reply or keepalive).
    /// Single-step by construction: boringtun yields one packet per
    /// call, and this function never concatenates, so every `Reply`
    /// is safe to transmit as one UDP datagram. Call
    /// [`WireGuardSession::poll_outgoing`] to drain follow-ups.
    Reply(Vec<u8>),
    /// Decrypted inner packet bound for the tunnel interface.
    ToTunnel(Vec<u8>),
    /// Datagram rejected (not for this session, or corrupt). Callers
    /// routing across sessions treat this as "try the next session".
    Invalid,
}

/// Point-to-point encrypted session (Noise handshake + transport).
pub struct WireGuardSession {
    tunn: Tunn,
    pmtud: DplpmtudState,
}

impl WireGuardSession {
    /// Create a session from our private key and the peer's public key.
    /// `keepalive_secs` of 0 disables persistent keepalives.
    pub fn new(
        local_private_b64: &str,
        peer_public_b64: &str,
        keepalive_secs: u16,
    ) -> Result<Self, String> {
        let private = decode_key(local_private_b64)?;
        let peer = decode_key(peer_public_b64)?;
        let keepalive = if keepalive_secs == 0 {
            None
        } else {
            Some(keepalive_secs)
        };
        let index = rand::random::<u32>();
        let tunn = Tunn::new(private.into(), peer.into(), None, keepalive, index, None);
        Ok(Self {
            tunn,
            pmtud: DplpmtudState::new(),
        })
    }

    /// Current packetization-layer PMTU search.
    pub fn pmtud(&self) -> &DplpmtudState {
        &self.pmtud
    }

    /// Mutable packetization-layer PMTU search.
    pub fn pmtud_mut(&mut self) -> &mut DplpmtudState {
        &mut self.pmtud
    }

    /// Begin (or re-begin) the handshake; returns initiation bytes.
    pub fn initiate_handshake(&mut self) -> Result<Vec<u8>, String> {
        let mut dst = vec![0u8; WG_BUF_SIZE];
        match self.tunn.encapsulate(&[], &mut dst) {
            TunnResult::WriteToNetwork(bytes) => Ok(bytes.to_vec()),
            TunnResult::Done => Ok(Vec::new()),
            TunnResult::Err(e) => Err(format!("handshake failed: {e:?}")),
            _ => Err("unexpected handshake result".to_string()),
        }
    }

    /// Send a fresh initiation even when a handshake is already in
    /// progress. Staggered probes need bytes on the wire; the
    /// empty-datagram path returns `Done` in that case.
    pub fn force_initiate_handshake(&mut self) -> Result<Vec<u8>, String> {
        let mut dst = vec![0u8; WG_BUF_SIZE];
        match self.tunn.format_handshake_initiation(&mut dst, true) {
            TunnResult::WriteToNetwork(bytes) => Ok(bytes.to_vec()),
            TunnResult::Done => Ok(Vec::new()),
            TunnResult::Err(e) => Err(format!("handshake failed: {e:?}")),
            _ => Err("unexpected handshake result".to_string()),
        }
    }

    /// Feed one UDP datagram (source optional until roaming) into the
    /// session. Single-step: exactly one boringtun call, so a `Reply`
    /// is always exactly one transmittable datagram.
    pub fn handle_datagram(&mut self, src: Option<IpAddr>, datagram: &[u8]) -> SessionEvent {
        let mut dst = vec![0u8; datagram.len().max(WG_BUF_SIZE)];
        match self.tunn.decapsulate(src, datagram, &mut dst) {
            TunnResult::WriteToNetwork(bytes) => SessionEvent::Reply(bytes.to_vec()),
            TunnResult::WriteToTunnelV4(bytes, _) | TunnResult::WriteToTunnelV6(bytes, _) => {
                SessionEvent::ToTunnel(bytes.to_vec())
            }
            TunnResult::Done => SessionEvent::Quiet,
            TunnResult::Err(_) => SessionEvent::Invalid,
        }
    }

    /// Emit at most one queued outgoing datagram (post-handshake flush,
    /// retransmits): boringtun's empty-datagram protocol as an explicit
    /// poll step. Returns `None` when the queue is drained.
    pub fn poll_outgoing(&mut self) -> Option<Vec<u8>> {
        match self.handle_datagram(None, &[]) {
            SessionEvent::Reply(bytes) => Some(bytes),
            _ => None,
        }
    }

    /// Drive keepalive/handshake timers; returns bytes to transmit, if any.
    pub fn update_timers(&mut self) -> Option<Vec<u8>> {
        let mut dst = vec![0u8; WG_BUF_SIZE];
        match self.tunn.update_timers(&mut dst) {
            TunnResult::WriteToNetwork(bytes) => Some(bytes.to_vec()),
            _ => None,
        }
    }

    /// Drive boringtun's empty-datagram protocol: flushes payloads queued
    /// before the handshake completed. Call after handshake progress and
    /// on the pump tick; returns bytes to transmit, if any.
    pub fn drain_queue(&mut self) -> SessionEvent {
        self.handle_datagram(None, &[])
    }

    /// Encrypt one inner packet for the peer. Before the handshake
    /// completes the payload queues and initiation bytes return
    /// instead (flush via [`Self::poll_outgoing`] after progress).
    pub fn encrypt(&mut self, packet: &[u8]) -> Result<Vec<u8>, String> {
        // boringtun needs src.len() + 32 for data but at least 148
        // bytes when formatting a handshake initiation instead.
        let mut dst = vec![0u8; (packet.len() + 64).max(148)];
        match self.tunn.encapsulate(packet, &mut dst) {
            TunnResult::WriteToNetwork(bytes) => Ok(bytes.to_vec()),
            TunnResult::Done => Ok(Vec::new()),
            TunnResult::Err(e) => Err(format!("encrypt failed: {e:?}")),
            _ => Err("unexpected encrypt result".to_string()),
        }
    }
}

/// Clamp parallel slots to donor caps (trusted peer safety).
///
/// The donor donates *up to* `max_cores`/`max_ram_mb`; slots are bounded by
/// the same per-job minima as the local formula and never drop below 1
/// when at least one slot was available.
pub fn apply_donor_caps(slots: u32, max_cores: u32, max_ram_mb: u64) -> u32 {
    if slots == 0 {
        return 0;
    }
    let cpu_bound = ((max_cores as f64) / crate::governor::topology::JOB_MIN_CORES).floor() as u32;
    let mem_bound = (max_ram_mb / crate::governor::topology::JOB_MIN_MEM_MB) as u32;
    slots.min(cpu_bound.max(1)).min(mem_bound.max(1))
}

/// Maximum concurrent peer jobs from donor caps alone (load-unaware).
pub fn peer_max_jobs(max_cores: u32, max_ram_mb: u64) -> u32 {
    apply_donor_caps(u32::MAX, max_cores, max_ram_mb)
}

/// Parse per-job hardware minimums from workflow labels (`cpu-N`,
/// `ram-Ngb` per spec §5.2). Malformed entries impose no requirement.
/// (Legacy lenient shape; [`parse_job_requirements`] is the strict
/// superset for routing and admission.)
pub fn parse_job_minimums(labels: &[String]) -> (f64, u64) {
    let mut cores = 0.0f64;
    let mut ram_mb = 0u64;
    for label in labels {
        let text = label.trim().to_ascii_lowercase();
        if let Some(n) = text.strip_prefix("cpu-") {
            if let Ok(v) = n.parse::<f64>() {
                if v > 0.0 {
                    cores = cores.max(v);
                }
            }
        } else if let Some(n) = text.strip_prefix("ram-").and_then(|s| s.strip_suffix("gb")) {
            if let Ok(gb) = n.parse::<u64>() {
                ram_mb = ram_mb.max(gb.saturating_mul(1024));
            }
        }
    }
    (cores, ram_mb)
}

/// How the scheduler chooses among qualifying candidates
/// (devices on one host, nodes across the fleet). Serializes as
/// kebab-case (`best-fit`, `max-headroom`, `local-first`) for
/// config files, CLI flags, and JSON output.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SelectionPolicy {
    /// Lowest-qualifying candidate first: small jobs leave big
    /// cards and big nodes free. The default everywhere.
    #[default]
    BestFit,
    /// Roomiest candidate first: pack onto the largest headroom.
    MaxHeadroom,
    /// Prefer the local node whenever it qualifies, else fall
    /// back to best-fit across peers. (On a single host there is
    /// no local/remote axis, so device picks match `BestFit`.)
    LocalFirst,
}

impl SelectionPolicy {
    /// Parse a policy name (`best-fit`, `max-headroom`,
    /// `local-first`, case-insensitive); anything else errors for
    /// fail-closed CLI/config handling.
    pub fn parse(name: &str) -> Result<Self, String> {
        match name.trim().to_ascii_lowercase().as_str() {
            "best-fit" | "bestfit" | "best_fit" => Ok(Self::BestFit),
            "max-headroom" | "maxheadroom" | "max_headroom" => Ok(Self::MaxHeadroom),
            "local-first" | "localfirst" | "local_first" => Ok(Self::LocalFirst),
            other => Err(format!("unknown selection policy: '{other}'")),
        }
    }

    /// Canonical kebab-case name for help text and JSON output.
    pub fn name(self) -> &'static str {
        match self {
            Self::BestFit => "best-fit",
            Self::MaxHeadroom => "max-headroom",
            Self::LocalFirst => "local-first",
        }
    }
}

/// Structured job hardware requirements: numeric floors plus
/// must-have capability tokens.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct JobRequirements {
    pub min_cores: f64,
    pub min_ram_mb: u64,
    /// 0 = no accelerator need (plain CPU job).
    pub min_vram_mb: u64,
    /// Required tokens, subset of `gpu/cuda/metal/rocm/kvm`.
    pub capabilities: Vec<String>,
    /// Normalized `gpu-<sku>` pin (`None` = any qualifying
    /// device). Hosts and peers without a matching sensed SKU
    /// refuse the job.
    pub gpu_sku: Option<String>,
    /// `gpu-count-N` multi-card pin (`None` = one card). Hosts
    /// and peers with fewer than N qualifying cards refuse the
    /// job (fail closed, never a smaller pin).
    pub gpu_count: Option<u32>,
    /// Per-job policy override (`None` = fleet default).
    pub selection_policy: Option<SelectionPolicy>,
    /// Pinned node id from a `node-<id>` label (`None` = any
    /// qualifying node). Empty ids never parse.
    pub preferred_node: Option<String>,
}

impl JobRequirements {
    /// True when `host` fits this job: every required token
    /// present and VRAM at or above the floor (`None` host VRAM
    /// only satisfies a zero floor — GPU jobs fail closed on
    /// unknown VRAM, CPU jobs never notice it).
    /// True when the job needs an accelerator: a VRAM floor, a
    /// `gpu-<sku>` pin, or any non-`kvm` capability token.
    /// CPU-only and KVM-only jobs are exempt from all VRAM gating.
    pub fn requires_accelerator(&self) -> bool {
        self.min_vram_mb > 0
            || self.gpu_sku.is_some()
            || self.capabilities.iter().any(|t| t != "kvm")
    }

    /// VRAM floor for authorization: the declared minimum, or 1MB
    /// for capability-only accelerator jobs (a bare `gpu` label
    /// must not match a zero-VRAM host).
    pub fn effective_min_vram_mb(&self) -> u64 {
        if self.requires_accelerator() {
            self.min_vram_mb.max(1)
        } else {
            0
        }
    }

    /// Pinned card count for authorization: the `gpu-count-N`
    /// pin for accelerator jobs (`None` = one card), zero for
    /// CPU/KVM-only jobs (which never pin a device).
    pub fn effective_gpu_count(&self) -> u32 {
        if self.requires_accelerator() {
            self.gpu_count.unwrap_or(1)
        } else {
            0
        }
    }

    /// Donor-quota charge for authorization: each pinned card
    /// charges a full floor, so a `gpu-count-N` job charges Nx
    /// against the cross-device donor cap; dual-vendor jobs pin
    /// N cards on TWO sides and charge 2Nx. Saturates (never
    /// wraps past the cap into a smaller charge).
    pub fn donor_quota_vram_mb(&self) -> u64 {
        let needed = self.effective_min_vram_mb();
        let per_side = needed.saturating_mul(u64::from(self.effective_gpu_count()));
        let dual = self.capabilities.iter().any(|t| t == "cuda")
            && self.capabilities.iter().any(|t| t == "rocm");
        if dual {
            per_side.saturating_mul(2)
        } else {
            per_side
        }
    }

    pub fn satisfied_by(&self, host: &crate::governor::vram::HostCapabilities) -> bool {
        if !self
            .capabilities
            .iter()
            .all(|token| host.capabilities.iter().any(|have| have == token))
        {
            return false;
        }
        let need = self.effective_min_vram_mb();
        // Zero floors (CPU/KVM-only) never need a device; anything
        // else must pin the full effective card count (SKU pins
        // restrict to matching sensed devices; fewer than N
        // qualifying cards fails closed, never a smaller pin).
        if need == 0 {
            return true;
        }
        !host
            .pick_n_devices_with_policy(
                &self.capabilities,
                need,
                self.effective_gpu_count(),
                SelectionPolicy::default(),
                self.gpu_sku.as_deref(),
            )
            .is_empty()
    }
}

/// Parse labels into [`JobRequirements`]: `cpu-N`, `ram-Ngb`,
/// `gpu`, `cuda`, `metal`, `rocm`, `kvm`, bare `vram` (any VRAM),
/// `vram-Ngb`/`vram-Nmb`, `gpu-<sku>` pins (`gpu-h100`,
/// `gpu-rtx-pro-6000`, `gpu-4090`, ...), `policy-best-fit` /
/// `policy-max-headroom` / `policy-local-first` overrides, and
/// `node-<id>` pins. Standard scheduling labels (`self-hosted`,
/// `linux`, `macos`, `windows`, `x64`, `arm64`, `runner`,
/// anything unrecognized) never block; malformed resource tokens
/// (`vram-0`, `vram-bad`, unknown `gpu-*` suffixes, malformed
/// `gpu-count` forms, unknown `policy-*` suffixes, bare `node-`)
/// fail closed.
pub fn parse_job_requirements(labels: &[String]) -> Result<JobRequirements, String> {
    const KNOWN_GPU_SUFFIXES: [&str; 4] = ["gpu", "cuda", "metal", "rocm"];
    let mut req = JobRequirements::default();
    for label in labels {
        let text = label.trim().to_ascii_lowercase();
        if let Some(n) = text.strip_prefix("cpu-") {
            if let Ok(v) = n.parse::<f64>() {
                if v > 0.0 {
                    req.min_cores = req.min_cores.max(v);
                }
            }
            continue;
        }
        if let Some(n) = text.strip_prefix("ram-").and_then(|s| s.strip_suffix("gb")) {
            if let Ok(gb) = n.parse::<u64>() {
                req.min_ram_mb = req.min_ram_mb.max(gb.saturating_mul(1024));
            }
            continue;
        }
        if text == "vram" {
            req.min_vram_mb = req.min_vram_mb.max(1);
            require_token(&mut req.capabilities, "gpu");
            continue;
        }
        if let Some(rest) = text.strip_prefix("vram-") {
            let mb = if let Some(n) = rest.strip_suffix("gb") {
                n.parse::<u64>()
                    .map(|gb| gb.saturating_mul(1024))
                    .map_err(|_| format!("malformed vram label: '{label}'"))?
            } else if let Some(n) = rest.strip_suffix("mb") {
                n.parse::<u64>()
                    .map_err(|_| format!("malformed vram label: '{label}'"))?
            } else {
                return Err(format!("malformed vram label: '{label}'"));
            };
            if mb == 0 {
                return Err(format!("malformed vram label: '{label}'"));
            }
            req.min_vram_mb = req.min_vram_mb.max(mb);
            require_token(&mut req.capabilities, "gpu");
            continue;
        }
        if text == "kvm" {
            require_token(&mut req.capabilities, "kvm");
            continue;
        }
        if KNOWN_GPU_SUFFIXES.contains(&text.as_str()) {
            require_token(&mut req.capabilities, text.as_str());
            continue;
        }
        // `gpu-count-N` MUST parse before the `gpu-<sku>` arm
        // below (`count-2` is not a SKU): N >= 1 pins that many
        // cards and implies the `gpu` token, exactly like a SKU
        // pin. Bare `gpu-count`, `gpu-count-0`, and non-numeric
        // suffixes fail closed.
        if text == "gpu-count" {
            return Err(format!("malformed gpu count: '{label}'"));
        }
        if let Some(n) = text.strip_prefix("gpu-count-") {
            let count: u32 = n
                .parse()
                .ok()
                .filter(|count| *count >= 1)
                .ok_or_else(|| format!("malformed gpu count: '{label}'"))?;
            req.gpu_count = Some(req.gpu_count.unwrap_or(0).max(count));
            require_token(&mut req.capabilities, "gpu");
            continue;
        }
        if let Some(sku) = text.strip_prefix("gpu-") {
            let slug = crate::governor::vram::normalize_gpu_sku(sku)
                .ok_or_else(|| format!("unknown gpu capability: '{label}'"))?;
            req.gpu_sku = Some(slug);
            require_token(&mut req.capabilities, "gpu");
            continue;
        }
        if let Some(policy) = text.strip_prefix("policy-") {
            req.selection_policy = Some(
                SelectionPolicy::parse(policy)
                    .map_err(|_| format!("unknown selection policy: '{label}'"))?,
            );
            continue;
        }
        if let Some(node) = text.strip_prefix("node-") {
            if node.is_empty() {
                return Err(format!("malformed node pin: '{label}'"));
            }
            req.preferred_node = Some(node.to_string());
            continue;
        }
        // Anything else (standard scheduling labels, team tags,
        // unknown spellings) never blocks routing.
    }
    Ok(req)
}

/// Push a capability token once (deduped, order-stable).
fn require_token(tokens: &mut Vec<String>, token: &str) {
    if !tokens.iter().any(|t| t == token) {
        tokens.push(token.to_string());
    }
}

/// Parse announced `gpu-sku:<slug>` tokens back into slugs
/// (lowercased, non-empty, deduped, sorted). Lenient by design:
/// malformed tokens drop, since these are peer-claimed routing
/// hints re-verified live at admission.
pub fn skus_from_tokens(capabilities: &[String]) -> Vec<String> {
    let mut skus: Vec<String> = capabilities
        .iter()
        .filter_map(|token| token.strip_prefix("gpu-sku:"))
        .map(|slug| slug.trim().to_ascii_lowercase())
        .filter(|slug| !slug.is_empty())
        .collect();
    skus.sort();
    skus.dedup();
    skus
}

/// Parse an announced `gpu-count:<N>` token back into its count
/// (the max valid N >= 1; `None` when no valid token is
/// present). Lenient by design, like [`skus_from_tokens`]:
/// malformed tokens drop, since these are peer-claimed routing
/// hints re-verified live at admission.
pub fn gpu_count_from_tokens(capabilities: &[String]) -> Option<u32> {
    capabilities
        .iter()
        .filter_map(|token| token.strip_prefix("gpu-count:"))
        .filter_map(|n| n.trim().parse::<u32>().ok())
        .filter(|n| *n >= 1)
        .max()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_yields_valid_32_byte_keys() {
        let keys = generate_keypair();
        assert!(decode_key(&keys.private_b64).is_ok());
        assert!(decode_key(&keys.public_b64).is_ok());
        assert_ne!(generate_keypair().public_b64, keys.public_b64);
        assert!(valid_public_key(&keys.public_b64));
        assert!(!valid_public_key("not-a-key"));
        assert!(!valid_public_key(""));
    }

    #[test]
    fn config_renders_keepalive_and_endpoint() {
        let config = render_config("PRIV", "PUB", &["10.9.0.2/32"], Some("1.2.3.4:51820"), 25);
        assert!(config.contains("PrivateKey = PRIV"));
        assert!(config.contains("PublicKey = PUB"));
        assert!(config.contains("PersistentKeepalive = 25"));
        assert!(config.contains("Endpoint = 1.2.3.4:51820"));
    }

    #[test]
    fn donor_caps_clamp_slots() {
        assert_eq!(apply_donor_caps(4, 4, 8192), 2);
        assert_eq!(apply_donor_caps(4, 64, 1_000_000), 4);
        assert_eq!(apply_donor_caps(4, 1, 1024), 1);
        assert_eq!(apply_donor_caps(0, 4, 8192), 0);
    }

    #[test]
    fn label_minimums_parse_and_ignore_garbage() {
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(parse_job_minimums(&labels(&["cpu-4"])), (4.0, 0));
        assert_eq!(parse_job_minimums(&labels(&["ram-8gb"])), (0.0, 8192));
        assert_eq!(
            parse_job_minimums(&labels(&["self-hosted", "cpu-2", "ram-4gb"])),
            (2.0, 4096)
        );
        // Case-insensitive; max wins; garbage imposes nothing.
        assert_eq!(
            parse_job_minimums(&labels(&["CPU-2", "cpu-6", "RAM-1GB"])),
            (6.0, 1024)
        );
        assert_eq!(
            parse_job_minimums(&labels(&["cpu-x", "cpu-0", "ram-", "ram-4mb", "runner"])),
            (0.0, 0)
        );
        assert_eq!(peer_max_jobs(4, 8192), 2);
        assert_eq!(peer_max_jobs(64, 1_000_000), 42);
    }

    #[test]
    fn label_requirements_parse_gpu_vram_kvm() {
        use crate::governor::vram::{DeviceId, HostCapabilities, VramSample};
        let cuda_sample = || {
            vec![VramSample {
                id: DeviceId::Cuda(0),
                total_mb: 24576,
                free_mb: Some(20000),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            }]
        };
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // Full requirement: floors plus deduped tokens.
        let req = parse_job_requirements(&labels(&[
            "self-hosted",
            "linux",
            "x64",
            "runner",
            "cpu-4",
            "ram-8gb",
            "gpu",
            "cuda",
            "vram-24gb",
            "kvm",
        ]))
        .unwrap();
        assert_eq!(req.min_cores, 4.0);
        assert_eq!(req.min_ram_mb, 8192);
        assert_eq!(req.min_vram_mb, 24576);
        assert_eq!(req.capabilities, vec!["gpu", "cuda", "kvm"]);
        // Suffix units, bare vram, case-insensitivity, max-wins.
        let req = parse_job_requirements(&labels(&["VRAM-512MB", "vram-2gb", "ROCM"])).unwrap();
        assert_eq!(req.min_vram_mb, 2048);
        assert_eq!(req.capabilities, vec!["gpu", "rocm"]);
        let req = parse_job_requirements(&labels(&["vram"])).unwrap();
        assert_eq!(req.min_vram_mb, 1);
        // Malformed resource tokens fail closed.
        for bad in [
            "vram-0", "vram-0gb", "vram-bad", "vram-8", "gpu-tpu", "gpu-",
        ] {
            assert!(
                parse_job_requirements(&labels(&[bad])).is_err(),
                "{bad} must fail closed"
            );
        }
        // Unknown scheduling labels never block.
        let req = parse_job_requirements(&labels(&["ubuntu-latest", "team-foo"])).unwrap();
        assert_eq!(req, JobRequirements::default());
        // Host satisfaction: tokens subset + VRAM floor; unknown
        // host VRAM only satisfies a zero floor.
        let host = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(24576),
            vram_free_mb: Some(20000),
            cuda_devices: cuda_sample(),
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        let gpu_job = parse_job_requirements(&labels(&["gpu", "vram-8gb"])).unwrap();
        assert!(gpu_job.satisfied_by(&host));
        let cpu_job = parse_job_requirements(&labels(&["cpu-2"])).unwrap();
        assert!(cpu_job.satisfied_by(&host));
        assert!(cpu_job.satisfied_by(&HostCapabilities::default()));
        assert!(!gpu_job.satisfied_by(&HostCapabilities::default()));
        let rocm_job = parse_job_requirements(&labels(&["rocm"])).unwrap();
        assert!(!rocm_job.satisfied_by(&host));
        let big_job = parse_job_requirements(&labels(&["vram-48gb"])).unwrap();
        assert!(!big_job.satisfied_by(&host));
        // Backpressure parity: plenty total, too little free.
        let tight = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(24576),
            vram_free_mb: Some(1024),
            cuda_devices: Vec::new(),
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string()],
        };
        assert!(!gpu_job.satisfied_by(&tight));
        assert!(cpu_job.satisfied_by(&tight));
        // Accelerator detection: vram floors and non-kvm tokens
        // need hardware; cpu-only and kvm-only jobs never do.
        assert!(gpu_job.requires_accelerator());
        assert!(!cpu_job.requires_accelerator());
        let kvm_job = parse_job_requirements(&labels(&["kvm"])).unwrap();
        assert!(!kvm_job.requires_accelerator());
        assert_eq!(gpu_job.effective_min_vram_mb(), 8192);
        let bare_gpu = parse_job_requirements(&labels(&["gpu"])).unwrap();
        assert!(bare_gpu.requires_accelerator());
        assert_eq!(bare_gpu.effective_min_vram_mb(), 1);
        assert_eq!(cpu_job.effective_min_vram_mb(), 0);
        // Bare-gpu jobs refuse zero-VRAM hosts (the 1MB floor).
        let no_vram = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(0),
            vram_free_mb: Some(0),
            cuda_devices: Vec::new(),
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string()],
        };
        assert!(!bare_gpu.satisfied_by(&no_vram));
        // Total-known-free-unknown (macOS proxy) satisfies.
        let proxied = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(24576),
            vram_free_mb: None,
            cuda_devices: Vec::new(),
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "metal".to_string()],
        };
        let metal_job = parse_job_requirements(&labels(&["metal", "vram-8gb"])).unwrap();
        assert!(metal_job.satisfied_by(&proxied));
    }

    #[test]
    fn vendor_jobs_authorize_against_their_own_vram() {
        use crate::governor::vram::{DeviceId, HostCapabilities, VramSample};
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // Mixed box: 8GB NVIDIA + 24GB AMD (32GB aggregate).
        let mixed = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(32768),
            vram_free_mb: Some(28672),
            cuda_devices: vec![VramSample {
                id: DeviceId::Cuda(0),
                total_mb: 8192,
                free_mb: Some(8192),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            }],
            rocm_devices: vec![VramSample {
                id: DeviceId::Rocm("card0".to_string()),
                total_mb: 24576,
                free_mb: Some(20480),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            }],
            rocm_ordinals: vec!["card0".to_string()],
            capabilities: vec!["gpu".to_string(), "cuda".to_string(), "rocm".to_string()],
        };
        let cuda_big = parse_job_requirements(&labels(&["cuda", "vram-16gb"])).unwrap();
        let rocm_big = parse_job_requirements(&labels(&["rocm", "vram-16gb"])).unwrap();
        assert!(!cuda_big.satisfied_by(&mixed));
        assert!(rocm_big.satisfied_by(&mixed));
        // cuda token with unsensed cuda VRAM (broken NVML beside an
        // AMD sample) fails closed despite the fat aggregate.
        let cuda_blind = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(24576),
            vram_free_mb: Some(20480),
            cuda_devices: Vec::new(),
            rocm_devices: vec![VramSample {
                id: DeviceId::Rocm("card0".to_string()),
                total_mb: 24576,
                free_mb: Some(20480),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            }],
            rocm_ordinals: vec!["card0".to_string()],
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        assert!(!cuda_big.satisfied_by(&cuda_blind));
        // Backpressure still bites per vendor: plenty of cuda
        // total, too little cuda free.
        let cuda_tight = HostCapabilities {
            generic_devices: Vec::new(),
            cuda_devices: vec![VramSample {
                id: DeviceId::Cuda(0),
                total_mb: 24576,
                free_mb: Some(1024),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            }],
            ..mixed.clone()
        };
        let cuda_small = parse_job_requirements(&labels(&["cuda", "vram-8gb"])).unwrap();
        assert!(!cuda_small.satisfied_by(&cuda_tight));
        // CPU jobs never notice any of it.
        let cpu_job = parse_job_requirements(&labels(&["cpu-2"])).unwrap();
        assert!(cpu_job.satisfied_by(&mixed));
        assert!(cpu_job.satisfied_by(&cuda_blind));
    }

    #[test]
    fn donor_quota_doubles_for_dual_vendor_jobs() {
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let dual = parse_job_requirements(&labels(&["cuda", "rocm", "vram-8gb"])).unwrap();
        assert_eq!(dual.effective_min_vram_mb(), 8192);
        assert_eq!(dual.donor_quota_vram_mb(), 16384);
        let single = parse_job_requirements(&labels(&["cuda", "vram-8gb"])).unwrap();
        assert_eq!(single.donor_quota_vram_mb(), 8192);
        let cpu = parse_job_requirements(&labels(&["cpu-2"])).unwrap();
        assert_eq!(cpu.donor_quota_vram_mb(), 0);
    }

    #[test]
    fn two_small_cards_refuse_oversized_bare_gpu_job() {
        use crate::governor::vram::{DeviceId, HostCapabilities, VramSample};
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // Two 8GB cards (16GB aggregate): a bare 12GB job fits no
        // single card, so the Shared fallback stays shut.
        let host = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(16384),
            vram_free_mb: Some(16384),
            cuda_devices: vec![
                VramSample {
                    id: DeviceId::Cuda(0),
                    total_mb: 8192,
                    free_mb: Some(8192),
                    product_name: None,
                    gpu_sku: None,
                    compute_cap: None,
                },
                VramSample {
                    id: DeviceId::Cuda(1),
                    total_mb: 8192,
                    free_mb: Some(8192),
                    product_name: None,
                    gpu_sku: None,
                    compute_cap: None,
                },
            ],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        let big = parse_job_requirements(&labels(&["gpu", "vram-12gb"])).unwrap();
        assert!(!big.satisfied_by(&host));
        // ...while an 8GB job still pins one card.
        let fits = parse_job_requirements(&labels(&["gpu", "vram-8gb"])).unwrap();
        assert!(fits.satisfied_by(&host));
    }

    #[test]
    fn two_sessions_complete_handshake_in_memory() {
        let alice_keys = generate_keypair();
        let bob_keys = generate_keypair();
        let mut alice =
            WireGuardSession::new(&alice_keys.private_b64, &bob_keys.public_b64, 25).unwrap();
        let mut bob =
            WireGuardSession::new(&bob_keys.private_b64, &alice_keys.public_b64, 25).unwrap();

        // Alice -> Bob: initiation; Bob -> Alice: response.
        let init = alice.initiate_handshake().unwrap();
        assert!(!init.is_empty());
        let reply = bob.handle_datagram(None, &init);
        let SessionEvent::Reply(response) = reply else {
            panic!("expected handshake response, got {reply:?}");
        };
        // Alice consumes the response (may emit keepalive/data quietly).
        let _ = alice.handle_datagram(None, &response);

        // Encrypted round trip: inner packet must be a plausible IPv4
        // datagram (>= 20-byte header, total-length field set).
        let inner = vec![
            0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 10, 9, 0, 2, 10, 9, 0, 1,
        ];
        let sealed = alice.encrypt(&inner).unwrap();
        assert!(!sealed.is_empty());
        let event = bob.handle_datagram(None, &sealed);
        assert_eq!(event, SessionEvent::ToTunnel(inner));
    }

    /// Drive a full handshake by shuttling single datagrams, as the pump does.
    fn establish(a: &mut WireGuardSession, b: &mut WireGuardSession) {
        let init = a.initiate_handshake().unwrap();
        let reply = b.handle_datagram(None, &init);
        let SessionEvent::Reply(response) = reply else {
            panic!("expected handshake response, got {reply:?}");
        };
        // Initiator consumes the response (emits a keepalive) and the
        // responder acks it quietly; both sides are established after.
        if let SessionEvent::Reply(keepalive) = a.handle_datagram(None, &response) {
            let _ = b.handle_datagram(None, &keepalive);
        }
        while a.poll_outgoing().is_some() {}
        while b.poll_outgoing().is_some() {}
    }

    #[test]
    fn large_datagram_decapsulates_past_two_kib() {
        let alice_keys = generate_keypair();
        let bob_keys = generate_keypair();
        let mut alice =
            WireGuardSession::new(&alice_keys.private_b64, &bob_keys.public_b64, 0).unwrap();
        let mut bob =
            WireGuardSession::new(&bob_keys.private_b64, &alice_keys.public_b64, 0).unwrap();
        establish(&mut alice, &mut bob);
        let mut inner = vec![0x45u8; 3000];
        let len = u16::try_from(inner.len()).unwrap().to_be_bytes();
        inner[2] = len[0];
        inner[3] = len[1];
        let sealed = alice.encrypt(&inner).unwrap();
        assert!(
            sealed.len() > WG_BUF_SIZE,
            "sealed datagram is only {} bytes",
            sealed.len()
        );
        assert_eq!(
            bob.handle_datagram(None, &sealed),
            SessionEvent::ToTunnel(inner)
        );
    }

    #[test]
    fn dplpmtud_acks_timeouts_and_emtu() {
        let t0 = std::time::Instant::now();
        let mut state = DplpmtudState::new();
        assert_eq!(state.phase(), PlpmtuPhase::Base);
        assert_eq!(state.confirmed_mtu(), PMTU_BASE);
        state.on_probe_ack(PMTU_BASE, t0);
        assert_eq!(state.phase(), PlpmtuPhase::Searching);
        assert!(state.next_probe_size() > PMTU_BASE);
        state.on_probe_timeout(t0);
        state.on_probe_timeout(t0);
        assert_ne!(state.phase(), PlpmtuPhase::SearchComplete);
        state.on_probe_timeout(t0);
        assert_eq!(state.phase(), PlpmtuPhase::SearchComplete);
        assert_eq!(state.next_probe_size(), PMTU_BASE);

        let mut grown = DplpmtudState::new();
        grown.on_probe_ack(1300, t0);
        grown.on_emtu_too_big(t0);
        assert_eq!(grown.confirmed_mtu(), 1300);
        assert_eq!(grown.phase(), PlpmtuPhase::Searching);
        assert_eq!(grown.next_probe_size(), 1300);

        let mut base = DplpmtudState::new();
        base.on_emtu_too_big(t0);
        assert_eq!(base.phase(), PlpmtuPhase::Error);
    }

    #[test]
    fn queued_payload_flushes_after_handshake() {
        let alice_keys = generate_keypair();
        let bob_keys = generate_keypair();
        let mut alice =
            WireGuardSession::new(&alice_keys.private_b64, &bob_keys.public_b64, 25).unwrap();
        let mut bob =
            WireGuardSession::new(&bob_keys.private_b64, &alice_keys.public_b64, 25).unwrap();

        // Encrypt before any handshake: boringtun queues the payload and
        // returns initiation bytes instead of failing.
        let inner = vec![
            0x45, 0, 0, 24, 0, 0, 0, 0, 64, 253, 0, 0, 10, 9, 0, 1, 10, 9, 0, 2, 1, 2, 3, 4,
        ];
        let first = alice.encrypt(&inner).unwrap();
        assert!(!first.is_empty());

        // Complete the handshake through the queued initiation.
        let reply = bob.handle_datagram(None, &first);
        let SessionEvent::Reply(response) = reply else {
            panic!("expected handshake response, got {reply:?}");
        };
        let _ = alice.handle_datagram(None, &response);

        // The queued payload flushes as its own datagram (never glued):
        // first byte 4 marks a WireGuard transport-data message.
        let flushed = alice.poll_outgoing().expect("queued payload lost");
        assert_eq!(flushed[0], 4);
        let event = bob.handle_datagram(None, &flushed);
        assert_eq!(event, SessionEvent::ToTunnel(inner));
        assert!(alice.poll_outgoing().is_none());
    }

    #[test]
    fn undecryptable_datagrams_are_invalid_not_quiet() {
        let alice_keys = generate_keypair();
        let bob_keys = generate_keypair();
        let mut alice =
            WireGuardSession::new(&alice_keys.private_b64, &bob_keys.public_b64, 25).unwrap();
        let mut bob =
            WireGuardSession::new(&bob_keys.private_b64, &alice_keys.public_b64, 25).unwrap();
        establish(&mut alice, &mut bob);

        // A data packet fed to a session with no handshake state cannot
        // decrypt: Invalid is how the pump routes across sessions.
        // (Handshake initiations are structurally accepted by any
        // session by Noise design, so routing keys off data + address.)
        let mut stranger =
            WireGuardSession::new(&bob_keys.private_b64, &alice_keys.public_b64, 25).unwrap();
        let inner = vec![
            0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 10, 9, 0, 2, 10, 9, 0, 1,
        ];
        let sealed = alice.encrypt(&inner).unwrap();
        assert_eq!(
            stranger.handle_datagram(None, &sealed),
            SessionEvent::Invalid
        );
        // Garbage is invalid too.
        assert_eq!(
            bob.handle_datagram(None, b"\xff\x00garbage"),
            SessionEvent::Invalid
        );
    }

    #[test]
    fn node_identity_round_trips_through_config() {
        let mut config = crate::config::RunnerConfig::default();
        let first = ensure_node_keypair(&mut config).unwrap();
        assert!(config.mesh.node_key.is_some());
        let second = ensure_node_keypair(&mut config).unwrap();
        assert_eq!(first, second);

        config.mesh.node_key = Some("definitely-not-base64!!!".to_string());
        assert!(ensure_node_keypair(&mut config).is_err());
    }

    fn sku_labels(labels: &[&str]) -> Vec<String> {
        labels.iter().map(|label| label.to_string()).collect()
    }

    #[test]
    fn selection_policy_parses_names_and_names_round_trip() {
        assert_eq!(SelectionPolicy::default(), SelectionPolicy::BestFit);
        for (name, want) in [
            ("best-fit", SelectionPolicy::BestFit),
            ("Best-Fit", SelectionPolicy::BestFit),
            ("max-headroom", SelectionPolicy::MaxHeadroom),
            ("MAX-HEADROOM", SelectionPolicy::MaxHeadroom),
            ("local-first", SelectionPolicy::LocalFirst),
            ("Local-First", SelectionPolicy::LocalFirst),
        ] {
            let parsed = SelectionPolicy::parse(name).unwrap();
            assert_eq!(parsed, want, "{name}");
            assert_eq!(SelectionPolicy::parse(parsed.name()).unwrap(), want);
        }
        assert!(SelectionPolicy::parse("round-robin").is_err());
        assert!(SelectionPolicy::parse("").is_err());
        // Serde spells kebab-case for config and JSON.
        assert_eq!(
            serde_json::to_value(SelectionPolicy::MaxHeadroom).unwrap(),
            serde_json::json!("max-headroom")
        );
        assert_eq!(
            serde_json::from_value::<SelectionPolicy>(serde_json::json!("local-first")).unwrap(),
            SelectionPolicy::LocalFirst
        );
    }

    #[test]
    fn gpu_sku_labels_pin_and_imply_gpu() {
        for (label, want) in [
            ("gpu-h100", "h100"),
            ("gpu-rtx-pro-6000", "rtx-pro-6000"),
            ("gpu-a100", "a100"),
            ("gpu-5090", "rtx-5090"),
            ("gpu-rtx-5090", "rtx-5090"),
            ("gpu-4090", "rtx-4090"),
            ("gpu-l4", "l4"),
            ("gpu-t4", "t4"),
            ("gpu-gb200", "gb200"),
            ("gpu-mi325x", "mi325x"),
            ("gpu-max-1550", "max-1550"),
            ("gpu-generic-intel", "generic-intel"),
        ] {
            let req = parse_job_requirements(&sku_labels(&["self-hosted", label])).unwrap();
            assert_eq!(req.gpu_sku.as_deref(), Some(want), "{label}");
            assert!(req.capabilities.contains(&"gpu".to_string()), "{label}");
            assert!(req.requires_accelerator(), "{label}");
            // A bare pin still floors at 1 MB (any VRAM), never 0.
            assert_eq!(req.effective_min_vram_mb(), 1, "{label}");
        }
    }

    #[test]
    fn unknown_gpu_policy_and_node_tokens_fail_closed() {
        for label in [
            "gpu-tpu",
            "gpu-",
            "gpu-generic",
            "gpu-max-q",
            "policy-round-robin",
            "policy-",
            "node-",
        ] {
            let err = parse_job_requirements(&sku_labels(&[label])).unwrap_err();
            assert!(!err.is_empty(), "{label}");
        }
        // The pre-S unknown-suffix arm still reports gpu capabilities.
        let err = parse_job_requirements(&sku_labels(&["gpu-tpu"])).unwrap_err();
        assert!(err.contains("unknown gpu capability"), "{err}");
    }

    #[test]
    fn policy_and_node_labels_parse() {
        let req = parse_job_requirements(&sku_labels(&["policy-max-headroom"])).unwrap();
        assert_eq!(req.selection_policy, Some(SelectionPolicy::MaxHeadroom));
        let req = parse_job_requirements(&sku_labels(&["policy-local-first"])).unwrap();
        assert_eq!(req.selection_policy, Some(SelectionPolicy::LocalFirst));
        let req = parse_job_requirements(&sku_labels(&["policy-best-fit"])).unwrap();
        assert_eq!(req.selection_policy, Some(SelectionPolicy::BestFit));
        // Policy labels alone never imply an accelerator.
        assert!(!req.requires_accelerator());
        let req = parse_job_requirements(&sku_labels(&["node-gpu-rack-3"])).unwrap();
        assert_eq!(req.preferred_node.as_deref(), Some("gpu-rack-3"));
        assert!(!req.requires_accelerator());
        // Combined: a pinned GPU job with an explicit policy.
        let req = parse_job_requirements(&sku_labels(&[
            "gpu-h100",
            "vram-40gb",
            "policy-local-first",
        ]))
        .unwrap();
        assert_eq!(req.gpu_sku.as_deref(), Some("h100"));
        assert_eq!(req.min_vram_mb, 40960);
        assert_eq!(req.selection_policy, Some(SelectionPolicy::LocalFirst));
    }

    #[test]
    fn skus_from_tokens_parses_leniently() {
        assert_eq!(
            skus_from_tokens(&sku_labels(&["gpu", "gpu-sku:h100", "gpu-sku:t4", "cuda"])),
            vec!["h100".to_string(), "t4".to_string()]
        );
        // Malformed tokens drop; casing normalizes; dupes collapse.
        assert_eq!(
            skus_from_tokens(&sku_labels(&[
                "gpu-sku:",
                "gpu-sku:H100",
                "gpu-sku:h100",
                "gpu"
            ])),
            vec!["h100".to_string()]
        );
        assert!(skus_from_tokens(&sku_labels(&["gpu", "cuda"])).is_empty());
    }

    #[test]
    fn gpu_count_labels_parse_and_imply_gpu() {
        // `gpu-count-N` pins N cards and implies the `gpu` token.
        let req = parse_job_requirements(&sku_labels(&["gpu-count-2", "vram-8gb"])).unwrap();
        assert_eq!(req.gpu_count, Some(2));
        assert_eq!(req.effective_gpu_count(), 2);
        assert!(req.requires_accelerator());
        assert!(req.capabilities.iter().any(|t| t == "gpu"));
        // Bare `gpu-count-2` (no vram floor) is still a GPU job.
        let bare = parse_job_requirements(&sku_labels(&["gpu-count-2"])).unwrap();
        assert_eq!(bare.effective_gpu_count(), 2);
        assert_eq!(bare.effective_min_vram_mb(), 1);
        // Repeated pins take the max; unset means one card.
        let multi =
            parse_job_requirements(&sku_labels(&["gpu-count-2", "gpu-count-4", "gpu"])).unwrap();
        assert_eq!(multi.gpu_count, Some(4));
        let single = parse_job_requirements(&sku_labels(&["gpu", "vram-8gb"])).unwrap();
        assert_eq!(single.gpu_count, None);
        assert_eq!(single.effective_gpu_count(), 1);
        let cpu = parse_job_requirements(&sku_labels(&["cpu-2"])).unwrap();
        assert_eq!(cpu.effective_gpu_count(), 0);
    }

    #[test]
    fn malformed_gpu_count_labels_fail_closed() {
        for bad in [
            "gpu-count",
            "gpu-count-0",
            "gpu-count-bad",
            "gpu-count-",
            "gpu-count-2x",
            "gpu-count--2",
        ] {
            let err = parse_job_requirements(&sku_labels(&[bad])).unwrap_err();
            assert!(err.contains("gpu count"), "{bad}: {err}");
        }
    }

    #[test]
    fn donor_quota_scales_with_card_count() {
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // Single-card behavior unchanged (2x iff dual-vendor).
        let single = parse_job_requirements(&labels(&["cuda", "vram-8gb"])).unwrap();
        assert_eq!(single.donor_quota_vram_mb(), 8192);
        // Nx per side; dual-vendor 2Nx.
        let pair = parse_job_requirements(&labels(&["cuda", "vram-8gb", "gpu-count-2"])).unwrap();
        assert_eq!(pair.donor_quota_vram_mb(), 16384);
        let dual =
            parse_job_requirements(&labels(&["cuda", "rocm", "vram-8gb", "gpu-count-2"])).unwrap();
        assert_eq!(dual.donor_quota_vram_mb(), 32768);
    }

    #[test]
    fn gpu_count_from_tokens_parses_leniently() {
        assert_eq!(
            gpu_count_from_tokens(&sku_labels(&["gpu", "gpu-count:2", "cuda"])),
            Some(2)
        );
        // Malformed and zero tokens drop; dupes take the max.
        assert_eq!(
            gpu_count_from_tokens(&sku_labels(&[
                "gpu-count:0",
                "gpu-count:bad",
                "gpu-count:",
                "gpu-count:2",
                "gpu-count:4",
            ])),
            Some(4)
        );
        assert_eq!(gpu_count_from_tokens(&sku_labels(&["gpu", "cuda"])), None);
    }

    #[test]
    fn satisfied_by_enforces_sku_pins() {
        use crate::governor::vram::{DeviceId, HostCapabilities, VramSample};
        let card = |id: u32, total: u64, sku: Option<&str>| VramSample {
            id: DeviceId::Cuda(id),
            total_mb: total,
            free_mb: Some(total),
            product_name: None,
            gpu_sku: sku.map(str::to_string),
            compute_cap: None,
        };
        let host = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: None,
            vram_free_mb: None,
            cuda_devices: vec![card(0, 16384, Some("t4")), card(1, 81920, Some("h100"))],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        let pinned = parse_job_requirements(&sku_labels(&["gpu-h100", "vram-8gb"])).unwrap();
        assert!(pinned.satisfied_by(&host));
        let missing = parse_job_requirements(&sku_labels(&["gpu-a100", "vram-8gb"])).unwrap();
        assert!(!missing.satisfied_by(&host));
        // SKU-less hosts refuse pinned jobs (fail closed) but still
        // take unpinned ones at the same floor.
        let bare = HostCapabilities {
            generic_devices: Vec::new(),
            cuda_devices: vec![card(0, 81920, None)],
            ..host.clone()
        };
        assert!(!pinned.satisfied_by(&bare));
        let open = parse_job_requirements(&sku_labels(&["vram-8gb"])).unwrap();
        assert!(open.satisfied_by(&bare));
    }

    #[test]
    fn satisfied_by_enforces_card_count() {
        use crate::governor::vram::{DeviceId, HostCapabilities, VramSample};
        let card = |id: u32, total: u64| VramSample {
            id: DeviceId::Cuda(id),
            total_mb: total,
            free_mb: Some(total),
            product_name: None,
            gpu_sku: None,
            compute_cap: None,
        };
        let host = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: None,
            vram_free_mb: None,
            cuda_devices: vec![card(0, 81920), card(1, 81920)],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        // Two fitting cards satisfy count 2, not count 3.
        let pair =
            parse_job_requirements(&sku_labels(&["cuda", "vram-8gb", "gpu-count-2"])).unwrap();
        assert!(pair.satisfied_by(&host));
        let triple =
            parse_job_requirements(&sku_labels(&["cuda", "vram-8gb", "gpu-count-3"])).unwrap();
        assert!(!triple.satisfied_by(&host));
        // One card below the floor breaks the pair (no partial pin).
        let uneven = HostCapabilities {
            generic_devices: Vec::new(),
            cuda_devices: vec![card(0, 81920), card(1, 4096)],
            ..host.clone()
        };
        assert!(!pair.satisfied_by(&uneven));
    }

    fn slot_peer(
        node: &str,
        host: Option<&str>,
        origin: crate::mesh::proto::NodeOrigin,
    ) -> crate::config::PeerRecord {
        crate::config::PeerRecord {
            node_id: node.to_string(),
            public_key: "pk".to_string(),
            endpoint: None,
            max_cores: 2,
            max_ram_mb: 256,
            max_vram_mb: None,
            capabilities: Vec::new(),
            gpu_skus: Vec::new(),
            gpu_count: None,
            status: "active".to_string(),
            host_id: host.map(str::to_string),
            node_origin: origin,
            last_seen_unix: None,
        }
    }

    #[test]
    fn hardware_slots_dedup_host_and_skip_cloud() {
        use crate::mesh::proto::NodeOrigin;
        let peers = vec![
            slot_peer("win", Some("host-h"), NodeOrigin::OwnHardware),
            slot_peer("wsl", Some("host-h"), NodeOrigin::OwnHardware),
            slot_peer("laptop", Some("host-l"), NodeOrigin::OwnHardware),
            slot_peer("legacy", None, NodeOrigin::OwnHardware),
            slot_peer("burst-1", Some("host-h"), NodeOrigin::ManagedCloud),
            slot_peer("burst-2", None, NodeOrigin::ManagedCloud),
        ];
        let slots = own_hardware_slots(&peers);
        // Windows + WSL2 share host-h; legacy keys by node; cloud exempt.
        assert_eq!(slots.len(), 3);
        assert!(slots.contains("host-h"));
        assert!(slots.contains("host-l"));
        assert!(slots.contains("legacy"));
        assert!(own_hardware_slots(&[]).is_empty());
    }

    #[test]
    fn stable_host_id_never_empty() {
        assert!(!stable_host_id().trim().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn machine_id_files_prefer_first_readable() {
        let dir = std::env::temp_dir().join(format!(
            "runner-hostid-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let blank = dir.join("blank");
        let good = dir.join("good");
        std::fs::write(&blank, "  \n").unwrap();
        std::fs::write(&good, "abc123\nignored\n").unwrap();
        let missing = dir.join("missing");
        assert_eq!(
            machine_id_from_files(&[missing.as_path(), blank.as_path(), good.as_path()]).as_deref(),
            Some("abc123")
        );
        assert_eq!(machine_id_from_files(&[missing.as_path()]), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

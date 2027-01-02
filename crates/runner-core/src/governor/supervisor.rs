//! Supervisor daemon loop (Phase 1b).
//!
//! Ties the async PSI poller to cgroup weight transitions, recalculates
//! slots under live pressure, and owns shared daemon state (reservations,
//! throttle overrides, drained nodes) for the MCP and IPC frontends.
//!
//! Throttling is weight-only: this module never freezes cgroups, so test
//! timers and TCP keepalives survive critical pressure on trickle CPU.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::AtomicU32;
use std::sync::Arc;
#[cfg(windows)]
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, RwLock};

use super::afk::{AfkBoost, AfkMode, IdleState, PROBE_EVERY};
use super::cgroup::weight_for_cpu_psi_with;
#[cfg(unix)]
use super::cgroup::CgroupSlice;
#[cfg(unix)]
use super::psi::PsiPoller;
use super::psi::{PressureLevel, PsiSnapshot};
#[cfg(unix)]
use super::topology::detect_slots;
use super::topology::{JOB_MIN_CORES, JOB_MIN_MEM_MB};
use super::vram::{DeviceId, DevicePick, SpawnPidSinks};
use crate::cache::server::CacheServerState;
use crate::cache::CacheStore;
use crate::config::{PeerRecord, RunnerConfig};
use crate::flake::{FlakeInput, FlakeJobView, FlakeTracker};
use crate::mesh::cloud::{CloudNode, CloudPool};
use crate::mesh::peer::apply_donor_caps;

/// Reservation preemption rank (v2.7.0 dynamic protocol). Ordering
/// is the eviction order: strictly higher priority preempts lower;
/// equal priority never preempts (first-come wins within a rank).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReservationPriority {
    /// Background batch work: first to yield headroom.
    Low,
    /// Default interactive agent work.
    #[default]
    Normal,
    /// Latency-sensitive work; preempts Low and Normal.
    High,
    /// Operator / break-glass work; preempts everything below it.
    Critical,
}

/// Host headroom reservation for agent local work.
#[derive(Debug, Clone)]
pub struct Reservation {
    pub id: String,
    pub cores: f64,
    pub ram_mb: u64,
    pub reason: String,
    pub expires_at: Instant,
    pub priority: ReservationPriority,
}

impl Reservation {
    pub fn expired(&self, now: Instant) -> bool {
        now >= self.expires_at
    }

    /// True when an incoming request at `priority` may evict this
    /// reservation to reclaim headroom (strictly higher rank only).
    pub fn preemptible_by(&self, priority: ReservationPriority) -> bool {
        priority > self.priority
    }
}

/// Agent-forced weight with an expiry.
#[derive(Debug, Clone)]
pub struct ThrottleOverride {
    pub weight: u32,
    pub expires_at: Instant,
}

impl ThrottleOverride {
    pub fn expired(&self, now: Instant) -> bool {
        now >= self.expires_at
    }
}

/// One running job tracked for `runner top` and the IPC snapshot.
#[derive(Debug, Clone, Serialize)]
pub struct InFlightJob {
    pub id: String,
    pub provider: String,
    pub name: String,
    pub started_unix_ms: u64,
}

/// Cap on tracked jobs; oldest entries roll off first.
pub const MAX_TRACKED_JOBS: usize = 64;

/// Cancelled-job redispatch suppression window: comfortably longer
/// than several coordinator poll ticks, short enough that a genuinely
/// re-queued job id recovers the same shift.
pub const CANCEL_COOLDOWN: Duration = Duration::from_secs(300);

/// Cap on cooldown entries; oldest roll off first (same scale as
/// the tracked-job registry).
pub const MAX_COOLDOWNS: usize = 64;

/// True while `cancelled_at` is inside the redispatch cooldown.
fn cooling_since(cancelled_at: Instant, now: Instant) -> bool {
    now.duration_since(cancelled_at) < CANCEL_COOLDOWN
}

/// Lease for one peer-dispatched job: the result is expected before
/// `deadline`, else the sweeper releases it for re-dispatch.
#[derive(Debug, Clone)]
pub struct PeerLease {
    pub node_id: String,
    pub deadline: Instant,
}

/// Last-known poll health of one CI forge, surfaced over IPC/MCP/CLI.
#[derive(Debug, Clone, Serialize)]
pub struct ForgeHealth {
    pub last_poll_unix_ms: u64,
    pub queue_depth: u32,
    pub last_error: Option<String>,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// One pinned device allocation inside a VRAM hold: the card,
/// the floor it covers, and the attributed usage measured so
/// far (latest observation wins — freed memory stays
/// conservatively charged, never optimistically released).
#[derive(Debug, Clone)]
pub struct DeviceAllocation {
    pub device_id: DeviceId,
    pub needed_mb: u64,
    pub measured_mb: u64,
}

impl DeviceAllocation {
    /// Remaining unmeasured liability on this device.
    pub fn liability_mb(&self) -> u64 {
        self.needed_mb.saturating_sub(self.measured_mb)
    }
}

/// One committed GPU job's VRAM hold: explicitly pinned device
/// allocation(s) plus the worker identity sinks used to settle
/// attributed usage. Releasing by hold id removes exactly this
/// job's pins, never a survivor's.
#[derive(Debug, Clone)]
pub struct VramHold {
    pub id: u64,
    pub is_donor: bool,
    pub allocations: Vec<DeviceAllocation>,
    pub root_pid: Arc<AtomicU32>,
    #[cfg(windows)]
    pub job_object: Arc<Mutex<Option<Arc<super::windows::JobObject>>>>,
}

/// One WAN offer in flight (pre-commit tracking): the job is
/// being offered around the fleet by a detached retry task.
/// Separate from committed jobs with no 64-cap eviction —
/// dropping dedup here would double-dispatch — and pruned by
/// TTL when tasks die without settling.
#[derive(Debug, Clone)]
pub struct PendingPeerOffer {
    /// Current offer target (updated on each retry attempt).
    pub node_id: String,
    /// When the offer task started (TTL sweep anchor).
    pub started: Instant,
}

/// How long a pending offer survives without settling before the
/// sweeper drops it (tasks normally settle in seconds; this only
/// bounds orphans).
pub const PENDING_OFFER_TTL: Duration = Duration::from_secs(300);

/// Mutable daemon state shared across governor, MCP, and IPC tasks.
#[derive(Debug)]
pub struct SupervisorState {
    pub afk: AfkBoost,
    /// AFK probing policy seeded from `[governor] afk_mode`.
    pub afk_mode: AfkMode,
    /// Fleet-wide job selection default seeded from
    /// `[coordinator] selection_policy` (CLI `--selection-policy`
    /// overrides). Per-job `policy-*` labels override this.
    pub selection_policy: crate::mesh::peer::SelectionPolicy,
    /// Idle seconds before boost engages in Auto mode.
    pub afk_idle_secs: u64,
    /// Wall time of the last desktop-idle probe (5s throttle).
    pub afk_last_probe: Option<Instant>,
    /// Latest lock-free idle sample from [`super::afk::AfkWatcher`].
    /// `None` until the watcher has published.
    pub afk_observed: Option<IdleState>,
    reservations: HashMap<String, Reservation>,
    reservation_hooks: Option<Arc<dyn crate::mcp::reservation::ReservationHooks>>,
    reservation_limits: crate::config::ReservationLimits,
    swarms: HashMap<String, crate::mcp::swarm::SwarmSession>,
    /// Swarm spend cap seed for new sessions (`[swarm]`, 0 = unenforced).
    swarm_spend_cap_usd: f64,
    /// Swarm transfer rate seed for new sessions, USD per core-hour.
    swarm_rate_usd: f64,
    throttle: Option<ThrottleOverride>,
    drained: HashMap<String, String>,
    peers: HashMap<String, PeerRecord>,
    /// WAN peer transport handle (None when `[mesh] peer_port` unset).
    peer_transport: Option<crate::mesh::transport::PeerTransport>,
    /// Leases for peer-dispatched jobs awaiting results.
    peer_leases: HashMap<(String, String), PeerLease>,
    cloud_nodes: Vec<CloudNode>,
    cloud_pool: Option<CloudPool>,
    cloud_spend_cap: f64,
    cache: Option<CacheServerState>,
    donor_caps: Option<(u32, u64, Option<u64>)>,
    /// `[sandbox.machines]` settings seeded from config, backing
    /// the daemon IPC machine handlers.
    machines_config: crate::config::SandboxMachinesConfig,
    /// Committed GPU VRAM holds by hold id (see
    /// [`try_reserve_gpu_slot`](Self::try_reserve_gpu_slot)).
    vram_holds: HashMap<u64, VramHold>,
    /// Next VRAM hold id (starts at 1; 0 is never issued).
    next_hold_id: u64,
    /// WAN offers in flight by `(provider, job_id)` (see
    /// [`PendingPeerOffer`]).
    pending_peer_offers: HashMap<(String, String), PendingPeerOffer>,
    /// Tried/failed WAN peers by `(provider, job_id)`, stamped
    /// when saved: the next poll skips them instead of replaying
    /// a timed-out prefix (TTL-pruned, cleared on placement).
    tried_peer_exclusions: HashMap<(String, String), (Vec<String>, Instant)>,
    /// Monotonic settlement generation: bumped by every
    /// [`settle_gpu_hold`](Self::settle_gpu_hold) that lands on a
    /// live hold, so detached telemetry readers can detect a race
    /// between sampling and reading (`measured_mb` + seq read
    /// twice, second read trusted only if seq is unchanged).
    settlement_seq: u64,
    next_reservation: u64,
    in_flight: u32,
    jobs: Vec<InFlightJob>,
    /// Bounded flake samples. Callers copy the worker outcome and any
    /// log text before locking; this table never reads them itself.
    flakes: FlakeTracker,
    /// Recently cancelled `(provider, id, at)` (FIFO-capped):
    /// cancelled jobs must not re-dispatch on the next poll tick.
    cancelled_cooldown: VecDeque<(String, String, Instant)>,
    queue_depth: u32,
    forge_health: BTreeMap<String, ForgeHealth>,
    wakeup: Arc<Notify>,
    pub last_snapshot: PsiSnapshot,
    pub last_weight: Option<u32>,
    pub last_slots: u32,
    /// Host commit/Darwin memory pressure, independent of Linux PSI.
    pub host_memory_pressure: PressureLevel,
    /// Operator CPU PSI thresholds (warn/crit) seeded from config.
    pub psi_warn: f64,
    pub psi_crit: f64,
    /// Last package temp reading (°C, None when unsensed).
    pub temp_c: Option<f64>,
    /// Latched thermal throttle (85°C engage, 78°C release).
    pub thermal_throttled: bool,
    /// On battery power: halt new job intake.
    pub discharging: bool,
    /// Consecutive `Discharging` samples. One AC sample clears this
    /// and the latch. Intake halts only at [`BROWNOUT_DEBOUNCE_TICKS`].
    pub brownout_ticks: u8,
    /// `CLOCK_BOOTTIME` at the last tick, when the clock exists.
    pub last_boot_ns: Option<u64>,
    /// Sleep-drain latch: set on pre-sleep, cleared on resume. While
    /// set, published slots clamp to zero (no new intake).
    pub sleep_halted: bool,
    /// Clamshell keep-alive: hold a wake lock while AC-powered jobs
    /// run (seeded from `power.prevent_sleep_on_ac`).
    pub prevent_sleep_on_ac: bool,
    /// Wall clock at the last tick; resume compares against it to
    /// measure sleep gaps the monotonic clock cannot see.
    pub last_tick_wall: std::time::SystemTime,
    /// Jobs that finished successfully.
    jobs_completed: u64,
    /// Jobs that finished with a failure.
    jobs_failed: u64,
    /// Time from pickup to dispatch.
    queue_wait: crate::latency::LatencyHistogram,
    /// Time to open the sandbox before the worker runs.
    sandbox_start: crate::latency::LatencyHistogram,
}

impl SupervisorState {
    pub fn new() -> Self {
        Self {
            afk: AfkBoost::new(),
            afk_mode: AfkMode::default(),
            selection_policy: crate::mesh::peer::SelectionPolicy::default(),
            afk_idle_secs: 300,
            afk_last_probe: None,
            afk_observed: None,
            reservations: HashMap::new(),
            reservation_hooks: None,
            reservation_limits: crate::config::ReservationLimits::default(),
            swarms: HashMap::new(),
            swarm_spend_cap_usd: 0.0,
            swarm_rate_usd: crate::config::DEFAULT_HOST_CORE_HOUR_USD,
            throttle: None,
            drained: HashMap::new(),
            peers: HashMap::new(),
            peer_transport: None,
            peer_leases: HashMap::new(),
            cloud_nodes: Vec::new(),
            cloud_pool: None,
            cloud_spend_cap: 0.0,
            cache: None,
            donor_caps: None,
            machines_config: crate::config::SandboxMachinesConfig::default(),
            vram_holds: HashMap::new(),
            next_hold_id: 1,
            pending_peer_offers: HashMap::new(),
            tried_peer_exclusions: HashMap::new(),
            settlement_seq: 0,
            next_reservation: 1,
            in_flight: 0,
            jobs: Vec::new(),
            flakes: FlakeTracker::new(),
            cancelled_cooldown: VecDeque::new(),
            queue_depth: 0,
            forge_health: BTreeMap::new(),
            wakeup: Arc::new(Notify::new()),
            last_snapshot: PsiSnapshot::default(),
            last_weight: None,
            last_slots: 1,
            host_memory_pressure: PressureLevel::Normal,
            // Threshold defaults follow the snapshot units (PSI stall
            // % on Linux, busy % on Windows); operator config still
            // overrides both via `seed_from_config`.
            psi_warn: {
                #[cfg(windows)]
                {
                    super::psi::WIN_CPU_WARN
                }
                #[cfg(not(windows))]
                {
                    super::psi::CPU_WARN
                }
            },
            psi_crit: {
                #[cfg(windows)]
                {
                    super::psi::WIN_CPU_CRIT
                }
                #[cfg(not(windows))]
                {
                    super::psi::CPU_CRIT
                }
            },
            temp_c: None,
            thermal_throttled: false,
            discharging: false,
            brownout_ticks: 0,
            last_boot_ns: None,
            sleep_halted: false,
            prevent_sleep_on_ac: false,
            last_tick_wall: std::time::SystemTime::now(),
            jobs_completed: 0,
            jobs_failed: 0,
            queue_wait: crate::latency::LatencyHistogram::default(),
            sandbox_start: crate::latency::LatencyHistogram::default(),
        }
    }

    /// Engage the sleep-drain latch ahead of suspend: intake halts
    /// immediately and stays clamped until [`Self::resume_from_sleep`].
    pub fn halt_for_sleep(&mut self) {
        self.sleep_halted = true;
        self.last_slots = 0;
    }

    /// Clear the sleep-drain latch on resume; the next tick recomputes
    /// slots normally.
    pub fn resume_from_sleep(&mut self) {
        self.sleep_halted = false;
    }

    /// Refresh workstation guards from live sensors, applying the
    /// 85°C-engage / 78°C-release hysteresis band.
    pub fn poll_workstation_guards(&mut self) {
        let temp = super::thermal::package_temp_c();
        self.temp_c = temp;
        // OS `Some(true)` engages beside the 85/78 band. `None` does
        // not force a throttle or a release; the band still does.
        let os_hot = super::thermal::os_thermal_throttled() == Some(true);
        let hot = os_hot || temp.is_some_and(|t| t >= super::thermal::THERMAL_THROTTLE_C);
        let cool = !os_hot && temp.is_none_or(|t| t < super::thermal::THERMAL_RELEASE_C);
        if !self.thermal_throttled && hot {
            match temp {
                Some(t) => eprintln!("runner: thermal throttle engaged at {t:.1}°C"),
                None => eprintln!("runner: thermal throttle engaged by OS thermal pressure"),
            }
            self.thermal_throttled = true;
        } else if self.thermal_throttled && cool {
            match temp {
                Some(t) => eprintln!("runner: thermal throttle released at {t:.1}°C"),
                None => eprintln!("runner: thermal throttle released"),
            }
            self.thermal_throttled = false;
        }
        let sample = super::thermal::power_state() == super::thermal::PowerState::Discharging;
        let was = self.discharging;
        let (ticks, latched) = apply_brownout(self.brownout_ticks, self.discharging, sample);
        self.brownout_ticks = ticks;
        self.discharging = latched;
        if latched && !was {
            eprintln!("runner: on battery power; halting new job intake");
        } else if !latched && was {
            eprintln!("runner: AC power restored; resuming job intake");
        }
    }

    /// Seed WAN peers, donor caps, and governor thresholds from config.
    pub fn seed_from_config(&mut self, config: &RunnerConfig) {
        for peer in &config.peers {
            self.peers.insert(peer.node_id.clone(), peer.clone());
        }
        if let Some(donor) = &config.donor {
            self.donor_caps = Some((donor.max_cores, donor.max_ram_mb, donor.max_vram_mb));
        }
        if config.governor.warn_cpu_psi > 0.0
            && config.governor.crit_cpu_psi > config.governor.warn_cpu_psi
        {
            self.psi_warn = config.governor.warn_cpu_psi;
            self.psi_crit = config.governor.crit_cpu_psi;
        }
        self.afk_mode = AfkMode::parse(&config.governor.afk_mode);
        self.afk_idle_secs = config.governor.afk_idle_seconds;
        self.prevent_sleep_on_ac = config.power.prevent_sleep_on_ac;
        self.reservation_limits = config.reservations.effective_limits();
        self.swarm_spend_cap_usd = config.swarm.monthly_spend_cap_usd;
        self.swarm_rate_usd = config.swarm.effective_rate();
        self.machines_config = config.sandbox.machines.clone();
    }

    /// `[sandbox.machines]` settings for the daemon IPC machine
    /// handlers (seeded from config; defaults when unseeded).
    pub fn machines_config(&self) -> &crate::config::SandboxMachinesConfig {
        &self.machines_config
    }

    /// Evaluate AFK boost for this tick. Always/Never modes bypass the
    /// probe; Auto probes `loginctl` at most once per [`PROBE_EVERY`].
    /// Idle engages the latch, presence restores it — the transition is
    /// free (latch flip only) and restores within one tick (~250ms).
    pub fn poll_afk(&mut self) {
        match self.afk_mode {
            AfkMode::Always => self.afk.on_idle_timeout(),
            AfkMode::Never => self.afk.on_user_input(),
            AfkMode::Auto => {
                let due = self
                    .afk_last_probe
                    .is_none_or(|t| t.elapsed() >= PROBE_EVERY);
                if !due {
                    return;
                }
                // Atomics only. The watcher thread owns loginctl.
                let Some(activity) = self.afk_observed else {
                    return;
                };
                self.afk_last_probe = Some(Instant::now());
                match activity {
                    IdleState::Idle => self.afk.on_idle_timeout(),
                    IdleState::Active => self.afk.on_user_input(),
                }
            }
        }
    }

    /// Drop expired reservations and throttle overrides. Every
    /// expired lease id goes to the accounting hooks; hook failures
    /// log per lease while pruning proceeds — expiry is a fact of
    /// time, so capacity restoration never waits on accounting IO.
    pub fn prune_expired(&mut self, now: Instant) {
        let hooks = self.reservation_hooks.clone();
        let mut expired = Vec::new();
        self.reservations.retain(|id, r| {
            if r.expired(now) {
                expired.push(id.clone());
                false
            } else {
                true
            }
        });
        if self.throttle.as_ref().is_some_and(|t| t.expired(now)) {
            self.throttle = None;
        }
        if let Some(hooks) = hooks {
            for id in &expired {
                if let Err(e) = hooks.on_released(id) {
                    eprintln!("runner: reservation expiry accounting failed for {id}: {e}");
                }
            }
        }
    }

    pub fn reserve(
        &mut self,
        cores: f64,
        ram_mb: u64,
        duration: Duration,
        reason: String,
        priority: ReservationPriority,
        now: Instant,
    ) -> Reservation {
        let id = format!("res-{}", self.next_reservation);
        self.next_reservation += 1;
        let reservation = Reservation {
            id: id.clone(),
            cores,
            ram_mb,
            reason,
            expires_at: now + duration,
            priority,
        };
        self.reservations.insert(id, reservation.clone());
        reservation
    }

    pub fn release(&mut self, id: &str) -> bool {
        self.reservations.remove(id).is_some()
    }

    /// Remove and return a lease (lets release accounting observe it).
    pub fn take_reservation(&mut self, id: &str) -> Option<Reservation> {
        self.reservations.remove(id)
    }

    /// Install enterprise reservation accounting (daemon boot).
    pub fn set_reservation_hooks(
        &mut self,
        hooks: Arc<dyn crate::mcp::reservation::ReservationHooks>,
    ) {
        self.reservation_hooks = Some(hooks);
    }

    /// Installed accounting hooks, if any (unwired servers enforce
    /// limits only).
    pub fn reservation_hooks(&self) -> Option<Arc<dyn crate::mcp::reservation::ReservationHooks>> {
        self.reservation_hooks.clone()
    }

    /// Override the reservation sanity ceilings (daemon seeds from
    /// config; tests script tight budgets through this).
    pub fn set_reservation_limits(&mut self, limits: crate::config::ReservationLimits) {
        self.reservation_limits = limits;
    }

    /// Active reservation sanity ceilings.
    pub fn reservation_limits(&self) -> &crate::config::ReservationLimits {
        &self.reservation_limits
    }

    /// Evict lower-priority leases whose combined headroom covers an
    /// incoming request, returning the evicted ids. All-or-nothing:
    /// when nothing preemptible covers the need, evicts nothing.
    /// Callers prune expired leases first.
    pub fn preempt_for(
        &mut self,
        need_cores: f64,
        need_ram_mb: u64,
        incoming: ReservationPriority,
    ) -> Vec<String> {
        let live: Vec<Reservation> = self.reservations.values().cloned().collect();
        let victims = select_preemption_victims(&live, need_cores, need_ram_mb, incoming);
        for id in &victims {
            self.reservations.remove(id);
        }
        victims
    }

    pub fn reservations(&self) -> Vec<Reservation> {
        self.reservations.values().cloned().collect()
    }

    /// Mutable swarm table for the membership protocol (the caller
    /// holds the write lock, so registration is atomic).
    pub fn swarms_mut(&mut self) -> &mut HashMap<String, crate::mcp::swarm::SwarmSession> {
        &mut self.swarms
    }

    /// Read-only swarm table for the list surface.
    pub fn swarms(&self) -> &HashMap<String, crate::mcp::swarm::SwarmSession> {
        &self.swarms
    }

    /// Subscribe to one session's lifecycle event bus (`None` for
    /// unknown swarms). Receivers never stall the sender.
    pub fn swarm_event_stream(
        &self,
        swarm_id: &str,
    ) -> Option<tokio::sync::broadcast::Receiver<crate::mcp::swarm::SwarmEvent>> {
        self.swarms.get(swarm_id).map(|session| session.subscribe())
    }

    /// Spend cap seed for new swarm sessions (0 = unenforced).
    pub fn swarm_spend_cap_usd(&self) -> f64 {
        self.swarm_spend_cap_usd
    }

    /// Transfer rate seed for new swarm sessions, USD per core-hour.
    pub fn swarm_rate_usd(&self) -> f64 {
        self.swarm_rate_usd
    }

    /// Live reservation count (callers prune first).
    pub fn reservation_count(&self) -> usize {
        self.reservations.len()
    }

    /// Total headroom held by live reservations, as
    /// `(cores, ram_mb)`. Callers prune expired leases first.
    pub fn reserved_totals(&self) -> (f64, u64) {
        self.reservations
            .values()
            .fold((0.0, 0), |(cores, ram), r| {
                (cores + r.cores, ram + r.ram_mb)
            })
    }

    /// Scale batch intake down by the job-slots worth of headroom
    /// held in live reservations. Releases and expiry restore
    /// capacity on the next tick (both tick loops prune first).
    pub fn clamp_slots_for_reservations(&self, slots: u32) -> u32 {
        let (cores, ram_mb) = self.reserved_totals();
        clamp_slots_for_reserved(slots, cores, ram_mb)
    }

    /// Seconds in one minute, capped at the reservation hold ceiling
    /// ([`crate::mcp::reservation::ReservationLimits::default`]).
    /// `checked_mul` rejects a `duration_minutes` whose seconds
    /// conversion does not fit in `u64`. The cap rejects values that
    /// fit in `u64` but would still overflow [`Instant`] addition.
    pub fn throttle_duration(minutes: u64) -> Result<Duration, String> {
        if minutes == 0 {
            return Err("duration_minutes must be > 0".to_string());
        }
        let secs = minutes
            .checked_mul(60)
            .ok_or_else(|| "duration_minutes overflows the seconds range".to_string())?;
        let max = crate::mcp::reservation::ReservationLimits::default().max_duration_secs;
        if secs > max {
            return Err(format!("duration_secs {secs} exceeds max {max}"));
        }
        Ok(Duration::from_secs(secs))
    }

    /// Install a weight override. Fails closed when `now + duration`
    /// does not fit in [`Instant`] (a multi-century duration would
    /// otherwise abort the process).
    pub fn set_throttle(
        &mut self,
        weight: u32,
        duration: Duration,
        now: Instant,
    ) -> Result<(), String> {
        let expires_at = now
            .checked_add(duration)
            .ok_or_else(|| "throttle duration exceeds the clock range".to_string())?;
        self.throttle = Some(ThrottleOverride { weight, expires_at });
        Ok(())
    }

    pub fn throttle_weight(&self, now: Instant) -> Option<u32> {
        self.throttle
            .as_ref()
            .filter(|t| !t.expired(now))
            .map(|t| t.weight)
    }

    pub fn drain_node(&mut self, node_id: String, reason: String) {
        self.drained.insert(node_id, reason);
    }

    /// Lift a drain mark. Returns whether one was present (unknown
    /// ids report `false` rather than erroring: undrain is
    /// idempotent).
    pub fn undrain_node(&mut self, node_id: &str) -> bool {
        self.drained.remove(node_id).is_some()
    }

    pub fn drained_nodes(&self) -> HashMap<String, String> {
        self.drained.clone()
    }

    pub fn add_peer(&mut self, peer: PeerRecord) {
        self.peers.insert(peer.node_id.clone(), peer);
    }

    /// Drop a peer by node id (revocation, idle eviction).
    pub fn remove_peer(&mut self, node_id: &str) -> bool {
        self.peers.remove(node_id).is_some()
    }

    pub fn peers(&self) -> Vec<PeerRecord> {
        self.peers.values().cloned().collect()
    }

    pub fn add_cloud_node(&mut self, node: CloudNode) {
        self.cloud_nodes.push(node);
    }

    pub fn remove_cloud_node(&mut self, id: &str) -> bool {
        let before = self.cloud_nodes.len();
        self.cloud_nodes.retain(|n| n.id != id);
        self.cloud_nodes.len() != before
    }

    pub fn cloud_nodes(&self) -> Vec<CloudNode> {
        self.cloud_nodes.clone()
    }

    /// Attach the provider pool (once, at daemon startup) so IPC-driven
    /// termination can reach the cloud APIs. The pool holds API clients,
    /// never serialized into status output.
    pub fn set_cloud_pool(&mut self, pool: CloudPool, spend_cap: f64) {
        self.cloud_pool = Some(pool);
        self.cloud_spend_cap = spend_cap;
    }

    /// Seed the fleet selection default at daemon boot.
    pub fn set_selection_policy(&mut self, policy: crate::mesh::peer::SelectionPolicy) {
        self.selection_policy = policy;
    }

    pub fn cloud_pool(&self) -> Option<CloudPool> {
        self.cloud_pool.clone()
    }

    /// Attach the LAN cache server state (once, at daemon startup
    /// after the proxy binds). Absent when binding failed.
    pub fn set_cache(&mut self, state: CacheServerState) {
        self.cache = Some(state);
    }

    pub fn cache_store(&self) -> Option<CacheStore> {
        self.cache.as_ref().map(|s| s.store.clone())
    }

    /// Base URL workers use for `ACTIONS_CACHE_URL` (None = disabled).
    pub fn cache_base_url(&self) -> Option<String> {
        self.cache.as_ref().map(|s| s.public_base.clone())
    }

    /// Per-boot bearer token injected as `ACTIONS_RUNTIME_TOKEN`.
    pub fn cache_token(&self) -> Option<String> {
        self.cache.as_ref().map(|s| s.token.clone())
    }

    /// Live LAN peer-table rows for `cache peers` inspection
    /// (None when the proxy never bound).
    pub fn cache_peer_snapshot(&self) -> Option<Vec<crate::cache::server::CachePeerSnapshot>> {
        self.cache.as_ref().map(|s| s.peers.peer_snapshot())
    }

    pub fn cloud_spend_cap(&self) -> f64 {
        self.cloud_spend_cap
    }

    /// Clamp slots to donor caps when this host serves foreign jobs.
    pub fn clamp_slots(&self, slots: u32) -> u32 {
        self.donor_caps
            .map_or(slots, |(cores, ram, _)| apply_donor_caps(slots, cores, ram))
    }

    /// Local jobs currently executing.
    pub fn in_flight(&self) -> u32 {
        self.in_flight
    }

    pub fn in_flight_inc(&mut self) {
        self.in_flight += 1;
    }

    pub fn in_flight_dec(&mut self) {
        self.in_flight = self.in_flight.saturating_sub(1);
    }

    /// Atomically reserve one execution slot when capacity allows.
    /// Check-and-increment under a single write lock so concurrent
    /// forge loops can never over-dispatch a constrained host.
    pub fn try_reserve_slot(&mut self) -> bool {
        // Slot-only: CPU reserves never touch VRAM pools (no
        // telemetry, so no baseline to corrupt).
        if self.in_flight >= self.last_slots {
            return false;
        }
        self.in_flight += 1;
        true
    }

    /// Total VRAM committed across all holds (floors, not
    /// liabilities — measurement never shrinks the commit).
    pub fn committed_vram_mb(&self) -> u64 {
        self.vram_holds
            .values()
            .flat_map(|hold| hold.allocations.iter().map(|alloc| alloc.needed_mb))
            .fold(0u64, u64::saturating_add)
    }

    /// VRAM committed by donor holds across all devices (the
    /// operator donor cap bounds this total; admission prefilters
    /// foreign offers against it without probing hardware).
    pub fn donor_reserved_vram_mb(&self) -> u64 {
        self.vram_holds
            .values()
            .filter(|hold| hold.is_donor)
            .flat_map(|hold| hold.allocations.iter().map(|alloc| alloc.needed_mb))
            .fold(0u64, u64::saturating_add)
    }

    /// Remaining unmeasured liability per device, summed across
    /// holds — the route-time capping input.
    pub fn device_liabilities(&self) -> HashMap<DeviceId, u64> {
        let mut out: HashMap<DeviceId, u64> = HashMap::new();
        for hold in self.vram_holds.values() {
            for alloc in &hold.allocations {
                out.entry(alloc.device_id.clone())
                    .and_modify(|sum| *sum = sum.saturating_add(alloc.liability_mb()))
                    .or_insert_with(|| alloc.liability_mb());
            }
        }
        out
    }

    /// Liability currently pinned to one device.
    fn device_liability(&self, device: &DeviceId) -> u64 {
        self.vram_holds
            .values()
            .flat_map(|hold| &hold.allocations)
            .filter(|alloc| &alloc.device_id == device)
            .map(|alloc| alloc.liability_mb())
            .fold(0u64, u64::saturating_add)
    }

    /// Apply fresh per-device measurements to one hold (unknown
    /// ids no-op): each allocation's measured usage becomes the
    /// latest observation for its device, so attributed Runner
    /// usage settles exactly the hold that produced it.
    pub fn settle_gpu_hold(&mut self, hold_id: u64, measured: &[(DeviceId, u64)]) {
        let Some(hold) = self.vram_holds.get_mut(&hold_id) else {
            return;
        };
        for alloc in &mut hold.allocations {
            alloc.measured_mb = measured
                .iter()
                .find(|(id, _)| *id == alloc.device_id)
                .map(|(_, mb)| *mb)
                .unwrap_or(0);
        }
        self.settlement_seq = self.settlement_seq.wrapping_add(1);
    }

    /// Current settlement generation (see `settlement_seq`).
    pub fn settlement_seq(&self) -> u64 {
        self.settlement_seq
    }

    /// Seq-guarded liability read for detached telemetry
    /// consumers: `(liabilities, seq)` sampled together under
    /// the caller's lock. A reader that samples, computes
    /// off-lock, then re-checks [`settlement_seq`](Self::settlement_seq)
    /// before acting detects a settle that landed
    /// mid-computation and can re-read instead of acting on
    /// stale telemetry. (In-process reserve paths re-verify
    /// live state under the write lock, so this is attestation
    /// plus protocol, not a behavior gate.)
    pub fn seq_guarded_liabilities(&self) -> (HashMap<DeviceId, u64>, u64) {
        (self.device_liabilities(), self.settlement_seq)
    }

    /// Measurement inputs for every live hold, cloned for a
    /// detached settle pass (read-side only — callers measure
    /// off-lock, then apply under the write lock).
    pub fn hold_measure_snapshot(&self) -> Vec<super::vram::HoldMeasureTarget> {
        self.vram_holds
            .values()
            .map(|hold| super::vram::HoldMeasureTarget {
                id: hold.id,
                sinks: SpawnPidSinks {
                    pid: Arc::clone(&hold.root_pid),
                    #[cfg(windows)]
                    job_object: Arc::clone(&hold.job_object),
                },
            })
            .collect()
    }

    /// Apply a detached batch measurement: 100% in-memory, no
    /// syscalls, no drivers. Reset-first: every live hold's
    /// measured usage zeroes BEFORE entries apply, so a missing
    /// batch (`None`: saturation, timeout) or a dead worker
    /// (`None` entry) can never preserve stale credit against
    /// fresh telemetry. The generation bumps once iff the reset
    /// changed any hold, plus once per settled hold below.
    /// Unknown ids (released mid-scan) no-op, so a stale
    /// snapshot can never corrupt live holds.
    pub fn apply_settled_holds(&mut self, settled: Option<&[super::vram::SettledEntry]>) {
        let mut reset_any = false;
        for hold in self.vram_holds.values_mut() {
            for alloc in &mut hold.allocations {
                if alloc.measured_mb != 0 {
                    alloc.measured_mb = 0;
                    reset_any = true;
                }
            }
        }
        if reset_any {
            self.settlement_seq = self.settlement_seq.wrapping_add(1);
        }
        let Some(settled) = settled else {
            return;
        };
        for (id, measured) in settled {
            match measured {
                Some(map) => {
                    let measured: Vec<(DeviceId, u64)> =
                        map.iter().map(|(id, mb)| (id.clone(), *mb)).collect();
                    self.settle_gpu_hold(*id, &measured);
                }
                None => self.settle_gpu_hold(*id, &[]),
            }
        }
    }

    /// Atomically reserve a job-count slot plus a GPU VRAM hold
    /// pinning these picked devices (each covering `needed_mb`).
    /// Own jobs are not donor-capped. Returns the hold id, or
    /// `None` when slots, headroom, or picks run out. CPU jobs
    /// use [`try_reserve_slot`](Self::try_reserve_slot) instead.
    pub fn try_reserve_gpu_slot(
        &mut self,
        picks: &[DevicePick],
        needed_mb: u64,
        sinks: &SpawnPidSinks,
    ) -> Option<u64> {
        self.try_reserve_gpu_hold(false, picks, needed_mb, 0, sinks)
    }

    /// Atomically reserve a job-count slot plus a donor GPU VRAM
    /// hold against the foreign `donor_cap_mb` quota (bounding
    /// the cross-device donor total; local jobs never consume
    /// it). Returns the hold id, or `None` when slots, quota,
    /// headroom, or picks run out.
    pub fn try_reserve_gpu_donor_slot(
        &mut self,
        picks: &[DevicePick],
        needed_mb: u64,
        donor_cap_mb: u64,
        sinks: &SpawnPidSinks,
    ) -> Option<u64> {
        self.try_reserve_gpu_hold(true, picks, needed_mb, donor_cap_mb, sinks)
    }

    fn try_reserve_gpu_hold(
        &mut self,
        is_donor: bool,
        picks: &[DevicePick],
        needed_mb: u64,
        donor_cap_mb: u64,
        sinks: &SpawnPidSinks,
    ) -> Option<u64> {
        if picks.is_empty() || needed_mb == 0 {
            return None;
        }
        if self.in_flight >= self.last_slots {
            return None;
        }
        // Pure in-memory: callers settle via snapshot/measure/apply
        // before taking this lock (measurement never runs here).
        // Dual-vendor holds pin a full floor per card, so they
        // charge every pick against the cross-device donor quota.
        let quota_need = needed_mb.saturating_mul(picks.len() as u64);
        if is_donor && donor_cap_mb.saturating_sub(self.donor_reserved_vram_mb()) < quota_need {
            return None;
        }
        // Every picked device must cover the floor net of its own
        // pinned liability (dual-vendor pins atomically or not at
        // all — this check runs before any hold exists).
        for pick in picks {
            if pick
                .live_free_mb
                .saturating_sub(self.device_liability(&pick.device_id))
                < needed_mb
            {
                return None;
            }
        }
        self.in_flight += 1;
        let id = self.next_hold_id;
        self.next_hold_id = self.next_hold_id.saturating_add(1);
        self.vram_holds.insert(
            id,
            VramHold {
                id,
                is_donor,
                allocations: picks
                    .iter()
                    .map(|pick| DeviceAllocation {
                        device_id: pick.device_id.clone(),
                        needed_mb,
                        measured_mb: 0,
                    })
                    .collect(),
                root_pid: std::sync::Arc::clone(&sinks.pid),
                #[cfg(windows)]
                job_object: std::sync::Arc::clone(&sinks.job_object),
            },
        );
        Some(id)
    }

    /// Release a GPU VRAM hold by id, freeing exactly its pinned
    /// allocations (unknown ids no-op without touching slots, so
    /// double-release can never corrupt the count).
    pub fn release_gpu_hold(&mut self, hold_id: u64) {
        if self.vram_holds.remove(&hold_id).is_some() {
            self.in_flight = self.in_flight.saturating_sub(1);
        }
    }

    /// Release a reservation made by [`try_reserve_slot`](Self::try_reserve_slot)
    /// when the poll yields no dispatchable job.
    pub fn release_slot_reservation(&mut self) {
        self.in_flight = self.in_flight.saturating_sub(1);
    }

    /// Record a dispatch; oldest entries roll off past [`MAX_TRACKED_JOBS`].
    /// Keyed by `(provider, id)` so identical job IDs from different
    /// forges never evict each other.
    pub fn job_started(&mut self, provider: &str, id: &str, name: &str) {
        self.jobs.retain(|j| j.provider != provider || j.id != id);
        self.jobs.push(InFlightJob {
            id: id.to_string(),
            provider: provider.to_string(),
            name: name.to_string(),
            started_unix_ms: now_unix_ms(),
        });
        while self.jobs.len() > MAX_TRACKED_JOBS {
            self.jobs.remove(0);
        }
        self.clear_tried_exclusions(provider, id);
    }

    /// Record one finished job's flake sample.
    ///
    /// `input` already holds the copied `WorkerOutcome` fields and any
    /// telemetry `LogEvent` / tail text. This method does no I/O and
    /// does not read those sources itself.
    pub fn record_flake(&mut self, input: FlakeInput) {
        self.flakes.record(input);
    }

    /// In-memory flake views. Each `None` filter is a wildcard.
    /// Does no I/O.
    pub fn flake_snapshot(
        &self,
        job_name: Option<&str>,
        repo_slug: Option<&str>,
    ) -> Vec<FlakeJobView> {
        self.flakes.snapshot(job_name, repo_slug)
    }

    /// Clone the in-memory flake tracker. Does no I/O.
    pub fn flake_tracker_snapshot(&self) -> FlakeTracker {
        self.flakes.clone()
    }

    /// Replace the in-memory flake tracker. Does no I/O.
    pub fn load_flakes(&mut self, tracker: FlakeTracker) {
        self.flakes = tracker;
    }

    /// Drop a finished job from the registry (caller's forge only).
    pub fn job_finished(&mut self, provider: &str, id: &str) {
        self.jobs.retain(|j| j.provider != provider || j.id != id);
        self.clear_tried_exclusions(provider, id);
    }

    /// [`Self::job_finished`] plus a success or failure counter.
    pub fn job_finished_with_outcome(&mut self, provider: &str, id: &str, succeeded: bool) {
        self.job_finished(provider, id);
        if succeeded {
            self.jobs_completed = self.jobs_completed.saturating_add(1);
        } else {
            self.jobs_failed = self.jobs_failed.saturating_add(1);
        }
    }

    pub fn jobs_completed(&self) -> u64 {
        self.jobs_completed
    }

    pub fn jobs_failed(&self) -> u64 {
        self.jobs_failed
    }

    pub fn observe_queue_wait(&mut self, secs: f64) {
        self.queue_wait.observe(secs);
    }

    pub fn observe_sandbox_start(&mut self, secs: f64) {
        self.sandbox_start.observe(secs);
    }

    pub fn queue_wait(&self) -> crate::latency::LatencyHistogram {
        self.queue_wait
    }

    /// Record host commit/Darwin memory pressure. Critical clamps slots to 0.
    pub fn update_host_memory_pressure(&mut self, band: PressureLevel) {
        self.host_memory_pressure = band;
        if band == PressureLevel::Critical {
            self.last_slots = 0;
        }
    }

    /// Sample host memory pressure without touching supervisor state.
    pub fn sample_host_memory_pressure() -> PressureLevel {
        #[cfg(windows)]
        {
            super::windows::read_commit_charge()
                .map(|charge| super::memory::classify_commit_pressure(charge.commit_pct))
                .unwrap_or(PressureLevel::Normal)
        }
        #[cfg(target_os = "macos")]
        {
            super::darwin::mac_pressure_level(super::darwin::read_mac_memory_pressure())
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            PressureLevel::Normal
        }
    }

    pub fn sandbox_start(&self) -> crate::latency::LatencyHistogram {
        self.sandbox_start
    }

    /// Live accelerator liability, in bytes.
    pub fn governor_vram_bytes(&self) -> u64 {
        self.device_liabilities().values().fold(0u64, |total, mb| {
            total.saturating_add(mb.saturating_mul(1024 * 1024))
        })
    }

    /// Administratively cancel every tracked job with `id`, across
    /// providers: drops the records, releases their peer leases,
    /// and drops their pending offers (detached retry tasks notice
    /// the cooldown at their next gate and abandon).
    /// The daemon tracks dispatches, not worker processes, so a
    /// remote worker may still run to completion — cancellation
    /// stops coordinator tracking, not remote execution. Returns
    /// the cancelled providers in stable order (empty = unknown).
    pub fn job_cancel(&mut self, id: &str) -> Vec<String> {
        let mut providers = Vec::new();
        self.jobs.retain(|j| {
            if j.id == id {
                providers.push(j.provider.clone());
                false
            } else {
                true
            }
        });
        self.pending_peer_offers.retain(|(provider, job_id), _| {
            if job_id == id {
                providers.push(provider.clone());
                false
            } else {
                true
            }
        });
        for provider in &providers {
            self.release_peer_lease(provider, id);
        }
        providers.sort();
        providers.dedup();
        let now = Instant::now();
        for provider in &providers {
            self.note_cancelled(provider, id, now);
        }
        self.tried_peer_exclusions.retain(|(_, i), _| i != id);
        providers
    }

    /// Record a cancellation for redispatch suppression (stale
    /// entries pruned, oldest evicted past the cap).
    fn note_cancelled(&mut self, provider: &str, id: &str, now: Instant) {
        self.cancelled_cooldown
            .retain(|(_, _, at)| cooling_since(*at, now));
        self.cancelled_cooldown
            .retain(|(p, i, _)| p != provider || i != id);
        while self.cancelled_cooldown.len() >= MAX_COOLDOWNS {
            self.cancelled_cooldown.pop_front();
        }
        self.cancelled_cooldown
            .push_back((provider.to_string(), id.to_string(), now));
    }

    /// True while a dispatch of `(provider, id)` must be refused
    /// as recently cancelled. Pure read (stale entries fall out
    /// on the next cancellation, bounded by the cap regardless).
    pub fn is_cancelled_cooling(&self, provider: &str, id: &str) -> bool {
        let now = Instant::now();
        self.cancelled_cooldown
            .iter()
            .any(|(p, i, at)| p == provider && i == id && cooling_since(*at, now))
    }

    /// Install the WAN transport handle (daemon Start with `[mesh] peer_port`).
    pub fn set_peer_transport(&mut self, tx: crate::mesh::transport::PeerTransport) {
        self.peer_transport = Some(tx);
    }

    pub fn peer_transport(&self) -> Option<crate::mesh::transport::PeerTransport> {
        self.peer_transport.clone()
    }

    /// Whether this host donates capacity (joined with donor caps).
    pub fn is_donor(&self) -> bool {
        self.donor_caps.is_some()
    }

    /// Donated capacity ceilings (cores, ram, vram), when this
    /// host is a donor.
    pub fn donor_caps(&self) -> Option<(u32, u64, Option<u64>)> {
        self.donor_caps
    }

    /// Active peer-dispatched jobs per node (for route load balancing).
    pub fn peer_load(&self) -> HashMap<String, u32> {
        let mut load = HashMap::new();
        for lease in self.peer_leases.values() {
            *load.entry(lease.node_id.clone()).or_insert(0) += 1;
        }
        // In-flight offers count too (they hold no lease yet but
        // will land on their current target).
        for pending in self.pending_peer_offers.values() {
            *load.entry(pending.node_id.clone()).or_insert(0) += 1;
        }
        load
    }

    /// Record a WAN offer dispatched to the fleet (pre-commit
    /// tracking; the retry task settles it on terminal).
    pub fn add_pending_offer(&mut self, provider: &str, id: &str, node_id: String) {
        self.pending_peer_offers.insert(
            (provider.to_string(), id.to_string()),
            PendingPeerOffer {
                node_id,
                started: Instant::now(),
            },
        );
    }

    /// Retarget a pending offer after a decline (no-op if settled).
    pub fn retarget_pending_offer(&mut self, provider: &str, id: &str, node_id: String) {
        if let Some(pending) = self
            .pending_peer_offers
            .get_mut(&(provider.to_string(), id.to_string()))
        {
            pending.node_id = node_id;
        }
    }

    /// Drop a settled pending offer (accept / cloud / wait / cancel).
    pub fn remove_pending_offer(&mut self, provider: &str, id: &str) {
        self.pending_peer_offers
            .remove(&(provider.to_string(), id.to_string()));
    }

    /// Persist tried/failed peers for one job (merged, stamped
    /// now): the next poll skips them instead of replaying a
    /// timed-out prefix.
    pub fn save_tried_exclusions(&mut self, provider: &str, id: &str, peers: &[String]) {
        let entry = self
            .tried_peer_exclusions
            .entry((provider.to_string(), id.to_string()))
            .or_insert_with(|| (Vec::new(), Instant::now()));
        for peer in peers {
            if !entry.0.contains(peer) {
                entry.0.push(peer.clone());
            }
        }
        entry.1 = Instant::now();
    }

    /// Saved tried peers for one job (empty when none or
    /// TTL-expired; the sweep drops expired entries).
    pub fn tried_exclusions(&self, provider: &str, id: &str) -> Vec<String> {
        self.tried_peer_exclusions
            .get(&(provider.to_string(), id.to_string()))
            .filter(|(_, stamped)| stamped.elapsed() < PENDING_OFFER_TTL)
            .map(|(peers, _)| peers.clone())
            .unwrap_or_default()
    }

    /// Clear tried peers for one job (placement, cancel, finish,
    /// or full-fleet wraparound re-probe).
    pub fn clear_tried_exclusions(&mut self, provider: &str, id: &str) {
        self.tried_peer_exclusions
            .remove(&(provider.to_string(), id.to_string()));
    }

    /// Prune tried-exclusion entries older than
    /// [`PENDING_OFFER_TTL`]; returns the pruned count.
    pub fn prune_tried_exclusions(&mut self, now: Instant) -> usize {
        let before = self.tried_peer_exclusions.len();
        self.tried_peer_exclusions
            .retain(|_, (_, stamped)| now.duration_since(*stamped) < PENDING_OFFER_TTL);
        before - self.tried_peer_exclusions.len()
    }

    /// WAN offers currently in flight (for dedup checks).
    pub fn peer_leases(&self) -> &HashMap<(String, String), PeerLease> {
        &self.peer_leases
    }

    pub fn pending_peer_offers(&self) -> &HashMap<(String, String), PendingPeerOffer> {
        &self.pending_peer_offers
    }

    /// Prune offers older than [`PENDING_OFFER_TTL`] (orphaned
    /// tasks); returns `(provider, id, node_id)` for logging.
    pub fn prune_expired_pending_offers(&mut self, now: Instant) -> Vec<(String, String, String)> {
        let mut pruned = Vec::new();
        self.pending_peer_offers.retain(|(provider, id), offer| {
            if now.duration_since(offer.started) >= PENDING_OFFER_TTL {
                pruned.push((provider.clone(), id.clone(), offer.node_id.clone()));
                false
            } else {
                true
            }
        });
        pruned
    }

    /// Record a peer-dispatched job lease.
    pub fn add_peer_lease(&mut self, provider: &str, id: &str, node_id: String, deadline: Instant) {
        self.peer_leases.insert(
            (provider.to_string(), id.to_string()),
            PeerLease { node_id, deadline },
        );
    }

    /// Drop one lease (result received).
    pub fn release_peer_lease(&mut self, provider: &str, id: &str) {
        self.peer_leases
            .remove(&(provider.to_string(), id.to_string()));
    }

    /// Release expired leases, dropping their job entries so the next
    /// tick re-dispatches. Returns `(provider, id, node_id)` for logging.
    pub fn release_expired_leases(&mut self, now: Instant) -> Vec<(String, String, String)> {
        let mut released = Vec::new();
        self.peer_leases.retain(|(provider, id), lease| {
            if lease.deadline <= now {
                released.push((provider.clone(), id.clone(), lease.node_id.clone()));
                false
            } else {
                true
            }
        });
        for (provider, id, _) in &released {
            self.job_finished(provider, id);
        }
        released
    }

    /// Record one forge poll outcome for IPC/MCP/CLI visibility.
    pub fn record_forge_poll(&mut self, provider: &str, queue_depth: u32, error: Option<String>) {
        self.forge_health.insert(
            provider.to_string(),
            ForgeHealth {
                last_poll_unix_ms: now_unix_ms(),
                queue_depth,
                last_error: error,
            },
        );
    }

    /// Last-known health per forge, in stable name order.
    pub fn forge_health(&self) -> BTreeMap<String, ForgeHealth> {
        self.forge_health.clone()
    }

    pub fn in_flight_jobs(&self) -> Vec<InFlightJob> {
        self.jobs.clone()
    }

    pub fn set_queue_depth(&mut self, depth: u32) {
        self.queue_depth = depth;
    }

    pub fn queue_depth(&self) -> u32 {
        self.queue_depth
    }

    /// Instant-dispatch trigger shared with the webhook listener.
    pub fn wakeup(&self) -> Arc<Notify> {
        self.wakeup.clone()
    }
}

impl Default for SupervisorState {
    fn default() -> Self {
        Self::new()
    }
}

/// Shared handle to daemon state.
pub type SharedState = Arc<RwLock<SupervisorState>>;

pub fn new_shared_state() -> SharedState {
    Arc::new(RwLock::new(SupervisorState::new()))
}

/// Greedy preemption policy: lowest rank first, earliest expiry
/// within a rank, accumulating freed headroom until BOTH needs are
/// met. All-or-nothing: when the preemptible set cannot cover the
/// request, returns empty (never evicts victims that would not even
/// satisfy the incomer).
pub fn select_preemption_victims(
    reservations: &[Reservation],
    need_cores: f64,
    need_ram_mb: u64,
    incoming: ReservationPriority,
) -> Vec<String> {
    let mut candidates: Vec<&Reservation> = reservations
        .iter()
        .filter(|r| r.preemptible_by(incoming))
        .collect();
    candidates.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then(a.expires_at.cmp(&b.expires_at))
    });
    let mut freed_cores = 0.0;
    let mut freed_ram_mb = 0u64;
    let mut victims = Vec::new();
    for candidate in candidates {
        if freed_cores >= need_cores && freed_ram_mb >= need_ram_mb {
            break;
        }
        freed_cores += candidate.cores;
        freed_ram_mb += candidate.ram_mb;
        victims.push(candidate.id.clone());
    }
    if freed_cores >= need_cores && freed_ram_mb >= need_ram_mb {
        victims
    } else {
        Vec::new()
    }
}

/// Batch slots remaining after carving out reserved headroom: each
/// per-job minimum held removes one slot (floor both dimensions, so
/// fractional holds below one job-minimum displace nothing; `as`
/// casts saturate NaN/negatives to zero). Saturates at zero.
pub fn clamp_slots_for_reserved(slots: u32, reserved_cores: f64, reserved_ram_mb: u64) -> u32 {
    if slots == 0 {
        return 0;
    }
    let cpu_slots = (reserved_cores / JOB_MIN_CORES).floor().max(0.0) as u32;
    let mem_slots = u32::try_from(reserved_ram_mb / JOB_MIN_MEM_MB).unwrap_or(u32::MAX);
    slots.saturating_sub(cpu_slots.max(mem_slots))
}

/// Apply host memory-pressure to a slot budget.
/// Normal keeps `base_slots`; Warning keeps at least 1 unless the base
/// is already 0; Critical collapses to 0.
pub fn apply_memory_pressure_slots(base_slots: u32, band: PressureLevel) -> u32 {
    match band {
        PressureLevel::Normal => base_slots,
        PressureLevel::Warning => {
            if base_slots == 0 {
                0
            } else {
                (base_slots * 3 / 4).max(1)
            }
        }
        PressureLevel::Critical => 0,
    }
}

/// Effective slots under live pressure (Phase 1b policy): any critical
/// pressure collapses to 1 slot; any warning halves the base; else base.
pub fn effective_slots(base: u32, snapshot: &PsiSnapshot) -> u32 {
    use PressureLevel::{Critical, Warning};
    let levels = (
        snapshot.cpu_pressure(),
        snapshot.mem_pressure(),
        snapshot.io_pressure(),
    );
    match levels {
        (Critical, _, _) | (_, Critical, _) | (_, _, Critical) => 1,
        (Warning, _, _) | (_, Warning, _) | (_, _, Warning) => base.max(1) / 2 + base.max(1) % 2,
        _ => base.max(1),
    }
}

/// Weight for one tick: the stricter of the agent override and the
/// pressure ladder. Never a freeze.
pub fn tick_weight(state: &SupervisorState, snapshot: &PsiSnapshot, now: Instant) -> u32 {
    let pressure =
        weight_for_cpu_psi_with(snapshot.cpu_some_avg10(), state.psi_warn, state.psi_crit);
    let weight = state
        .throttle_weight(now)
        .map_or(pressure, |o| o.min(pressure));
    if state.thermal_throttled {
        weight.min(super::cgroup::WEIGHT_TRICKLE)
    } else {
        weight
    }
}

/// Apply workstation guards to computed slots (pure policy): battery
/// halts all intake, thermal throttle halves to at least one.
pub fn apply_workstation_guards(slots: u32, throttled: bool, discharging: bool) -> u32 {
    if discharging {
        return 0;
    }
    if throttled {
        return slots.max(1) / 2 + slots.max(1) % 2;
    }
    slots
}

/// Wait for one optional signal stream. `None` (registration failed
/// in a restricted container) pends forever inside its `select!` arm:
/// the loop keeps its own cadence and SIGKILL still works. Shared by
/// the daemon, `runner listen`, and `runner top` — no panicking path.
#[cfg(unix)]
pub async fn wait_for_signal(stream: Option<tokio::signal::unix::Signal>) {
    match stream {
        Some(mut s) => {
            s.recv().await;
        }
        None => std::future::pending::<()>().await,
    }
}

/// Wait for SIGINT or SIGTERM. Registration can fail in restricted
/// containers; that degrades to "no signal handling" (the loop keeps
/// its own cadence; SIGKILL still works) instead of aborting startup.
#[cfg(unix)]
async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let sigint = signal(SignalKind::interrupt()).ok();
    let sigterm = signal(SignalKind::terminate()).ok();
    if sigint.is_none() || sigterm.is_none() {
        eprintln!("runner: signal registration failed; signals ignored (SIGKILL still works)");
    }
    tokio::select! {
        _ = wait_for_signal(sigint) => {},
        _ = wait_for_signal(sigterm) => {},
    }
}

/// Run the governor loop until SIGINT/SIGTERM.
///
/// Best-effort under unprivileged execution: if the slice is not writable,
/// pressure is still polled, logged, and published to state.
#[cfg(unix)]
pub async fn run_supervisor(
    state: SharedState,
    power_rx: Option<tokio::sync::broadcast::Receiver<crate::power::PowerEvent>>,
) -> anyhow::Result<()> {
    run_supervisor_inner(state, power_rx).await
}

/// Windows governor loop: Win32 sensor → shared ladder → Job Object
/// limits. Mirrors the unix loop; shutdown via `ctrl_c`.
#[cfg(windows)]
pub async fn run_supervisor(
    state: SharedState,
    power_rx: Option<tokio::sync::broadcast::Receiver<crate::power::PowerEvent>>,
) -> anyhow::Result<()> {
    run_supervisor_inner_windows(state, power_rx).await
}

/// Sleep latch: halted intake reports zero slots.
fn sleep_clamped_slots(halted: bool, slots: u32) -> u32 {
    if halted {
        0
    } else {
        slots
    }
}

/// Clamshell policy: hold a wake lock while configured, AC-powered,
/// and busy; anything else releases.
fn wake_lock_wanted(prevent_sleep_on_ac: bool, discharging: bool, in_flight: u32) -> bool {
    prevent_sleep_on_ac && !discharging && in_flight > 0
}

/// Clamshell keep-alive: acquire on idle-to-busy transitions, drop
/// on the reverse. Transition-logged only (never per tick).
fn sync_wake_lock(
    wake_lock: &mut Option<crate::power::WakeLockGuard>,
    prevent_sleep_on_ac: bool,
    discharging: bool,
    in_flight: u32,
) {
    let want = wake_lock_wanted(prevent_sleep_on_ac, discharging, in_flight);
    match (want, wake_lock.is_some()) {
        (true, false) => {
            *wake_lock = crate::power::WakeLockGuard::acquire();
            if wake_lock.is_some() {
                eprintln!("runner: wake lock acquired ({in_flight} in-flight jobs on AC)");
            }
        }
        (false, true) => {
            *wake_lock = None;
            eprintln!("runner: wake lock released");
        }
        _ => {}
    }
}

/// Same transition as [`sync_wake_lock`], off the supervisor write
/// lock. `WakeLockGuard::acquire` polls logind for up to a second.
async fn sync_wake_lock_off_runtime(
    wake_lock: &mut Option<crate::power::WakeLockGuard>,
    prevent_sleep_on_ac: bool,
    discharging: bool,
    in_flight: u32,
) {
    let mut lock = wake_lock.take();
    let joined = tokio::task::spawn_blocking(move || {
        sync_wake_lock(&mut lock, prevent_sleep_on_ac, discharging, in_flight);
        lock
    })
    .await;
    *wake_lock = joined.unwrap_or(None);
}

fn afk_restore_weight() -> u32 {
    #[cfg(windows)]
    {
        9
    }
    #[cfg(not(windows))]
    {
        super::cgroup::WEIGHT_NORMAL
    }
}

fn slot_base(boosted: bool) -> u32 {
    #[cfg(unix)]
    {
        detect_slots(boosted).map(|r| r.slots).unwrap_or(1)
    }
    #[cfg(not(unix))]
    {
        let _ = boosted;
        std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(1)
    }
}

fn refresh_slots(guard: &mut SupervisorState, weight: u32) {
    guard.last_weight = Some(weight);
    let base = slot_base(guard.afk.boosted());
    let slots = guard.clamp_slots_for_reservations(
        guard.clamp_slots(effective_slots(base, &guard.last_snapshot)),
    );
    guard.last_slots = sleep_clamped_slots(
        guard.sleep_halted,
        apply_workstation_guards(slots, guard.thermal_throttled, guard.discharging),
    );
}

/// Idle → Active fast path. Returns the weight to apply when the
/// boost latch actually drops.
async fn apply_afk_restore(
    state: &SharedState,
    watcher: &super::afk::AfkWatcher,
    seen: &mut u64,
) -> Option<u32> {
    let seq = watcher.input_seq();
    if seq == *seen {
        return None;
    }
    *seen = seq;
    let mut guard = state.write().await;
    if !guard.afk.boosted() {
        return None;
    }
    guard.afk.on_user_input();
    guard.afk_observed = Some(IdleState::Active);
    let weight = afk_restore_weight();
    refresh_slots(&mut guard, weight);
    Some(weight)
}

/// Flush the cache index when a store is attached. Returns whether a
/// flush ran (the sleep arm's observable; shutdown arms keep their
/// own error-logging variant).
async fn flush_cache_index(state: &SharedState) -> bool {
    if let Some(store) = state.read().await.cache_store() {
        let _ = store.flush();
        true
    } else {
        false
    }
}

/// Next power event, or pending forever when unsubscribed. Lagged
/// receivers skip to live; a closed channel (watcher gone) parks.
async fn power_event_or_pending(
    rx: &mut Option<tokio::sync::broadcast::Receiver<crate::power::PowerEvent>>,
) -> crate::power::PowerEvent {
    use tokio::sync::broadcast::error::RecvError;
    let Some(rx) = rx else {
        return std::future::pending().await;
    };
    loop {
        match rx.recv().await {
            Ok(event) => return event,
            Err(RecvError::Lagged(_)) => continue,
            Err(RecvError::Closed) => return std::future::pending().await,
        }
    }
}

/// Consecutive battery samples required before intake halts.
pub const BROWNOUT_DEBOUNCE_TICKS: u8 = 3;

/// One power sample. `Discharging` increments the counter and latches
/// at [`BROWNOUT_DEBOUNCE_TICKS`]. One AC sample clears both.
fn apply_brownout(ticks: u8, latched: bool, discharging_sample: bool) -> (u8, bool) {
    if discharging_sample {
        let ticks = ticks.saturating_add(1);
        let latched = latched || ticks >= BROWNOUT_DEBOUNCE_TICKS;
        (ticks, latched)
    } else {
        (0, false)
    }
}

/// Sleep seconds worth reporting on resume. Both the wall gap and the
/// boot-time gap must be at least 60 seconds, and a job must be in
/// flight. A wall jump with a small boot delta (clock step, not
/// suspend) reports nothing.
fn reportable_sleep_secs(
    wall_delta_secs: u64,
    boot_delta_secs: u64,
    in_flight: u32,
) -> Option<u64> {
    (in_flight > 0 && wall_delta_secs >= 60 && boot_delta_secs >= 60).then_some(wall_delta_secs)
}

fn wall_delta_secs(last: std::time::SystemTime, now: std::time::SystemTime) -> u64 {
    now.duration_since(last).map(|d| d.as_secs()).unwrap_or(0)
}

/// Linux uses `CLOCK_BOOTTIME`. Other targets pass the wall delta
/// through so today's wall-clock behavior stays.
fn boot_delta_secs(last_boot_ns: Option<u64>, wall_delta: u64) -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let (Some(prev), Some(now_ns)) = (last_boot_ns, crate::power::boottime_ns()) {
            return now_ns.saturating_sub(prev) / 1_000_000_000;
        }
    }
    let _ = last_boot_ns;
    wall_delta
}

/// One power transition: latch/flush on sleep, restore on resume,
/// log lid edges. Shared by both supervisor loops.
async fn handle_power_event(state: &SharedState, event: crate::power::PowerEvent) {
    use crate::power::PowerEvent;
    match event {
        PowerEvent::PreparingSleep { delay_ms } => {
            eprintln!(
                "runner: power event: host preparing sleep (delay: {delay_ms}ms); \
                 flushing state and halting intake"
            );
            state.write().await.halt_for_sleep();
            flush_cache_index(state).await;
            crate::power::signal_handover_done();
        }
        PowerEvent::Resumed => {
            eprintln!("runner: power event: host resumed from sleep; restoring intake");
            {
                let guard = state.read().await;
                let now = std::time::SystemTime::now();
                let wall = wall_delta_secs(guard.last_tick_wall, now);
                let boot = boot_delta_secs(guard.last_boot_ns, wall);
                if let Some(secs) = reportable_sleep_secs(wall, boot, guard.in_flight) {
                    eprintln!(
                        "runner: clock skew detected ({}s sleep with {} in-flight jobs); \
                         evaluating forge job health",
                        secs, guard.in_flight
                    );
                }
            }
            state.write().await.resume_from_sleep();
        }
        PowerEvent::LidClosed => {
            eprintln!("runner: power event: laptop lid closed");
        }
        PowerEvent::LidOpened => {
            eprintln!("runner: power event: laptop lid opened");
        }
    }
}

/// Weight for one Windows tick: worst pressure level through the
/// 9/5/1 ladder, honoring throttle overrides and the thermal latch
/// like [`tick_weight`].
#[cfg(windows)]
pub fn tick_weight_windows(
    state: &SupervisorState,
    snapshot: &super::psi::PsiSnapshot,
    now: Instant,
) -> u32 {
    use super::psi::PressureLevel;
    fn worst(a: PressureLevel, b: PressureLevel) -> PressureLevel {
        use PressureLevel::*;
        match (a, b) {
            (Critical, _) | (_, Critical) => Critical,
            (Warning, _) | (_, Warning) => Warning,
            _ => Normal,
        }
    }
    let mut level = worst(snapshot.cpu_pressure(), snapshot.mem_pressure());
    // Throttle overrides arrive cgroup-scale (100/25/1): map onto the
    // ladder before composing so a remote throttle still bites.
    if let Some(o) = state.throttle_weight(now) {
        let override_level = if o <= 1 {
            PressureLevel::Critical
        } else if o < 100 {
            PressureLevel::Warning
        } else {
            PressureLevel::Normal
        };
        level = worst(level, override_level);
    }
    if state.thermal_throttled {
        level = PressureLevel::Critical;
    }
    super::windows::weight_for_level(level)
}

#[cfg(windows)]
async fn run_supervisor_inner_windows(
    state: SharedState,
    mut power_rx: Option<tokio::sync::broadcast::Receiver<crate::power::PowerEvent>>,
) -> anyhow::Result<()> {
    let job = match super::windows::JobObject::system_default() {
        Ok(job) => Some(job),
        Err(e) => {
            eprintln!("[runner] job object unavailable ({e}); running poll-only");
            None
        }
    };
    // Static memory backstop (90% of RAM), applied once: per-tick
    // dynamics ride weights, not moving ceilings.
    if let (Some(job), Ok((_, total, _))) = (job.as_ref(), super::windows::read_memory()) {
        let cap = (total as f64 * 0.9) as u64;
        if let Err(e) = job.set_memory_cap(cap) {
            eprintln!("[runner] failed to apply memory cap: {e}");
        }
    }
    let mut sensor = super::windows::WindowsSensor::default();
    let mut wake_lock: Option<crate::power::WakeLockGuard> = None;
    let idle_secs = state.read().await.afk_idle_secs;
    let afk_watcher = super::afk::AfkWatcher::start(idle_secs);
    let afk_notify = afk_watcher.restore_notify();
    let mut afk_seq = 0u64;
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(
        super::psi::POLL_INTERVAL_MS,
    ));
    eprintln!("runner: supervisor loop started (250ms Win32 cadence)");
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                eprintln!("runner: shutdown signal received");
                if let Some(store) = state.read().await.cache_store() {
                    if let Err(e) = store.flush() {
                        eprintln!("runner: cache index flush failed: {e}");
                    }
                }
                break;
            }
            event = power_event_or_pending(&mut power_rx) => {
                handle_power_event(&state, event).await;
            }
            _ = tick.tick() => {
                let snapshot = match sensor.sample() {
                    Ok(Some(snapshot)) => snapshot,
                    Ok(None) => continue, // baseline seeding tick
                    Err(e) => {
                        eprintln!("[runner] sensor read failed: {e}");
                        continue;
                    }
                };
                let now = Instant::now();
                let (weight, prevent, discharging, in_flight) = {
                    let mut guard = state.write().await;
                    guard.prune_expired(now);
                    guard.last_snapshot = snapshot;
                    guard.poll_workstation_guards();
                    if afk_watcher.has_sample() {
                        guard.afk_observed = Some(afk_watcher.activity());
                    }
                    guard.poll_afk();
                    let weight = tick_weight_windows(&guard, &snapshot, now);
                    guard.last_weight = Some(weight);
                    let base = std::thread::available_parallelism()
                        .map(|n| n.get() as u32)
                        .unwrap_or(1);
                    let slots = guard.clamp_slots_for_reservations(guard.clamp_slots(
                        effective_slots(base, &snapshot),
                    ));
                    guard.last_slots = sleep_clamped_slots(
                        guard.sleep_halted,
                        apply_workstation_guards(slots, guard.thermal_throttled, guard.discharging),
                    );
                    guard.last_tick_wall = std::time::SystemTime::now();
                    guard.last_boot_ns = crate::power::boottime_ns();
                    (
                        weight,
                        guard.prevent_sleep_on_ac,
                        guard.discharging,
                        guard.in_flight,
                    )
                };
                sync_wake_lock_off_runtime(&mut wake_lock, prevent, discharging, in_flight).await;
                if let Some(job) = job.as_ref() {
                    if let Err(e) = job.set_cpu_weight(weight) {
                        eprintln!("[runner] failed to apply cpu weight={weight}: {e}");
                    }
                }
            }
            _ = afk_notify.notified() => {
                if let Some(weight) = apply_afk_restore(&state, &afk_watcher, &mut afk_seq).await {
                    if let Some(job) = job.as_ref() {
                        if let Err(e) = job.set_cpu_weight(weight) {
                            eprintln!("[runner] failed to apply cpu weight={weight}: {e}");
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
async fn run_supervisor_inner(
    state: SharedState,
    mut power_rx: Option<tokio::sync::broadcast::Receiver<crate::power::PowerEvent>>,
) -> anyhow::Result<()> {
    let slice = CgroupSlice::system_default();
    let writable = match slice.ensure_baseline() {
        Ok(()) => true,
        Err(e) => {
            eprintln!("runner: cgroup slice unavailable ({e}). Poll-only mode works normally.");
            false
        }
    };

    let poller = PsiPoller::spawn();
    let mut rx = poller.subscribe();
    let mut wake_lock: Option<crate::power::WakeLockGuard> = None;
    let idle_secs = state.read().await.afk_idle_secs;
    let afk_watcher = super::afk::AfkWatcher::start(idle_secs);
    let afk_notify = afk_watcher.restore_notify();
    let mut afk_seq = 0u64;
    eprintln!("runner: supervisor loop started (250ms PSI cadence)");

    loop {
        tokio::select! {
            _ = shutdown_signal() => {
                eprintln!("runner: shutdown signal received");
                // Persist cache counters/access times accrued since the
                // last mutation so a quiet period loses nothing.
                if let Some(store) = state.read().await.cache_store() {
                    if let Err(e) = store.flush() {
                        eprintln!("runner: cache index flush failed: {e}");
                    }
                }
                break;
            }
            event = power_event_or_pending(&mut power_rx) => {
                handle_power_event(&state, event).await;
            }
            changed = rx.changed() => {
                if changed.is_err() {
                    break;
                }
                let snapshot = *rx.borrow_and_update();
                let now = Instant::now();
                let (weight, prevent, discharging, in_flight) = {
                    let mut guard = state.write().await;
                    guard.prune_expired(now);
                    guard.last_snapshot = snapshot;
                    guard.poll_workstation_guards();
                    if afk_watcher.has_sample() {
                        guard.afk_observed = Some(afk_watcher.activity());
                    }
                    guard.poll_afk();
                    let weight = tick_weight(&guard, &snapshot, now);
                    guard.last_weight = Some(weight);
                    let base = detect_slots(guard.afk.boosted()).map(|r| r.slots).unwrap_or(1);
                    let slots = guard.clamp_slots_for_reservations(guard.clamp_slots(
                        effective_slots(base, &snapshot),
                    ));
                    guard.last_slots = sleep_clamped_slots(
                        guard.sleep_halted,
                        apply_workstation_guards(slots, guard.thermal_throttled, guard.discharging),
                    );
                    guard.last_tick_wall = std::time::SystemTime::now();
                    guard.last_boot_ns = crate::power::boottime_ns();
                    (
                        weight,
                        guard.prevent_sleep_on_ac,
                        guard.discharging,
                        guard.in_flight,
                    )
                };
                sync_wake_lock_off_runtime(&mut wake_lock, prevent, discharging, in_flight).await;
                if writable {
                    if let Err(e) = slice.set_weight(weight) {
                        eprintln!("runner: failed to apply cpu.weight={weight}: {e}");
                    }
                }
            }
            _ = afk_notify.notified() => {
                if let Some(weight) = apply_afk_restore(&state, &afk_watcher, &mut afk_seq).await {
                    if writable {
                        if let Err(e) = slice.set_weight(weight) {
                            eprintln!("runner: failed to apply cpu.weight={weight}: {e}");
                        }
                    }
                }
            }
        }
    }

    poller.stop();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::governor::psi::{PsiFile, PsiLine};

    // Administrative cancel drops every same-id record across
    // providers plus their peer leases; unknown ids cancel nothing.
    #[test]
    fn job_cancel_drops_records_and_leases_across_providers() {
        let mut state = SupervisorState::new();
        state.job_started("github", "7", "ci / test");
        state.job_started("gitlab", "7", "ci / test");
        state.job_started("github", "8", "ci / other");
        state.add_peer_lease(
            "github",
            "7",
            "node-1".to_string(),
            std::time::Instant::now() + std::time::Duration::from_secs(60),
        );
        assert_eq!(
            state.job_cancel("7"),
            vec!["github".to_string(), "gitlab".to_string()]
        );
        let ids: Vec<String> = state
            .in_flight_jobs()
            .into_iter()
            .map(|job| format!("{}/{}", job.provider, job.id))
            .collect();
        assert_eq!(ids, vec!["github/8".to_string()]);
        assert!(state.peer_load().is_empty());
        assert!(state.job_cancel("7").is_empty());
        assert!(state.job_cancel("missing").is_empty());
    }

    // Cancelled ids cool down (per provider), then lapse; the set
    // stays capped with oldest-first eviction.
    #[test]
    fn cooldown_suppresses_redispatch_then_lapses() {
        let mut state = SupervisorState::new();
        state.job_started("github", "7", "ci / test");
        assert!(!state.is_cancelled_cooling("github", "7"));
        state.job_cancel("7");
        assert!(state.is_cancelled_cooling("github", "7"));
        assert!(!state.is_cancelled_cooling("gitlab", "7"));
        assert!(!state.is_cancelled_cooling("github", "8"));
        // Window edges, without sleeping.
        let now = std::time::Instant::now();
        assert!(cooling_since(now, now));
        assert!(!cooling_since(now - CANCEL_COOLDOWN, now));
        // Oldest entries roll off past the cap.
        for i in 0..MAX_COOLDOWNS + 5 {
            let id = format!("x{i}");
            state.job_started("github", &id, "flood");
            state.job_cancel(&id);
        }
        assert_eq!(state.cancelled_cooldown.len(), MAX_COOLDOWNS);
        assert!(!state.is_cancelled_cooling("github", "x0"));
        assert!(state.is_cancelled_cooling("github", &format!("x{}", MAX_COOLDOWNS + 4)));
    }

    // Sleep latch: halting zeroes intake immediately and clamps every
    // tick while set; resume restores normal allocation.
    #[test]
    fn sleep_latch_clamps_and_restores_slots() {
        let mut state = SupervisorState::new();
        state.last_slots = 4;
        state.halt_for_sleep();
        assert!(state.sleep_halted);
        assert_eq!(state.last_slots, 0);
        assert_eq!(sleep_clamped_slots(true, 4), 0);
        state.resume_from_sleep();
        assert!(!state.sleep_halted);
        assert_eq!(sleep_clamped_slots(false, 4), 4);
    }

    // Only long sleeps with live jobs report skew; short gaps,
    // idle resumes, and backward clock jumps stay silent.
    #[test]
    fn sleep_skew_reports_long_gaps_with_jobs() {
        assert_eq!(reportable_sleep_secs(90, 90, 2), Some(90));
        assert_eq!(reportable_sleep_secs(30, 30, 2), None);
        assert_eq!(reportable_sleep_secs(90, 90, 0), None);
        assert_eq!(reportable_sleep_secs(0, 0, 2), None);
        assert_eq!(reportable_sleep_secs(120, 1, 2), None);
        assert_eq!(reportable_sleep_secs(120, 120, 2), Some(120));
    }

    #[test]
    fn brownout_latches_on_the_third_sample_and_clears_on_ac() {
        let (ticks, latched) = apply_brownout(0, false, true);
        assert_eq!((ticks, latched), (1, false));
        let (ticks, latched) = apply_brownout(ticks, latched, true);
        assert_eq!((ticks, latched), (2, false));
        let (ticks, latched) = apply_brownout(ticks, latched, true);
        assert_eq!((ticks, latched), (3, true));
        let (ticks, latched) = apply_brownout(ticks, latched, false);
        assert_eq!((ticks, latched), (0, false));
    }

    // The clamshell policy holds only while configured, AC-powered,
    // and busy; every other combination releases.
    #[test]
    fn wake_lock_policy_needs_config_ac_and_jobs() {
        assert!(wake_lock_wanted(true, false, 1));
        assert!(!wake_lock_wanted(false, false, 1));
        assert!(!wake_lock_wanted(true, true, 1));
        assert!(!wake_lock_wanted(true, false, 0));
    }

    // Sync transitions acquire once and release once. Where the
    // backend refuses (logind-less sandboxes), only the release path
    // is pinned — an unacquirable lock must still unwind cleanly.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn wake_lock_sync_acquires_and_releases() {
        if crate::power::WakeLockGuard::acquire().is_none() {
            eprintln!("SKIP: wake backend unavailable in this environment");
            let mut held: Option<crate::power::WakeLockGuard> = None;
            sync_wake_lock(&mut held, true, false, 2);
            assert!(held.is_none());
            return;
        }
        let mut held: Option<crate::power::WakeLockGuard> = None;
        sync_wake_lock(&mut held, true, false, 2);
        assert!(held.is_some());
        sync_wake_lock(&mut held, true, false, 1);
        assert!(held.is_some());
        sync_wake_lock(&mut held, true, false, 0);
        assert!(held.is_none());
    }

    // The sleep arm flushes a real attached store (index file lands
    // on disk) and reports false when no store is attached.
    #[tokio::test]
    async fn sleep_flushes_attached_cache_index() {
        use crate::cache::server::{CacheServerState, MdnsPeerResolver};
        use crate::cache::CacheStore;

        let state = new_shared_state();
        assert!(!flush_cache_index(&state).await);
        let dir = crate::test_support::TempDir::new("sleep-flush").unwrap();
        let store = CacheStore::open(dir.path(), 1024 * 1024).unwrap();
        state.write().await.set_cache(CacheServerState {
            store,
            public_base: "http://127.0.0.1:1".to_string(),
            token: "test".to_string(),
            download_secret: [7u8; 32],
            http: reqwest::Client::new(),
            peers: std::sync::Arc::new(MdnsPeerResolver::new()),
            federation: crate::config::CacheFederationConfig::default(),
            donor_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
        });
        assert!(flush_cache_index(&state).await);
        let index = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .any(|entry| entry.file_name().to_string_lossy().contains("index.json"));
        assert!(index, "flush must persist the cache index file");
    }

    fn snapshot_with(cpu_some: f64, mem_some: f64, io_full: f64) -> PsiSnapshot {
        PsiSnapshot {
            cpu: PsiFile {
                some: PsiLine {
                    avg10: cpu_some,
                    ..Default::default()
                },
                ..Default::default()
            },
            memory: PsiFile {
                some: PsiLine {
                    avg10: mem_some,
                    ..Default::default()
                },
                ..Default::default()
            },
            io: PsiFile {
                full: PsiLine {
                    avg10: io_full,
                    ..Default::default()
                },
                ..Default::default()
            },
        }
    }

    #[test]
    fn tick_follows_pressure_ladder() {
        // Explicit bands: the ladder logic must hold regardless of
        // platform defaults (Windows bands differ).
        let mut state = SupervisorState::new();
        state.psi_warn = 20.0;
        state.psi_crit = 40.0;
        let now = Instant::now();
        assert_eq!(
            tick_weight(&state, &snapshot_with(10.0, 1.0, 1.0), now),
            100
        );
        assert_eq!(tick_weight(&state, &snapshot_with(30.0, 1.0, 1.0), now), 25);
        assert_eq!(tick_weight(&state, &snapshot_with(50.0, 1.0, 1.0), now), 1);
    }

    #[test]
    fn job_registry_tracks_finishes_and_caps() {
        let mut state = SupervisorState::new();
        state.job_started("github", "1", "ci / a");
        state.job_started("github", "2", "ci / b");
        assert_eq!(state.in_flight_jobs().len(), 2);
        // Re-recording the same id replaces instead of duplicating.
        state.job_started("github", "1", "ci / a-retry");
        assert_eq!(state.in_flight_jobs().len(), 2);
        state.job_finished("github", "1");
        let jobs = state.in_flight_jobs();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].id, "2");
        // Overflow rolls the oldest off.
        for i in 0..MAX_TRACKED_JOBS + 10 {
            state.job_started("github", &format!("x{i}"), "flood");
        }
        assert_eq!(state.in_flight_jobs().len(), MAX_TRACKED_JOBS);
        state.set_queue_depth(9);
        assert_eq!(state.queue_depth(), 9);
    }

    #[test]
    fn job_lifecycle_is_namespaced_by_provider() {
        let mut state = SupervisorState::new();
        state.job_started("github", "42", "ci");
        state.job_started("gitlab", "42", "test");
        assert_eq!(state.in_flight_jobs().len(), 2);
        // Finishing one forge's job keeps the other's record.
        state.job_finished("gitlab", "42");
        let jobs = state.in_flight_jobs();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].provider, "github");
        // Wrong-forge finish is a no-op.
        state.job_finished("bitbucket", "42");
        assert_eq!(state.in_flight_jobs().len(), 1);
        state.job_finished("github", "42");
        assert!(state.in_flight_jobs().is_empty());
    }

    #[test]
    fn vram_holds_saturate_per_device() {
        use crate::governor::vram::{DeviceId, DevicePick, SpawnPidSinks};
        use std::sync::{Arc, Barrier, Mutex};
        let pick = DevicePick {
            device_id: DeviceId::Cuda(0),
            total_mb: 16384,
            live_free_mb: 16384,
        };
        // Deterministic core: 12GB + 12GB cannot both hold one
        // 16GB card, and release-by-id reopens headroom.
        let mut state = SupervisorState::new();
        state.last_slots = 8;
        let hold = state
            .try_reserve_gpu_slot(std::slice::from_ref(&pick), 12288, &SpawnPidSinks::new())
            .expect("first hold fits");
        assert_ne!(hold, 0);
        assert!(state
            .try_reserve_gpu_slot(std::slice::from_ref(&pick), 12288, &SpawnPidSinks::new())
            .is_none());
        // CPU jobs (slot-only) still commit under saturation.
        assert!(state.try_reserve_slot());
        state.release_gpu_hold(hold);
        assert!(state
            .try_reserve_gpu_slot(&[pick], 12288, &SpawnPidSinks::new())
            .is_some());
        // Headroom binds independently: 4GB live never covers 12GB.
        let mut tight = SupervisorState::new();
        tight.last_slots = 8;
        let thin = DevicePick {
            device_id: DeviceId::Cuda(0),
            total_mb: 65536,
            live_free_mb: 4096,
        };
        assert!(tight
            .try_reserve_gpu_slot(&[thin], 12288, &SpawnPidSinks::new())
            .is_none());
        // Empty picks and zero floors refuse defensively.
        assert!(tight
            .try_reserve_gpu_slot(&[], 12288, &SpawnPidSinks::new())
            .is_none());

        // Contention companion: barrier-forced overlap; exactly one
        // winner regardless of interleaving.
        let state = Arc::new(Mutex::new({
            let mut state = SupervisorState::new();
            state.last_slots = 8;
            state
        }));
        let barrier = Arc::new(Barrier::new(4));
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let (state, barrier) = (Arc::clone(&state), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    barrier.wait();
                    let pick = DevicePick {
                        device_id: DeviceId::Cuda(0),
                        total_mb: 16384,
                        live_free_mb: 16384,
                    };
                    state
                        .lock()
                        .unwrap()
                        .try_reserve_gpu_slot(&[pick], 12288, &SpawnPidSinks::new())
                        .is_some()
                })
            })
            .collect();
        let wins = handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .filter(|&won| won)
            .count();
        assert_eq!(wins, 1);
    }

    #[test]
    fn vram_holds_isolate_devices_under_one_donor_cap() {
        use crate::governor::vram::{DeviceId, DevicePick, SpawnPidSinks};
        let rocm = DevicePick {
            device_id: DeviceId::Rocm("card0".to_string()),
            total_mb: 24576,
            live_free_mb: 24576,
        };
        let cuda = DevicePick {
            device_id: DeviceId::Cuda(0),
            total_mb: 8192,
            live_free_mb: 8192,
        };
        // 16GB ROCm donor hold (24GB donor cap)...
        let mut state = SupervisorState::new();
        state.last_slots = 8;
        let rocm_hold = state
            .try_reserve_gpu_donor_slot(&[rocm], 16384, 24576, &SpawnPidSinks::new())
            .expect("rocm hold fits");
        // ...leaves the 8GB CUDA card fully usable for donors.
        let cuda_hold = state
            .try_reserve_gpu_donor_slot(&[cuda], 8192, 24576, &SpawnPidSinks::new())
            .expect("cuda hold fits");
        // Donor quota bounds the cross-device total (24GB of 24GB):
        // headroom is ample, but quota refuses.
        let rocm_top_up = DevicePick {
            device_id: DeviceId::Rocm("card0".to_string()),
            total_mb: 24576,
            live_free_mb: 24576,
        };
        assert!(state
            .try_reserve_gpu_donor_slot(&[rocm_top_up], 4096, 24576, &SpawnPidSinks::new())
            .is_none());
        // Liabilities pin per device; each hold releases by id.
        let liabilities = state.device_liabilities();
        assert_eq!(liabilities.get(&DeviceId::Cuda(0)).copied(), Some(8192));
        assert_eq!(
            liabilities
                .get(&DeviceId::Rocm("card0".to_string()))
                .copied(),
            Some(16384)
        );
        assert_eq!(state.donor_reserved_vram_mb(), 24576);
        state.release_gpu_hold(rocm_hold);
        assert_eq!(state.committed_vram_mb(), 8192);
        state.release_gpu_hold(cuda_hold);
        assert_eq!(state.committed_vram_mb(), 0);
        // Unknown ids release idempotently without touching slots.
        let flights = state.in_flight();
        state.release_gpu_hold(9999);
        assert_eq!(state.in_flight(), flights);
        // Local holds never consume donor quota (the scalar stays
        // zero), though shared hardware still binds headroom.
        let cuda_local = DevicePick {
            device_id: DeviceId::Cuda(0),
            total_mb: 8192,
            live_free_mb: 8192,
        };
        assert!(state
            .try_reserve_gpu_slot(&[cuda_local], 8192, &SpawnPidSinks::new())
            .is_some());
        assert_eq!(state.donor_reserved_vram_mb(), 0);
    }

    #[test]
    fn dual_vendor_donor_hold_charges_both_cards_against_cap() {
        use crate::governor::vram::{DeviceId, DevicePick, SpawnPidSinks};
        let cuda = DevicePick {
            device_id: DeviceId::Cuda(0),
            total_mb: 8192,
            live_free_mb: 8192,
        };
        let rocm = DevicePick {
            device_id: DeviceId::Rocm("card0".to_string()),
            total_mb: 24576,
            live_free_mb: 24576,
        };
        // An 8192 MB dual-vendor floor charges 16384 MB of quota:
        // an 8192 cap refuses it despite per-device headroom...
        let mut tight = SupervisorState::new();
        tight.last_slots = 8;
        assert!(tight
            .try_reserve_gpu_donor_slot(
                &[cuda.clone(), rocm.clone()],
                8192,
                8192,
                &SpawnPidSinks::new()
            )
            .is_none());
        // ...while a 16384 cap admits it and records both legs.
        let mut state = SupervisorState::new();
        state.last_slots = 8;
        let hold = state
            .try_reserve_gpu_donor_slot(&[cuda, rocm], 8192, 16384, &SpawnPidSinks::new())
            .expect("dual hold fits quota");
        assert_eq!(state.donor_reserved_vram_mb(), 16384);
        state.release_gpu_hold(hold);
        assert_eq!(state.donor_reserved_vram_mb(), 0);
    }

    #[test]
    fn settle_attributes_usage_to_only_its_hold() {
        use crate::governor::vram::{DeviceId, DevicePick, SpawnPidSinks};
        let card = DeviceId::Cuda(0);
        let pick = DevicePick {
            device_id: card.clone(),
            total_mb: 16384,
            live_free_mb: 16384,
        };
        // Two 8GB pending holds on one 16GB card.
        let mut state = SupervisorState::new();
        state.last_slots = 8;
        let a = state
            .try_reserve_gpu_slot(std::slice::from_ref(&pick), 8192, &SpawnPidSinks::new())
            .expect("hold A fits");
        let b = state
            .try_reserve_gpu_slot(&[pick], 8192, &SpawnPidSinks::new())
            .expect("hold B fits");
        // External allocation is invisible to attribution: settling
        // A with an empty measurement keeps A fully charged...
        state.settle_gpu_hold(a, &[]);
        assert_eq!(state.device_liabilities().get(&card).copied(), Some(16384));
        // ...while A's measured 8GB settles ONLY A (B stays charged).
        state.settle_gpu_hold(a, &[(card.clone(), 8192)]);
        assert_eq!(state.device_liabilities().get(&card).copied(), Some(8192));
        // Releasing pending job B frees its 8GB immediately even
        // though A survives with its own allocation.
        state.release_gpu_hold(b);
        assert_eq!(state.device_liabilities().get(&card).copied(), Some(0));
        // Unknown holds settle idempotently.
        state.settle_gpu_hold(9999, &[(card, 1)]);
    }

    #[test]
    fn settlement_seq_bumps_only_on_live_holds() {
        use crate::governor::vram::{DeviceId, DevicePick, SpawnPidSinks};
        let card = DeviceId::Cuda(0);
        let pick = DevicePick {
            device_id: card.clone(),
            total_mb: 16384,
            live_free_mb: 16384,
        };
        let mut state = SupervisorState::new();
        state.last_slots = 8;
        assert_eq!(state.settlement_seq(), 0);
        // Unknown holds no-op WITHOUT bumping the generation.
        state.settle_gpu_hold(9999, &[(card.clone(), 1)]);
        assert_eq!(state.settlement_seq(), 0);
        let hold = state
            .try_reserve_gpu_slot(std::slice::from_ref(&pick), 8192, &SpawnPidSinks::new())
            .expect("hold fits");
        state.settle_gpu_hold(hold, &[(card.clone(), 8192)]);
        assert_eq!(state.settlement_seq(), 1);
        state.settle_gpu_hold(hold, &[(card.clone(), 4096)]);
        assert_eq!(state.settlement_seq(), 2);
    }

    #[test]
    fn apply_none_zeroes_stale_measured_usage() {
        use crate::governor::vram::{DeviceId, DevicePick, SpawnPidSinks};
        use std::collections::HashMap;
        let card = DeviceId::Cuda(0);
        let pick = DevicePick {
            device_id: card.clone(),
            total_mb: 16384,
            live_free_mb: 16384,
        };
        let mut state = SupervisorState::new();
        state.last_slots = 8;
        let hold = state
            .try_reserve_gpu_slot(std::slice::from_ref(&pick), 8192, &SpawnPidSinks::new())
            .expect("hold fits");
        // Settle 8GB of attributed usage, then the worker dies: a
        // None batch entry must zero the measurement (liability
        // returns to the full fail-closed charge) rather than leave
        // stale telemetry on the books.
        let mut first = HashMap::new();
        first.insert(card.clone(), 8192u64);
        state.apply_settled_holds(Some(&[(hold, Some(first))]));
        assert_eq!(state.device_liabilities().get(&card).copied(), Some(0));
        state.apply_settled_holds(Some(&[(hold, None)]));
        assert_eq!(state.device_liabilities().get(&card).copied(), Some(8192));
        // Unknown ids still no-op under the Option signature.
        state.apply_settled_holds(Some(&[(9999, None)]));
    }

    #[test]
    fn missing_batch_resets_settled_credit_and_refuses_overcommit() {
        use crate::governor::vram::{DeviceId, DevicePick, SpawnPidSinks};
        let card = DeviceId::Cuda(0);
        let pick = DevicePick {
            device_id: card.clone(),
            total_mb: 16384,
            live_free_mb: 16384,
        };
        let mut state = SupervisorState::new();
        state.last_slots = 8;
        let hold = state
            .try_reserve_gpu_slot(std::slice::from_ref(&pick), 12288, &SpawnPidSinks::new())
            .expect("first hold fits");
        // Settle the full 12GB: liability drops to zero while the
        // credit stands...
        state.settle_gpu_hold(hold, &[(card.clone(), 12288)]);
        assert_eq!(state.device_liabilities().get(&card).copied(), Some(0));
        // ...but a missing batch (saturation/timeout) resets the
        // credit instead of preserving it: liability returns to
        // the full 12GB charge, so a second 12GB reserve on the
        // 16GB card refuses instead of over-committing.
        state.apply_settled_holds(None);
        assert_eq!(state.device_liabilities().get(&card).copied(), Some(12288));
        assert!(state
            .try_reserve_gpu_slot(std::slice::from_ref(&pick), 12288, &SpawnPidSinks::new())
            .is_none());
    }

    #[test]
    fn seq_guarded_liabilities_samples_seq_with_map() {
        use crate::governor::vram::{DeviceId, DevicePick, SpawnPidSinks};
        let card = DeviceId::Cuda(0);
        let pick = DevicePick {
            device_id: card.clone(),
            total_mb: 16384,
            live_free_mb: 16384,
        };
        let mut state = SupervisorState::new();
        state.last_slots = 8;
        let hold = state
            .try_reserve_gpu_slot(std::slice::from_ref(&pick), 8192, &SpawnPidSinks::new())
            .expect("hold fits");
        // Sample, settle off-sample (the race), re-check: the seq
        // moved, so the first sample reads stale.
        let (before, seq_before) = state.seq_guarded_liabilities();
        assert_eq!(before.get(&card).copied(), Some(8192));
        assert_eq!(seq_before, 0);
        state.settle_gpu_hold(hold, &[(card.clone(), 8192)]);
        assert_eq!(state.settlement_seq(), 1);
        let (after, seq_after) = state.seq_guarded_liabilities();
        assert_eq!(after.get(&card).copied(), Some(0));
        assert_eq!(seq_after, 1);
    }

    #[test]
    fn dual_vendor_holds_pin_and_release_both_devices() {
        use crate::governor::vram::{DeviceId, DevicePick, SpawnPidSinks};
        let cuda = DevicePick {
            device_id: DeviceId::Cuda(0),
            total_mb: 8192,
            live_free_mb: 8192,
        };
        let rocm = DevicePick {
            device_id: DeviceId::Rocm("card0".to_string()),
            total_mb: 24576,
            live_free_mb: 20480,
        };
        let mut state = SupervisorState::new();
        state.last_slots = 8;
        // Both sides pin atomically under one hold id.
        let hold = state
            .try_reserve_gpu_slot(&[cuda, rocm], 8192, &SpawnPidSinks::new())
            .expect("dual hold fits");
        let liabilities = state.device_liabilities();
        assert_eq!(liabilities.get(&DeviceId::Cuda(0)).copied(), Some(8192));
        assert_eq!(
            liabilities
                .get(&DeviceId::Rocm("card0".to_string()))
                .copied(),
            Some(8192)
        );
        // One undersized side fails the whole pick (no partial hold).
        let small = DevicePick {
            device_id: DeviceId::Cuda(1),
            total_mb: 4096,
            live_free_mb: 4096,
        };
        let big = DevicePick {
            device_id: DeviceId::Rocm("card1".to_string()),
            total_mb: 24576,
            live_free_mb: 24576,
        };
        assert!(state
            .try_reserve_gpu_slot(&[small, big], 8192, &SpawnPidSinks::new())
            .is_none());
        // Release frees both together.
        state.release_gpu_hold(hold);
        assert!(state.device_liabilities().values().all(|owed| *owed == 0));
        assert_eq!(state.committed_vram_mb(), 0);
    }

    #[test]
    fn cpu_slots_never_touch_gpu_holds() {
        use crate::governor::vram::{DeviceId, DevicePick, SpawnPidSinks};
        // A Shared (Metal) hold with a live worker...
        let mut state = SupervisorState::new();
        state.last_slots = 8;
        let shared = DevicePick {
            device_id: DeviceId::Shared,
            total_mb: 24576,
            live_free_mb: 24576,
        };
        let hold = state
            .try_reserve_gpu_slot(&[shared], 8192, &SpawnPidSinks::new())
            .expect("shared hold fits");
        // ...is undisturbed by any number of CPU slot cycles.
        for _ in 0..4 {
            assert!(state.try_reserve_slot());
        }
        for _ in 0..4 {
            state.release_slot_reservation();
        }
        assert_eq!(
            state.device_liabilities().get(&DeviceId::Shared).copied(),
            Some(8192)
        );
        assert_eq!(state.committed_vram_mb(), 8192);
        state.release_gpu_hold(hold);
        assert_eq!(state.committed_vram_mb(), 0);
    }

    #[test]
    fn reserve_never_settles_and_apply_is_stale_safe() {
        use crate::governor::vram::{DeviceId, DevicePick, SpawnPidSinks};
        // A hold with a LIVE worker pid (this process) and
        // injected measurements...
        let sinks = SpawnPidSinks::new();
        sinks
            .pid
            .store(std::process::id(), std::sync::atomic::Ordering::Relaxed);
        let pick = DevicePick {
            device_id: DeviceId::Cuda(0),
            total_mb: 16384,
            live_free_mb: 16384,
        };
        let mut state = SupervisorState::new();
        state.last_slots = 8;
        let hold = state
            .try_reserve_gpu_slot(std::slice::from_ref(&pick), 8192, &sinks)
            .expect("first hold fits");
        state.settle_gpu_hold(hold, &[(DeviceId::Cuda(0), 8192)]);
        // ...keeps its measurements across a neighboring reserve:
        // reserves are pure and never re-measure (a settle inside
        // the reserve path would wipe this to live-observed 0).
        let pick2 = DevicePick {
            device_id: DeviceId::Cuda(0),
            total_mb: 16384,
            live_free_mb: 16384,
        };
        assert!(state
            .try_reserve_gpu_slot(std::slice::from_ref(&pick2), 8192, &SpawnPidSinks::new())
            .is_some());
        assert_eq!(
            state.device_liabilities().get(&DeviceId::Cuda(0)).copied(),
            Some(8192)
        );
        // Batch apply is stale-safe: unknown ids no-op, known ids
        // overwrite by device.
        let mut settled = std::collections::HashMap::new();
        settled.insert(DeviceId::Cuda(0), 4096u64);
        state.apply_settled_holds(Some(&[
            (9999, Some(settled.clone())),
            (hold, Some(settled)),
        ]));
        assert_eq!(
            state.device_liabilities().get(&DeviceId::Cuda(0)).copied(),
            Some(12288)
        );
    }

    #[test]
    fn pending_offers_dedup_cancel_and_prune() {
        // Not capped at MAX_TRACKED_JOBS: 70 pending offers all stick.
        let mut state = SupervisorState::new();
        for id in 0..70u32 {
            state.add_pending_offer("github", &id.to_string(), "peer1".to_string());
        }
        assert_eq!(state.pending_peer_offers().len(), 70);
        // Pending offers count toward peer load...
        state.add_peer_lease(
            "github",
            "8",
            "peer2".to_string(),
            Instant::now() + Duration::from_secs(60),
        );
        let load = state.peer_load();
        assert_eq!(load.get("peer1").copied(), Some(70));
        assert_eq!(load.get("peer2").copied(), Some(1));
        // ...and retarget on retry.
        state.retarget_pending_offer("github", "7", "peer2".to_string());
        let load = state.peer_load();
        assert_eq!(load.get("peer1").copied(), Some(69));
        assert_eq!(load.get("peer2").copied(), Some(2));
        // Cancel drops pending offers with the job rows...
        state.job_started("github", "7", "job7");
        assert_eq!(state.job_cancel("7"), vec!["github".to_string()]);
        assert!(!state
            .pending_peer_offers()
            .contains_key(&("github".to_string(), "7".to_string())));
        // ...and TTL prunes orphans (far-future clock, no sleeping).
        let pruned = state.prune_expired_pending_offers(
            Instant::now() + PENDING_OFFER_TTL + Duration::from_secs(1),
        );
        assert_eq!(pruned.len(), 69);
        assert!(state.pending_peer_offers().is_empty());
    }

    #[test]
    fn tried_exclusions_save_skip_ttl_and_clear() {
        let mut state = SupervisorState::new();
        // Save merges and dedups across waves.
        state.save_tried_exclusions("github", "7", &["p1".to_string(), "p2".to_string()]);
        state.save_tried_exclusions("github", "7", &["p2".to_string(), "p3".to_string()]);
        assert_eq!(
            state.tried_exclusions("github", "7"),
            vec!["p1".to_string(), "p2".to_string(), "p3".to_string()]
        );
        // Other jobs and providers are isolated.
        assert!(state.tried_exclusions("github", "8").is_empty());
        assert!(state.tried_exclusions("gitlab", "7").is_empty());
        // Placement, finish, and cancel clear.
        state.job_started("github", "7", "job7");
        assert!(state.tried_exclusions("github", "7").is_empty());
        state.save_tried_exclusions("github", "7", &["p1".to_string()]);
        state.job_finished("github", "7");
        assert!(state.tried_exclusions("github", "7").is_empty());
        state.save_tried_exclusions("github", "7", &["p1".to_string()]);
        state.save_tried_exclusions("gitlab", "7", &["p9".to_string()]);
        state.job_cancel("7");
        assert!(state.tried_exclusions("github", "7").is_empty());
        assert!(state.tried_exclusions("gitlab", "7").is_empty());
        // TTL expiry reads empty and prunes (far-future clock).
        state.save_tried_exclusions("github", "7", &["p1".to_string()]);
        assert_eq!(
            state.prune_tried_exclusions(
                Instant::now() + PENDING_OFFER_TTL + Duration::from_secs(1)
            ),
            1
        );
        assert!(state.tried_exclusions("github", "7").is_empty());
    }

    #[test]
    fn peer_leases_expire_and_free_their_jobs() {
        let mut state = SupervisorState::new();
        let now = Instant::now();
        state.job_started("github", "7", "wan-job");
        state.add_peer_lease(
            "github",
            "7",
            "bob".to_string(),
            now + Duration::from_secs(60),
        );
        state.job_started("github", "8", "wan-job");
        state.add_peer_lease(
            "github",
            "8",
            "bob".to_string(),
            now - Duration::from_secs(1),
        );
        // Fresh lease survives; expired lease releases job + lease.
        let released = state.release_expired_leases(now);
        assert_eq!(
            released,
            vec![("github".to_string(), "8".to_string(), "bob".to_string())]
        );
        assert!(already_in_flight_here(&state, "github", "7"));
        assert!(!already_in_flight_here(&state, "github", "8"));
        // Explicit release drops the lease but keeps the job entry
        // (the result path finishes the job separately).
        state.release_peer_lease("github", "7");
        assert!(state.release_expired_leases(now).is_empty());
        assert!(already_in_flight_here(&state, "github", "7"));
    }

    fn already_in_flight_here(state: &SupervisorState, provider: &str, id: &str) -> bool {
        state
            .in_flight_jobs()
            .iter()
            .any(|j| j.provider == provider && j.id == id)
    }

    #[test]
    fn slot_reservation_is_bounded_and_releasable() {
        let mut state = SupervisorState::new();
        state.last_slots = 2;
        assert!(state.try_reserve_slot());
        assert!(state.try_reserve_slot());
        assert!(!state.try_reserve_slot());
        assert_eq!(state.in_flight(), 2);
        state.release_slot_reservation();
        assert!(state.try_reserve_slot());
        // Release saturates at zero instead of underflowing.
        state.in_flight_dec();
        state.in_flight_dec();
        state.in_flight_dec();
        state.release_slot_reservation();
        assert_eq!(state.in_flight(), 0);
    }

    #[tokio::test]
    async fn concurrent_reservation_yields_exactly_last_slots_winners() {
        let state = new_shared_state();
        state.write().await.last_slots = 3;
        let mut handles = Vec::new();
        for _ in 0..12 {
            let state = state.clone();
            handles.push(tokio::spawn(async move {
                state.write().await.try_reserve_slot()
            }));
        }
        let mut wins = 0;
        for handle in handles {
            if handle.await.unwrap() {
                wins += 1;
            }
        }
        assert_eq!(wins, 3);
        assert_eq!(state.read().await.in_flight(), 3);
    }

    #[test]
    fn forge_health_records_polls_and_errors() {
        let mut state = SupervisorState::new();
        assert!(state.forge_health().is_empty());
        state.record_forge_poll("gitlab", 2, None);
        state.record_forge_poll("github", 0, Some("HTTP 403".to_string()));
        let health = state.forge_health();
        assert_eq!(health["gitlab"].queue_depth, 2);
        assert!(health["gitlab"].last_error.is_none());
        assert!(health["gitlab"].last_poll_unix_ms > 0);
        assert_eq!(health["github"].last_error.as_deref(), Some("HTTP 403"));
        // Success clears the previous error.
        state.record_forge_poll("github", 1, None);
        assert!(state.forge_health()["github"].last_error.is_none());
    }

    #[test]
    fn tick_honors_configured_thresholds() {
        let mut config = RunnerConfig::default();
        config.governor.warn_cpu_psi = 70.0;
        config.governor.crit_cpu_psi = 90.0;
        let mut state = SupervisorState::new();
        state.seed_from_config(&config);
        let now = Instant::now();
        // 50% pressure sits below the custom 70/90 bands.
        assert_eq!(
            tick_weight(&state, &snapshot_with(50.0, 1.0, 1.0), now),
            100
        );
        assert_eq!(tick_weight(&state, &snapshot_with(80.0, 1.0, 1.0), now), 25);
        assert_eq!(tick_weight(&state, &snapshot_with(95.0, 1.0, 1.0), now), 1);
        // Thermal latch overrides even idle pressure with a trickle.
        state.thermal_throttled = true;
        assert_eq!(tick_weight(&state, &snapshot_with(1.0, 1.0, 1.0), now), 1);
    }

    #[test]
    fn workstation_guards_gate_slots() {
        // Battery halts all intake regardless of throttling.
        assert_eq!(apply_workstation_guards(4, false, true), 0);
        assert_eq!(apply_workstation_guards(4, true, true), 0);
        // Thermal throttle halves, rounding up, minimum one.
        assert_eq!(apply_workstation_guards(4, true, false), 2);
        assert_eq!(apply_workstation_guards(3, true, false), 2);
        assert_eq!(apply_workstation_guards(1, true, false), 1);
        // No guards: passthrough.
        assert_eq!(apply_workstation_guards(4, false, false), 4);
    }

    #[test]
    fn degenerate_config_keeps_safe_defaults() {
        // Degenerate config keeps safe defaults (platform bands).
        let mut bad = RunnerConfig::default();
        bad.governor.warn_cpu_psi = 90.0;
        bad.governor.crit_cpu_psi = 10.0;
        let mut state = SupervisorState::new();
        state.seed_from_config(&bad);
        #[cfg(windows)]
        {
            assert_eq!(state.psi_warn, crate::governor::psi::WIN_CPU_WARN);
            assert_eq!(state.psi_crit, crate::governor::psi::WIN_CPU_CRIT);
        }
        #[cfg(not(windows))]
        {
            assert_eq!(state.psi_warn, crate::governor::psi::CPU_WARN);
            assert_eq!(state.psi_crit, crate::governor::psi::CPU_CRIT);
        }
    }

    #[test]
    fn override_takes_stricter_weight() {
        let mut state = SupervisorState::new();
        let now = Instant::now();
        state
            .set_throttle(25, Duration::from_secs(60), now)
            .unwrap();
        // Override forces 25 even when pressure is normal ...
        assert_eq!(tick_weight(&state, &snapshot_with(5.0, 1.0, 1.0), now), 25);
        // ... but critical pressure still wins over a warning override.
        // (95 exceeds the critical band on every platform.)
        assert_eq!(tick_weight(&state, &snapshot_with(95.0, 1.0, 1.0), now), 1);
    }

    // Windows tick: worst level through the 9/5/1 ladder (%-scale
    // snapshots), throttle override composing downward.
    #[cfg(windows)]
    #[test]
    fn windows_tick_maps_levels_through_ladder() {
        let state = SupervisorState::new();
        let now = Instant::now();
        assert_eq!(
            tick_weight_windows(&state, &snapshot_with(10.0, 10.0, 0.0), now),
            9
        );
        assert_eq!(
            tick_weight_windows(&state, &snapshot_with(80.0, 10.0, 0.0), now),
            5
        );
        assert_eq!(
            tick_weight_windows(&state, &snapshot_with(10.0, 96.0, 0.0), now),
            1
        );
        let mut throttled = SupervisorState::new();
        throttled
            .set_throttle(25, Duration::from_secs(60), now)
            .unwrap();
        assert_eq!(
            tick_weight_windows(&throttled, &snapshot_with(10.0, 10.0, 0.0), now),
            5
        );
    }

    #[test]
    fn pressure_shrinks_effective_slots() {
        // Same slot policy both platforms; snapshots speak each
        // platform's units (PSI stall % vs Win32 busy/load %).
        #[cfg(not(windows))]
        {
            assert_eq!(effective_slots(4, &snapshot_with(5.0, 1.0, 1.0)), 4);
            assert_eq!(effective_slots(4, &snapshot_with(30.0, 1.0, 1.0)), 2);
            assert_eq!(effective_slots(4, &snapshot_with(50.0, 1.0, 1.0)), 1);
            assert_eq!(effective_slots(4, &snapshot_with(5.0, 20.0, 1.0)), 1);
        }
        #[cfg(windows)]
        {
            assert_eq!(effective_slots(4, &snapshot_with(5.0, 1.0, 1.0)), 4);
            assert_eq!(effective_slots(4, &snapshot_with(80.0, 1.0, 1.0)), 2);
            assert_eq!(effective_slots(4, &snapshot_with(95.0, 1.0, 1.0)), 1);
            assert_eq!(effective_slots(4, &snapshot_with(5.0, 96.0, 1.0)), 1);
        }
    }

    #[test]
    fn reservations_expire_and_release() {
        let mut state = SupervisorState::new();
        let now = Instant::now();
        let res = state.reserve(
            2.0,
            4096,
            Duration::from_secs(1),
            "t".into(),
            ReservationPriority::Normal,
            now,
        );
        assert!(state.release(&res.id));
        assert!(!state.release(&res.id));
        state.reserve(
            1.0,
            1024,
            Duration::from_secs(1),
            "t".into(),
            ReservationPriority::Low,
            now,
        );
        state.prune_expired(now + Duration::from_secs(2));
        assert!(state.reservations().is_empty());
    }

    fn lease(
        state: &mut SupervisorState,
        cores: f64,
        ram_mb: u64,
        priority: ReservationPriority,
        now: Instant,
    ) -> String {
        state
            .reserve(
                cores,
                ram_mb,
                Duration::from_secs(600),
                "t".into(),
                priority,
                now,
            )
            .id
    }

    #[test]
    fn preempt_for_evicts_covering_victims_lowest_first() {
        use ReservationPriority::*;
        let mut state = SupervisorState::new();
        let now = Instant::now();
        let low_big = lease(&mut state, 8.0, 8192, Low, now);
        let normal = lease(&mut state, 2.0, 2048, Normal, now);
        // Distinct later expiry: tie-breaks stay deterministic
        // regardless of HashMap iteration order.
        let low_small = lease(&mut state, 1.0, 512, Low, now + Duration::from_secs(1));
        // High incomer needing 2 cores / 2 GiB: lowest rank first.
        let victims = state.preempt_for(2.0, 2048, High);
        assert_eq!(victims, vec![low_big.clone()]);
        assert!(!state.release(&low_big), "victim already evicted");
        assert!(state.release(&normal));
        assert!(state.release(&low_small));
        // Equal rank never preempts.
        let _ = lease(&mut state, 8.0, 8192, Normal, now);
        assert!(state.preempt_for(1.0, 512, Normal).is_empty());
        assert_eq!(state.reservation_count(), 1);
    }

    #[test]
    fn preempt_for_evicts_nothing_when_uncovered() {
        use ReservationPriority::*;
        let mut state = SupervisorState::new();
        let now = Instant::now();
        let low = lease(&mut state, 1.0, 512, Low, now);
        // Needs exceed all preemptible headroom: no evictions.
        assert!(state.preempt_for(64.0, 65536, Critical).is_empty());
        assert_eq!(state.reservation_count(), 1);
        assert!(state.release(&low));
    }

    #[test]
    fn clamp_slots_for_reserved_scales_with_headroom() {
        // No holds: unchanged. Zero slots stay zero.
        assert_eq!(clamp_slots_for_reserved(8, 0.0, 0), 8);
        assert_eq!(clamp_slots_for_reserved(0, 64.0, 65536), 0);
        // One job-minimum (1.5 cores / 2048 MiB) removes one slot.
        assert_eq!(clamp_slots_for_reserved(8, 1.5, 0), 7);
        assert_eq!(clamp_slots_for_reserved(8, 0.0, 2048), 7);
        // Fractional holds below one minimum displace nothing.
        assert_eq!(clamp_slots_for_reserved(8, 1.0, 1024), 8);
        // CPU and RAM bounds take the max; saturation floors at zero.
        assert_eq!(clamp_slots_for_reserved(8, 3.0, 8192), 4);
        assert_eq!(clamp_slots_for_reserved(2, 64.0, 65536), 0);
        // Non-finite input degrades to no clamp, never panics.
        assert_eq!(clamp_slots_for_reserved(8, f64::NAN, 0), 8);
    }

    #[test]
    fn clamp_restores_on_release_and_expiry() {
        use ReservationPriority::*;
        let mut state = SupervisorState::new();
        let now = Instant::now();
        // 3 cores + 8 GiB held: max(floor(3/1.5), 8192/2048) = 4 slots.
        let id = lease(&mut state, 3.0, 8192, Normal, now);
        assert_eq!(state.clamp_slots_for_reservations(8), 4);
        assert!(state.release(&id));
        assert_eq!(state.clamp_slots_for_reservations(8), 8);
        // Expiry restores on the next prune, like the tick loops do.
        state.reserve(3.0, 8192, Duration::from_secs(1), "t".into(), Normal, now);
        assert_eq!(state.clamp_slots_for_reservations(8), 4);
        state.prune_expired(now + Duration::from_secs(2));
        assert_eq!(state.clamp_slots_for_reservations(8), 8);
    }

    #[test]
    fn prune_fires_expiry_hooks_and_restores_clamp() {
        use crate::mcp::reservation::ScriptHooks;
        use std::sync::Arc;
        let mut state = SupervisorState::new();
        let hooks = Arc::new(ScriptHooks::default());
        state.set_reservation_hooks(hooks.clone());
        let now = Instant::now();
        let id = state
            .reserve(
                3.0,
                8192,
                Duration::from_secs(1),
                "t".into(),
                ReservationPriority::Normal,
                now,
            )
            .id;
        assert_eq!(state.clamp_slots_for_reservations(8), 4);
        state.prune_expired(now + Duration::from_secs(2));
        // Hook fired once per expired lease; clamp restored like the
        // next supervisor tick recomputes it.
        assert_eq!(
            hooks.calls.lock().unwrap().clone(),
            vec![format!("expired:{id}")]
        );
        assert_eq!(state.clamp_slots_for_reservations(8), 8);
    }

    #[test]
    fn afk_seed_defaults_to_auto() {
        let mut state = SupervisorState::new();
        state.seed_from_config(&RunnerConfig::default());
        assert_eq!(state.afk_mode, AfkMode::Auto);
        assert_eq!(state.afk_idle_secs, 300);
    }

    #[test]
    fn afk_always_never_bypass_probe() {
        let mut state = SupervisorState::new();
        state.afk_mode = AfkMode::Always;
        state.poll_afk();
        assert!(state.afk.boosted());
        assert!(state.afk_last_probe.is_none());
        state.afk_mode = AfkMode::Never;
        state.poll_afk();
        assert!(!state.afk.boosted());
        assert!(state.afk_last_probe.is_none());
    }

    #[test]
    fn afk_auto_throttles_within_window() {
        let mut state = SupervisorState::new();
        state.afk_mode = AfkMode::Auto;
        state.afk_last_probe = Some(Instant::now());
        // Recent probe: no subprocess spawned, latch untouched.
        state.poll_afk();
        assert!(!state.afk.boosted());
    }

    #[test]
    fn flake_tracker_snapshot_and_load_round_trip() {
        let mut state = SupervisorState::new();
        state.record_flake(crate::flake::FlakeInput::from_worker(
            "unit",
            "acme/app",
            true,
            crate::flake::WorkerOutcomeFields {
                exit_code: Some(0),
                killed: false,
            },
            Some("aaa".to_string()),
            10,
        ));
        let snapshot = state.flake_tracker_snapshot();
        let mut restored = SupervisorState::new();
        restored.load_flakes(snapshot);
        let view = restored
            .flake_snapshot(Some("unit"), Some("acme/app"))
            .pop()
            .expect("restored series");
        assert_eq!(view.sample_count, 1);
        assert_eq!(view.timeline[0].revision.as_deref(), Some("aaa"));
        assert!(state.flake_snapshot(Some("unit"), Some("acme/app")).len() == 1);
    }

    #[test]
    fn memory_pressure_slots_and_crit_clamp() {
        assert_eq!(apply_memory_pressure_slots(0, PressureLevel::Normal), 0);
        assert_eq!(apply_memory_pressure_slots(1, PressureLevel::Normal), 1);
        assert_eq!(apply_memory_pressure_slots(4, PressureLevel::Normal), 4);
        assert_eq!(apply_memory_pressure_slots(8, PressureLevel::Normal), 8);
        assert_eq!(apply_memory_pressure_slots(0, PressureLevel::Warning), 0);
        assert_eq!(apply_memory_pressure_slots(1, PressureLevel::Warning), 1);
        assert_eq!(apply_memory_pressure_slots(4, PressureLevel::Warning), 3);
        assert_eq!(apply_memory_pressure_slots(8, PressureLevel::Warning), 6);
        assert_eq!(apply_memory_pressure_slots(0, PressureLevel::Critical), 0);
        assert_eq!(apply_memory_pressure_slots(1, PressureLevel::Critical), 0);
        assert_eq!(apply_memory_pressure_slots(4, PressureLevel::Critical), 0);
        assert_eq!(apply_memory_pressure_slots(8, PressureLevel::Critical), 0);
        let mut state = SupervisorState::new();
        state.last_slots = 8;
        state.update_host_memory_pressure(PressureLevel::Critical);
        assert_eq!(state.host_memory_pressure, PressureLevel::Critical);
        assert_eq!(state.last_slots, 0);
        let _ = SupervisorState::sample_host_memory_pressure();
    }
}

//! Shared forge placement: GPU-capable routing for every CI
//! provider loop.
//!
//! The GitHub coordinator grew the full pipeline — settle, probe,
//! route, seq-guarded reserve — and the GitLab/Bitbucket loops
//! need identical semantics for GPU-tagged claims. The helpers
//! live here so all three forges share one implementation instead
//! of duplicating the reserve/route blocks; the GitHub path
//! imports them unchanged.

use std::collections::HashMap;

use runner_core::config::PeerRecord;
use runner_core::governor::supervisor::SharedState;
use runner_core::governor::vram::{DeviceId, HostCapabilities, SpawnPidSinks};
use runner_core::mesh::cloud::CloudPool;
use runner_core::mesh::peer::{JobRequirements, SelectionPolicy};

use crate::github::webhooks::{route_job_with_gpu_cloud, LocalCapacity, RouteDecision};

/// Effective routing policy: the per-job `policy-*` label wins,
/// else the fleet default (config/CLI), else best-fit.
pub fn resolve_selection_policy(
    req: &JobRequirements,
    fleet_default: Option<SelectionPolicy>,
) -> SelectionPolicy {
    req.selection_policy.or(fleet_default).unwrap_or_default()
}

/// Peers minus tried/failed exclusions: the single choke
/// point for initial routes and lost-race re-routes, so a
/// timed-out silent prefix is never replayed while untried
/// capacity remains. Pure for table tests.
pub fn filtered_route_peers(
    peers: &[runner_core::config::PeerRecord],
    exclusions: &[String],
) -> Vec<runner_core::config::PeerRecord> {
    peers
        .iter()
        .filter(|p| !exclusions.iter().any(|id| id == &p.node_id))
        .cloned()
        .collect()
}

/// Settle every live VRAM hold against fresh telemetry and
/// return the netted per-device liabilities with the attested
/// settlement generation.
pub async fn settle_cycle_holds(
    state: &SharedState,
) -> (std::collections::HashMap<DeviceId, u64>, u64) {
    let snapshot = state.read().await.hold_measure_snapshot();
    let settled = runner_core::governor::vram::measure_holds_bounded(
        runner_core::governor::vram::probe_semaphore(),
        snapshot,
    )
    .await;
    let mut guard = state.write().await;
    guard.apply_settled_holds(settled.as_deref());
    guard.seq_guarded_liabilities()
}

/// Settle + probe refresh for drifted views: settle the cycle for
/// fresh liabilities, then re-probe hardware for fresh telemetry,
/// returning `(liabilities, host, seq)` with the attested
/// generation. Used by the host_cache drift arm and the reserve
/// seq-retry so neither ever pairs fresh liabilities with a stale
/// probe.
pub async fn resettle_and_reprobe(
    state: &SharedState,
) -> (
    std::collections::HashMap<DeviceId, u64>,
    HostCapabilities,
    u64,
) {
    let (liabilities, seq) = settle_cycle_holds(state).await;
    let host = runner_core::governor::vram::detect_host_capabilities_bounded(
        runner_core::governor::vram::probe_semaphore(),
    )
    .await;
    (liabilities, host, seq)
}

/// Placement verdict for one claimed forge job. The caller must
/// hold exactly one pre-poll slot reservation when planning (the
/// GitLab/Bitbucket loops reserve before polling so a
/// server-side claim is never abandoned).
#[derive(Debug)]
pub enum ForgeGpuPlan {
    /// Plain CPU path: keep the pre-poll reservation and run the
    /// existing slot flow unchanged.
    Cpu,
    /// Run locally with pinned devices. The hold owns the slot:
    /// the planner already released the plain pre-poll
    /// reservation, and the caller must `release_gpu_hold` on
    /// every finish path (success, failure, error).
    LocalGpu {
        hold_id: u64,
        gpu_env: Vec<(String, String)>,
    },
    /// Routed off-host (`WanPeer`/`Cloud`/`CloudGpu`) or nowhere
    /// (`Wait`): the caller must fail closed — release the
    /// reservation, report the failure server-side, and skip
    /// dispatch — never run the job unconfined on a CPU slot.
    NotLocal {
        decision: RouteDecision,
        reason: String,
    },
}

/// Single-read snapshot plus probed telemetry: everything
/// post-probe routing needs. Tests drive the route + reserve
/// path with a synthetic host through this; production fills it
/// from one state snapshot and one settle + probe.
struct ForgeProbe {
    free: u32,
    peers: Vec<PeerRecord>,
    drained: HashMap<String, String>,
    peer_load: HashMap<String, u32>,
    fleet_policy: SelectionPolicy,
    liabilities: HashMap<DeviceId, u64>,
    host: HostCapabilities,
    host_seq: u64,
}

/// Route one claimed forge job with full GPU semantics: snapshot
/// shared state, settle + probe when an accelerator is needed,
/// route across local/peers/opt-in cloud, and seq-guard the
/// local GPU reserve with one refresh retry (the GitHub arm,
/// shared). `pool` is `None` when cloud bursting is off (the
/// `Cloud`/`CloudGpu` branches then never trigger).
pub async fn plan_forge_gpu(
    state: &SharedState,
    pool: &Option<CloudPool>,
    req: &JobRequirements,
    provider: &str,
    job_id: &str,
    job_name: &str,
) -> ForgeGpuPlan {
    let routed = req.requires_accelerator()
        || req.capabilities.iter().any(|token| token == "kvm")
        || req.preferred_node.is_some();
    if !routed {
        return ForgeGpuPlan::Cpu;
    }
    let (free, peers, drained, peer_load, mut liabilities, settle_seq, fleet_policy) = {
        let guard = state.read().await;
        let (liabilities, seq) = guard.seq_guarded_liabilities();
        (
            guard.last_slots.saturating_sub(guard.in_flight()),
            guard.peers(),
            guard.drained_nodes(),
            guard.peer_load(),
            liabilities,
            seq,
            guard.selection_policy,
        )
    };
    // The caller's pre-poll reservation sits inside in_flight;
    // routing counts it as this job's convertible slot (GitHub
    // routes pre-reserve, so this matches its view of free
    // capacity instead of starving the last slot).
    let free = free.saturating_add(1);
    let (host, host_seq) = if req.requires_accelerator() {
        // No host cache on the forge path (one claim per poll):
        // settle + probe fresh every time so routing never
        // pairs current liabilities with stale telemetry.
        let (fresh, host, fresh_seq) = resettle_and_reprobe(state).await;
        liabilities = fresh;
        (host, fresh_seq)
    } else if req.capabilities.iter().any(|token| token == "kvm") {
        // KVM-only jobs never initialize GPU drivers.
        (
            runner_core::governor::vram::detect_kvm_capability(),
            settle_seq,
        )
    } else {
        // Node-pinned CPU jobs route on topology, not hardware.
        (HostCapabilities::default(), settle_seq)
    };
    let probe = ForgeProbe {
        free,
        peers,
        drained,
        peer_load,
        fleet_policy,
        liabilities,
        host,
        host_seq,
    };
    plan_forge_gpu_with_host(state, pool, req, provider, job_id, job_name, probe).await
}

/// Route + seq-guarded reserve over an already-probed host (the
/// post-probe half of [`plan_forge_gpu`], shared by production
/// and synthetic-host tests).
async fn plan_forge_gpu_with_host(
    state: &SharedState,
    pool: &Option<CloudPool>,
    req: &JobRequirements,
    provider: &str,
    job_id: &str,
    job_name: &str,
    probe: ForgeProbe,
) -> ForgeGpuPlan {
    let ForgeProbe {
        free,
        peers,
        drained,
        peer_load,
        fleet_policy,
        mut liabilities,
        mut host,
        mut host_seq,
    } = probe;
    let cloud_provider = pool.as_ref().and_then(|pool| pool.preferred_provider());
    let gpu_candidates = if req.requires_accelerator() {
        pool.as_ref()
            .map(|pool| pool.qualifying_gpu_candidates())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    // Local CPU/RAM totals for best-fit excess; unknown degrades
    // to zero totals (Local then compares as the smallest node).
    let (local_cores, local_ram_mb) = runner_core::governor::topology::detect_slots(false)
        .map(|report| (f64::from(report.topology.logical), report.mem_total_mb))
        .unwrap_or((0.0, 0));
    // Routing sees per-device headroom net of live hold
    // liabilities; the reserve below re-anchors picks to raw
    // telemetry, so steady-state allocated jobs are never
    // double-charged.
    let mut route_host = host.with_committed_vram_holds(&liabilities);
    // Forges track no tried-peer exclusions (one claim per
    // poll); the choke point still applies to the re-route.
    let exclusions: Vec<String> = Vec::new();
    let route_peers = || filtered_route_peers(&peers, &exclusions);
    let local_capacity = |slots_free: u32| LocalCapacity {
        slots_free,
        total_cores: local_cores,
        total_ram_mb: local_ram_mb,
    };
    let mut decision = route_job_with_gpu_cloud(
        local_capacity(free),
        &route_host,
        &route_peers(),
        &drained,
        &peer_load,
        req,
        cloud_provider.as_deref(),
        fleet_policy,
        &gpu_candidates,
    );
    let needed = req.effective_min_vram_mb();
    if decision == RouteDecision::Local && needed > 0 {
        // Reserve pins the routed devices: same policy, SKU pin,
        // and card count as routing, so the reserved cards are
        // the routed cards.
        let route_policy = resolve_selection_policy(req, Some(fleet_policy));
        let mut picks = host.reanchor_picks(&route_host.pick_n_devices_with_policy(
            &req.capabilities,
            needed,
            req.effective_gpu_count(),
            route_policy,
            req.gpu_sku.as_deref(),
        ));
        let mut gpu_env = host.placement_env(&picks);
        // No pid hookup on the forge exec path: sinks stay
        // pid-0 (settle reads them dead), while the hold still
        // pins needed_mb per pick against over-commit.
        let sinks = SpawnPidSinks::new();
        // Seq-guarded reserve: picks pin pre-lock live_free_mb,
        // so a settle landing between the probe and this lock
        // would over-commit. Drift drops the lock, refreshes
        // settle+probe, and retries once; still drifting (or
        // vanished headroom) fails closed to re-route.
        let mut refreshed = false;
        let held = loop {
            let mut guard = state.write().await;
            if guard.settlement_seq() == host_seq {
                // Atomically swap the plain pre-poll reservation
                // for the GPU hold under this same write lock:
                // released slots without a replacing hold are
                // lost to a racing poll, so the release and the
                // reserve must happen as one guarded unit.
                guard.release_slot_reservation();
                if let Some(hold_id) = guard.try_reserve_gpu_slot(&picks, needed, &sinks) {
                    break Some(hold_id);
                }
                // Lost the race: no hold was taken, so restore
                // the exact slot the release above dropped —
                // unconditional, since a concurrent
                // `last_slots` shrink must never skip it (the
                // caller's fail-closed release stays balanced).
                guard.in_flight_inc();
                break None;
            }
            drop(guard);
            if refreshed {
                eprintln!(
                    "runner: {provider} job {job_id} ({job_name}) reserve still drifting; failing closed"
                );
                break None;
            }
            refreshed = true;
            eprintln!(
                "runner: {provider} job {job_id} ({job_name}) reserve drifted; refreshing settle+probe"
            );
            let (fresh, new_host, fresh_seq) = resettle_and_reprobe(state).await;
            liabilities = fresh;
            host = new_host;
            host_seq = fresh_seq;
            route_host = host.with_committed_vram_holds(&liabilities);
            picks = host.reanchor_picks(&route_host.pick_n_devices_with_policy(
                &req.capabilities,
                needed,
                req.effective_gpu_count(),
                route_policy,
                req.gpu_sku.as_deref(),
            ));
            gpu_env = host.placement_env(&picks);
            if picks.is_empty() {
                break None;
            }
        };
        match held {
            // The swap loop already traded the plain pre-poll
            // reservation for the hold atomically under one
            // write lock: no second inc, no drop after the fact.
            Some(hold_id) => return ForgeGpuPlan::LocalGpu { hold_id, gpu_env },
            None => {
                eprintln!(
                    "runner: {provider} job {job_id} ({job_name}) lost local reserve; re-routing without local"
                );
                decision = route_job_with_gpu_cloud(
                    local_capacity(0),
                    &route_host,
                    &route_peers(),
                    &drained,
                    &peer_load,
                    req,
                    cloud_provider.as_deref(),
                    fleet_policy,
                    &gpu_candidates,
                );
            }
        }
    }
    match decision {
        // `needed > 0` Local always reserves above, so a Local
        // verdict here is slot-only: keep the reservation.
        RouteDecision::Local => ForgeGpuPlan::Cpu,
        RouteDecision::WanPeer { node_id } => ForgeGpuPlan::NotLocal {
            decision: RouteDecision::WanPeer {
                node_id: node_id.clone(),
            },
            reason: format!(
                "routed to WAN peer {node_id}; forge off-host dispatch is not implemented — failing closed instead of running unconfined"
            ),
        },
        RouteDecision::Cloud { provider } => ForgeGpuPlan::NotLocal {
            decision: RouteDecision::Cloud {
                provider: provider.clone(),
            },
            reason: format!(
                "routed to cloud burst on {provider}; forge cloud dispatch is not implemented — failing closed instead of running unconfined"
            ),
        },
        RouteDecision::CloudGpu {
            provider,
            instance_sku,
            gpu_sku,
            gpu_count,
            hourly_rate_millies,
        } => ForgeGpuPlan::NotLocal {
            decision: RouteDecision::CloudGpu {
                provider: provider.clone(),
                instance_sku: instance_sku.clone(),
                gpu_sku: gpu_sku.clone(),
                gpu_count,
                hourly_rate_millies,
            },
            reason: format!(
                "routed to cloud GPU {instance_sku} on {provider}; forge cloud dispatch is not implemented — failing closed instead of running unconfined"
            ),
        },
        RouteDecision::Wait => ForgeGpuPlan::NotLocal {
            decision: RouteDecision::Wait,
            reason: "no local, peer, or cloud capacity can take this job — failing closed instead of running unconfined"
                .to_string(),
        },
    }
}

/// Merge GPU placement pins over a job's own env: pins win on
/// key collision (one value per key — no duplicate
/// `CUDA_VISIBLE_DEVICES`), job vars otherwise pass through in
/// order.
pub fn merge_placement_env(
    base: &[(String, String)],
    gpu_env: &[(String, String)],
) -> Vec<(String, String)> {
    let mut merged: Vec<(String, String)> = base
        .iter()
        .filter(|(key, _)| !gpu_env.iter().any(|(pin, _)| pin == key))
        .cloned()
        .collect();
    merged.extend(gpu_env.iter().cloned());
    merged
}

/// Multi-resource usage/allocation vector: CPU cores, RAM MiB,
/// accelerator cards, accelerator MiB. The shared shape behind
/// dominant-share fairness and bin-packing alignment.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct DrfUsageVector {
    pub cpu_cores: f64,
    pub ram_mb: f64,
    pub gpu_count: f64,
    pub vram_mb: f64,
}

impl DrfUsageVector {
    /// Dominant share of `total`: the max over dimensions of
    /// `used / capacity`. Dimensions with zero/unknown capacity
    /// are skipped (unknown capacity never blocks); all-zero
    /// totals share `0.0`. NaN-free: a NaN dimension compares
    /// below every real share.
    pub fn dominant_share(&self, total: &DrfUsageVector) -> f64 {
        let mut share = 0.0f64;
        for (used, capacity) in [
            (self.cpu_cores, total.cpu_cores),
            (self.ram_mb, total.ram_mb),
            (self.gpu_count, total.gpu_count),
            (self.vram_mb, total.vram_mb),
        ] {
            if capacity > 0.0 {
                // `max` returns the non-NaN operand, so a NaN
                // dimension can never poison the share.
                share = share.max(used / capacity);
            }
        }
        share
    }

    /// Dot product: bin-packing alignment between consumed
    /// resources and a request. Higher packs tighter; an idle
    /// peer scores `0.0` against any request.
    pub fn dot(&self, other: &DrfUsageVector) -> f64 {
        self.cpu_cores * other.cpu_cores
            + self.ram_mb * other.ram_mb
            + self.gpu_count * other.gpu_count
            + self.vram_mb * other.vram_mb
    }

    /// Peer capacity: cores/RAM known; card count defaults to one
    /// (pre-S records route as one card); VRAM unknown (`None`)
    /// reads as zero known capacity.
    pub fn capacity_of(peer: &PeerRecord) -> DrfUsageVector {
        DrfUsageVector {
            cpu_cores: f64::from(peer.max_cores),
            ram_mb: peer.max_ram_mb as f64,
            gpu_count: f64::from(peer.gpu_count.unwrap_or(1)),
            vram_mb: peer.max_vram_mb.unwrap_or(0) as f64,
        }
    }

    /// True when `request` fits the headroom left after `used`
    /// (`self` is capacity) on every dimension. Over-consumed
    /// dimensions clamp to zero headroom instead of going
    /// negative.
    pub fn fits_request(&self, used: &DrfUsageVector, request: &DrfUsageVector) -> bool {
        let headroom = |cap: f64, taken: f64| (cap - taken).max(0.0);
        request.cpu_cores <= headroom(self.cpu_cores, used.cpu_cores)
            && request.ram_mb <= headroom(self.ram_mb, used.ram_mb)
            && request.gpu_count <= headroom(self.gpu_count, used.gpu_count)
            && request.vram_mb <= headroom(self.vram_mb, used.vram_mb)
    }
}

/// Order candidate peers for one request (best first). Feasible
/// peers rank by the requesting tenant's post-placement dominant
/// share DESC — consolidate onto the tenant's fullest node so
/// small requests pack tightly instead of stranding whole empty
/// servers — with ties broken by the bin-packing dot product
/// DESC (partially used beats idle) and final ties in input
/// order. Peers the request does not fit sink last in input
/// order. Pure and advisory only: admission re-verifies live.
/// Missing usage rows read as zero.
pub fn rank_peers_drf(
    peers: &[PeerRecord],
    peer_used: &HashMap<String, DrfUsageVector>,
    tenant_used: &HashMap<String, DrfUsageVector>,
    request: &DrfUsageVector,
) -> Vec<String> {
    let zero = DrfUsageVector::default();
    // (peer, post-placement tenant share, pack dot-product, input index).
    let mut feasible: Vec<(&PeerRecord, f64, f64, usize)> = Vec::new();
    let mut infeasible: Vec<&PeerRecord> = Vec::new();
    for (index, peer) in peers.iter().enumerate() {
        let capacity = DrfUsageVector::capacity_of(peer);
        let used = peer_used.get(&peer.node_id).unwrap_or(&zero);
        if !capacity.fits_request(used, request) {
            infeasible.push(peer);
            continue;
        }
        let tenant = tenant_used.get(&peer.node_id).unwrap_or(&zero);
        let placed = DrfUsageVector {
            cpu_cores: tenant.cpu_cores + request.cpu_cores,
            ram_mb: tenant.ram_mb + request.ram_mb,
            gpu_count: tenant.gpu_count + request.gpu_count,
            vram_mb: tenant.vram_mb + request.vram_mb,
        };
        feasible.push((
            peer,
            placed.dominant_share(&capacity),
            used.dot(request),
            index,
        ));
    }
    // `total_cmp` keeps the order total (deterministic) even for
    // non-finite shares.
    feasible.sort_by(|a, b| {
        b.1.total_cmp(&a.1)
            .then_with(|| b.2.total_cmp(&a.2))
            .then_with(|| a.3.cmp(&b.3))
    });
    feasible
        .into_iter()
        .map(|(peer, _, _, _)| peer.node_id.clone())
        .chain(infeasible.into_iter().map(|peer| peer.node_id.clone()))
        .collect()
}

/// Waited seconds per earned priority rank (anti-starvation aging).
pub const PRIORITY_AGING_STEP_SECS: u64 = 300;

/// Cap on earned ranks: aging lifts a waiter at most two ranks,
/// so an ancient Low ties a fresh High at best and never
/// outranks Critical.
pub const PRIORITY_AGING_MAX_BOOST: u64 = 2;

/// Effective scheduling rank with bounded anti-starvation aging:
/// base rank (Low 0 … Critical 3) plus one per
/// [`PRIORITY_AGING_STEP_SECS`] waited, capped at
/// `+PRIORITY_AGING_MAX_BOOST`. Higher runs first; ties break
/// FIFO at the caller.
pub fn effective_priority_score(
    priority: runner_core::governor::supervisor::ReservationPriority,
    waited_secs: u64,
) -> u64 {
    use runner_core::governor::supervisor::ReservationPriority;
    let base = match priority {
        ReservationPriority::Low => 0,
        ReservationPriority::Normal => 1,
        ReservationPriority::High => 2,
        ReservationPriority::Critical => 3,
    };
    base + (waited_secs / PRIORITY_AGING_STEP_SECS).min(PRIORITY_AGING_MAX_BOOST)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(labels: &[&str]) -> JobRequirements {
        let owned: Vec<String> = labels.iter().map(|label| label.to_string()).collect();
        runner_core::mesh::peer::parse_job_requirements(&owned).expect("labels parse")
    }

    #[test]
    fn policy_prefers_job_then_fleet_then_best_fit() {
        let job = req(&["policy-max-headroom"]);
        assert_eq!(
            resolve_selection_policy(&job, Some(SelectionPolicy::LocalFirst)),
            SelectionPolicy::MaxHeadroom
        );
        let plain = req(&["linux"]);
        assert_eq!(
            resolve_selection_policy(&plain, Some(SelectionPolicy::LocalFirst)),
            SelectionPolicy::LocalFirst
        );
        assert_eq!(
            resolve_selection_policy(&plain, None),
            SelectionPolicy::BestFit
        );
    }

    #[test]
    fn placement_env_pins_win_on_key_collision() {
        let base = vec![
            ("PATH".to_string(), "/bin".to_string()),
            ("CUDA_VISIBLE_DEVICES".to_string(), "7".to_string()),
        ];
        let pins = vec![("CUDA_VISIBLE_DEVICES".to_string(), "0,1".to_string())];
        assert_eq!(
            merge_placement_env(&base, &pins),
            vec![
                ("PATH".to_string(), "/bin".to_string()),
                ("CUDA_VISIBLE_DEVICES".to_string(), "0,1".to_string()),
            ]
        );
        assert_eq!(merge_placement_env(&base, &[]), base);
    }

    async fn reserved_state() -> SharedState {
        let state = runner_core::governor::supervisor::new_shared_state();
        let mut guard = state.write().await;
        guard.last_slots = 4;
        assert!(guard.try_reserve_slot());
        drop(guard);
        state
    }

    #[tokio::test]
    async fn plain_cpu_labels_plan_without_routing() {
        let state = reserved_state().await;
        let plan = plan_forge_gpu(&state, &None, &req(&["linux"]), "gitlab", "1", "cpu").await;
        assert!(matches!(plan, ForgeGpuPlan::Cpu));
        // Reservation untouched for the existing slot flow.
        assert_eq!(state.read().await.in_flight(), 1);
    }

    #[tokio::test]
    async fn foreign_node_pin_fails_closed_with_reservation_held() {
        let state = reserved_state().await;
        let plan = plan_forge_gpu(
            &state,
            &None,
            &req(&["node-ghost"]),
            "gitlab",
            "2",
            "pinned",
        )
        .await;
        match plan {
            ForgeGpuPlan::NotLocal { decision, reason } => {
                assert_eq!(decision, RouteDecision::Wait);
                assert!(reason.contains("failing closed"), "{reason}");
            }
            other => panic!("expected NotLocal, got {other:?}"),
        }
        // Reservation still held: the caller releases it on the
        // fail-closed path (no hold took ownership).
        assert_eq!(state.read().await.in_flight(), 1);
    }

    #[tokio::test]
    async fn gpu_plan_holds_exactly_one_slot_on_any_host() {
        let state = reserved_state().await;
        let plan = plan_forge_gpu(
            &state,
            &None,
            &req(&["cuda", "vram-8gb"]),
            "bitbucket",
            "3",
            "gpu",
        )
        .await;
        let guard = state.read().await;
        match plan {
            // The atomic swap traded the reservation for the
            // hold: one slot, and the hold pins VRAM.
            ForgeGpuPlan::LocalGpu { hold_id, gpu_env } => {
                assert!(hold_id > 0);
                assert!(!gpu_env.is_empty());
                assert_eq!(guard.in_flight(), 1);
                assert!(guard.committed_vram_mb() > 0);
            }
            // No hold was taken (Wait on GPU-less hosts): the
            // pre-poll reservation survives untouched for the
            // caller's release, and nothing is committed.
            ForgeGpuPlan::Cpu | ForgeGpuPlan::NotLocal { .. } => {
                assert_eq!(guard.in_flight(), 1);
                assert_eq!(guard.committed_vram_mb(), 0);
            }
        }
    }

    #[tokio::test]
    async fn synthetic_twin_h100_host_always_swaps_atomically() {
        use runner_core::governor::vram::VramSample;
        // Deterministic on any CI runner: the host is
        // synthetic, so no real GPU is needed to prove the
        // swap (production reaches this helper after probing).
        let state = runner_core::governor::supervisor::new_shared_state();
        {
            let mut guard = state.write().await;
            guard.last_slots = 1;
            assert!(guard.try_reserve_slot());
        }
        let card = |id: u32| VramSample {
            id: DeviceId::Cuda(id),
            total_mb: 80 * 1024,
            free_mb: Some(80 * 1024),
            product_name: Some("NVIDIA H100 80GB HBM3".to_string()),
            gpu_sku: Some("h100".to_string()),
            compute_cap: Some((9, 0)),
        };
        let probe = ForgeProbe {
            free: 1,
            peers: Vec::new(),
            drained: HashMap::new(),
            peer_load: HashMap::new(),
            fleet_policy: SelectionPolicy::BestFit,
            liabilities: HashMap::new(),
            host: HostCapabilities {
                generic_devices: Vec::new(),
                vram_mb: Some(2 * 80 * 1024),
                vram_free_mb: Some(2 * 80 * 1024),
                cuda_devices: vec![card(0), card(1)],
                rocm_devices: Vec::new(),
                rocm_ordinals: Vec::new(),
                capabilities: vec!["gpu".to_string(), "cuda".to_string()],
            },
            host_seq: 0,
        };
        let plan = plan_forge_gpu_with_host(
            &state,
            &None,
            &req(&["gpu-h100", "gpu-count-2"]),
            "gitlab",
            "9",
            "h100",
            probe,
        )
        .await;
        match plan {
            ForgeGpuPlan::LocalGpu { hold_id, gpu_env } => {
                assert!(hold_id > 0);
                let pin = gpu_env
                    .iter()
                    .find(|(key, _)| key == "CUDA_VISIBLE_DEVICES")
                    .expect("device pin");
                assert_eq!(pin.1, "0,1");
            }
            other => panic!("expected LocalGpu, got {other:?}"),
        }
        let guard = state.read().await;
        assert_eq!(guard.in_flight(), 1);
        assert!(guard.committed_vram_mb() > 0);
    }

    fn usage(cpu: f64, ram_mb: f64, gpus: f64, vram_mb: f64) -> DrfUsageVector {
        DrfUsageVector {
            cpu_cores: cpu,
            ram_mb,
            gpu_count: gpus,
            vram_mb,
        }
    }

    fn peer(node: &str, cores: u32, ram_mb: u64, gpus: u32, vram_mb: u64) -> PeerRecord {
        PeerRecord {
            node_id: node.to_string(),
            public_key: "key".to_string(),
            endpoint: None,
            max_cores: cores,
            max_ram_mb: ram_mb,
            max_vram_mb: Some(vram_mb),
            capabilities: Vec::new(),
            gpu_skus: Vec::new(),
            gpu_count: Some(gpus),
            status: "active".to_string(),
            host_id: None,
            node_origin: runner_core::mesh::proto::NodeOrigin::OwnHardware,
            last_seen_unix: None,
        }
    }

    #[test]
    fn dominant_share_orders_by_tightest_resource() {
        let total = usage(16.0, 65536.0, 8.0, 655360.0);
        // CPU-bound beats RAM-bound beats idle.
        let cpu_heavy = usage(8.0, 8192.0, 1.0, 81920.0);
        let ram_heavy = usage(2.0, 32768.0, 1.0, 81920.0);
        assert_eq!(cpu_heavy.dominant_share(&total), 0.5);
        assert_eq!(ram_heavy.dominant_share(&total), 0.5);
        let gpu_heavy = usage(1.0, 4096.0, 6.0, 81920.0);
        assert_eq!(gpu_heavy.dominant_share(&total), 0.75);
        assert_eq!(DrfUsageVector::default().dominant_share(&total), 0.0);
        // Zero-capacity dimensions are skipped, never divide.
        let no_vram = usage(16.0, 65536.0, 8.0, 0.0);
        assert_eq!(usage(16.0, 0.0, 0.0, 0.0).dominant_share(&no_vram), 1.0);
        assert_eq!(
            usage(1.0, 1.0, 1.0, 1.0).dominant_share(&DrfUsageVector::default()),
            0.0
        );
    }

    #[test]
    fn rank_packs_small_gpu_requests_onto_partial_hosts() {
        // Fresh tenant: nothing used anywhere by the requester.
        let tenant_used = HashMap::new();
        let request = usage(2.0, 8192.0, 1.0, 16384.0);
        // Idle empty 8-GPU server vs half-used 4-GPU peer.
        let big = peer("big-empty", 32, 131072, 8, 655360);
        let small = peer("small-partial", 16, 65536, 4, 327680);
        let mut peer_used = HashMap::new();
        peer_used.insert(
            "small-partial".to_string(),
            usage(8.0, 32768.0, 2.0, 163840.0),
        );
        // Post-placement shares: 0.125 on the big box, 0.25 on
        // the small one — consolidation ranks the partial host
        // first instead of stranding the empty server.
        assert_eq!(
            rank_peers_drf(&[big, small], &peer_used, &tenant_used, &request),
            vec!["small-partial".to_string(), "big-empty".to_string()]
        );
    }

    #[test]
    fn rank_breaks_share_ties_by_pack_dot_product() {
        // Identical twins, tenant idle on both: shares tie, so the
        // peer already holding other work wins over the idle twin.
        let tenant_used = HashMap::new();
        let request = usage(2.0, 8192.0, 1.0, 16384.0);
        let busy = peer("twin-busy", 16, 65536, 4, 327680);
        let idle = peer("twin-idle", 16, 65536, 4, 327680);
        let mut peer_used = HashMap::new();
        peer_used.insert("twin-busy".to_string(), usage(4.0, 16384.0, 1.0, 81920.0));
        assert_eq!(
            rank_peers_drf(&[idle, busy], &peer_used, &tenant_used, &request),
            vec!["twin-busy".to_string(), "twin-idle".to_string()]
        );
    }

    #[test]
    fn rank_consolidates_repeat_tenant_placements() {
        // Tenant already warm on A: the same request ranks A above
        // identical-but-cold B (higher post-placement share).
        let request = usage(2.0, 8192.0, 1.0, 16384.0);
        let warm = peer("warm", 16, 65536, 4, 327680);
        let cold = peer("cold", 16, 65536, 4, 327680);
        let peer_used = HashMap::new();
        let mut tenant_used = HashMap::new();
        tenant_used.insert("warm".to_string(), usage(2.0, 8192.0, 1.0, 16384.0));
        assert_eq!(
            rank_peers_drf(&[cold, warm], &peer_used, &tenant_used, &request),
            vec!["warm".to_string(), "cold".to_string()]
        );
    }

    #[test]
    fn rank_sinks_infeasible_peers_last_in_input_order() {
        let full = peer("full", 16, 65536, 4, 327680);
        let roomy = peer("roomy", 16, 65536, 4, 327680);
        let tiny = peer("tiny", 1, 1024, 1, 2048);
        // `full` has no GPU headroom left; `tiny` cannot hold the
        // request at all; only `roomy` is feasible.
        let mut peer_used = HashMap::new();
        peer_used.insert("full".to_string(), usage(0.0, 0.0, 4.0, 0.0));
        let tenant_used = HashMap::new();
        let request = usage(1.0, 512.0, 1.0, 4096.0);
        assert_eq!(
            rank_peers_drf(&[full, tiny, roomy], &peer_used, &tenant_used, &request),
            vec!["roomy".to_string(), "full".to_string(), "tiny".to_string()]
        );
        // Missing usage rows read as zero: unknown peers stay
        // feasible candidates instead of vanishing.
        let unknown = peer("unknown", 16, 65536, 4, 327680);
        assert_eq!(
            rank_peers_drf(&[unknown], &HashMap::new(), &HashMap::new(), &request),
            vec!["unknown".to_string()]
        );
    }

    #[test]
    fn priority_aging_is_monotone_and_bounded() {
        use runner_core::governor::supervisor::ReservationPriority::*;
        assert_eq!(PRIORITY_AGING_STEP_SECS, 300);
        assert_eq!(PRIORITY_AGING_MAX_BOOST, 2);
        // Fresh waiters keep base order.
        assert_eq!(effective_priority_score(Low, 0), 0);
        assert_eq!(effective_priority_score(Normal, 0), 1);
        assert_eq!(effective_priority_score(High, 0), 2);
        assert_eq!(effective_priority_score(Critical, 0), 3);
        // +1 per 5 minutes waited...
        assert_eq!(effective_priority_score(Low, 299), 0);
        assert_eq!(effective_priority_score(Low, 300), 1);
        assert_eq!(effective_priority_score(Low, 600), 2);
        // ...capped at +2 no matter how long the wait, so an
        // ancient Low ties fresh High but never outranks Critical.
        assert_eq!(effective_priority_score(Low, 3_600), 2);
        assert_eq!(effective_priority_score(Low, u64::MAX), 2);
        assert!(effective_priority_score(Low, u64::MAX) < effective_priority_score(Critical, 0));
        // Monotone in waiting time at every rank.
        for waited in [0, 1, 299, 300, 599, 600, 601, 10_000] {
            assert!(
                effective_priority_score(Normal, waited)
                    <= effective_priority_score(Normal, waited.saturating_add(1))
            );
        }
    }
}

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
}

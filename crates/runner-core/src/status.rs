//! Machine-readable host telemetry (spec section 4.2).
//!
//! Shared by `runner status`, the MCP `get_ci_status` tool, and the IPC
//! `status` method so all three report identical shapes.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::governor::cgroup::CgroupSlice;
use crate::governor::psi::{read_snapshot, PressureLevel, PsiSnapshot};
use crate::governor::supervisor::{ForgeHealth, SupervisorState};
use crate::governor::topology::{default_reserved_cores, detect_slots, CpuTopology};

#[derive(Debug, Serialize)]
pub struct StatusReport {
    pub status: &'static str,
    pub version: &'static str,
    pub host: HostStatus,
    pub concurrency: ConcurrencyStatus,
    pub scheduling: SchedulingStatus,
    pub active_jobs: Vec<serde_json::Value>,
    pub mesh_nodes: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub governor_error: Option<String>,
    /// Per-forge poll health; present only when built with daemon state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forges: Option<BTreeMap<String, ForgeHealth>>,
}

#[derive(Debug, Serialize)]
pub struct HostStatus {
    pub total_cores: u32,
    pub physical_cores: u32,
    pub available_cores_for_ci: f64,
    pub total_memory_bytes: u64,
    pub available_memory_bytes: u64,
    pub psi_pressure: PsiStatus,
    pub cgroup_weight: Option<u32>,
    pub temperature_c: Option<f64>,
    pub discharging: bool,
    /// Sensed local GPUs (empty where no sensor answers).
    pub gpu_devices: Vec<GpuDeviceStatus>,
}

/// One sensed GPU for status output: stable id, SKU slug where
/// the sensor reports a product name, capacity, and compute tag.
#[derive(Debug, Clone, Serialize)]
pub struct GpuDeviceStatus {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sku: Option<String>,
    pub total_mb: u64,
    pub free_mb: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compute_cap: Option<String>,
}

/// Scheduler defaults for humans and agents: which policy jobs
/// use unless a `policy-*` label overrides them.
#[derive(Debug, Serialize)]
pub struct SchedulingStatus {
    pub default_selection_policy: String,
}

#[derive(Debug, Serialize)]
pub struct PsiStatus {
    pub cpu_some_avg10: f64,
    pub memory_some_avg10: f64,
    pub io_full_avg10: f64,
    pub cpu_level: PressureLevel,
}

#[derive(Debug, Serialize)]
pub struct ConcurrencyStatus {
    pub max_slots: u32,
    pub active_slots: u32,
    pub queued_github_jobs: u32,
    pub afk_boost: bool,
    pub afk_mode: String,
}

/// Build a live status report from kernel interfaces, enriched with
/// daemon state (per-forge health). Never fails: read errors are
/// captured in `governor_error` with safe fallbacks.
pub fn status_report_with_state(state: &SupervisorState) -> StatusReport {
    let mut report = status_report();
    report.forges = Some(state.forge_health());
    report.concurrency.afk_boost = state.afk.boosted();
    report.concurrency.afk_mode = state.afk_mode.name().to_string();
    report.concurrency.active_slots = state.in_flight();
    report.concurrency.queued_github_jobs = state.queue_depth();
    report.scheduling.default_selection_policy = state.selection_policy.name().to_string();
    report.active_jobs = state
        .in_flight_jobs()
        .iter()
        .map(|job| {
            serde_json::json!({
                "id": job.id,
                "provider": job.provider,
                "name": job.name,
                "started_unix_ms": job.started_unix_ms,
            })
        })
        .collect();
    report.mesh_nodes = mesh_nodes_from(state);
    report
}

/// Live fleet view: WAN peers plus cloud burst nodes. Explicit
/// projections (never whole-record serialization: peer records
/// carry key material and endpoints the status surface must not
/// repeat).
fn mesh_nodes_from(state: &SupervisorState) -> Vec<serde_json::Value> {
    let drained = state.drained_nodes();
    let load = state.peer_load();
    let mut nodes: Vec<serde_json::Value> = state
        .peers()
        .iter()
        .map(|peer| {
            let reason = drained.get(&peer.node_id);
            serde_json::json!({
                "kind": "peer",
                "node_id": peer.node_id,
                "status": peer.status,
                "drained": reason.is_some(),
                "drain_reason": reason,
                "active_jobs": load.get(&peer.node_id).copied().unwrap_or(0),
                "max_cores": peer.max_cores,
                "max_ram_mb": peer.max_ram_mb,
                "max_vram_mb": peer.max_vram_mb,
                "gpu_skus": peer.gpu_skus,
                "gpu_count": peer.gpu_count,
                "capabilities": peer.capabilities,
            })
        })
        .collect();
    nodes.extend(state.cloud_nodes().iter().map(|node| {
        serde_json::json!({
            "kind": "cloud",
            "node_id": node.id,
            "provider": node.provider,
            "status": node.status,
            "name": node.name,
            "created_unix_ms": node.launched_at.saturating_mul(1000),
        })
    }));
    nodes
}

/// Sensed local GPUs in status shape, shared by `status_report`
/// and the IPC `snapshot` (fail-open: no sensor means an empty
/// list, never an error).
pub fn gpu_device_statuses() -> Vec<GpuDeviceStatus> {
    let caps = crate::governor::vram::detect_host_capabilities();
    caps.cuda_devices
        .iter()
        .chain(caps.rocm_devices.iter())
        .chain(caps.generic_devices.iter())
        .map(|sample| GpuDeviceStatus {
            id: sample.id.key(),
            sku: sample.gpu_sku.clone(),
            total_mb: sample.total_mb,
            free_mb: sample.free_mb,
            compute_cap: sample.compute_cap_tag(),
        })
        .collect()
}

/// Build a live status report from kernel interfaces. Never fails: read
/// errors are captured in `governor_error` with safe fallbacks.
pub fn status_report() -> StatusReport {
    let slow = probe_topology();
    let snapshot = read_snapshot().unwrap_or_default();
    let cgroup_weight = CgroupSlice::system_default().weight().ok();
    let temperature_c = crate::governor::thermal::package_temp_c();
    let discharging = crate::governor::thermal::power_state()
        == crate::governor::thermal::PowerState::Discharging;
    // Local GPU inventory for `gpu-<sku>` pins (fail-open: no
    // sensor means an empty list, never an error).
    let gpu_devices = gpu_device_statuses();
    build_report(
        slow,
        gpu_devices,
        snapshot,
        cgroup_weight,
        temperature_c,
        discharging,
    )
}

/// Assemble a report from probed parts. Shared by [`status_report`] and
/// `status_report_cached` so both serialize identical schemas.
#[allow(clippy::too_many_arguments)]
fn build_report(
    slow: SlowTopology,
    gpu_devices: Vec<GpuDeviceStatus>,
    snapshot: PsiSnapshot,
    cgroup_weight: Option<u32>,
    temperature_c: Option<f64>,
    discharging: bool,
) -> StatusReport {
    let reserved = default_reserved_cores(slow.topology.logical);
    StatusReport {
        status: "healthy",
        version: env!("CARGO_PKG_VERSION"),
        host: HostStatus {
            total_cores: slow.topology.logical,
            physical_cores: slow.topology.physical,
            available_cores_for_ci: (slow.topology.logical as f64 - reserved).max(0.0),
            total_memory_bytes: slow.mem_total_mb * 1024 * 1024,
            available_memory_bytes: slow.mem_avail_mb * 1024 * 1024,
            psi_pressure: PsiStatus {
                cpu_some_avg10: snapshot.cpu_some_avg10(),
                memory_some_avg10: snapshot.memory.some.avg10,
                io_full_avg10: snapshot.io.full.avg10,
                cpu_level: snapshot.cpu_pressure(),
            },
            cgroup_weight,
            temperature_c,
            discharging,
            gpu_devices,
        },
        concurrency: ConcurrencyStatus {
            max_slots: slow.slots,
            active_slots: 0,
            queued_github_jobs: 0,
            afk_boost: false,
            afk_mode: "auto".to_string(),
        },
        scheduling: SchedulingStatus {
            // Stateless reads (no daemon) report the compiled
            // default; the daemon enriches this with its live
            // fleet default via `status_report_with_state`.
            default_selection_policy: crate::mesh::peer::SelectionPolicy::BestFit
                .name()
                .to_string(),
        },
        active_jobs: Vec::new(),
        mesh_nodes: Vec::new(),
        governor_error: slow.error,
        forges: None,
    }
}

/// Slow/static hardware inventory: topology, memory, slots.
#[derive(Debug, Clone)]
struct SlowTopology {
    topology: CpuTopology,
    mem_total_mb: u64,
    mem_avail_mb: u64,
    slots: u32,
    error: Option<String>,
}

fn probe_topology() -> SlowTopology {
    match detect_slots(false) {
        Ok(report) => SlowTopology {
            topology: report.topology,
            mem_total_mb: report.mem_total_mb,
            mem_avail_mb: report.mem_avail_mb,
            slots: report.slots,
            error: None,
        },
        Err(e) => SlowTopology {
            topology: CpuTopology {
                logical: 0,
                physical: 0,
            },
            mem_total_mb: 0,
            mem_avail_mb: 0,
            slots: 1,
            error: Some(format!("topology: {e}")),
        },
    }
}

/// Topology (cores, memory, slots) refresh cadence for cached reads.
const TOPOLOGY_TTL: Duration = Duration::from_secs(60);
/// Static GPU inventory refresh cadence for cached reads.
const GPU_TTL: Duration = Duration::from_secs(300);

#[derive(Debug, Default)]
struct StatusProbeCacheInner {
    topology: Option<(SlowTopology, Instant)>,
    gpus: Option<(Vec<GpuDeviceStatus>, Instant)>,
}

/// Cache separating slow/static hardware inventory (topology cores,
/// static GPU list) from fast per-frame counters (PSI, cgroup weight,
/// thermal/power), so a 10 Hz `top` never blocks Tokio threads on
/// sysfs/GPU IOCTLs. Locks are held briefly and never across `.await`.
#[derive(Debug, Default)]
pub struct StatusProbeCache {
    inner: Mutex<StatusProbeCacheInner>,
}

impl StatusProbeCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Which slow probes are stale. Brief lock, no I/O.
    fn plan(&self) -> RefreshPlan {
        let now = Instant::now();
        match self.inner.lock() {
            Ok(guard) => RefreshPlan {
                topo_stale: guard
                    .topology
                    .as_ref()
                    .is_none_or(|(_, at)| now.duration_since(*at) >= TOPOLOGY_TTL),
                gpu_stale: guard
                    .gpus
                    .as_ref()
                    .is_none_or(|(_, at)| now.duration_since(*at) >= GPU_TTL),
            },
            // Poisoned lock: re-probe everything; assembly falls back
            // to a direct read if the lock stays unusable.
            Err(_) => RefreshPlan {
                topo_stale: true,
                gpu_stale: true,
            },
        }
    }

    /// Store fresh slow probes, then assemble a report from cached
    /// slow inventory plus freshly probed fast counters.
    fn assemble(&self, parts: ProbedParts) -> StatusReport {
        let now = Instant::now();
        let mut guard = match self.inner.lock() {
            Ok(guard) => guard,
            Err(_) => return status_report(),
        };
        if let Some(topology) = parts.topology {
            guard.topology = Some((topology, now));
        }
        if let Some(gpus) = parts.gpus {
            guard.gpus = Some((gpus, now));
        }
        let (Some((slow, _)), Some((gpus, _))) = (guard.topology.clone(), guard.gpus.clone())
        else {
            // Unreachable: the plan re-probes whatever is missing,
            // but a direct read is the safe fallback regardless.
            return status_report();
        };
        drop(guard);
        build_report(
            slow,
            gpus,
            parts.snapshot,
            parts.cgroup_weight,
            parts.temperature_c,
            parts.discharging,
        )
    }
}

struct RefreshPlan {
    topo_stale: bool,
    gpu_stale: bool,
}

/// Blocking probe results. `None` slow fields mean "reuse the cache";
/// fast counters are always freshly probed.
struct ProbedParts {
    topology: Option<SlowTopology>,
    gpus: Option<Vec<GpuDeviceStatus>>,
    snapshot: PsiSnapshot,
    cgroup_weight: Option<u32>,
    temperature_c: Option<f64>,
    discharging: bool,
}

impl RefreshPlan {
    /// Run stale slow probes plus all fast counters. Blocking
    /// sysfs/IOCTL I/O: call only inside `spawn_blocking`.
    fn probe(self) -> ProbedParts {
        let topology = self.topo_stale.then(probe_topology);
        let gpus = self.gpu_stale.then(gpu_device_statuses);
        let snapshot = read_snapshot().unwrap_or_default();
        let cgroup_weight = CgroupSlice::system_default().weight().ok();
        let temperature_c = crate::governor::thermal::package_temp_c();
        let discharging = crate::governor::thermal::power_state()
            == crate::governor::thermal::PowerState::Discharging;
        ProbedParts {
            topology,
            gpus,
            snapshot,
            cgroup_weight,
            temperature_c,
            discharging,
        }
    }
}

/// Cached status report for high-frequency callers (`top` at 10 Hz).
/// Slow/static inventory refreshes on TTL; fast counters are probed
/// fresh every call. All blocking I/O runs inside
/// `tokio::task::spawn_blocking`, so Tokio threads never stall on
/// sysfs/GPU IOCTLs. The serialized schema is identical to
/// [`status_report`] (both assemble through `build_report`).
pub async fn status_report_cached(cache: &StatusProbeCache) -> StatusReport {
    let plan = cache.plan();
    match tokio::task::spawn_blocking(move || plan.probe()).await {
        Ok(parts) => cache.assemble(parts),
        // Executor gone (shutdown): same schema via a direct read.
        Err(_) => status_report(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::governor::supervisor::SupervisorState;

    #[test]
    fn scheduling_default_reports_best_fit_stateless_and_live_with_state() {
        // No daemon: the compiled default.
        let report = status_report();
        assert_eq!(report.scheduling.default_selection_policy, "best-fit");
        assert!(report.forges.is_none());
        // Daemon-enriched: the live fleet default.
        let mut state = SupervisorState::new();
        state.set_selection_policy(crate::mesh::peer::SelectionPolicy::MaxHeadroom);
        let report = status_report_with_state(&state);
        assert_eq!(report.scheduling.default_selection_policy, "max-headroom");
        assert!(report.forges.is_some());
    }

    #[test]
    fn stateless_arrays_stay_empty_while_state_populates_them() {
        let bare = status_report();
        assert!(bare.active_jobs.is_empty());
        assert!(bare.mesh_nodes.is_empty());
        assert_eq!(bare.concurrency.active_slots, 0);

        let mut state = SupervisorState::new();
        state.job_started("github", "42", "build");
        state.in_flight_inc();
        state.set_queue_depth(3);
        state.add_peer(crate::config::PeerRecord {
            node_id: "peer-1".to_string(),
            public_key: "pk".to_string(),
            endpoint: None,
            max_cores: 8,
            max_ram_mb: 16384,
            max_vram_mb: Some(24576),
            capabilities: vec!["cuda".to_string()],
            gpu_skus: vec!["h100".to_string()],
            gpu_count: Some(2),
            status: "active".to_string(),
            host_id: None,
            node_origin: crate::mesh::proto::NodeOrigin::OwnHardware,
            last_seen_unix: None,
        });
        state.drain_node("peer-1".to_string(), "kernel upgrade".to_string());
        state.add_cloud_node(crate::mesh::cloud::CloudNode {
            id: "i-1".to_string(),
            provider: "aws".to_string(),
            status: "running".to_string(),
            launched_at: 1000,
            name: "runner-ci-1".to_string(),
        });
        let report = status_report_with_state(&state);
        assert_eq!(report.concurrency.active_slots, 1);
        assert_eq!(report.concurrency.queued_github_jobs, 3);
        assert_eq!(report.active_jobs.len(), 1);
        assert_eq!(report.active_jobs[0]["id"], "42");
        assert_eq!(report.active_jobs[0]["provider"], "github");
        assert_eq!(report.mesh_nodes.len(), 2);
        let peer = &report.mesh_nodes[0];
        assert_eq!(peer["kind"], "peer");
        assert_eq!(peer["node_id"], "peer-1");
        assert_eq!(peer["drained"], true);
        assert_eq!(peer["drain_reason"], "kernel upgrade");
        assert_eq!(peer["gpu_skus"], serde_json::json!(["h100"]));
        assert_eq!(peer["gpu_count"], 2);
        // Key material and endpoints never reach the surface.
        assert!(peer.get("public_key").is_none(), "{peer}");
        assert!(peer.get("endpoint").is_none(), "{peer}");
        let cloud = &report.mesh_nodes[1];
        assert_eq!(cloud["kind"], "cloud");
        assert_eq!(cloud["node_id"], "i-1");
        assert_eq!(cloud["provider"], "aws");
        assert_eq!(cloud["created_unix_ms"], 1_000_000);
    }

    fn key_set(value: &serde_json::Value) -> std::collections::HashSet<String> {
        value.as_object().expect("object").keys().cloned().collect()
    }

    #[test]
    fn cache_plan_starts_stale_then_settles_after_assembly() {
        let cache = StatusProbeCache::new();
        let cold = cache.plan();
        assert!(cold.topo_stale);
        assert!(cold.gpu_stale);
        let parts = cold.probe();
        assert!(parts.topology.is_some());
        assert!(parts.gpus.is_some());
        let report = cache.assemble(parts);
        assert_eq!(report.status, "healthy");
        let warm = cache.plan();
        assert!(!warm.topo_stale);
        assert!(!warm.gpu_stale);
        // A warm plan reuses the cache: no slow probes attached.
        let parts = warm.probe();
        assert!(parts.topology.is_none());
        assert!(parts.gpus.is_none());
        let again = cache.assemble(parts);
        assert_eq!(again.host.total_cores, report.host.total_cores);
        assert_eq!(again.host.gpu_devices.len(), report.host.gpu_devices.len());
    }

    #[test]
    fn cached_report_serializes_the_frozen_schema() {
        let cache = StatusProbeCache::new();
        let plan = cache.plan();
        let report = cache.assemble(plan.probe());
        let direct = status_report();
        let cached_value = serde_json::to_value(&report).unwrap();
        let direct_value = serde_json::to_value(&direct).unwrap();
        assert_eq!(key_set(&cached_value), key_set(&direct_value));
        assert_eq!(
            key_set(&cached_value["host"]),
            key_set(&direct_value["host"])
        );
        assert_eq!(
            key_set(&cached_value["host"]["psi_pressure"]),
            key_set(&direct_value["host"]["psi_pressure"])
        );
        assert_eq!(
            key_set(&cached_value["concurrency"]),
            key_set(&direct_value["concurrency"])
        );
        assert_eq!(
            key_set(&cached_value["scheduling"]),
            key_set(&direct_value["scheduling"])
        );
        assert_eq!(
            cached_value["scheduling"]["default_selection_policy"],
            "best-fit"
        );
        assert_eq!(cached_value["status"], "healthy");
    }

    #[tokio::test]
    async fn cached_report_async_matches_direct_topology() {
        let cache = StatusProbeCache::new();
        let report = status_report_cached(&cache).await;
        assert_eq!(report.status, "healthy");
        let direct = status_report();
        assert_eq!(report.host.total_cores, direct.host.total_cores);
        assert_eq!(report.host.physical_cores, direct.host.physical_cores);
        assert_eq!(
            report.host.total_memory_bytes,
            direct.host.total_memory_bytes
        );
        // Second call reuses slow inventory without blocking the runtime.
        let second = status_report_cached(&cache).await;
        assert_eq!(second.host.total_cores, report.host.total_cores);
    }
}

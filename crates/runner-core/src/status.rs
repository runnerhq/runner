//! Machine-readable host telemetry (spec section 4.2).
//!
//! Shared by `runner status`, the MCP `get_ci_status` tool, and the IPC
//! `status` method so all three report identical shapes.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::governor::cgroup::CgroupSlice;
use crate::governor::psi::{read_snapshot, PressureLevel};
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
#[derive(Debug, Serialize)]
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
    let mut governor_error = None;
    let snapshot = read_snapshot().unwrap_or_default();
    let (topology, mem_total_mb, mem_avail_mb, max_slots) = match detect_slots(false) {
        Ok(report) => (
            report.topology,
            report.mem_total_mb,
            report.mem_avail_mb,
            report.slots,
        ),
        Err(e) => {
            governor_error = Some(format!("topology: {e}"));
            (
                CpuTopology {
                    logical: 0,
                    physical: 0,
                },
                0,
                0,
                1,
            )
        }
    };
    let cgroup_weight = CgroupSlice::system_default().weight().ok();
    let reserved = default_reserved_cores(topology.logical);
    let temperature_c = crate::governor::thermal::package_temp_c();
    let discharging = crate::governor::thermal::power_state()
        == crate::governor::thermal::PowerState::Discharging;
    // Local GPU inventory for `gpu-<sku>` pins (fail-open: no
    // sensor means an empty list, never an error).
    let gpu_devices = gpu_device_statuses();

    StatusReport {
        status: "healthy",
        version: env!("CARGO_PKG_VERSION"),
        host: HostStatus {
            total_cores: topology.logical,
            physical_cores: topology.physical,
            available_cores_for_ci: (topology.logical as f64 - reserved).max(0.0),
            total_memory_bytes: mem_total_mb * 1024 * 1024,
            available_memory_bytes: mem_avail_mb * 1024 * 1024,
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
            max_slots,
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
        governor_error,
        forges: None,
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
}

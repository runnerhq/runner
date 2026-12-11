//! WAN peer dispatch: coordinator offers + peer worker execution.
//!
//! Forge-agnostic glue between coordinator loops (GitHub today) and the
//! mesh transport: offers carry pre-minted JIT blobs so peers execute
//! without provider credentials.

use std::pin::Pin;
use std::time::Duration;

use runner_core::governor::cgroup::CgroupSlice;
use runner_core::governor::supervisor::SharedState;
use runner_core::mesh::proto::{JobAccept, JobOffer, JobResult, PROTO_TAG};
use runner_core::mesh::roles::PeerExecutor;
use runner_core::mesh::transport::PeerTransport;

use super::github::webhooks::{run_worker_with_jit, WorkerRunConfig};

/// Accept wait per offer: a silent peer fails back fast.
pub const OFFER_TIMEOUT_SECS: u64 = 5;

/// Dispatch one job to a peer: send the offer, await accept, record the
/// in-flight entry + lease. Any failure returns Err with nothing
/// recorded, so the caller falls back same-tick (no wedge possible).
pub async fn dispatch_to_peer(
    tx: &PeerTransport,
    state: &SharedState,
    offer: JobOffer,
    lease: Duration,
    node_id: &str,
) -> Result<(), String> {
    let accept: JobAccept = tx
        .offer(
            node_id,
            offer.clone(),
            Duration::from_secs(OFFER_TIMEOUT_SECS),
        )
        .await
        .map_err(|e| format!("peer {node_id} offer failed: {e}"))?;
    if !accept.accepted {
        return Err(format!(
            "peer {node_id} declined job {}: {}",
            offer.job_id, accept.reason
        ));
    }
    // Atomic commit under one write lock: a cancel that landed
    // mid-offer aborts instead of tracking a dead job, and the
    // pending offer swaps for the job row + lease with no window
    // where neither (or both) exists.
    let mut guard = state.write().await;
    let job_id = offer.job_id.to_string();
    if guard.is_cancelled_cooling(&offer.provider, &job_id) {
        guard.remove_pending_offer(&offer.provider, &job_id);
        return Err(format!(
            "peer {node_id} job {} cancelled during offer",
            offer.job_id
        ));
    }
    guard.remove_pending_offer(&offer.provider, &job_id);
    guard.job_started(&offer.provider, &job_id, &offer.name);
    guard.add_peer_lease(
        &offer.provider,
        &job_id,
        node_id.to_string(),
        std::time::Instant::now() + lease,
    );
    Ok(())
}

/// Peer-side executor: runs received JIT blobs through the standard
/// worker path (cache, sandbox, supervision), capped by donor timeout
/// and sliced into the donor cgroup.
pub struct WorkerExecutor {
    worker_version: String,
    sandboxed: bool,
    strict: bool,
    network_egress_filtering: bool,
    timeout_cap: Duration,
    slice: CgroupSlice,
    state: SharedState,
    workspaces: runner_core::config::SandboxWorkspacesConfig,
    mirrors: runner_core::config::SandboxMirrorsConfig,
    tool_cache: Option<std::path::PathBuf>,
    worker_sha256: Option<String>,
    allow_unverified_worker: bool,
}

impl WorkerExecutor {
    pub fn new(
        worker_version: String,
        sandboxed: bool,
        strict: bool,
        network_egress_filtering: bool,
        timeout_cap: Duration,
        slice: CgroupSlice,
        state: SharedState,
    ) -> Self {
        Self {
            worker_version,
            sandboxed,
            strict,
            network_egress_filtering,
            timeout_cap,
            slice,
            state,
            workspaces: runner_core::config::SandboxWorkspacesConfig::default(),
            mirrors: runner_core::config::SandboxMirrorsConfig::default(),
            tool_cache: None,
            worker_sha256: None,
            allow_unverified_worker: false,
        }
    }

    /// Pin the worker tarball. An empty digest is stored as `None`.
    pub fn with_worker_verification(
        mut self,
        sha256: Option<String>,
        allow_unverified: bool,
    ) -> Self {
        self.worker_sha256 = sha256
            .map(|digest| digest.trim().to_string())
            .filter(|digest| !digest.is_empty());
        self.allow_unverified_worker = allow_unverified;
        self
    }

    /// Pass the host tool cache into peer worker launches.
    pub fn with_tool_cache(mut self, dir: Option<std::path::PathBuf>) -> Self {
        self.tool_cache = dir;
        self
    }

    /// Use the host sandbox pool and mirror settings for peer jobs.
    pub fn with_pool(
        mut self,
        workspaces: runner_core::config::SandboxWorkspacesConfig,
        mirrors: runner_core::config::SandboxMirrorsConfig,
    ) -> Self {
        self.workspaces = workspaces;
        self.mirrors = mirrors;
        self
    }

    /// Assemble the worker config for one offer (pure assembly,
    /// so placement-env forwarding unit-tests without spawning).
    fn run_config(
        &self,
        offer: &JobOffer,
        cache: Option<(String, String)>,
        timeout: Duration,
        pid_sinks: Option<runner_core::governor::vram::SpawnPidSinks>,
        gpu_env: Vec<(String, String)>,
    ) -> WorkerRunConfig {
        WorkerRunConfig {
            worker_version: self.worker_version.clone(),
            jit_blob: offer.jit_blob.clone(),
            job_tag: format!("peer-{}", offer.job_id),
            job_name: offer.name.clone(),
            sandboxed: self.sandboxed,
            strict: self.strict,
            network_egress_filtering: self.network_egress_filtering,
            cache,
            timeout,
            pid_sinks,
            gpu_env,
            repo_slug: offer.repo.clone(),
            workspaces: self.workspaces.clone(),
            mirrors: self.mirrors.clone(),
            tool_cache: self.tool_cache.clone(),
            worker_sha256: self.worker_sha256.clone(),
            allow_unverified_worker: self.allow_unverified_worker,
            cache_scope: offer.repo.clone(),
        }
    }

    fn execute_inner<'a>(
        &'a self,
        offer: &'a JobOffer,
        pid_sinks: Option<runner_core::governor::vram::SpawnPidSinks>,
        gpu_env: Vec<(String, String)>,
    ) -> Pin<Box<dyn std::future::Future<Output = JobResult> + Send + 'a>> {
        Box::pin(async move {
            let timeout = Duration::from_secs(offer.timeout_secs.max(1)).min(self.timeout_cap);
            // The peer's OWN loopback proxy (never the coordinator's LAN
            // endpoint: unreachable over WAN, and its bearer must not
            // cross the mesh). `cache_scope` namespaces it in
            // `run_worker_with_jit`.
            let cache = {
                let guard = self.state.read().await;
                match (guard.cache_base_url(), guard.cache_token()) {
                    (Some(url), Some(token)) => Some((url, token)),
                    _ => None,
                }
            };
            let cfg = self.run_config(offer, cache, timeout, pid_sinks, gpu_env);
            let timings = crate::github::webhooks::PhaseTimings::new(std::time::Instant::now());
            match run_worker_with_jit(&cfg, Some(&self.slice), Some(&timings)).await {
                Ok(outcome) => {
                    let mut guard = self.state.write().await;
                    if let Some(secs) = timings.queue_wait_secs() {
                        guard.observe_queue_wait(secs);
                    }
                    if let Some(secs) = timings.sandbox_start_secs() {
                        guard.observe_sandbox_start(secs);
                    }
                    drop(guard);
                    JobResult {
                        proto: PROTO_TAG.to_string(),
                        provider: offer.provider.clone(),
                        job_id: offer.job_id,
                        exit_code: outcome.exit_code,
                        killed: outcome.killed,
                    }
                }
                // Spawn/setup failure completes abnormally: the record
                // finishes (natural retry next tick mints a fresh JIT
                // elsewhere) instead of wedging until lease expiry.
                Err(e) => {
                    eprintln!("runner: peer execution failed: {e}");
                    let mut guard = self.state.write().await;
                    if let Some(secs) = timings.queue_wait_secs() {
                        guard.observe_queue_wait(secs);
                    }
                    if let Some(secs) = timings.sandbox_start_secs() {
                        guard.observe_sandbox_start(secs);
                    }
                    drop(guard);
                    JobResult {
                        proto: PROTO_TAG.to_string(),
                        provider: offer.provider.clone(),
                        job_id: offer.job_id,
                        exit_code: None,
                        killed: true,
                    }
                }
            }
        })
    }
}

impl PeerExecutor for WorkerExecutor {
    fn execute<'a>(
        &'a self,
        offer: &'a JobOffer,
    ) -> Pin<Box<dyn std::future::Future<Output = JobResult> + Send + 'a>> {
        self.execute_with_pid(offer, None)
    }

    fn execute_with_pid<'a>(
        &'a self,
        offer: &'a JobOffer,
        pid_sinks: Option<runner_core::governor::vram::SpawnPidSinks>,
    ) -> Pin<Box<dyn std::future::Future<Output = JobResult> + Send + 'a>> {
        self.execute_inner(offer, pid_sinks, Vec::new())
    }

    fn execute_with_env<'a>(
        &'a self,
        offer: &'a JobOffer,
        pid_sinks: Option<runner_core::governor::vram::SpawnPidSinks>,
        gpu_env: Vec<(String, String)>,
    ) -> Pin<Box<dyn std::future::Future<Output = JobResult> + Send + 'a>> {
        self.execute_inner(offer, pid_sinks, gpu_env)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_config_carries_gpu_placement_env() {
        let exec = WorkerExecutor::new(
            "2.338.2".to_string(),
            false,
            false,
            false,
            Duration::from_secs(60),
            CgroupSlice::system_default(),
            runner_core::governor::supervisor::new_shared_state(),
        );
        let offer = JobOffer {
            proto: PROTO_TAG.to_string(),
            provider: "wan".to_string(),
            job_id: 7,
            run_id: 100,
            name: "gpu-job".to_string(),
            labels: vec!["cuda".to_string()],
            jit_blob: "BLOB".to_string(),
            worker_version: "2.338.2".to_string(),
            timeout_secs: 60,
            repo: None,
        };
        let cfg = exec.run_config(
            &offer,
            None,
            Duration::from_secs(60),
            None,
            vec![("CUDA_VISIBLE_DEVICES".to_string(), "1".to_string())],
        );
        assert_eq!(
            cfg.gpu_env,
            vec![("CUDA_VISIBLE_DEVICES".to_string(), "1".to_string())]
        );
        assert_eq!(cfg.job_tag, "peer-7");
        // Empty env stays empty (CPU path unchanged).
        let plain = exec.run_config(&offer, None, Duration::from_secs(60), None, Vec::new());
        assert!(plain.gpu_env.is_empty());
    }

    #[test]
    fn worker_verification_reaches_run_config() {
        let offer = JobOffer {
            proto: PROTO_TAG.to_string(),
            provider: "wan".to_string(),
            job_id: 3,
            run_id: 9,
            name: "pin".to_string(),
            labels: Vec::new(),
            jit_blob: "BLOB".to_string(),
            worker_version: "2.338.2".to_string(),
            timeout_secs: 30,
            repo: None,
        };
        let exec = WorkerExecutor::new(
            "2.338.2".to_string(),
            false,
            true,
            false,
            Duration::from_secs(60),
            CgroupSlice::system_default(),
            runner_core::governor::supervisor::new_shared_state(),
        )
        .with_worker_verification(Some("abc123".to_string()), true);
        let cfg = exec.run_config(&offer, None, Duration::from_secs(30), None, Vec::new());
        assert_eq!(cfg.worker_sha256.as_deref(), Some("abc123"));
        assert!(cfg.allow_unverified_worker);
        let cleared = WorkerExecutor::new(
            "2.338.2".to_string(),
            false,
            true,
            false,
            Duration::from_secs(60),
            CgroupSlice::system_default(),
            runner_core::governor::supervisor::new_shared_state(),
        )
        .with_worker_verification(Some("  ".to_string()), false);
        let cfg = cleared.run_config(&offer, None, Duration::from_secs(30), None, Vec::new());
        assert!(cfg.worker_sha256.is_none());
        assert!(!cfg.allow_unverified_worker);
    }

    #[test]
    fn donor_budget_sits_below_offer_timeout() {
        use runner_core::mesh::roles::DONOR_ADMISSION_BUDGET;
        assert_eq!(DONOR_ADMISSION_BUDGET, Duration::from_secs(4));
        assert!(DONOR_ADMISSION_BUDGET < Duration::from_secs(OFFER_TIMEOUT_SECS));
    }
}

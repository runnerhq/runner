//! Queue signals: `workflow_job` webhooks + coordinator poll loop.
//!
//! The coordinator polls queued workflow runs, filters jobs matching
//! `runs-on: [self-hosted, runner]`, routes each job (local slot → WAN
//! trusted peer → cloud burst), then mints a single-use JIT config and
//! launches the sandboxed worker for local dispatches.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde::Deserialize;

use super::client::{parse_retry_after_secs, validate_path_segment, GithubClient};
use super::jit::{generate_org_jit, generate_repo_jit, JitRequest};
pub use crate::providers::placement::resolve_selection_policy;
use crate::providers::placement::{filtered_route_peers, resettle_and_reprobe};

/// A queued job demanding capacity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedJob {
    pub id: u64,
    pub run_id: u64,
    pub name: String,
    pub labels: Vec<String>,
    /// Workflow event name (`pull_request`, `pull_request_target`, ...).
    pub event: Option<String>,
    /// `head_repository.full_name` when the poll payload has it.
    pub head_repo: Option<String>,
    /// Base `repository.full_name`.
    pub base_repo: Option<String>,
}

/// `queued` action = request for capacity; anything else releases/ignores.
pub fn is_capacity_request(action: &str) -> bool {
    action == "queued"
}

/// True when job labels select this mesh (`self-hosted` + `runner`).
pub fn job_matches_runner(labels: &[String]) -> bool {
    labels.iter().any(|l| l == "self-hosted") && labels.iter().any(|l| l == "runner")
}

#[derive(Debug, Deserialize)]
struct RunsEnvelope {
    #[serde(default)]
    workflow_runs: Vec<RunRef>,
}

#[derive(Debug, Deserialize)]
struct RunRef {
    id: u64,
    #[serde(default)]
    event: Option<String>,
    #[serde(default)]
    head_repository: Option<RepoRef>,
    #[serde(default)]
    repository: Option<RepoRef>,
}

#[derive(Debug, Deserialize)]
struct RepoRef {
    #[serde(default)]
    full_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JobsEnvelope {
    #[serde(default)]
    jobs: Vec<JobRef>,
}

#[derive(Debug, Deserialize)]
struct JobRef {
    id: u64,
    run_id: u64,
    name: String,
    #[serde(default)]
    labels: Vec<String>,
    status: String,
}

/// Parse queued mesh jobs from a jobs-list response body (pure).
pub fn parse_queued_jobs(body: &serde_json::Value) -> Result<Vec<QueuedJob>, String> {
    let envelope: JobsEnvelope =
        serde_json::from_value(body.clone()).map_err(|e| format!("jobs body: {e}"))?;
    Ok(envelope
        .jobs
        .into_iter()
        .filter(|job| job.status == "queued" && job_matches_runner(&job.labels))
        .map(|job| QueuedJob {
            id: job.id,
            run_id: job.run_id,
            name: job.name,
            labels: job.labels,
            event: None,
            head_repo: None,
            base_repo: None,
        })
        .collect())
}

/// Max runs-list pages per poll (bounded `Link` pagination).
pub const MAX_POLL_PAGES: usize = 5;

/// Fast queue poller over the workflow runs/jobs REST API.
pub struct QueuePoller {
    client: GithubClient,
    owner: String,
    repo: String,
    interval: Duration,
    /// Last runs-list ETag for conditional polls. Short locks
    /// only: cloned/stored without ever crossing `.await`.
    etag: std::sync::Mutex<Option<String>>,
}

/// First `rel="next"` URL from `Link` headers, if any. Pure and
/// total: malformed headers yield `None`, never panic.
fn parse_link_next(headers: &reqwest::header::HeaderMap) -> Option<String> {
    for value in headers.get_all(reqwest::header::LINK).into_iter() {
        let Ok(links) = value.to_str() else {
            continue;
        };
        for segment in links.split(',') {
            let Some((url, params)) = segment.split_once(';') else {
                continue;
            };
            let Some(url) = url.trim().strip_prefix('<') else {
                continue;
            };
            let Some(url) = url.strip_suffix('>') else {
                continue;
            };
            let is_next = params.split(';').any(|param| {
                param.split_once('=').is_some_and(|(name, val)| {
                    let val = val.trim();
                    name.trim() == "rel" && (val == "\"next\"" || val == "next")
                })
            });
            if is_next && !url.trim().is_empty() {
                return Some(url.trim().to_string());
            }
        }
    }
    None
}

/// Resolve a `Link` target against the poll base and refuse
/// anything off-origin: the authed client never follows a
/// redirect to another scheme/host/port. Relative targets
/// resolve against the base; failures close the poll loudly
/// (the URL is never echoed: it may carry attacker text).
fn verified_poll_url(base_url: &str, next: &str) -> Result<String, String> {
    let base = reqwest::Url::parse(base_url).map_err(|_| "poll base is not a URL".to_string())?;
    let target = reqwest::Url::parse(next.trim())
        .or_else(|_| base.join(next.trim()))
        .map_err(|_| "refusing off-origin poll redirect".to_string())?;
    let same = target.scheme() == base.scheme()
        && target.host_str() == base.host_str()
        && target.port_or_known_default() == base.port_or_known_default();
    if !same {
        return Err("refusing off-origin poll redirect".to_string());
    }
    Ok(target.to_string())
}

/// `Retry-After` / quota suffix for 403/429 errors (empty when
/// the server sent no hints). Values are digits-only or parsed
/// integers: safe to log, no tokens.
fn rate_limit_hint(headers: &reqwest::header::HeaderMap) -> String {
    let mut hint = String::new();
    if let Some(secs) = parse_retry_after_secs(headers) {
        hint.push_str(&format!(" (retry after {secs}s"));
    }
    if let Some(remaining) = headers
        .get("x-ratelimit-remaining")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
    {
        if hint.is_empty() {
            hint.push_str(" (rate remaining ");
        } else {
            hint.push_str("; rate remaining ");
        }
        hint.push_str(remaining);
    }
    if !hint.is_empty() {
        hint.push(')');
    }
    hint
}

impl QueuePoller {
    pub fn new(client: GithubClient, owner: impl Into<String>, repo: impl Into<String>) -> Self {
        Self {
            client,
            owner: owner.into(),
            repo: repo.into(),
            interval: Duration::from_secs(15),
            etag: std::sync::Mutex::new(None),
        }
    }

    pub fn with_interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }

    pub fn interval(&self) -> Duration {
        self.interval
    }

    pub fn owner(&self) -> &str {
        &self.owner
    }

    pub fn pacer(&self) -> &std::sync::Arc<crate::providers::pacing::ForgePacer> {
        self.client.pacer()
    }

    /// One poll: queued runs → queued mesh jobs. Sends
    /// `If-None-Match` when an ETag is cached (304 returns empty
    /// without parsing), follows same-origin `rel="next"` links up
    /// to `MAX_POLL_PAGES`, and annotates 403/429 failures with
    /// rate-limit hints.
    pub async fn poll_once(&self) -> Result<Vec<QueuedJob>, String> {
        validate_path_segment("owner", &self.owner)?;
        validate_path_segment("repo", &self.repo)?;
        let runs_url = format!(
            "{}/repos/{}/{}/actions/runs?status=queued&per_page=20",
            self.client.base_url(),
            self.owner,
            self.repo
        );
        // Clone under a short lock; the guard never crosses `.await`.
        let cached_etag = self.etag.lock().ok().and_then(|guard| guard.clone());
        let mut request = self.client.http().get(&runs_url);
        if let Some(etag) = cached_etag.as_deref() {
            request = request.header(reqwest::header::IF_NONE_MATCH, etag);
        }
        let poll_permit = self
            .pacer()
            .acquire(&self.owner, crate::providers::pacing::ForgeLane::Poll)
            .await;
        let res = self
            .client
            .authed(request)
            .send()
            .await
            .map_err(|e| format!("runs poll failed: {e}"))?;
        crate::providers::pacing::record_if_limited(
            self.pacer(),
            &self.owner,
            res.status(),
            res.headers(),
        );
        drop(poll_permit);
        if res.status() == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(Vec::new());
        }
        if !res.status().is_success() {
            return Err(format!(
                "runs poll: HTTP {}{}",
                res.status(),
                rate_limit_hint(res.headers())
            ));
        }
        if let Some(etag) = res
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|value| value.to_str().ok())
        {
            if let Ok(mut guard) = self.etag.lock() {
                *guard = Some(etag.to_string());
            }
        }
        let mut next = parse_link_next(res.headers());
        let body: serde_json::Value = res.json().await.map_err(|e| format!("runs body: {e}"))?;
        let mut runs: Vec<RunRef> = serde_json::from_value::<RunsEnvelope>(body)
            .map_err(|e| format!("runs body: {e}"))?
            .workflow_runs;
        // Bounded same-origin pagination over the runs list (the
        // conditional ETag applies to the first URL only).
        let mut pages = 1usize;
        while let (Some(url), true) = (next.take(), pages < MAX_POLL_PAGES) {
            let page_url = verified_poll_url(self.client.base_url(), &url)?;
            let _page_permit = self
                .pacer()
                .acquire(&self.owner, crate::providers::pacing::ForgeLane::Poll)
                .await;
            let res = self
                .client
                .authed(self.client.http().get(&page_url))
                .send()
                .await
                .map_err(|e| format!("runs poll failed: {e}"))?;
            crate::providers::pacing::record_if_limited(
                self.pacer(),
                &self.owner,
                res.status(),
                res.headers(),
            );
            if !res.status().is_success() {
                return Err(format!(
                    "runs poll: HTTP {}{}",
                    res.status(),
                    rate_limit_hint(res.headers())
                ));
            }
            next = parse_link_next(res.headers());
            let body: serde_json::Value =
                res.json().await.map_err(|e| format!("runs body: {e}"))?;
            runs.extend(
                serde_json::from_value::<RunsEnvelope>(body)
                    .map_err(|e| format!("runs body: {e}"))?
                    .workflow_runs,
            );
            pages += 1;
        }

        let mut jobs = Vec::new();
        for run in runs {
            let jobs_url = format!(
                "{}/repos/{}/{}/actions/runs/{}/jobs",
                self.client.base_url(),
                self.owner,
                self.repo,
                run.id
            );
            let _jobs_permit = self
                .pacer()
                .acquire(&self.owner, crate::providers::pacing::ForgeLane::Poll)
                .await;
            let res = self
                .client
                .authed(self.client.http().get(&jobs_url))
                .send()
                .await
                .map_err(|e| format!("jobs poll failed: {e}"))?;
            crate::providers::pacing::record_if_limited(
                self.pacer(),
                &self.owner,
                res.status(),
                res.headers(),
            );
            if !res.status().is_success() {
                let limited = matches!(
                    res.status(),
                    reqwest::StatusCode::FORBIDDEN | reqwest::StatusCode::TOO_MANY_REQUESTS
                ) && crate::providers::pacing::classify_rate_limit_delay(
                    res.status(),
                    res.headers(),
                    std::time::Duration::from_secs(5),
                    std::time::Duration::from_secs(3600),
                )
                .is_some();
                if limited {
                    return Err(format!(
                        "jobs poll: HTTP {}{}",
                        res.status(),
                        rate_limit_hint(res.headers())
                    ));
                }
                continue;
            }
            let body: serde_json::Value =
                res.json().await.map_err(|e| format!("jobs body: {e}"))?;
            let mut parsed = parse_queued_jobs(&body)?;
            for job in &mut parsed {
                job.event = run.event.clone();
                job.head_repo = run
                    .head_repository
                    .as_ref()
                    .and_then(|repo| repo.full_name.clone());
                job.base_repo = run
                    .repository
                    .as_ref()
                    .and_then(|repo| repo.full_name.clone());
            }
            jobs.extend(parsed);
        }
        Ok(jobs)
    }
}

/// Where one job should execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteDecision {
    /// Local workstation slot.
    Local,
    /// Trusted peer node (friends & family WAN peer).
    WanPeer { node_id: String },
    /// Ephemeral cloud burst (provider).
    Cloud { provider: String },
    /// Ephemeral cloud GPU burst: the winning profile shape plus
    /// its hourly rate in millidollars (integers only — the enum
    /// derives `Eq`, so no `f64`).
    CloudGpu {
        provider: String,
        instance_sku: String,
        gpu_sku: Option<String>,
        gpu_count: u32,
        hourly_rate_millies: u64,
    },
    /// No capacity anywhere: leave queued for the next poll.
    Wait,
}

/// Local-node capacity snapshot for best-fit comparison: free
/// slots gate eligibility, while total cores/RAM feed the excess
/// key. Totals mirror peer donor caps (both static capacity —
/// live backpressure comes from the slot/load gates, never the
/// excess), so small hosts win small jobs deterministically.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LocalCapacity {
    pub slots_free: u32,
    pub total_cores: f64,
    pub total_ram_mb: u64,
}

/// True when one peer may take this job: handshake `active`
/// (fail closed: `join` persists `joining`, so unproven peers
/// never receive jobs), not drained, donor caps covering every
/// floor, all capability tokens present, the `gpu-<sku>` pin
/// (when set) present in the advertised inventory, the claimed
/// `gpu-count` covering the effective pin (unclaimed peers count
/// as one card), and in-flight load below the cap-derived max.
fn peer_qualifies(
    peer: &runner_core::config::PeerRecord,
    drained: &std::collections::HashMap<String, String>,
    peer_load: &std::collections::HashMap<String, u32>,
    req: &runner_core::mesh::peer::JobRequirements,
) -> bool {
    peer.status == "active"
        && !drained.contains_key(&peer.node_id)
        && f64::from(peer.max_cores) >= req.min_cores
        && peer.max_ram_mb >= req.min_ram_mb
        && peer.max_vram_mb.unwrap_or(0) >= req.effective_min_vram_mb()
        && req
            .capabilities
            .iter()
            .all(|token| peer.capabilities.iter().any(|have| have == token))
        && req
            .gpu_sku
            .as_deref()
            .is_none_or(|sku| peer.gpu_skus.iter().any(|have| have == sku))
        // Multi-card gate: the peer's claimed count must cover
        // the effective pin. Unclaimed (pre-S) peers route as
        // one card, so single-GPU routing is unchanged; the live
        // count is re-verified at admission.
        && peer.gpu_count.unwrap_or(1) >= req.effective_gpu_count()
        && peer_load.get(&peer.node_id).copied().unwrap_or(0)
            < runner_core::mesh::peer::peer_max_jobs(peer.max_cores, peer.max_ram_mb)
}

/// Excess-capacity key `(vram_mb, core_millies, ram_mb)` for one
/// candidate: how much headroom stays AFTER this job's floors.
/// Lower wins best-fit (small jobs avoid big nodes), higher wins
/// max-headroom. Cores quantize to millicores so the key is a
/// plain integer tuple with total ordering.
fn excess_key(
    cores: f64,
    ram_mb: u64,
    vram_mb: u64,
    req: &runner_core::mesh::peer::JobRequirements,
) -> (u64, u64, u64) {
    let core_millies = ((cores - req.min_cores).max(0.0) * 1000.0) as u64;
    (
        vram_mb.saturating_sub(req.effective_min_vram_mb()),
        core_millies,
        ram_mb.saturating_sub(req.min_ram_mb),
    )
}

/// Pick the winning cloud GPU offering for one accelerator job
/// from pool-gated [`CloudBurstCandidate`](runner_core::mesh::cloud::CloudBurstCandidate)s.
/// Pure for table tests: the pool already enforced opt-in,
/// client, rate, and spend gates; this matches the job's floors
/// (SKU pin, card count, per-GPU VRAM, cores, RAM, capability
/// tokens) and ranks the survivors. CPU and KVM jobs never
/// match (they take the CPU burst path or wait). Best-fit and
/// local-first take the cheapest sufficient shape
/// (`hourly_rate_millies`, then excess VRAM/cores/RAM,
/// ascending); max-headroom takes the roomiest (the same tuple
/// descending). Ties keep the earlier candidate (provider order
/// from the pool).
fn select_cloud_gpu(
    candidates: &[runner_core::mesh::cloud::CloudBurstCandidate],
    req: &runner_core::mesh::peer::JobRequirements,
    policy: runner_core::mesh::peer::SelectionPolicy,
) -> Option<runner_core::mesh::cloud::CloudBurstCandidate> {
    use runner_core::mesh::peer::SelectionPolicy;
    if !req.requires_accelerator() || req.capabilities.iter().any(|t| t == "kvm") {
        return None;
    }
    let need_vram = req.effective_min_vram_mb();
    let need_count = req.effective_gpu_count();
    let mut best: Option<((u64, u64, u64, u64), usize)> = None;
    for (index, candidate) in candidates.iter().enumerate() {
        // SKU pin (fail closed, like local and peer matching):
        // an explicit pin matches only the same pinned SKU — an
        // unpinned profile never satisfies it. Unpinned requests
        // skip this gate and match on floors + tokens below.
        if req
            .gpu_sku
            .as_deref()
            .is_some_and(|pin| candidate.gpu_sku.as_deref() != Some(pin))
        {
            continue;
        }
        if candidate.gpu_count < need_count
            || candidate.vram_per_gpu_mb < need_vram
            || candidate.cores < req.min_cores
            || candidate.ram_mb < req.min_ram_mb
        {
            continue;
        }
        if !req
            .capabilities
            .iter()
            .all(|token| candidate.capabilities.iter().any(|have| have == token))
        {
            continue;
        }
        let core_millies = ((candidate.cores - req.min_cores).max(0.0) * 1000.0) as u64;
        let key = (
            candidate.hourly_rate_millies,
            candidate.vram_per_gpu_mb.saturating_sub(need_vram),
            core_millies,
            candidate.ram_mb.saturating_sub(req.min_ram_mb),
        );
        // Strict improvement only: ties keep the earlier
        // candidate (pool provider order).
        let wins = match &best {
            None => true,
            Some((best_key, _)) => {
                if policy == SelectionPolicy::MaxHeadroom {
                    key > *best_key
                } else {
                    key < *best_key
                }
            }
        };
        if wins {
            best = Some((key, index));
        }
    }
    best.map(|(_, index)| candidates[index].clone())
}

/// Route one job across Local + active, non-drained WAN peers
/// under the resolved policy (per-job label, else best-fit),
/// then cloud burst, else wait. Best-fit compares every
/// qualifying candidate by excess capacity and takes the
/// lowest-qualifying node, so a small job never occupies a
/// 96 GB RTX PRO 6000, an 80 GB H100, or a high-core host while
/// a smaller fit exists. Ties break toward Local, then toward
/// the earliest fleet entry (stable and deterministic).
/// `cloud_provider` is the resolved burst target (`None` when no
/// cloud provider is configured); routing never hardcodes a
/// provider name. Pure for table tests.
pub fn route_job(
    local: LocalCapacity,
    host: &runner_core::governor::vram::HostCapabilities,
    peers: &[runner_core::config::PeerRecord],
    drained: &std::collections::HashMap<String, String>,
    peer_load: &std::collections::HashMap<String, u32>,
    req: &runner_core::mesh::peer::JobRequirements,
    cloud_provider: Option<&str>,
) -> RouteDecision {
    route_job_with_policy(
        local,
        host,
        peers,
        drained,
        peer_load,
        req,
        cloud_provider,
        resolve_selection_policy(req, None),
    )
}

/// [`route_job`] with an explicit fleet default. The per-job
/// `policy-*` label always wins over the fleet default (resolved
/// here, so no caller can forget). `LocalFirst` returns Local
/// whenever it qualifies, else best-fits across peers;
/// `MaxHeadroom` takes the roomiest qualifying candidate; a
/// `node-<id>` pin restricts the fleet to that peer and waits when
/// it cannot take the job (pins never silently run elsewhere).
/// Eight positional args mirror [`route_job`]'s seven plus the
/// fleet default; bundling would churn every table test for no
/// readability gain (each arg is a distinct routing input).
/// GPU cloud bursting is out of scope here (no candidates): the
/// GPU-aware sibling decides that branch.
#[allow(clippy::too_many_arguments)]
pub fn route_job_with_policy(
    local: LocalCapacity,
    host: &runner_core::governor::vram::HostCapabilities,
    peers: &[runner_core::config::PeerRecord],
    drained: &std::collections::HashMap<String, String>,
    peer_load: &std::collections::HashMap<String, u32>,
    req: &runner_core::mesh::peer::JobRequirements,
    cloud_provider: Option<&str>,
    fleet_default: runner_core::mesh::peer::SelectionPolicy,
) -> RouteDecision {
    route_job_with_gpu_cloud(
        local,
        host,
        peers,
        drained,
        peer_load,
        req,
        cloud_provider,
        fleet_default,
        &[],
    )
}

/// [`route_job_with_policy`] plus the cloud GPU branch: after
/// Local + peers exhaust, accelerator jobs (never KVM jobs, never
/// `node-<id>` pins) may take the cheapest sufficient
/// [`CloudBurstCandidate`](runner_core::mesh::cloud::CloudBurstCandidate)
/// via `select_cloud_gpu`. Callers pass
/// `pool.qualifying_gpu_candidates()` (empty when bursting is off,
/// so the branch vanishes and every CPU test below holds).
#[allow(clippy::too_many_arguments)]
pub fn route_job_with_gpu_cloud(
    local: LocalCapacity,
    host: &runner_core::governor::vram::HostCapabilities,
    peers: &[runner_core::config::PeerRecord],
    drained: &std::collections::HashMap<String, String>,
    peer_load: &std::collections::HashMap<String, u32>,
    req: &runner_core::mesh::peer::JobRequirements,
    cloud_provider: Option<&str>,
    fleet_default: runner_core::mesh::peer::SelectionPolicy,
    gpu_candidates: &[runner_core::mesh::cloud::CloudBurstCandidate],
) -> RouteDecision {
    use runner_core::mesh::peer::SelectionPolicy;
    let policy = req.selection_policy.unwrap_or(fleet_default);
    // Node pin: the pinned peer or nothing (pins are peer-only —
    // the local node has no routable id at this layer).
    if let Some(pinned) = req.preferred_node.as_deref() {
        let pinned_ok = peers
            .iter()
            .find(|p| p.node_id == pinned)
            .is_some_and(|p| peer_qualifies(p, drained, peer_load, req));
        if pinned_ok {
            return RouteDecision::WanPeer {
                node_id: pinned.to_string(),
            };
        }
        return RouteDecision::Wait;
    }
    // Local qualifies on slots plus the full requirement
    // (closing the accelerator blind-spot — a GPU job never
    // lands on a VRAM-less coordinator).
    let local_ok = local.slots_free > 0 && req.satisfied_by(host);
    if policy == SelectionPolicy::LocalFirst && local_ok {
        return RouteDecision::Local;
    }
    let local_vram = host.effective_free_mb().unwrap_or(0);
    let mut best: Option<(bool, (u64, u64, u64), usize)> = None;
    if local_ok {
        // Local seeds the race, so Local wins every tie.
        best = Some((
            true,
            excess_key(local.total_cores, local.total_ram_mb, local_vram, req),
            0,
        ));
    }
    for (index, peer) in peers.iter().enumerate() {
        if !peer_qualifies(peer, drained, peer_load, req) {
            continue;
        }
        let key = excess_key(
            f64::from(peer.max_cores),
            peer.max_ram_mb,
            peer.max_vram_mb.unwrap_or(0),
            req,
        );
        // Strict improvement only: ties keep the earlier
        // candidate (Local first, then fleet order).
        let wins = match &best {
            None => true,
            Some((_, best_key, _)) => {
                if policy == SelectionPolicy::MaxHeadroom {
                    key > *best_key
                } else {
                    key < *best_key
                }
            }
        };
        if wins {
            best = Some((false, key, index));
        }
    }
    match best {
        Some((true, _, _)) => RouteDecision::Local,
        Some((false, _, index)) => RouteDecision::WanPeer {
            node_id: peers[index].node_id.clone(),
        },
        None => {
            // CPU jobs burst to the CPU pool; accelerator jobs
            // (never KVM jobs) may take a qualifying GPU shape;
            // KVM jobs wait for capable capacity instead of
            // bursting somewhere they cannot run.
            let has_kvm = req.capabilities.iter().any(|t| t == "kvm");
            let needs_metal = req.requires_accelerator() || has_kvm;
            if !needs_metal {
                if let Some(provider) = cloud_provider {
                    return RouteDecision::Cloud {
                        provider: provider.to_string(),
                    };
                }
            } else if req.requires_accelerator() && !has_kvm {
                if let Some(winner) = select_cloud_gpu(gpu_candidates, req, policy) {
                    return RouteDecision::CloudGpu {
                        provider: winner.provider.clone(),
                        instance_sku: winner.instance_sku.clone(),
                        gpu_sku: winner.gpu_sku.clone(),
                        gpu_count: winner.gpu_count,
                        hourly_rate_millies: winner.hourly_rate_millies,
                    };
                }
            }
            RouteDecision::Wait
        }
    }
}

/// Cap on concurrent detached WAN retry tasks (silent peers
/// must never pile tasks without bound).
static WAN_RETRY_GATE: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
    std::sync::OnceLock::new();

/// Clone the shared WAN-retry concurrency gate.
fn wan_retry_gate() -> std::sync::Arc<tokio::sync::Semaphore> {
    std::sync::Arc::clone(
        WAN_RETRY_GATE.get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(8))),
    )
}

/// Whole-task deadline for one detached WAN retry loop (mint +
/// all attempts): expiry drops the pending offer so the next
/// poll retries cleanly.
const WAN_RETRY_TASK_TIMEOUT_SECS: u64 = 30;

/// Live retry inputs in one read lock. Read FRESH before every
/// use: a 5s offer burn makes any older snapshot stale (peers
/// join, drains land, cancels arrive, liabilities shift).
struct RetryInputs {
    cooling: bool,
    drained: HashMap<String, String>,
    peers: Vec<runner_core::config::PeerRecord>,
    load: HashMap<String, u32>,
    liabilities: HashMap<runner_core::governor::vram::DeviceId, u64>,
    fleet_policy: runner_core::mesh::peer::SelectionPolicy,
}

async fn read_retry_inputs(
    state: &runner_core::governor::supervisor::SharedState,
    job_id: &str,
) -> RetryInputs {
    let guard = state.read().await;
    RetryInputs {
        cooling: guard.is_cancelled_cooling("github", job_id),
        drained: guard.drained_nodes(),
        peers: guard.peers(),
        load: guard.peer_load(),
        liabilities: guard.device_liabilities(),
        fleet_policy: guard.selection_policy,
    }
}

/// Next step after one peer declines (or its handoff fails).
#[derive(Debug, Clone, PartialEq, Eq)]
enum DeclineAction {
    /// Offer the next eligible peer.
    RetryPeer { node_id: String },
    /// Fleet exhausted: burst to cloud.
    Cloud { provider: String },
    /// Fleet exhausted: burst to a cloud GPU shape.
    CloudGpu {
        provider: String,
        instance_sku: String,
        hourly_rate_millies: u64,
    },
    /// Fleet exhausted with nowhere to burst: leave queued.
    Wait,
}

/// Pure decline-retry step: record the failed peer, re-route over
/// the remainder through the injected `route` (production passes
/// [`route_job`] over the live fleet; tests inject the same call
/// over scripted fleets), and map the outcome. `Local` is
/// unreachable — callers exclude it before retrying (zero slots
/// after a lost race, unsatisfiable host otherwise) — and maps to
/// `Wait` defensively.
fn decline_next_action(
    failed: &str,
    excluded: &mut Vec<String>,
    peers: &[runner_core::config::PeerRecord],
    route: impl FnOnce(&[runner_core::config::PeerRecord]) -> RouteDecision,
) -> DeclineAction {
    excluded.push(failed.to_string());
    reroute_over_remaining(excluded, peers, route)
}

/// Re-route over the not-yet-excluded fleet without recording a
/// new failure: the shared-fault path (mint/transport down) still
/// falls through to Cloud/Wait, but the engaged peer — which did
/// nothing wrong — stays eligible.
fn reroute_over_remaining(
    excluded: &[String],
    peers: &[runner_core::config::PeerRecord],
    route: impl FnOnce(&[runner_core::config::PeerRecord]) -> RouteDecision,
) -> DeclineAction {
    let remaining: Vec<runner_core::config::PeerRecord> = peers
        .iter()
        .filter(|peer| !excluded.iter().any(|id| id == &peer.node_id))
        .cloned()
        .collect();
    match route(&remaining) {
        RouteDecision::WanPeer { node_id } => DeclineAction::RetryPeer { node_id },
        RouteDecision::Cloud { provider } => DeclineAction::Cloud { provider },
        RouteDecision::CloudGpu {
            provider,
            instance_sku,
            hourly_rate_millies,
            ..
        } => DeclineAction::CloudGpu {
            provider,
            instance_sku,
            hourly_rate_millies,
        },
        _ => DeclineAction::Wait,
    }
}

/// True when the queued job is already tracked as in flight (a prior
/// poll dispatched it locally or provisioned a cloud node for it).
/// Namespaced by provider so identical job IDs from different forges
/// (GitHub `42` vs GitLab `42`) never collide. The coordinator skips
/// such jobs so each unique job dispatches exactly once no matter how
/// many polls observe it queued.
pub fn already_in_flight(
    in_flight: &[runner_core::governor::supervisor::InFlightJob],
    pending: &std::collections::HashMap<
        (String, String),
        runner_core::governor::supervisor::PendingPeerOffer,
    >,
    provider: &str,
    job_id: &str,
) -> bool {
    in_flight
        .iter()
        .any(|j| j.provider == provider && j.id == job_id)
        || pending.contains_key(&(provider.to_string(), job_id.to_string()))
}

/// JIT issuance scope for local dispatches.
#[derive(Debug, Clone)]
pub enum JitScope {
    Org { org: String },
    Repo { owner: String, repo: String },
}

/// Local dispatch context: JIT issuance + worker supervision inputs.
#[derive(Debug, Clone)]
pub struct DispatchContext {
    pub github: GithubClient,
    pub scope: JitScope,
    pub runner_group_id: u64,
    pub worker_version: String,
    pub worker_sha256: Option<String>,
    pub allow_unverified_worker: bool,
    pub sandboxed: bool,
    pub strict: bool,
    pub network_egress_filtering: bool,
    pub timeout: Duration,
    /// LAN cache proxy base URL (None when the proxy failed to bind).
    pub cache_url: Option<String>,
    /// Per-boot cache bearer token (paired with `cache_url`).
    pub cache_token: Option<String>,
    /// Polled `owner/repo` slug: the job's true source repo under both
    /// JIT scopes, used for cache namespacing + WAN offers (None when
    /// unconfigured → `global` namespace).
    pub repo_slug: Option<String>,
    /// Predictive bare git mirror settings. A failed warm does not
    /// fail the dispatch.
    pub mirrors: runner_core::config::SandboxMirrorsConfig,
    /// Pre-warmed workspace pool. A failed claim does not fail dispatch.
    pub workspaces: runner_core::config::SandboxWorkspacesConfig,
    /// Resolved `RUNNER_TOOL_CACHE` directory, when one is usable.
    pub tool_cache: Option<std::path::PathBuf>,
    /// Called with a pwn-request notice. The CLI points this at the audit log.
    pub risk_hook: fn(&str),
    /// Separate cache namespace for fork and `pull_request_target` jobs.
    pub trust_scoped: bool,
    pub telemetry: runner_core::config::TelemetryConfig,
    pub air_gapped: bool,
}

/// Default risk hook: the notice is already printed by the dispatcher.
pub fn ignore_risk_notice(_notice: &str) {}

fn job_forces_strict(job: &QueuedJob) -> bool {
    runner_core::config::classify_pr_risk(
        job.event.as_deref(),
        job.head_repo.as_deref(),
        job.base_repo.as_deref(),
    )
    .forces_strict()
}

/// Worker run inputs shared by local dispatch (mints first) and peer
/// execution (uses the received blob).
#[derive(Debug, Clone)]
pub(crate) struct WorkerRunConfig {
    pub worker_version: String,
    pub worker_sha256: Option<String>,
    pub allow_unverified_worker: bool,
    pub jit_blob: String,
    pub job_tag: String,
    pub job_name: String,
    pub sandboxed: bool,
    pub strict: bool,
    pub network_egress_filtering: bool,
    pub cache: Option<(String, String)>,
    pub timeout: Duration,
    /// GPU identity sinks for VRAM hold attribution (`None`
    /// disables — CPU jobs never attribute).
    pub pid_sinks: Option<runner_core::governor::vram::SpawnPidSinks>,
    /// GPU placement pins for the child (`CUDA_VISIBLE_DEVICES`
    /// / `ROCR_VISIBLE_DEVICES`; empty for CPU/KVM jobs).
    pub gpu_env: Vec<(String, String)>,
    /// Repository whose mirror checkout feeds the workspace pool.
    pub repo_slug: Option<String>,
    /// Pre-warmed workspace pool settings.
    pub workspaces: runner_core::config::SandboxWorkspacesConfig,
    /// Mirror cache that holds the checkout the pool clones.
    pub mirrors: runner_core::config::SandboxMirrorsConfig,
    /// Resolved `RUNNER_TOOL_CACHE` directory, when one is usable.
    pub tool_cache: Option<std::path::PathBuf>,
    /// Cache URL scope. `None` keeps the unscoped base. This is not the git slug.
    pub cache_scope: Option<String>,
}

/// Mint one JIT config for a job (shared by local + peer dispatch).
pub(crate) async fn mint_jit(
    github: &GithubClient,
    scope: &JitScope,
    req: &JitRequest,
) -> Result<super::jit::JitResponse, String> {
    match scope {
        JitScope::Org { org } => generate_org_jit(github, org, req).await,
        JitScope::Repo { owner, repo } => generate_repo_jit(github, owner, repo, req).await,
    }
}

/// Monotonic mint sequence: every JIT runner name embeds a fresh
/// value, so retries never collide on occupied registrations
/// (GitHub HTTP 409). Process-local; uniqueness only needs
/// `Relaxed`.
static JIT_NAME_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Unique JIT runner name: `{prefix}-{run_id}-{job_id}-{seq}`,
/// head-truncated to GitHub's 64-char limit while always keeping
/// the `-{seq}` suffix that carries uniqueness. Pure so naming
/// unit-tests without minting.
fn jit_runner_name(prefix: &str, run_id: u64, job_id: u64, seq: u64) -> String {
    let suffix = format!("-{seq}");
    let mut stem = format!("{prefix}-{run_id}-{job_id}");
    let max_stem = 64usize.saturating_sub(suffix.len());
    while stem.len() > max_stem {
        stem.pop();
    }
    stem.push_str(&suffix);
    stem
}

/// JIT worker labels for one job: `self-hosted` + `runner` plus
/// the job's own unique non-empty labels (case-insensitive
/// dedup), so registered workers match GPU/KVM queued jobs.
/// Pure so label selection unit-tests without minting.
fn jit_labels_for_job(job_labels: &[String]) -> Vec<String> {
    let mut out = vec!["self-hosted".to_string(), "runner".to_string()];
    for label in job_labels {
        let trimmed = label.trim();
        if trimmed.is_empty() {
            continue;
        }
        if out.iter().any(|seen| seen.eq_ignore_ascii_case(trimmed)) {
            continue;
        }
        out.push(trimmed.to_string());
    }
    out
}

/// Open the workspace for one dispatch: unique leaves keep
/// redispatch working after a daemon crash/kill strands the
/// previous attempt's directory (never adopted, never disturbed).
fn open_job_workspace(job_tag: &str) -> Result<runner_sandbox::mounts::Workspace, String> {
    runner_sandbox::mounts::Workspace::create_unique(&format!("job-{job_tag}"))
        .map_err(|e| format!("workspace: {e}"))
}

/// Claim a pooled workspace when the pool is enabled and the slug
/// is valid. Any pool error falls open to a cold directory.
/// `populated` is true for a ready slot or a CoW clone.
async fn open_dispatch_workspace(
    cfg: &WorkerRunConfig,
) -> Result<(runner_sandbox::mounts::Workspace, bool), String> {
    if !cfg.workspaces.enabled || !cfg.sandboxed {
        return Ok((open_job_workspace(&cfg.job_tag)?, false));
    }
    let Some(slug) = cfg.repo_slug.as_deref() else {
        return Ok((open_job_workspace(&cfg.job_tag)?, false));
    };
    if runner_core::fs::mirror::validate_repo_slug(slug).is_err() {
        eprintln!("runner: workspace pool skipped for invalid repo slug");
        return Ok((open_job_workspace(&cfg.job_tag)?, false));
    }
    let mirror_root = cfg
        .mirrors
        .cache_dir
        .clone()
        .unwrap_or_else(runner_core::fs::mirror::GitMirrorCache::default_dir);
    let pool_root =
        runner_sandbox::pool::resolve_pool_root(cfg.workspaces.pool_dir.as_deref(), &mirror_root);
    let pool = runner_sandbox::pool::WorkspacePool::new(pool_root, cfg.workspaces.pool_size);
    let cache =
        runner_core::fs::mirror::GitMirrorCache::new(mirror_root, cfg.mirrors.fetch_timeout_secs);
    let snapshot = match cache.try_baseline_snapshot(slug) {
        Ok(snapshot) => snapshot,
        Err(err) => {
            eprintln!("runner: git mirror snapshot skipped ({err}); cold workspace");
            None
        }
    };
    let slug_owned = slug.to_string();
    let job_tag = cfg.job_tag.clone();
    let claim_baseline = snapshot.as_ref().map(|shot| shot.work.clone());
    let claim_revision = snapshot.as_ref().and_then(|shot| shot.head_sha.clone());
    let claimed = tokio::task::spawn_blocking(move || {
        pool.claim_workspace(
            &slug_owned,
            claim_revision.as_deref(),
            claim_baseline.as_deref(),
            &job_tag,
        )
    })
    .await
    .map_err(|err| format!("workspace pool task: {err}"))?;
    let claimed = match claimed {
        Ok(claimed) => claimed,
        Err(err) => {
            eprintln!("runner: workspace pool claim failed ({err}); cold workspace");
            return Ok((open_job_workspace(&cfg.job_tag)?, false));
        }
    };
    if let Some(snapshot) = snapshot {
        let refill = runner_sandbox::pool::WorkspacePool::new(
            runner_sandbox::pool::resolve_pool_root(
                cfg.workspaces.pool_dir.as_deref(),
                &cfg.mirrors
                    .cache_dir
                    .clone()
                    .unwrap_or_else(runner_core::fs::mirror::GitMirrorCache::default_dir),
            ),
            cfg.workspaces.pool_size,
        );
        let baseline = runner_sandbox::pool::PoolBaseline {
            slug: slug.to_string(),
            work: snapshot.work,
            head_sha: snapshot.head_sha,
        };
        let slug_for_lock = slug.to_string();
        tokio::spawn(async move {
            let Ok(_guard) = runner_core::fs::mirror::lock_slug(&slug_for_lock).await else {
                return;
            };
            let _ = tokio::task::spawn_blocking(move || refill.warm_pool(&baseline)).await;
        });
    }
    let populated = claimed.is_populated();
    let workspace = match claimed {
        runner_sandbox::pool::ClaimedWorkspace::Populated(workspace)
        | runner_sandbox::pool::ClaimedWorkspace::Cold(workspace) => workspace,
    };
    Ok((workspace, populated))
}

/// Run one worker to completion from a pre-minted JIT blob: validate,
/// cache the worker package, sandbox, supervise. The single hook for
/// both local dispatch and peer execution (no duplicated worker path).
/// Extra child env for one launch: LAN cache endpoint plus GPU
/// placement pins, in stable order. Pure for table tests.
fn launch_env_for(
    cache: &Option<(String, String)>,
    gpu_env: &[(String, String)],
) -> Vec<(String, String)> {
    let mut env = Vec::new();
    if let Some((url, token)) = cache.as_ref() {
        env.extend(runner_core::cache::server::worker_env(url, token));
    }
    env.extend(gpu_env.iter().cloned());
    env
}

/// Bit pattern stored before a phase has been timed. Not a finite `f64`.
const UNSET_PHASE_BITS: u64 = u64::MAX;

/// Setup and spawn measurements for one dispatch. A slot stays unset
/// until the matching phase actually runs.
pub struct PhaseTimings {
    pub queue_origin: std::time::Instant,
    queue_wait: std::sync::Arc<std::sync::atomic::AtomicU64>,
    sandbox_start: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl PhaseTimings {
    pub(crate) fn new(queue_origin: std::time::Instant) -> Self {
        Self {
            queue_origin,
            queue_wait: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(UNSET_PHASE_BITS)),
            sandbox_start: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(UNSET_PHASE_BITS)),
        }
    }

    pub(crate) fn queue_wait_secs(&self) -> Option<f64> {
        measured_secs(&self.queue_wait)
    }

    pub(crate) fn sandbox_start_secs(&self) -> Option<f64> {
        measured_secs(&self.sandbox_start)
    }

    fn sandbox_slot(&self) -> std::sync::Arc<std::sync::atomic::AtomicU64> {
        std::sync::Arc::clone(&self.sandbox_start)
    }
}

fn measured_secs(slot: &std::sync::atomic::AtomicU64) -> Option<f64> {
    let raw = slot.load(std::sync::atomic::Ordering::Relaxed);
    if raw == UNSET_PHASE_BITS {
        return None;
    }
    let secs = f64::from_bits(raw);
    secs.is_finite().then_some(secs)
}

fn system_now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos() as u64)
        .unwrap_or(0)
}

/// `cache_scope` is the only scope input for `ACTIONS_CACHE_URL`.
fn cache_endpoint(cfg: &WorkerRunConfig) -> Option<(String, String)> {
    let (url, token) = cfg.cache.clone()?;
    Some(match cfg.cache_scope.as_deref() {
        Some(scope) => (
            runner_core::cache::server::scoped_base_url(&url, scope),
            token,
        ),
        None => (url, token),
    })
}

pub(crate) async fn run_worker_with_jit(
    cfg: &WorkerRunConfig,
    slice: Option<&runner_core::governor::cgroup::CgroupSlice>,
    timings: Option<&PhaseTimings>,
) -> Result<runner_sandbox::worker::WorkerOutcome, String> {
    use runner_sandbox::worker::{ensure_cached_checked, host_arch, run_supervised, WorkerLaunch};

    // Fail closed before any download or spawn: strict dispatches
    // never run unsandboxed (mirrors execute_local_sandboxed).
    if cfg.strict && !cfg.sandboxed {
        return Err(
            "sandbox unavailable or disabled: --strict refuses unsandboxed execution".to_string(),
        );
    }
    super::jit::decode_jit_config(&cfg.jit_blob)?;
    let work_dir = ensure_cached_checked(
        &runner_sandbox::worker::resolve_cache_root(),
        &cfg.worker_version,
        host_arch(),
        cfg.worker_sha256.as_deref(),
        cfg.allow_unverified_worker,
    )
    .await?;
    let (workspace, populated) = open_dispatch_workspace(cfg).await?;
    let mut launch = WorkerLaunch::new(work_dir, cfg.jit_blob.clone());
    launch.strict = cfg.strict;
    launch.network_egress_filtering = cfg.network_egress_filtering;
    launch.spawn_pids = cfg.pid_sinks.clone();
    if cfg.sandboxed {
        let spec = if populated {
            workspace.prewarmed_sandbox_spec()?
        } else {
            workspace.sandbox_spec()?
        };
        launch = launch.sandboxed(spec);
        if populated {
            launch = launch.env(
                "RUNNER_PREWARMED_WORKSPACE",
                workspace.path().to_string_lossy().to_string(),
            );
        }
    }
    if let Some(dir) = &cfg.tool_cache {
        let (key, value) = runner_sandbox::worker::tool_cache_pair(dir);
        launch = launch.env(key, value);
    }
    // Extra child env: LAN cache endpoint (no cache_url means the
    // proxy failed to bind at boot) plus GPU placement pins. WAN
    // peers never receive the coordinator's LAN cache endpoint.
    let cache = cache_endpoint(cfg);
    for (key, value) in launch_env_for(&cache, &cfg.gpu_env) {
        launch = launch.env(key, value);
    }
    eprintln!(
        "runner: dispatching job {} ({}) sandboxed={}",
        cfg.job_tag, cfg.job_name, cfg.sandboxed
    );
    if let Some(timings) = timings {
        timings.queue_wait.store(
            timings.queue_origin.elapsed().as_secs_f64().to_bits(),
            std::sync::atomic::Ordering::Relaxed,
        );
        launch.sandbox_start_secs = Some(timings.sandbox_slot());
    }
    let outcome = run_supervised(
        &launch,
        slice,
        cfg.timeout,
        std::sync::Arc::new(runner_core::governor::darwin::DarwinQos),
    )
    .await
    .map_err(|e| format!("worker spawn: {e}"))?;
    eprintln!("runner: job {} finished: {:?}", cfg.job_tag, outcome);
    Ok(outcome)
}

/// How long `dispatch_local` waits for a mirror warm before mint
/// returns. A shorter job timeout wins so dispatch never waits
/// longer than the job itself.
pub(crate) fn mirror_dispatch_grace(job_timeout: Duration) -> Duration {
    Duration::from_secs(2).min(job_timeout)
}

/// Warm the predictive mirror for `ctx.repo_slug` when mirrors are
/// enabled. Timeout, missing git, and an invalid slug are logged
/// and ignored so JIT mint still runs.
async fn warm_repo_mirror(ctx: &DispatchContext) {
    if !ctx.mirrors.enabled {
        return;
    }
    let Some(slug) = ctx.repo_slug.as_deref() else {
        return;
    };
    if runner_core::fs::mirror::validate_repo_slug(slug).is_err() {
        eprintln!("runner: git mirror skipped for invalid repo slug");
        return;
    }
    let root = ctx
        .mirrors
        .cache_dir
        .clone()
        .unwrap_or_else(runner_core::fs::mirror::GitMirrorCache::default_dir);
    let cache = runner_core::fs::mirror::GitMirrorCache::new(root, ctx.mirrors.fetch_timeout_secs);
    match cache
        .warm_mirror(slug, None, Some(ctx.github.token()))
        .await
    {
        Ok(baseline) => {
            eprintln!(
                "runner: git mirror ready for {} at {}",
                baseline.slug,
                baseline.work.display()
            );
        }
        Err(err) => {
            eprintln!("runner: git mirror warmup failed ({err}); dispatch continues");
        }
    }
}

/// Dispatch one job locally: mint JIT → cache worker → sandbox → supervise.
pub async fn dispatch_local(
    job: &QueuedJob,
    ctx: &DispatchContext,
    slice: Option<&runner_core::governor::cgroup::CgroupSlice>,
    pid_sinks: Option<runner_core::governor::vram::SpawnPidSinks>,
    gpu_env: Vec<(String, String)>,
    timings: Option<&PhaseTimings>,
) -> Result<runner_sandbox::worker::WorkerOutcome, String> {
    let start_ns = system_now_ns();
    let warm = tokio::spawn({
        let ctx = ctx.clone();
        async move {
            warm_repo_mirror(&ctx).await;
        }
    });
    let req = JitRequest {
        name: jit_runner_name(
            "runner",
            job.run_id,
            job.id,
            JIT_NAME_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        ),
        runner_group_id: ctx.runner_group_id,
        labels: jit_labels_for_job(&job.labels),
        work_folder: "_work".to_string(),
    };
    let grace = mirror_dispatch_grace(ctx.timeout);
    let ((), jit) = tokio::join!(
        async {
            // Timing out drops the handle and detaches the task, so
            // a cold fetch keeps filling the mirror after mint returns.
            match tokio::time::timeout(grace, warm).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    eprintln!("runner: git mirror task failed ({err}); dispatch continues");
                }
                Err(_elapsed) => {
                    eprintln!("runner: git mirror still warming; dispatch continues");
                }
            }
        },
        mint_jit(&ctx.github, &ctx.scope, &req),
    );
    let jit = jit?;
    if let Some(notice) = runner_core::config::classify_pr_risk(
        job.event.as_deref(),
        job.head_repo.as_deref(),
        job.base_repo.as_deref(),
    )
    .notice()
    {
        eprintln!("runner: {notice}");
        (ctx.risk_hook)(notice);
    }
    let risk = runner_core::config::classify_pr_risk(
        job.event.as_deref(),
        job.head_repo.as_deref(),
        job.base_repo.as_deref(),
    );
    let cache_scope = ctx
        .repo_slug
        .as_ref()
        .map(|slug| runner_core::config::effective_cache_scope(slug, risk, ctx.trust_scoped));
    let cache = match (ctx.cache_url.clone(), ctx.cache_token.clone()) {
        (Some(url), Some(token)) => Some((url, token)),
        _ => None,
    };
    let outcome = run_worker_with_jit(
        &WorkerRunConfig {
            worker_version: ctx.worker_version.clone(),
            jit_blob: jit.encoded_jit_config,
            job_tag: job.id.to_string(),
            job_name: job.name.clone(),
            sandboxed: ctx.sandboxed,
            strict: ctx.strict || job_forces_strict(job),
            worker_sha256: ctx.worker_sha256.clone(),
            allow_unverified_worker: ctx.allow_unverified_worker,
            network_egress_filtering: ctx.network_egress_filtering,
            cache,
            timeout: ctx.timeout,
            pid_sinks,
            gpu_env,
            repo_slug: ctx.repo_slug.clone(),
            workspaces: ctx.workspaces.clone(),
            mirrors: ctx.mirrors.clone(),
            tool_cache: ctx.tool_cache.clone(),
            cache_scope,
        },
        slice,
        timings,
    )
    .await;
    if ctx.telemetry.enabled && ctx.telemetry.otlp_endpoint.is_some() && !ctx.air_gapped {
        let ok = outcome
            .as_ref()
            .is_ok_and(|result| result.exit_code == Some(0) && !result.killed);
        let end_ns = system_now_ns();
        runner_core::telemetry::emit_job_span(
            &ctx.telemetry,
            ctx.air_gapped,
            &job.name,
            &format!("{:032x}", job.run_id),
            &format!("{:016x}", job.id),
            start_ns,
            end_ns,
            ok,
        );
    }
    outcome
}

/// Coordinator poll loop: poll queued jobs, route each one, and execute
/// local/cloud dispatches when `dispatch` is `Some` (auto-dispatch).
/// Runs until the process shuts down.
/// True when new cloud spend is allowed: a positive cap the ledgered
/// month total has not yet reached. A zero cap means bursting was
/// never enabled, so nothing is allowed.
pub fn budget_allows(month_spend_usd: f64, cap_usd: f64) -> bool {
    cap_usd > 0.0 && month_spend_usd < cap_usd
}

/// Fail-closed budget gate over a ledger read: provision only when the
/// read succeeds and the spend is under cap. A ledger error refuses.
pub fn spend_within_cap(spend: Result<f64, String>, cap_usd: f64) -> bool {
    spend.is_ok_and(|usd| budget_allows(usd, cap_usd))
}

/// Sync termination hook for the scale-to-zero watchdog: a deliberate
/// no-op. Production teardown is async (`CloudPool::terminate`), so the
/// coordinator acts on [`ScaleAction::Terminate`](runner_core::mesh::cloud::autoscale::ScaleAction)
/// instead of this hook.
#[derive(Debug, Default)]
pub struct DeferredTerminator;

impl runner_core::mesh::cloud::autoscale::Terminator for DeferredTerminator {
    fn terminate(&mut self, _instance_id: &str) -> Result<(), String> {
        Ok(())
    }
}

/// Per-node idle controllers, keyed by cloud instance id.
pub type WatchdogMap =
    HashMap<String, runner_core::mesh::cloud::autoscale::AutoscaleController<DeferredTerminator>>;

/// Sync controllers with tracked nodes and poll once (pure decision
/// step; termination itself happens in [`run_watchdog_cycle`]).
pub fn poll_watchdogs(
    controllers: &mut WatchdogMap,
    nodes: &[runner_core::mesh::cloud::CloudNode],
    now: Instant,
    queue_depth: u32,
) -> Vec<runner_core::mesh::cloud::autoscale::ScaleAction> {
    use runner_core::mesh::cloud::autoscale::AutoscaleController;
    for node in nodes {
        controllers
            .entry(node.id.clone())
            .or_insert_with(|| AutoscaleController::new(node.id.clone(), now, DeferredTerminator));
    }
    controllers.retain(|id, _| nodes.iter().any(|n| &n.id == id));
    let mut actions = Vec::new();
    for controller in controllers.values_mut() {
        match controller.poll(now, queue_depth) {
            Ok(action) => actions.push(action),
            Err(e) => eprintln!("runner: watchdog poll failed: {e}"),
        }
    }
    actions
}

/// One scale-to-zero cycle: terminate nodes the watchdog flags and
/// drop them from state. Provider failures keep the node (and its
/// expired clock) so the next cycle retries.
pub async fn run_watchdog_cycle(
    pool: &runner_core::mesh::cloud::CloudPool,
    state: &runner_core::governor::supervisor::SharedState,
    controllers: &mut WatchdogMap,
    now: Instant,
    queue_depth: u32,
) {
    use runner_core::mesh::cloud::autoscale::ScaleAction;
    let nodes = state.read().await.cloud_nodes();
    for action in poll_watchdogs(controllers, &nodes, now, queue_depth) {
        if let ScaleAction::Terminate { instance_id } = action {
            let Some(node) = nodes.iter().find(|n| n.id == instance_id) else {
                continue;
            };
            match pool.terminate(node).await {
                Ok(_) => {
                    eprintln!("runner: scale-to-zero terminated idle cloud node {instance_id}");
                    let mut guard = state.write().await;
                    guard.remove_cloud_node(&instance_id);
                    // Release the job record the provision left behind
                    // (ours carry runner-ci-{run}-{job} names).
                    if let Some(job_id) =
                        runner_core::mesh::cloud::cloud_job_id_from_node_name(&node.name)
                    {
                        guard.job_finished("github", &job_id);
                    }
                    controllers.remove(&instance_id);
                }
                Err(e) => {
                    eprintln!("runner: cloud terminate {instance_id} failed ({e}); retrying");
                }
            }
        }
    }
}

/// Best-effort stale-workspace sweep on the blocking pool (the
/// reaper is synchronous IO): logs a line only when it reclaimed
/// or errored, never fails dispatch.
async fn sweep_stale_workspaces(dispatch: Option<&DispatchContext>) {
    let extra = dispatch.and_then(|ctx| {
        if !ctx.workspaces.enabled {
            return None;
        }
        let mirror_root = ctx
            .mirrors
            .cache_dir
            .clone()
            .unwrap_or_else(runner_core::fs::mirror::GitMirrorCache::default_dir);
        Some(
            runner_sandbox::pool::resolve_pool_root(
                ctx.workspaces.pool_dir.as_deref(),
                &mirror_root,
            )
            .join(".active"),
        )
    });
    let report = tokio::task::spawn_blocking(move || {
        let config = runner_sandbox::mounts::ReapConfig::default();
        let mut report = runner_sandbox::mounts::reap_stale_workspaces(
            &runner_sandbox::mounts::job_root(),
            &config,
        );
        if let Some(active) = extra.as_ref().filter(|path| path.is_dir()) {
            let pooled = runner_sandbox::mounts::reap_stale_workspaces(active, &config);
            report.scanned += pooled.scanned;
            report.reaped += pooled.reaped;
            report.reclaimed_sidecars += pooled.reclaimed_sidecars;
            report.skipped_live += pooled.skipped_live;
            report.skipped_recent += pooled.skipped_recent;
            report.skipped_unowned += pooled.skipped_unowned;
            report.skipped_symlink += pooled.skipped_symlink;
            report.errors += pooled.errors;
        }
        report
    })
    .await;
    match report {
        Ok(report) => {
            if report.reaped > 0 || report.reclaimed_sidecars > 0 || report.errors > 0 {
                eprintln!(
                    "runner: workspace sweep: {} reaped, {} sidecars, {} live kept, {} errors",
                    report.reaped, report.reclaimed_sidecars, report.skipped_live, report.errors
                );
            }
        }
        Err(e) => eprintln!("runner: workspace sweep failed: {e}"),
    }
}

/// Idle-workspace sweep cadence inside the coordinator loop.
const WORKSPACE_SWEEP_INTERVAL: Duration = Duration::from_secs(3600);

/// Round-robin poll start: rotate the queued jobs so dispatch
/// begins at the cursor job (head-of-line fairness across
/// polls). `None` starts at the head; a vanished cursor falls
/// back to the first job with a greater id, else the head (queue
/// membership shifts must never strand the cursor). Pure so
/// rotation unit-tests without a queue.
fn rotate_jobs_for_fairness(jobs: &mut [QueuedJob], cursor_job_id: Option<u64>) {
    if jobs.is_empty() {
        return;
    }
    let Some(cursor) = cursor_job_id else {
        return;
    };
    let index = jobs
        .iter()
        .position(|job| job.id == cursor)
        .or_else(|| jobs.iter().position(|job| job.id > cursor))
        .unwrap_or(0);
    jobs.rotate_left(index);
}

/// Saturation capture: the first job skipped on a saturated
/// retry gate pins the next poll's cursor; later skips in the
/// same poll leave the earliest pinned. Pure so capture
/// unit-tests without a gate.
fn note_saturated(next_cursor: &mut Option<u64>, job_id: u64) {
    next_cursor.get_or_insert(job_id);
}

/// True when a settle landed after this cycle's settle: the
/// job's snapshot generation moved past the cycle generation,
/// so the coordinator re-settles before routing on the drifted
/// view. `None` (no settle yet this cycle) never drifts.
fn cycle_settle_drifted(snapshot_seq: u64, cycle_seq: Option<u64>) -> bool {
    cycle_seq.is_some_and(|s| s != snapshot_seq)
}

/// True when a probed host carries real readings (VRAM, tokens,
/// or per-device samples): only cacheable probes enter the
/// per-cycle `host_cache`. Degraded probes (saturation, stalls,
/// unknown hardware) stay out, so the next accelerator job
/// re-probes instead of routing a whole cycle on unknown.
/// Pure so the cache gate unit-tests without hardware.
fn cacheable_host(host: &runner_core::governor::vram::HostCapabilities) -> bool {
    host.vram_mb.is_some()
        || !host.capabilities.is_empty()
        || !host.cuda_devices.is_empty()
        || !host.rocm_devices.is_empty()
        || !host.generic_devices.is_empty()
}

pub async fn run_coordinator(
    poller: QueuePoller,
    dispatch: Option<DispatchContext>,
    cloud: Option<runner_core::mesh::cloud::CloudPool>,
    state: runner_core::governor::supervisor::SharedState,
    slice: runner_core::governor::cgroup::CgroupSlice,
) {
    run_coordinator_with_gate(poller, dispatch, cloud, state, slice, None).await
}

/// [`run_coordinator`] that skips polls and new dispatches while `ha_gate`
/// is clear. `None` keeps the unfenced loop.
pub async fn run_coordinator_with_gate(
    poller: QueuePoller,
    dispatch: Option<DispatchContext>,
    cloud: Option<runner_core::mesh::cloud::CloudPool>,
    state: runner_core::governor::supervisor::SharedState,
    slice: runner_core::governor::cgroup::CgroupSlice,
    ha_gate: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) {
    let auto = dispatch.is_some();
    let wakeup = state.read().await.wakeup();
    eprintln!(
        "runner: coordinator polling every {:?} (auto_dispatch={auto}, webhook wakeups armed)",
        poller.interval()
    );
    // Stale-workspace reclamation: one sweep at startup, then
    // hourly — always off-executor, always best-effort.
    sweep_stale_workspaces(dispatch.as_ref()).await;
    let mut last_sweep = Instant::now();
    // Round-robin poll cursor (job ID): each poll starts
    // dispatch at the first job skipped on saturation, so a
    // stuck head job cannot starve the tail forever — and a
    // skipped suffix stays pinned at the front until permits
    // actually open up. `None` starts at the queue head.
    let mut fairness_cursor: Option<u64> = None;
    let mut fence_logged = false;
    loop {
        let sleep_for = poller
            .interval()
            .max(poller.pacer().remaining_floor(poller.owner()));
        tokio::select! {
            _ = tokio::time::sleep(sleep_for) => {},
            _ = wakeup.notified() => {
                eprintln!("runner: webhook wakeup: polling immediately");
            }
        }
        poller.pacer().wait_floor(poller.owner()).await;
        if ha_gate
            .as_ref()
            .is_some_and(|gate| !gate.load(std::sync::atomic::Ordering::Relaxed))
        {
            if !fence_logged {
                eprintln!("runner: ha fence refuses CI dispatch");
                fence_logged = true;
            }
            continue;
        }
        fence_logged = false;
        if last_sweep.elapsed() >= WORKSPACE_SWEEP_INTERVAL {
            last_sweep = Instant::now();
            sweep_stale_workspaces(dispatch.as_ref()).await;
        }
        let mut jobs = match poller.poll_once().await {
            Ok(jobs) => jobs,
            Err(e) => {
                eprintln!("runner: queue poll failed: {e}");
                state.write().await.record_forge_poll("github", 0, Some(e));
                continue;
            }
        };
        rotate_jobs_for_fairness(&mut jobs, fairness_cursor);
        // Fresh capture each poll: only a saturation skip below
        // pins the next cursor, so an unsaturated poll resets to
        // the head.
        let mut next_cursor: Option<u64> = None;
        {
            let mut guard = state.write().await;
            guard.set_queue_depth(jobs.len() as u32);
            guard.record_forge_poll("github", jobs.len() as u32, None);
        }
        {
            let mut guard = state.write().await;
            for (provider, id, node) in guard.release_expired_leases(Instant::now()) {
                eprintln!("runner: peer lease expired for {provider}/{id} on {node}; re-queueing");
            }
            for (provider, id, node) in guard.prune_expired_pending_offers(Instant::now()) {
                eprintln!(
                    "runner: pending peer offer expired for {provider}/{id} on {node}; re-queueing"
                );
            }
            let pruned = guard.prune_tried_exclusions(Instant::now());
            if pruned > 0 {
                eprintln!("runner: pruned {pruned} expired tried-peer exclusions");
            }
        }
        // Local CPU/RAM totals for best-fit excess, read once per
        // poll cycle (topology barely moves; per-job reads would
        // just re-parse the same sysfs). Unknown degrades to zero
        // totals — Local then compares as the smallest node, which
        // matches the old local-first bias instead of erroring.
        let (local_cores, local_ram_mb) = runner_core::governor::topology::detect_slots(false)
            .map(|report| (f64::from(report.topology.logical), report.mem_total_mb))
            .unwrap_or((0.0, 0));
        // Host capabilities, probed lazily at most once per poll
        // cycle (only when some job needs accelerator/VRAM/KVM
        // checks); CPU-only cycles never touch hardware. Paired
        // with the settlement generation sampled after the settle
        // and before the probe: a snapshot that moved past it
        // drops the entry and re-settles PLUS re-probes instead
        // of pairing fresh liabilities with a stale probe.
        let mut host_cache: Option<(runner_core::governor::vram::HostCapabilities, u64)> = None;
        for job in jobs {
            if ha_gate
                .as_ref()
                .is_some_and(|gate| !gate.load(std::sync::atomic::Ordering::Relaxed))
            {
                eprintln!("runner: ha fence refuses CI dispatch");
                break;
            }
            let (
                mut free,
                peers,
                drained,
                flying,
                pending,
                peer_load,
                cooling,
                mut liabilities,
                settle_seq,
                exclusions,
                fleet_policy,
            ) = {
                let guard = state.read().await;
                let (liabilities, seq) = guard.seq_guarded_liabilities();
                (
                    guard.last_slots.saturating_sub(guard.in_flight()),
                    guard.peers(),
                    guard.drained_nodes(),
                    guard.in_flight_jobs(),
                    guard.pending_peer_offers().clone(),
                    guard.peer_load(),
                    guard.is_cancelled_cooling("github", &job.id.to_string()),
                    liabilities,
                    seq,
                    guard.tried_exclusions("github", &job.id.to_string()),
                    guard.selection_policy,
                )
            };
            if already_in_flight(&flying, &pending, "github", &job.id.to_string()) {
                eprintln!(
                    "runner: job {} ({}) already in flight; skipping re-dispatch",
                    job.id, job.name
                );
                continue;
            }
            if cooling {
                eprintln!(
                    "runner: job {} ({}) recently cancelled; skipping re-dispatch",
                    job.id, job.name
                );
                continue;
            }
            let cloud_provider = cloud.as_ref().and_then(|pool| pool.preferred_provider());
            let req = match runner_core::mesh::peer::parse_job_requirements(&job.labels) {
                Ok(req) => req,
                Err(reason) => {
                    eprintln!(
                        "runner: job {} ({}) has {reason}; skipping re-dispatch",
                        job.id, job.name
                    );
                    continue;
                }
            };
            // GPU burst snapshot for the CloudGpu branch: the
            // pool's gated offerings (empty when bursting is off,
            // so CPU jobs and legacy tests never see the branch).
            let gpu_candidates = if req.requires_accelerator() {
                cloud
                    .as_ref()
                    .map(|pool| pool.qualifying_gpu_candidates())
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let (mut host, mut host_seq) = if req.requires_accelerator() {
                match host_cache.clone() {
                    Some((host, cached_seq)) => {
                        // Later accelerator job: a settle that
                        // landed after the cached probe (donor
                        // activity on shared state) drops the
                        // cache and re-settles PLUS re-probes —
                        // fresh liabilities must never pair with
                        // a stale probe.
                        if cycle_settle_drifted(settle_seq, Some(cached_seq)) {
                            let (fresh, host, fresh_seq) = resettle_and_reprobe(&state).await;
                            liabilities = fresh;
                            if cacheable_host(&host) {
                                host_cache = Some((host.clone(), fresh_seq));
                            } else {
                                host_cache = None;
                            }
                            (host, fresh_seq)
                        } else {
                            (host, cached_seq)
                        }
                    }
                    None => {
                        // First accelerator job of the cycle: settle
                        // holds BEFORE probing, so route_host nets
                        // current (not stale) liabilities against
                        // fresh telemetry — unsettled liabilities
                        // would double-count allocated VRAM and
                        // deflect Local jobs to peers forever.
                        // Bounded probe: saturation and stalls degrade
                        // to unknown (GPU jobs then route to peers or
                        // wait) without wedging queue polling.
                        let (fresh, host, fresh_seq) = resettle_and_reprobe(&state).await;
                        liabilities = fresh;
                        // Cache only probes with real readings: a
                        // degraded (unknown) probe must never pin
                        // the whole cycle — the next accelerator
                        // job re-probes instead.
                        if cacheable_host(&host) {
                            host_cache = Some((host.clone(), fresh_seq));
                        }
                        (host, fresh_seq)
                    }
                }
            } else if req.capabilities.iter().any(|token| token == "kvm") {
                // KVM-only jobs never initialize GPU drivers.
                (
                    runner_core::governor::vram::detect_kvm_capability(),
                    settle_seq,
                )
            } else {
                (
                    runner_core::governor::vram::HostCapabilities::default(),
                    settle_seq,
                )
            };
            // Routing sees per-device headroom net of live hold
            // liabilities; the reserve below re-anchors picks to
            // raw telemetry, so steady-state allocated jobs are
            // never double-charged.
            let route_host = host.with_committed_vram_holds(&liabilities);
            // Two-attempt budget: the initial route, plus one re-route
            // with local excluded when the local reserve loses its
            // race — idle GPU peers still win over Cloud/Wait.
            // Skip peers a timed-out retry already tried: without
            // this, every poll replays the same silent prefix.
            let route_peers = filtered_route_peers(&peers, &exclusions);
            let local_capacity = |slots_free: u32| LocalCapacity {
                slots_free,
                total_cores: local_cores,
                total_ram_mb: local_ram_mb,
            };
            let mut decision = route_job_with_gpu_cloud(
                local_capacity(free),
                &route_host,
                &route_peers,
                &drained,
                &peer_load,
                &req,
                cloud_provider.as_deref(),
                fleet_policy,
                &gpu_candidates,
            );
            for _ in 0..2 {
                if let RouteDecision::Local = decision {
                    eprintln!("runner: job {} ({}) routed local", job.id, job.name);
                    if let Some(ctx) = dispatch.clone() {
                        // Atomic reserve at dispatch: another forge may
                        // have taken the last slot since routing read it.
                        // Losing the race re-routes with local excluded
                        // (peers still eligible) instead of waiting.
                        // CPU/KVM-only jobs take slot-only reserves and
                        // never touch GPU holds; GPU jobs pin the
                        // routed devices (picked on the capped view,
                        // re-anchored to raw telemetry).
                        let needed = req.effective_min_vram_mb();
                        let sinks =
                            (needed > 0).then(runner_core::governor::vram::SpawnPidSinks::new);
                        let (held, gpu_env) = if needed == 0 {
                            if !state.write().await.try_reserve_slot() {
                                eprintln!(
                                    "runner: job {} ({}) lost slot race; re-routing to peers",
                                    job.id, job.name
                                );
                                free = 0;
                                let route_peers = filtered_route_peers(&peers, &exclusions);
                                decision = route_job_with_gpu_cloud(
                                    local_capacity(free),
                                    &route_host,
                                    &route_peers,
                                    &drained,
                                    &peer_load,
                                    &req,
                                    cloud_provider.as_deref(),
                                    fleet_policy,
                                    &gpu_candidates,
                                );
                                debug_assert!(
                                    !matches!(decision, RouteDecision::Local),
                                    "zero-slot route returned Local"
                                );
                                continue;
                            }
                            (None, Vec::new())
                        } else {
                            let mut route_host = route_host.clone();
                            // Reserve pins the routed devices: same policy,
                            // SKU pin, and card count as routing, so the
                            // reserved cards are the routed cards.
                            let route_policy = resolve_selection_policy(&req, Some(fleet_policy));
                            let mut picks =
                                host.reanchor_picks(&route_host.pick_n_devices_with_policy(
                                    &req.capabilities,
                                    needed,
                                    req.effective_gpu_count(),
                                    route_policy,
                                    req.gpu_sku.as_deref(),
                                ));
                            let mut gpu_env = host.placement_env(&picks);
                            // Seq-guarded reserve: picks pin pre-lock
                            // live_free_mb, so a settle landing between
                            // the probe and this lock would
                            // over-commit. Drift drops the lock,
                            // refreshes settle+probe, and retries
                            // once; still drifting (or vanished
                            // headroom) fails closed to peer re-route.
                            let mut refreshed = false;
                            let held = loop {
                                let mut guard = state.write().await;
                                if guard.settlement_seq() == host_seq {
                                    break guard.try_reserve_gpu_slot(
                                        &picks,
                                        needed,
                                        sinks.as_ref().expect("gpu reserve needs sinks"),
                                    );
                                }
                                drop(guard);
                                if refreshed {
                                    eprintln!(
                                        "runner: job {} ({}) reserve still drifting; re-routing to peers",
                                        job.id, job.name
                                    );
                                    break None;
                                }
                                refreshed = true;
                                eprintln!(
                                    "runner: job {} ({}) reserve drifted; refreshing settle+probe",
                                    job.id, job.name
                                );
                                let (fresh, new_host, fresh_seq) =
                                    resettle_and_reprobe(&state).await;
                                liabilities = fresh;
                                host = new_host;
                                host_seq = fresh_seq;
                                if cacheable_host(&host) {
                                    host_cache = Some((host.clone(), fresh_seq));
                                } else {
                                    host_cache = None;
                                }
                                route_host = host.with_committed_vram_holds(&liabilities);
                                picks =
                                    host.reanchor_picks(&route_host.pick_n_devices_with_policy(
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
                            let Some(id) = held else {
                                eprintln!(
                                    "runner: job {} ({}) lost slot race; re-routing to peers",
                                    job.id, job.name
                                );
                                // Local stays excluded for the rest of this
                                // job (including decline-retry): stale
                                // slots would route Local into the wait arm.
                                free = 0;
                                let route_peers = filtered_route_peers(&peers, &exclusions);
                                decision = route_job_with_gpu_cloud(
                                    local_capacity(free),
                                    &route_host,
                                    &route_peers,
                                    &drained,
                                    &peer_load,
                                    &req,
                                    cloud_provider.as_deref(),
                                    fleet_policy,
                                    &gpu_candidates,
                                );
                                debug_assert!(
                                    !matches!(decision, RouteDecision::Local),
                                    "zero-slot route returned Local"
                                );
                                continue;
                            };
                            (Some(id), gpu_env)
                        };
                        let state = state.clone();
                        let slice = slice.clone();
                        let job = job.clone();
                        let job_id = job.id.to_string();
                        // The reservation is this job's slot (no second inc).
                        state
                            .write()
                            .await
                            .job_started("github", &job_id, &job.name);
                        let poll_picked = std::time::Instant::now();
                        tokio::spawn(async move {
                            let timings = PhaseTimings::new(poll_picked);
                            let result = dispatch_local(
                                &job,
                                &ctx,
                                Some(&slice),
                                sinks,
                                gpu_env,
                                Some(&timings),
                            )
                            .await;
                            let succeeded = result.as_ref().is_ok_and(|outcome| {
                                outcome.exit_code == Some(0) && !outcome.killed
                            });
                            if let Err(e) = &result {
                                eprintln!("runner: local dispatch failed: {e}");
                            }
                            let mut guard = state.write().await;
                            if let Some(secs) = timings.queue_wait_secs() {
                                guard.observe_queue_wait(secs);
                            }
                            if let Some(secs) = timings.sandbox_start_secs() {
                                guard.observe_sandbox_start(secs);
                            }
                            match held {
                                Some(hold) => guard.release_gpu_hold(hold),
                                None => guard.release_slot_reservation(),
                            }
                            guard.job_finished_with_outcome("github", &job_id, succeeded);
                        });
                    }
                    break;
                }
                match decision {
                    RouteDecision::WanPeer { node_id } => {
                        // Non-blocking handoff under a shared task cap:
                        // JIT minting plus 5s peer offer timeouts run
                        // detached so silent peers never stall queue
                        // polling or lease expiry. Saturation skips
                        // the spawn entirely (nothing marked, so the
                        // next poll retries cleanly).
                        let Ok(permit) = wan_retry_gate().try_acquire_owned() else {
                            eprintln!(
                                "runner: job {} ({}) wan retry saturated; re-queueing",
                                job.id, job.name
                            );
                            // Pin the skipped suffix at the front
                            // until permits open up (first skip
                            // wins; see `note_saturated`).
                            note_saturated(&mut next_cursor, job.id);
                            break;
                        };
                        let job_id = job.id.to_string();
                        // Spawn and pre-commit tracking share one
                        // write lock with NO await between: the
                        // spawned task cannot settle before its
                        // pending entry exists.
                        {
                            let mut guard = state.write().await;
                            // Seed from the last timed-out prefix so
                            // this wave neither replays it inside
                            // the loop nor loses it on timeout-drop.
                            let task = WanRetryTask {
                                job: job.clone(),
                                job_id: job_id.clone(),
                                target: node_id.clone(),
                                dispatch: dispatch.clone(),
                                state: state.clone(),
                                req: req.clone(),
                                host: host.clone(),
                                cloud: cloud.clone(),
                                provider: cloud_provider.clone(),
                                auto,
                                attempts: peers.len().saturating_add(1),
                                tried: std::sync::Arc::new(std::sync::Mutex::new(
                                    guard.tried_exclusions("github", &job_id),
                                )),
                                permit,
                                task_timeout: std::time::Duration::from_secs(
                                    WAN_RETRY_TASK_TIMEOUT_SECS,
                                ),
                            };
                            tokio::spawn(run_wan_retry_loop(task));
                            guard.add_pending_offer("github", &job_id, node_id.clone());
                        }
                    }
                    RouteDecision::Cloud { provider } => {
                        eprintln!(
                            "runner: job {} ({}) routed to cloud {provider}",
                            job.id, job.name
                        );
                        burst_cloud(&job, &provider, &cloud, auto, &state).await;
                    }
                    RouteDecision::CloudGpu {
                        provider,
                        instance_sku,
                        hourly_rate_millies,
                        ..
                    } => {
                        eprintln!(
                            "runner: job {} ({}) routed to cloud gpu {provider}/{instance_sku}",
                            job.id, job.name
                        );
                        burst_cloud_gpu(
                            &job,
                            &provider,
                            &instance_sku,
                            hourly_rate_millies,
                            &cloud,
                            auto,
                            &state,
                        )
                        .await;
                    }
                    _ => {
                        eprintln!("runner: job {} ({}) waiting for capacity", job.id, job.name);
                        // Full-fleet wraparound: the saved prefix
                        // bought nothing, so clear it and re-probe
                        // fresh next poll (recovered peers must
                        // never stay blacklisted).
                        state
                            .write()
                            .await
                            .clear_tried_exclusions("github", &job.id.to_string());
                    }
                }
                break;
            }
            // Any skipped suffix stays pinned at the front until
            // permits open up; an unsaturated poll resets to None
            // (queue head).
            fairness_cursor = next_cursor;
        }
        // Scale-to-zero runs in the standalone watchdog task
        // (`spawn_cloud_watchdog`), independent of this loop.
    }
}

/// Peer dispatch failure, split by phase so the retry loop
/// attributes structurally (no message sniffing): prepare-phase
/// faults (gates, mint, decode) are shared-infrastructure
/// failures — retrying other peers is pointless; send-phase
/// faults belong to the engaged peer alone; deadline expiry
/// before an offer starts exits the loop (tried saved, pending
/// dropped) without blaming any peer.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PeerDispatchError {
    Shared(String),
    Peer(String),
    Deadline,
}

/// One detached WAN retry task: everything the decline-retry
/// loop needs, owned. The whole-task deadline is injected (not
/// read from the global) so timeout behavior unit-tests with a
/// zero deadline and no transport.
struct WanRetryTask {
    job: QueuedJob,
    job_id: String,
    target: String,
    dispatch: Option<DispatchContext>,
    state: runner_core::governor::supervisor::SharedState,
    req: runner_core::mesh::peer::JobRequirements,
    host: runner_core::governor::vram::HostCapabilities,
    cloud: Option<runner_core::mesh::cloud::CloudPool>,
    provider: Option<String>,
    auto: bool,
    attempts: usize,
    tried: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    permit: tokio::sync::OwnedSemaphorePermit,
    task_timeout: std::time::Duration,
}

/// Detached WAN decline-retry loop: offer the target, and on each
/// failed handoff exclude peer faults (shared faults re-route
/// without excluding) and try the remainder, Cloud, or Wait. The
/// whole-task deadline drops the pending offer so the next poll
/// retries cleanly; the backstop settles every other exit. Runs
/// detached (no outer cancellation): the caller spawns and never
/// aborts, so deadline exits always run the drop path and sends
/// already in flight always run to completion.
async fn run_wan_retry_loop(mut task: WanRetryTask) {
    let _permit = task.permit;
    let tried_inner = std::sync::Arc::clone(&task.tried);
    // Deadline, not a timeout wrapper: expiry is checked at loop
    // points only, so an offer already sent always runs to
    // completion under its own accept timeout.
    let deadline = std::time::Instant::now() + task.task_timeout;
    // Decline-retry: each failed handoff
    // excludes its peer and re-routes
    // over the remainder, so one
    // decliner never burns the whole
    // fleet. Bounded by the peer count
    // (each failure excludes at least
    // one peer); Cloud/Wait end the
    // loop early.
    let mut target = std::mem::take(&mut task.target);
    let mut excluded: Vec<String> = tried_inner.lock().unwrap().clone();
    let mut live = read_retry_inputs(&task.state, &task.job_id).await;
    if std::time::Instant::now() >= deadline {
        deadline_exit(&task.state, &task.job, &task.job_id, &tried_inner).await;
        return;
    }
    for _ in 0..task.attempts {
        // Gate on live state: cancelled jobs
        // abandon, drained targets skip
        // without an offer.
        if live.cooling {
            eprintln!(
                "runner: job {} ({}) cancelled; abandoning wan retry",
                task.job.id, task.job.name
            );
            task.state
                .write()
                .await
                .remove_pending_offer("github", &task.job_id);
            break;
        }
        // Deadline re-check before each attempt: expiry exits
        // without starting an offer, so no peer is blamed.
        if std::time::Instant::now() >= deadline {
            deadline_exit(&task.state, &task.job, &task.job_id, &tried_inner).await;
            break;
        }
        let drained = live.drained.contains_key(&target);
        let attempt = if drained {
            Err(PeerDispatchError::Peer(format!(
                "peer {target} drained; skipping"
            )))
        } else {
            try_peer_dispatch(
                &task.job,
                &target,
                task.dispatch.as_ref(),
                &task.state,
                deadline,
            )
            .await
        };
        match attempt {
            // Accept swaps pending for the
            // job row + lease atomically
            // inside dispatch.
            Ok(()) => break,
            Err(PeerDispatchError::Deadline) => {
                deadline_exit(&task.state, &task.job, &task.job_id, &tried_inner).await;
                break;
            }
            Err(PeerDispatchError::Shared(msg)) => {
                eprintln!(
                    "runner: job {} ({}) peer {target} handoff failed ({msg}); shared fault, no peer retry",
                    task.job.id, task.job.name
                );
                // Shared faults never retry peers: one
                // Cloud-vs-Wait evaluation over an empty
                // fleet, then break. Tried/excluded peers
                // stay untouched (no peer did anything wrong).
                live = read_retry_inputs(&task.state, &task.job_id).await;
                let route_host = task.host.with_committed_vram_holds(&live.liabilities);
                let gpu_candidates = task
                    .cloud
                    .as_ref()
                    .map(|pool| pool.qualifying_gpu_candidates())
                    .unwrap_or_default();
                match route_job_with_gpu_cloud(
                    LocalCapacity {
                        slots_free: 0,
                        total_cores: 0.0,
                        total_ram_mb: 0,
                    },
                    &route_host,
                    &[],
                    &live.drained,
                    &live.load,
                    &task.req,
                    task.provider.as_deref(),
                    live.fleet_policy,
                    &gpu_candidates,
                ) {
                    RouteDecision::Cloud { provider } => {
                        burst_cloud(&task.job, &provider, &task.cloud, task.auto, &task.state)
                            .await;
                    }
                    RouteDecision::CloudGpu {
                        provider,
                        instance_sku,
                        hourly_rate_millies,
                        ..
                    } => {
                        burst_cloud_gpu(
                            &task.job,
                            &provider,
                            &instance_sku,
                            hourly_rate_millies,
                            &task.cloud,
                            task.auto,
                            &task.state,
                        )
                        .await;
                    }
                    _ => {
                        eprintln!(
                            "runner: job {} ({}) waiting for capacity",
                            task.job.id, task.job.name
                        );
                        task.state
                            .write()
                            .await
                            .remove_pending_offer("github", &task.job_id);
                    }
                }
                break;
            }
            Err(PeerDispatchError::Peer(msg)) => {
                eprintln!(
                    "runner: job {} ({}) peer {target} handoff failed ({msg}); excluding and retrying",
                    task.job.id, task.job.name
                );
                // Record only started offers: drained skips
                // never touched the peer.
                if !drained {
                    let mut tried = tried_inner.lock().unwrap();
                    if !tried.contains(&target) {
                        tried.push(target.clone());
                    }
                }
                // Re-read: the 5s burn above
                // made the gate snapshot
                // stale (peers join, drains
                // land, cancels arrive).
                live = read_retry_inputs(&task.state, &task.job_id).await;
                if live.cooling {
                    eprintln!(
                        "runner: job {} ({}) cancelled; abandoning wan retry",
                        task.job.id, task.job.name
                    );
                    task.state
                        .write()
                        .await
                        .remove_pending_offer("github", &task.job_id);
                    break;
                }
                let route_host = task.host.with_committed_vram_holds(&live.liabilities);
                // Recomputes exclude local with a
                // literal 0: the captured slot
                // snapshot plus a mid-offer
                // freed GPU would otherwise
                // return Local and strand the
                // remaining peers and Cloud.
                let gpu_candidates = task
                    .cloud
                    .as_ref()
                    .map(|pool| pool.qualifying_gpu_candidates())
                    .unwrap_or_default();
                let route = |remaining: &[runner_core::config::PeerRecord]| {
                    route_job_with_gpu_cloud(
                        LocalCapacity {
                            slots_free: 0,
                            total_cores: 0.0,
                            total_ram_mb: 0,
                        },
                        &route_host,
                        remaining,
                        &live.drained,
                        &live.load,
                        &task.req,
                        task.provider.as_deref(),
                        resolve_selection_policy(&task.req, Some(live.fleet_policy)),
                        &gpu_candidates,
                    )
                };
                match decline_next_action(&target, &mut excluded, &live.peers, route) {
                    DeclineAction::RetryPeer { node_id: next } => {
                        target = next.clone();
                        task.state.write().await.retarget_pending_offer(
                            "github",
                            &task.job_id,
                            next,
                        );
                    }
                    DeclineAction::Cloud { provider } => {
                        // Ownership transfers wholesale:
                        // burst_cloud keeps the pending
                        // offer live through spend/cap
                        // reads and swaps it for the job
                        // row atomically under one lock.
                        burst_cloud(&task.job, &provider, &task.cloud, task.auto, &task.state)
                            .await;
                        break;
                    }
                    DeclineAction::CloudGpu {
                        provider,
                        instance_sku,
                        hourly_rate_millies,
                    } => {
                        // Same wholesale transfer for GPU
                        // shapes (every gate re-checks at
                        // provision, so a stale route can
                        // only refuse, never overspend).
                        burst_cloud_gpu(
                            &task.job,
                            &provider,
                            &instance_sku,
                            hourly_rate_millies,
                            &task.cloud,
                            task.auto,
                            &task.state,
                        )
                        .await;
                        break;
                    }
                    DeclineAction::Wait => {
                        eprintln!(
                            "runner: job {} ({}) waiting for capacity",
                            task.job.id, task.job.name
                        );
                        // Fleet exhausted mid-task:
                        // wraparound-clear tried peers
                        // so the next poll re-probes
                        // (recovered peers included).
                        let mut guard = task.state.write().await;
                        guard.remove_pending_offer("github", &task.job_id);
                        guard.clear_tried_exclusions("github", &task.job_id);
                        break;
                    }
                }
            }
        }
    }
    // Every exit settles the pending
    // offer: a fleet that grows
    // mid-retry could otherwise
    // exhaust the attempt bound with
    // peers still untried, stranding
    // the entry until TTL (removal
    // is idempotent, so terminals
    // above simply no-op here).
    // Fallthrough with an exhausted
    // fleet also clears tried peers
    // (wraparound re-probe). This
    // backstop rarely fires: genuine
    // exhaustion breaks via the Wait
    // arm above; reaching here with
    // untried peers means the fleet
    // grew, so exclusions stand.
    let exhausted = task
        .state
        .read()
        .await
        .peers()
        .iter()
        .all(|p| excluded.iter().any(|id| id == &p.node_id));
    {
        let mut guard = task.state.write().await;
        guard.remove_pending_offer("github", &task.job_id);
        if exhausted {
            guard.clear_tried_exclusions("github", &task.job_id);
        }
    }
}

/// Deadline exit: save the tried prefix for the next poll and
/// drop the pending offer. Shared by every expiry check; never
/// blames a peer an offer never started toward. Takes fields, not
/// the task: the task is partially moved (permit) by the time any
/// check fires.
async fn deadline_exit(
    state: &runner_core::governor::supervisor::SharedState,
    job: &QueuedJob,
    job_id: &str,
    tried: &std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    eprintln!(
        "runner: job {} ({}) wan retry timed out; dropping pending offer",
        job.id, job.name
    );
    let prefix = tried.lock().unwrap().clone();
    let mut guard = state.write().await;
    guard.save_tried_exclusions("github", job_id, &prefix);
    guard.remove_pending_offer("github", job_id);
}

/// A peer offer ready to send: gates passed, JIT minted and
/// decoded, envelope built. Sending runs to completion under
/// its own offer timeout — never cancelled by the task
/// deadline mid-flight.
struct PreparedPeerOffer {
    tx: runner_core::mesh::transport::PeerTransport,
    offer: runner_core::mesh::proto::JobOffer,
    lease: std::time::Duration,
}

/// Prepare one peer offer without sending: gates, deadline-bounded
/// mint, decode, envelope. Only the mint consults the deadline
/// (via `remaining`); everything else is local and instant.
/// Separated from the send so mint/deadline behavior unit-tests
/// without a transport.
async fn prepare_peer_offer(
    job: &QueuedJob,
    dispatch: Option<&DispatchContext>,
    state: &runner_core::governor::supervisor::SharedState,
    remaining: std::time::Duration,
) -> Result<PreparedPeerOffer, PeerDispatchError> {
    use PeerDispatchError::{Deadline, Shared};
    let ctx = dispatch.ok_or_else(|| Shared("auto-dispatch off".to_string()))?;
    let tx = state
        .read()
        .await
        .peer_transport()
        .ok_or_else(|| Shared("peer transport off".to_string()))?;
    if remaining.is_zero() {
        return Err(Deadline);
    }
    let req = JitRequest {
        name: jit_runner_name(
            "runner-peer",
            job.run_id,
            job.id,
            JIT_NAME_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        ),
        runner_group_id: ctx.runner_group_id,
        labels: jit_labels_for_job(&job.labels),
        work_folder: "_work".to_string(),
    };
    // Only the mint is deadline-bounded: a slow forge fails the
    // attempt without ever touching the peer.
    let jit = match tokio::time::timeout(remaining, mint_jit(&ctx.github, &ctx.scope, &req)).await {
        Ok(Ok(jit)) => jit,
        Ok(Err(e)) => return Err(Shared(e)),
        Err(_) => return Err(Deadline),
    };
    super::jit::decode_jit_config(&jit.encoded_jit_config).map_err(Shared)?;
    Ok(PreparedPeerOffer {
        tx,
        offer: runner_core::mesh::proto::JobOffer {
            proto: runner_core::mesh::proto::PROTO_TAG.to_string(),
            provider: "github".to_string(),
            job_id: job.id,
            run_id: job.run_id,
            name: job.name.clone(),
            labels: job.labels.clone(),
            jit_blob: jit.encoded_jit_config,
            worker_version: ctx.worker_version.clone(),
            timeout_secs: ctx.timeout.as_secs().max(1),
            repo: ctx.repo_slug.clone(),
        },
        lease: ctx.timeout,
    })
}

/// Dispatch one job to a WAN peer: prepare, re-check the
/// deadline, then send. Requires auto-dispatch and a live
/// transport, preserving log-only mode when either is off. Once
/// the offer sends, its own 5s accept timeout runs to
/// completion — the task deadline never cancels it mid-flight,
/// so an accept landing just past the deadline still commits.
async fn try_peer_dispatch(
    job: &QueuedJob,
    node_id: &str,
    dispatch: Option<&DispatchContext>,
    state: &runner_core::governor::supervisor::SharedState,
    deadline: std::time::Instant,
) -> Result<(), PeerDispatchError> {
    use PeerDispatchError::{Deadline, Peer};
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    let prepared = prepare_peer_offer(job, dispatch, state, remaining).await?;
    // Re-check after the mint: a deadline that expired mid-mint
    // exits before the offer — never blame the peer.
    if std::time::Instant::now() >= deadline {
        return Err(Deadline);
    }
    crate::wan::dispatch_to_peer(&prepared.tx, state, prepared.offer, prepared.lease, node_id)
        .await
        .map_err(Peer)
}

/// Cloud burst for one job: hard budget stop, dedup record, async
/// provision. Shared by the Cloud route and the WAN-peer fallback.
/// Budget stops and disabled auto-dispatch refuse without leaving
/// a dedup record, so the next poll retries cleanly.
async fn burst_cloud(
    job: &QueuedJob,
    provider: &str,
    cloud: &Option<runner_core::mesh::cloud::CloudPool>,
    auto: bool,
    state: &runner_core::governor::supervisor::SharedState,
) {
    // Pending-offer ownership: every refusal below clears the
    // caller's pending entry plus its tried peers under lock
    // (idempotent, so the direct-Cloud route without either is
    // unaffected).
    let (Some(pool), true) = (cloud.clone(), auto) else {
        let mut guard = state.write().await;
        guard.remove_pending_offer("github", &job.id.to_string());
        guard.clear_tried_exclusions("github", &job.id.to_string());
        return;
    };
    // Hard budget stop: refuse new spend once the ledgered
    // month total reaches the cap. A ledger read failure also
    // refuses (fail closed). Pending stays live through these
    // reads; only the swap below settles it.
    let spend = pool.month_spend();
    let cap = state.read().await.cloud_spend_cap();
    if !spend_within_cap(spend.clone(), cap) {
        match spend {
            Ok(usd) => eprintln!(
                "runner: budget stop: month spend ${usd:.2} reached cap ${cap:.2}; job {} waits",
                job.id
            ),
            Err(e) => eprintln!(
                "runner: budget stop: spend ledger unreadable ({e}); refusing cloud burst for job {} until fixed",
                job.id
            ),
        }
        let mut guard = state.write().await;
        guard.remove_pending_offer("github", &job.id.to_string());
        guard.clear_tried_exclusions("github", &job.id.to_string());
        return;
    }
    // Track the cloud dispatch so later polls dedup against
    // it. Cloud entries persist (remote jobs report no
    // completion signal) and roll off via the tracked-jobs
    // cap. One lock swaps pending for the job row after
    // re-checking cooling and duplicates: a cancel (or a racing
    // placement) landing after the caller's check must not
    // spend, and must not strand the pending entry.
    {
        let mut guard = state.write().await;
        if guard.is_cancelled_cooling("github", &job.id.to_string()) {
            eprintln!(
                "runner: job {} ({}) cancelled; abandoning cloud burst",
                job.id, job.name
            );
            guard.remove_pending_offer("github", &job.id.to_string());
            return;
        }
        if guard
            .in_flight_jobs()
            .iter()
            .any(|j| j.provider == "github" && j.id == job.id.to_string())
        {
            eprintln!(
                "runner: job {} ({}) already placed; abandoning duplicate cloud burst",
                job.id, job.name
            );
            guard.remove_pending_offer("github", &job.id.to_string());
            return;
        }
        guard.remove_pending_offer("github", &job.id.to_string());
        guard.job_started("github", &job.id.to_string(), &job.name);
    }
    let state = state.clone();
    let pool = pool.clone();
    let job_id = job.id.to_string();
    let run_id = job.run_id;
    let numeric_id = job.id;
    let provider = provider.to_string();
    tokio::spawn(async move {
        let name = format!("runner-ci-{run_id}-{numeric_id}");
        match pool.provision(&provider, &name).await {
            Ok(node) => {
                eprintln!("runner: cloud node {} up for job {numeric_id}", node.id);
                state.write().await.add_cloud_node(node);
            }
            Err(e) => {
                // Release the dedup record so the next
                // tick retries instead of deadlocking.
                eprintln!("runner: cloud burst failed: {e}");
                state.write().await.job_finished("github", &job_id);
            }
        }
    });
}

/// GPU twin of [`burst_cloud`]: same pending-offer ownership,
/// same dedup swap, same detached provision — but the budget
/// stop prices THIS shape (`spend + rate > cap` refuses, since
/// GPU rates dwarf CPU ones) and provision goes through
/// [`CloudPool::provision_gpu`](runner_core::mesh::cloud::CloudPool::provision_gpu),
/// which re-gates opt-in, rate cap, and budget before any HTTP.
async fn burst_cloud_gpu(
    job: &QueuedJob,
    provider: &str,
    instance_sku: &str,
    hourly_rate_millies: u64,
    cloud: &Option<runner_core::mesh::cloud::CloudPool>,
    auto: bool,
    state: &runner_core::governor::supervisor::SharedState,
) {
    let (Some(pool), true) = (cloud.clone(), auto) else {
        let mut guard = state.write().await;
        guard.remove_pending_offer("github", &job.id.to_string());
        guard.clear_tried_exclusions("github", &job.id.to_string());
        return;
    };
    // Priced budget stop: the routed shape must fit under the
    // cap on top of accrued spend. A ledger read failure also
    // refuses (fail closed).
    let rate_usd = hourly_rate_millies as f64 / 1000.0;
    let spend = pool.month_spend();
    let cap = state.read().await.cloud_spend_cap();
    let priced_ok = match spend.clone() {
        Ok(usd) => cap > 0.0 && usd + rate_usd <= cap,
        Err(_) => false,
    };
    if !priced_ok {
        match spend {
            Ok(usd) => eprintln!(
                "runner: budget stop: month spend ${usd:.2} + ${rate_usd:.2}/h gpu shape reached cap ${cap:.2}; job {} waits",
                job.id
            ),
            Err(e) => eprintln!(
                "runner: budget stop: spend ledger unreadable ({e}); refusing gpu burst for job {} until fixed",
                job.id
            ),
        }
        let mut guard = state.write().await;
        guard.remove_pending_offer("github", &job.id.to_string());
        guard.clear_tried_exclusions("github", &job.id.to_string());
        return;
    }
    {
        let mut guard = state.write().await;
        if guard.is_cancelled_cooling("github", &job.id.to_string()) {
            eprintln!(
                "runner: job {} ({}) cancelled; abandoning gpu burst",
                job.id, job.name
            );
            guard.remove_pending_offer("github", &job.id.to_string());
            return;
        }
        if guard
            .in_flight_jobs()
            .iter()
            .any(|j| j.provider == "github" && j.id == job.id.to_string())
        {
            eprintln!(
                "runner: job {} ({}) already placed; abandoning duplicate gpu burst",
                job.id, job.name
            );
            guard.remove_pending_offer("github", &job.id.to_string());
            return;
        }
        guard.remove_pending_offer("github", &job.id.to_string());
        guard.job_started("github", &job.id.to_string(), &job.name);
    }
    let state = state.clone();
    let pool = pool.clone();
    let job_id = job.id.to_string();
    let run_id = job.run_id;
    let numeric_id = job.id;
    let provider = provider.to_string();
    let instance_sku = instance_sku.to_string();
    tokio::spawn(async move {
        let name = format!("runner-ci-{run_id}-{numeric_id}");
        match pool.provision_gpu(&provider, &instance_sku, &name).await {
            Ok(node) => {
                eprintln!(
                    "runner: gpu node {} ({instance_sku}) up for job {numeric_id}",
                    node.id
                );
                state.write().await.add_cloud_node(node);
            }
            Err(e) => {
                // Release the dedup record so the next
                // tick retries instead of deadlocking.
                eprintln!("runner: gpu burst failed: {e}");
                state.write().await.job_finished("github", &job_id);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::placement::settle_cycle_holds;

    #[test]
    fn mirror_grace_is_two_seconds_unless_the_job_is_shorter() {
        assert_eq!(
            mirror_dispatch_grace(Duration::from_secs(30)),
            Duration::from_secs(2)
        );
        assert_eq!(
            mirror_dispatch_grace(Duration::from_millis(500)),
            Duration::from_millis(500)
        );
        assert_eq!(mirror_dispatch_grace(Duration::ZERO), Duration::ZERO);
    }

    #[test]
    fn poll_rotation_round_robins_start_offset() {
        let job = |id: u64| QueuedJob {
            id,
            run_id: 1,
            name: String::new(),
            labels: Vec::new(),
            event: None,
            head_repo: None,
            base_repo: None,
        };
        let ids = |jobs: &[QueuedJob]| jobs.iter().map(|j| j.id).collect::<Vec<_>>();
        // No cursor starts at the head; an exact cursor rotates
        // to its job.
        let mut jobs = vec![job(1), job(2), job(3)];
        rotate_jobs_for_fairness(&mut jobs, None);
        assert_eq!(ids(&jobs), vec![1, 2, 3]);
        rotate_jobs_for_fairness(&mut jobs, Some(2));
        assert_eq!(ids(&jobs), vec![2, 3, 1]);
        // Vanished cursor falls back to the first greater id...
        let mut jobs = vec![job(1), job(3), job(4)];
        rotate_jobs_for_fairness(&mut jobs, Some(2));
        assert_eq!(ids(&jobs), vec![3, 4, 1]);
        // ...else the head; empty never panics.
        rotate_jobs_for_fairness(&mut jobs, Some(9));
        assert_eq!(ids(&jobs), vec![3, 4, 1]);
        let mut empty: Vec<QueuedJob> = Vec::new();
        rotate_jobs_for_fairness(&mut empty, Some(2));
        assert!(empty.is_empty());
    }

    #[test]
    fn saturation_cursor_pins_first_skipped_job() {
        // First skip in a poll wins; later skips leave the
        // earliest pinned.
        let mut next = None;
        note_saturated(&mut next, 7);
        assert_eq!(next, Some(7));
        note_saturated(&mut next, 9);
        assert_eq!(next, Some(7));
    }

    #[test]
    fn drift_check_only_fires_past_cycle_seq() {
        assert!(!cycle_settle_drifted(3, None));
        assert!(!cycle_settle_drifted(3, Some(3)));
        assert!(cycle_settle_drifted(4, Some(3)));
    }

    #[test]
    fn cache_gate_rejects_degraded_probes() {
        use runner_core::governor::vram::{DeviceId, HostCapabilities, VramSample};
        // Unknown (degraded) probes never enter the cache.
        assert!(!cacheable_host(&HostCapabilities::default()));
        // Any single real reading caches: VRAM, tokens, or a
        // per-device sample of either vendor.
        assert!(cacheable_host(&HostCapabilities {
            vram_mb: Some(8192),
            ..HostCapabilities::default()
        }));
        assert!(cacheable_host(&HostCapabilities {
            capabilities: vec!["gpu".to_string()],
            ..HostCapabilities::default()
        }));
        assert!(cacheable_host(&HostCapabilities {
            cuda_devices: vec![VramSample {
                id: DeviceId::Cuda(0),
                total_mb: 8192,
                free_mb: Some(8192),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            }],
            ..HostCapabilities::default()
        }));
        assert!(cacheable_host(&HostCapabilities {
            rocm_devices: vec![VramSample {
                id: DeviceId::Rocm("card0".to_string()),
                total_mb: 8192,
                free_mb: Some(8192),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            }],
            ..HostCapabilities::default()
        }));
    }

    #[test]
    fn jit_labels_carry_job_labels_deduped() {
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // GPU/KVM job labels pass through so the registered
        // worker matches queued jobs.
        assert_eq!(
            jit_labels_for_job(&labels(&["self-hosted", "gpu", "cuda", "vram-8gb"])),
            labels(&["self-hosted", "runner", "gpu", "cuda", "vram-8gb"])
        );
        // Case-insensitive dedup, empties dropped.
        assert_eq!(
            jit_labels_for_job(&labels(&["Runner", "GPU", "gpu", "", "  "])),
            labels(&["self-hosted", "runner", "GPU"])
        );
        assert_eq!(jit_labels_for_job(&[]), labels(&["self-hosted", "runner"]));
    }

    #[test]
    fn jit_runner_names_are_unique_within_64_chars() {
        // Same job, successive seqs: distinct names.
        let first = jit_runner_name("runner-peer", 100, 7, 41);
        let second = jit_runner_name("runner-peer", 100, 7, 42);
        assert_eq!(first, "runner-peer-100-7-41");
        assert_ne!(first, second);
        // Absurd ids truncate the head but keep the full -{seq}
        // suffix inside 64 chars.
        let long = jit_runner_name("runner-peer", u64::MAX, u64::MAX, u64::MAX);
        assert!(long.len() <= 64, "{long}");
        assert!(long.ends_with(&format!("-{}", u64::MAX)), "{long}");
        assert_ne!(
            long,
            jit_runner_name("runner-peer", u64::MAX, u64::MAX, u64::MAX - 1)
        );
    }

    #[tokio::test]
    async fn settle_cycle_returns_seq_attested_liabilities() {
        use runner_core::governor::vram::{DeviceId, DevicePick, SpawnPidSinks};
        let state = new_shared_state();
        let card = DeviceId::Cuda(0);
        {
            let mut guard = state.write().await;
            guard.last_slots = 8;
            let pick = DevicePick {
                device_id: card.clone(),
                total_mb: 16384,
                live_free_mb: 16384,
            };
            guard
                .try_reserve_gpu_slot(std::slice::from_ref(&pick), 8192, &SpawnPidSinks::new())
                .expect("seed hold fits");
        }
        // Unspawned pid-0 sinks read dead on Linux: the cycle
        // resets the hold (full fail-closed charge) and bumps the
        // generation it attests. Other platforms measure nothing,
        // so the hold is untouched and the seq stays zero — but
        // the pending charge reads the same either way.
        // The probe gate has two permits and fails closed on
        // saturation without a bump when measured credit is
        // already zero. Sibling tests can hold both permits;
        // retry until a scan actually runs.
        let (liabilities, seq) = {
            let mut reading = settle_cycle_holds(&state).await;
            if cfg!(target_os = "linux") {
                for _ in 0..40 {
                    if reading.1 != 0 {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                    reading = settle_cycle_holds(&state).await;
                }
            }
            reading
        };
        assert_eq!(liabilities.get(&card).copied(), Some(8192));
        if cfg!(target_os = "linux") {
            assert_eq!(seq, 1);
        } else {
            assert_eq!(seq, 0);
        }
    }

    #[tokio::test]
    async fn resettle_and_reprobe_returns_attested_fresh_pair() {
        use runner_core::governor::vram::{DeviceId, DevicePick, SpawnPidSinks};
        let state = new_shared_state();
        let card = DeviceId::Cuda(0);
        {
            let mut guard = state.write().await;
            guard.last_slots = 8;
            let pick = DevicePick {
                device_id: card.clone(),
                total_mb: 16384,
                live_free_mb: 16384,
            };
            guard
                .try_reserve_gpu_slot(std::slice::from_ref(&pick), 8192, &SpawnPidSinks::new())
                .expect("seed hold fits");
        }
        // Settle + probe in one helper: liabilities carry the full
        // fail-closed charge, and the returned generation matches
        // the live state — the probe provably followed the settle
        // it attests (hardware-independent: no GPU assertions).
        let (liabilities, _host, seq) = resettle_and_reprobe(&state).await;
        assert_eq!(liabilities.get(&card).copied(), Some(8192));
        assert_eq!(seq, state.read().await.settlement_seq());
    }

    #[tokio::test]
    async fn retry_loop_timeout_drops_pending_and_saves_prefix() {
        use runner_core::governor::vram::HostCapabilities;
        use runner_core::mesh::peer::JobRequirements;
        let state = new_shared_state();
        state
            .write()
            .await
            .add_pending_offer("github", "9", "gpu1".to_string());
        let task = WanRetryTask {
            job: QueuedJob {
                id: 9,
                run_id: 1,
                name: "timeout-test".to_string(),
                labels: Vec::new(),
                event: None,
                head_repo: None,
                base_repo: None,
            },
            job_id: "9".to_string(),
            target: "gpu1".to_string(),
            dispatch: None,
            state: state.clone(),
            req: JobRequirements::default(),
            host: HostCapabilities::default(),
            cloud: None,
            provider: None,
            auto: false,
            attempts: 3,
            tried: std::sync::Arc::new(std::sync::Mutex::new(vec!["gpu0".to_string()])),
            permit: wan_retry_gate().try_acquire_owned().unwrap(),
            task_timeout: std::time::Duration::ZERO,
        };
        // Hold the write lock while the loop starts: its first
        // read pends, so the zero deadline deterministically wins
        // (no transport, no timing — contention alone forces it).
        // The timeout arm then waits on the same lock; dropping it
        // lets the drop path run to completion.
        let held = state.write().await;
        let handle = tokio::spawn(run_wan_retry_loop(task));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        drop(held);
        handle.await.unwrap();
        let guard = state.read().await;
        assert!(!guard
            .pending_peer_offers()
            .contains_key(&("github".to_string(), "9".to_string())));
        assert_eq!(
            guard.tried_exclusions("github", "9"),
            vec!["gpu0".to_string()]
        );
    }

    #[tokio::test]
    async fn retry_loop_expired_deadline_exits_before_send() {
        use runner_core::governor::vram::HostCapabilities;
        use runner_core::mesh::peer::JobRequirements;
        let state = new_shared_state();
        state
            .write()
            .await
            .add_pending_offer("github", "11", "gpu1".to_string());
        let task = WanRetryTask {
            job: QueuedJob {
                id: 11,
                run_id: 1,
                name: "expired-test".to_string(),
                labels: Vec::new(),
                event: None,
                head_repo: None,
                base_repo: None,
            },
            job_id: "11".to_string(),
            target: "gpu1".to_string(),
            dispatch: None,
            state: state.clone(),
            req: JobRequirements::default(),
            host: HostCapabilities::default(),
            cloud: None,
            provider: None,
            auto: false,
            attempts: 3,
            tried: std::sync::Arc::new(std::sync::Mutex::new(vec!["gpu0".to_string()])),
            permit: wan_retry_gate().try_acquire_owned().unwrap(),
            task_timeout: std::time::Duration::ZERO,
        };
        // Unlocked state, zero deadline: the first check exits
        // before any attempt — no transport, no mint, no blame.
        run_wan_retry_loop(task).await;
        let guard = state.read().await;
        assert!(!guard
            .pending_peer_offers()
            .contains_key(&("github".to_string(), "11".to_string())));
        assert_eq!(
            guard.tried_exclusions("github", "11"),
            vec!["gpu0".to_string()]
        );
    }

    #[tokio::test]
    async fn retry_loop_shared_fault_skips_peers_and_breaks() {
        use runner_core::governor::vram::HostCapabilities;
        use runner_core::mesh::peer::JobRequirements;
        let state = new_shared_state();
        state
            .write()
            .await
            .add_pending_offer("github", "14", "gpu1".to_string());
        let tried_seed = std::sync::Arc::new(std::sync::Mutex::new(vec!["gpu0".to_string()]));
        let task = WanRetryTask {
            job: QueuedJob {
                id: 14,
                run_id: 1,
                name: "shared-test".to_string(),
                labels: Vec::new(),
                event: None,
                head_repo: None,
                base_repo: None,
            },
            job_id: "14".to_string(),
            target: "gpu1".to_string(),
            dispatch: None,
            state: state.clone(),
            req: JobRequirements::default(),
            host: HostCapabilities::default(),
            cloud: None,
            provider: None,
            auto: false,
            attempts: 5,
            tried: std::sync::Arc::clone(&tried_seed),
            permit: wan_retry_gate().try_acquire_owned().unwrap(),
            task_timeout: std::time::Duration::from_secs(30),
        };
        // No dispatch: the first attempt fails Shared, which never
        // retries peers — one Cloud-vs-Wait evaluation (Wait: no
        // cloud configured), pending cleared, tried untouched, no
        // job row.
        run_wan_retry_loop(task).await;
        let guard = state.read().await;
        assert!(!guard
            .pending_peer_offers()
            .contains_key(&("github".to_string(), "14".to_string())));
        assert!(guard.tried_exclusions("github", "14").is_empty());
        assert_eq!(*tried_seed.lock().unwrap(), vec!["gpu0".to_string()]);
        assert!(guard.in_flight_jobs().is_empty());
    }

    /// Executor that never finishes: the peer accepts (admission
    /// verdict) but the result never arrives, so the committed
    /// job row + lease stay put for assertions without racing
    /// result delivery.
    struct HangingExecutor;

    impl runner_core::mesh::roles::PeerExecutor for HangingExecutor {
        fn execute<'a>(
            &'a self,
            _offer: &'a runner_core::mesh::proto::JobOffer,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = runner_core::mesh::proto::JobResult> + Send + 'a>,
        > {
            Box::pin(
                async move { std::future::pending::<runner_core::mesh::proto::JobResult>().await },
            )
        }
    }

    #[tokio::test]
    async fn retry_loop_slow_accept_commits_past_deadline() {
        use runner_core::mesh::peer::generate_keypair;
        use runner_core::mesh::proto::PROTO_TAG;
        use runner_core::mesh::roles::{CoordinatorRole, PeerRole};
        use runner_core::mesh::transport::{PeerTransport, TransportConfig};
        use std::sync::Arc;
        // Loopback pair with real roles (mirrors the
        // test_wan_dispatch harness): the peer accepts for real,
        // delayed past the task deadline by a held write lock.
        let coord_state = new_shared_state();
        let coord_role = Arc::new(CoordinatorRole::new(
            runner_core::mesh::invite::InviteAuthority::new(vec![7u8; 32]).unwrap(),
            coord_state.clone(),
            None,
        ));
        let coord_keys = generate_keypair();
        let coord_tx = PeerTransport::spawn(
            TransportConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                keys: coord_keys.clone(),
            },
            coord_role,
        )
        .await
        .unwrap();
        let coord_addr = coord_tx.local_addr();
        coord_state
            .write()
            .await
            .set_peer_transport(coord_tx.clone());
        let peer_state = new_shared_state();
        peer_state
            .write()
            .await
            .seed_from_config(&runner_core::config::RunnerConfig {
                donor: Some(runner_core::config::DonorConfig {
                    max_cores: 4,
                    max_ram_mb: 8192,
                    max_vram_mb: None,
                }),
                ..runner_core::config::RunnerConfig::default()
            });
        let peer_role = Arc::new(PeerRole::new(Arc::new(HangingExecutor), peer_state.clone()));
        let peer_keys = generate_keypair();
        let peer_tx = PeerTransport::spawn(
            TransportConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                keys: peer_keys.clone(),
            },
            peer_role,
        )
        .await
        .unwrap();
        let peer_addr = peer_tx.local_addr();
        let token = runner_core::mesh::invite::InviteAuthority::new(vec![7u8; 32])
            .unwrap()
            .mint(&runner_core::mesh::invite::InviteToken {
                role: runner_core::mesh::invite::InviteRole::Donor,
                caps: runner_core::mesh::invite::InviteCaps {
                    max_cores: 4,
                    max_ram_mb: 8192,
                },
                ttl_secs: 3600,
                name: "bob".to_string(),
            })
            .unwrap();
        peer_tx
            .add_session("coordinator", &coord_keys.public_b64, coord_addr)
            .await
            .unwrap();
        peer_tx
            .announce(
                coord_addr,
                runner_core::mesh::proto::JoinAnnounce {
                    proto: PROTO_TAG.to_string(),
                    node_id: "bob".to_string(),
                    pubkey_b64: peer_keys.public_b64,
                    token,
                    listen_port: peer_addr.port(),
                    max_cores: 4,
                    max_ram_mb: 8192,
                    max_vram_mb: None,
                    capabilities: Vec::new(),
                    reflexive: None,
                    lan: None,
                    host_id: None,
                    node_origin: runner_core::mesh::proto::NodeOrigin::OwnHardware,
                },
            )
            .await
            .unwrap();
        for _ in 0..250 {
            let peers = coord_state.read().await.peers();
            if peers
                .iter()
                .any(|p| p.node_id == "bob" && p.status == "active")
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            coord_state
                .read()
                .await
                .peers()
                .iter()
                .any(|p| p.node_id == "bob" && p.status == "active"),
            "peer never activated"
        );
        // Instant mint stub: the only slow leg is the peer accept.
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        let (base, server) = crate::test_stub::serve_once(
            200,
            "OK",
            &[],
            r#"{"runner":{"id":7,"name":"r"},"encoded_jit_config":"YmxvYg=="}"#,
        );
        let github = super::super::client::GithubClient::new("tok")
            .unwrap()
            .with_base_url(base);
        coord_state
            .write()
            .await
            .add_pending_offer("github", "12", "bob".to_string());
        let task = WanRetryTask {
            job: QueuedJob {
                id: 12,
                run_id: 1,
                name: "slow-accept".to_string(),
                labels: Vec::new(),
                event: None,
                head_repo: None,
                base_repo: None,
            },
            job_id: "12".to_string(),
            target: "bob".to_string(),
            dispatch: Some(DispatchContext {
                github,
                scope: JitScope::Org {
                    org: "o".to_string(),
                },
                runner_group_id: 1,
                worker_version: "2.338.2".to_string(),
                worker_sha256: None,
                allow_unverified_worker: true,
                risk_hook: ignore_risk_notice,
                sandboxed: false,
                strict: false,
                network_egress_filtering: false,
                timeout: std::time::Duration::from_secs(5),
                cache_url: None,
                cache_token: None,
                repo_slug: None,
                mirrors: runner_core::config::SandboxMirrorsConfig {
                    enabled: false,
                    ..runner_core::config::SandboxMirrorsConfig::default()
                },
                workspaces: runner_core::config::SandboxWorkspacesConfig {
                    enabled: false,
                    ..runner_core::config::SandboxWorkspacesConfig::default()
                },
                tool_cache: None,
                trust_scoped: false,
                telemetry: runner_core::config::TelemetryConfig::default(),
                air_gapped: false,
            }),
            state: coord_state.clone(),
            req: runner_core::mesh::peer::JobRequirements::default(),
            host: runner_core::governor::vram::HostCapabilities::default(),
            cloud: None,
            provider: None,
            auto: false,
            attempts: 3,
            tried: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            permit: wan_retry_gate().try_acquire_owned().unwrap(),
            task_timeout: std::time::Duration::from_millis(100),
        };
        // Hold the peer write lock while the loop runs: admission
        // pends on it, so the accept lands ~300ms in — past the
        // 100ms deadline — yet still commits (no wrapper cancels
        // the in-flight send).
        let held = peer_state.write().await;
        let started = std::time::Instant::now();
        let handle = tokio::spawn(run_wan_retry_loop(task));
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        drop(held);
        handle.await.unwrap();
        server.join().unwrap();
        // The loop outlived its own deadline and still committed:
        // job row + lease present, pending settled.
        assert!(started.elapsed() >= std::time::Duration::from_millis(100));
        let guard = coord_state.read().await;
        assert!(guard
            .in_flight_jobs()
            .iter()
            .any(|j| j.provider == "github" && j.id == "12"));
        assert!(guard
            .peer_leases()
            .contains_key(&("github".to_string(), "12".to_string())));
        assert!(!guard
            .pending_peer_offers()
            .contains_key(&("github".to_string(), "12".to_string())));
    }

    /// Serializes `JOB_ROOT_ENV`-mutating tests (mirrors the
    /// mounts-tests mutex; this binary is a separate process).
    /// Async: one holder awaits the sweep across the guard.
    static JOB_ROOT_ENV_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    use runner_core::governor::supervisor::new_shared_state;
    use runner_core::mesh::cloud::autoscale::ScaleAction;
    use runner_core::mesh::cloud::{CloudNode, CloudPool};

    fn node(id: &str) -> CloudNode {
        CloudNode {
            id: id.to_string(),
            provider: "digitalocean".to_string(),
            status: "active".to_string(),
            launched_at: 0,
            name: String::new(),
        }
    }

    // Strict dispatch refuses before any download or spawn when the
    // launch would run unsandboxed (mirrors the exec-tier refusal).
    #[tokio::test]
    async fn strict_worker_dispatch_refuses_unsandboxed() {
        let cfg = WorkerRunConfig {
            worker_version: "0.0.0-test".to_string(),
            worker_sha256: None,
            allow_unverified_worker: true,
            jit_blob: "invalid-blob".to_string(),
            job_tag: "strict-test".to_string(),
            job_name: "strict test".to_string(),
            sandboxed: false,
            strict: true,
            network_egress_filtering: false,
            cache: None,
            timeout: Duration::from_secs(5),
            pid_sinks: None,
            gpu_env: Vec::new(),
            repo_slug: None,
            workspaces: runner_core::config::SandboxWorkspacesConfig {
                enabled: false,
                ..runner_core::config::SandboxWorkspacesConfig::default()
            },
            mirrors: runner_core::config::SandboxMirrorsConfig {
                enabled: false,
                ..runner_core::config::SandboxMirrorsConfig::default()
            },
            tool_cache: None,
            cache_scope: None,
        };
        let err = run_worker_with_jit(&cfg, None, None)
            .await
            .expect_err("strict + unsandboxed dispatch must fail closed");
        assert!(
            err.contains("--strict refuses unsandboxed execution"),
            "unexpected error: {err}"
        );
    }

    // Redispatch after a crash: repeated workspace opens with one
    // job tag succeed in distinct directories while a surviving
    // deterministic leaf stays untouched.
    #[tokio::test]
    async fn repeated_job_tag_opens_distinct_workspaces() {
        use runner_sandbox::mounts::JOB_ROOT_ENV;
        let _env_lock = JOB_ROOT_ENV_MUTEX.lock().await;
        let dir = runner_core::test_support::TempDir::new("wh-ws").unwrap();
        std::env::set_var(JOB_ROOT_ENV, dir.path());
        let survivor = dir.path().join("job-stable-tag");
        std::fs::create_dir_all(&survivor).unwrap();
        std::fs::write(survivor.join("sentinel.txt"), b"survivor").unwrap();
        let first = open_job_workspace("stable-tag").unwrap();
        let second = open_job_workspace("stable-tag").unwrap();
        let first_path = first.path().to_path_buf();
        let second_path = second.path().to_path_buf();
        assert_ne!(first_path, survivor);
        assert_ne!(second_path, survivor);
        assert_ne!(first_path, second_path);
        drop(first);
        drop(second);
        assert!(!first_path.exists());
        assert!(!second_path.exists());
        assert_eq!(
            std::fs::read(survivor.join("sentinel.txt")).unwrap(),
            b"survivor"
        );
        std::env::remove_var(JOB_ROOT_ENV);
    }

    // Coordinator sweep wiring: live workspaces survive the
    // helper's default-config pass while orphan sidecars sweep.
    #[tokio::test]
    async fn coordinator_sweep_preserves_live_reaps_orphans() {
        use runner_sandbox::mounts::{Workspace, JOB_ROOT_ENV};
        let _env_lock = JOB_ROOT_ENV_MUTEX.lock().await;
        let dir = runner_core::test_support::TempDir::new("wh-sweep").unwrap();
        std::env::set_var(JOB_ROOT_ENV, dir.path());
        let ws = Workspace::create("job-live").unwrap();
        std::fs::write(dir.path().join("ghost.owner"), b"1 2\n").unwrap();
        sweep_stale_workspaces(None).await;
        assert!(ws.path().exists());
        assert!(dir.path().join("job-live.owner").exists());
        assert!(!dir.path().join("ghost.owner").exists());
        drop(ws);
        std::env::remove_var(JOB_ROOT_ENV);
    }

    #[test]
    fn watchdog_flags_idle_node_at_five_minutes() {
        let start = Instant::now();
        let mut controllers: WatchdogMap = HashMap::new();
        let nodes = vec![node("i-1")];
        let actions = poll_watchdogs(&mut controllers, &nodes, start, 0);
        assert_eq!(actions, vec![ScaleAction::Keep]);
        let actions = poll_watchdogs(
            &mut controllers,
            &nodes,
            start + Duration::from_secs(299),
            0,
        );
        assert_eq!(actions, vec![ScaleAction::Keep]);
        let actions = poll_watchdogs(
            &mut controllers,
            &nodes,
            start + Duration::from_secs(300),
            0,
        );
        assert_eq!(
            actions,
            vec![ScaleAction::Terminate {
                instance_id: "i-1".to_string()
            }]
        );
    }

    #[test]
    fn watchdog_resets_on_queue_depth_and_wakeup() {
        let start = Instant::now();
        let mut controllers: WatchdogMap = HashMap::new();
        let nodes = vec![node("i-1")];
        poll_watchdogs(&mut controllers, &nodes, start, 0);
        // Queued work resets the clock: 299 more seconds still keeps.
        poll_watchdogs(
            &mut controllers,
            &nodes,
            start + Duration::from_secs(299),
            2,
        );
        let actions = poll_watchdogs(
            &mut controllers,
            &nodes,
            start + Duration::from_secs(598),
            0,
        );
        assert_eq!(actions, vec![ScaleAction::Keep]);
        // Webhook wakeup (mark_active) resets without a queue poll.
        controllers
            .get_mut("i-1")
            .unwrap()
            .mark_active(start + Duration::from_secs(598));
        let actions = poll_watchdogs(
            &mut controllers,
            &nodes,
            start + Duration::from_secs(897),
            0,
        );
        assert_eq!(actions, vec![ScaleAction::Keep]);
    }

    #[test]
    fn budget_stop_triggers_at_cap() {
        assert!(budget_allows(0.0, 25.0));
        assert!(budget_allows(24.99, 25.0));
        assert!(!budget_allows(25.0, 25.0));
        assert!(!budget_allows(30.0, 25.0));
        // Fail-closed gate: ledger errors refuse like an exceeded cap.
        assert!(spend_within_cap(Ok(0.0), 25.0));
        assert!(!spend_within_cap(Ok(25.0), 25.0));
        assert!(!spend_within_cap(Err("corrupt".to_string()), 25.0));
        // Zero cap means bursting was never enabled.
        assert!(!budget_allows(0.0, 0.0));
    }

    #[test]
    fn watchdog_map_tracks_node_membership() {
        let start = Instant::now();
        let mut controllers: WatchdogMap = HashMap::new();
        poll_watchdogs(&mut controllers, &[node("a"), node("b")], start, 0);
        assert_eq!(controllers.len(), 2);
        // Removed nodes lose their controllers; survivors keep clocks.
        poll_watchdogs(&mut controllers, &[node("b")], start, 0);
        assert!(controllers.contains_key("b"));
        assert!(!controllers.contains_key("a"));
    }

    #[tokio::test]
    async fn watchdog_cycle_keeps_node_when_provider_fails() {
        // Pool without tokens: terminate errors, node stays for retry.
        let pool = CloudPool::from_config(&runner_core::config::RunnerConfig::default());
        let state = new_shared_state();
        state.write().await.add_cloud_node(node("i-9"));
        let mut controllers: WatchdogMap = HashMap::new();
        let start = Instant::now();
        run_watchdog_cycle(&pool, &state, &mut controllers, start, 0).await;
        run_watchdog_cycle(
            &pool,
            &state,
            &mut controllers,
            start + Duration::from_secs(300),
            0,
        )
        .await;
        assert_eq!(state.read().await.cloud_nodes().len(), 1);
        assert!(controllers.contains_key("i-9"));
    }

    #[test]
    fn queued_requests_capacity() {
        assert!(is_capacity_request("queued"));
        assert!(!is_capacity_request("completed"));
        assert!(!is_capacity_request("in_progress"));
    }

    #[test]
    fn label_matching_selects_mesh_jobs() {
        let mesh = vec!["self-hosted".to_string(), "runner".to_string()];
        let cloud = vec!["ubuntu-latest".to_string()];
        assert!(job_matches_runner(&mesh));
        assert!(!job_matches_runner(&cloud));
    }

    #[test]
    fn parses_queued_mesh_jobs_only() {
        let body = serde_json::json!({
            "total_count": 3,
            "jobs": [
                { "id": 1, "run_id": 10, "name": "backend",
                  "labels": ["self-hosted", "runner"], "status": "queued" },
                { "id": 2, "run_id": 10, "name": "cloud",
                  "labels": ["ubuntu-latest"], "status": "queued" },
                { "id": 3, "run_id": 10, "name": "done",
                  "labels": ["self-hosted", "runner"], "status": "completed" },
            ],
        });
        let jobs = parse_queued_jobs(&body).unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].id, 1);
    }

    use runner_core::governor::vram::HostCapabilities;
    use runner_core::mesh::peer::JobRequirements;

    /// CPU-only host (no accelerators): plain jobs fit, GPU jobs don't.
    fn plain_host() -> HostCapabilities {
        HostCapabilities::default()
    }

    /// Bare numeric requirements (no capabilities).
    fn req(cores: f64, ram: u64) -> JobRequirements {
        JobRequirements {
            min_cores: cores,
            min_ram_mb: ram,
            ..JobRequirements::default()
        }
    }

    /// Local capacity with modest totals (8 cores / 32 GB): tests
    /// pitting Local against bigger peers keep their expectations;
    /// tests needing other local sizes build [`LocalCapacity`]
    /// directly.
    fn local(slots_free: u32) -> LocalCapacity {
        LocalCapacity {
            slots_free,
            total_cores: 8.0,
            total_ram_mb: 32768,
        }
    }

    #[test]
    fn routing_prefers_local_then_peer_then_cloud() {
        use std::collections::HashMap;
        let peer = runner_core::config::PeerRecord {
            gpu_skus: Vec::new(),
            gpu_count: None,
            node_id: "n1".to_string(),
            public_key: "k".to_string(),
            endpoint: None,
            max_cores: 4,
            max_ram_mb: 8192,
            max_vram_mb: None,
            capabilities: Vec::new(),
            status: "active".to_string(),
            host_id: None,
            node_origin: runner_core::mesh::proto::NodeOrigin::OwnHardware,
            last_seen_unix: None,
        };
        let no_load = HashMap::new();
        assert_eq!(
            route_job(
                local(1),
                &plain_host(),
                &[],
                &HashMap::new(),
                &no_load,
                &req(0.0, 0),
                None
            ),
            RouteDecision::Local
        );
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                std::slice::from_ref(&peer),
                &HashMap::new(),
                &no_load,
                &req(0.0, 0),
                None
            ),
            RouteDecision::WanPeer {
                node_id: "n1".to_string()
            }
        );
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                &[],
                &HashMap::new(),
                &no_load,
                &req(0.0, 0),
                Some("digitalocean")
            ),
            RouteDecision::Cloud {
                provider: "digitalocean".to_string()
            }
        );
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                &[],
                &HashMap::new(),
                &no_load,
                &req(0.0, 0),
                None
            ),
            RouteDecision::Wait
        );
        let mut drained = HashMap::new();
        drained.insert("n1".to_string(), "t".to_string());
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                std::slice::from_ref(&peer),
                &drained,
                &no_load,
                &req(0.0, 0),
                None
            ),
            RouteDecision::Wait
        );
    }

    #[test]
    fn routing_skips_overcap_and_undercap_peers() {
        use std::collections::HashMap;
        // 4 cores / 8192 MB donor: peer_max_jobs == 2.
        let peer = runner_core::config::PeerRecord {
            gpu_skus: Vec::new(),
            gpu_count: None,
            node_id: "n1".to_string(),
            public_key: "k".to_string(),
            endpoint: None,
            max_cores: 4,
            max_ram_mb: 8192,
            max_vram_mb: None,
            capabilities: Vec::new(),
            status: "active".to_string(),
            host_id: None,
            node_origin: runner_core::mesh::proto::NodeOrigin::OwnHardware,
            last_seen_unix: None,
        };
        let peers = std::slice::from_ref(&peer);
        let drained: HashMap<String, String> = HashMap::new();
        let idle: HashMap<String, u32> = HashMap::new();
        // Job minimums above caps fall through to cloud.
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                peers,
                &drained,
                &idle,
                &req(64.0, 0),
                Some("digitalocean")
            ),
            RouteDecision::Cloud {
                provider: "digitalocean".to_string()
            }
        );
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                peers,
                &drained,
                &idle,
                &req(0.0, 1_000_000),
                Some("digitalocean")
            ),
            RouteDecision::Cloud {
                provider: "digitalocean".to_string()
            }
        );
        // Minimums within caps still route to the peer.
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                peers,
                &drained,
                &idle,
                &req(2.0, 4096),
                None
            ),
            RouteDecision::WanPeer {
                node_id: "n1".to_string()
            }
        );
        // At cap load the peer is skipped; below cap it takes jobs.
        let mut load = HashMap::new();
        load.insert("n1".to_string(), 2u32);
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                peers,
                &drained,
                &load,
                &req(0.0, 0),
                None
            ),
            RouteDecision::Wait
        );
        load.insert("n1".to_string(), 1u32);
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                peers,
                &drained,
                &load,
                &req(0.0, 0),
                None
            ),
            RouteDecision::WanPeer {
                node_id: "n1".to_string()
            }
        );
    }

    #[test]
    fn routing_fails_closed_on_non_active_peers() {
        use std::collections::HashMap;
        // `join` persists "joining"; only a completed handshake may
        // flip a peer to "active". Unproven peers never take jobs:
        // routing falls through to cloud, else waits.
        let joining = runner_core::config::PeerRecord {
            gpu_skus: Vec::new(),
            gpu_count: None,
            node_id: "n1".to_string(),
            public_key: "k".to_string(),
            endpoint: None,
            max_cores: 4,
            max_ram_mb: 8192,
            max_vram_mb: None,
            capabilities: Vec::new(),
            status: "joining".to_string(),
            host_id: None,
            node_origin: runner_core::mesh::proto::NodeOrigin::OwnHardware,
            last_seen_unix: None,
        };
        let peers = std::slice::from_ref(&joining);
        let empty = HashMap::new();
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                peers,
                &HashMap::new(),
                &empty,
                &req(0.0, 0),
                Some("digitalocean")
            ),
            RouteDecision::Cloud {
                provider: "digitalocean".to_string()
            }
        );
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                peers,
                &HashMap::new(),
                &empty,
                &req(0.0, 0),
                None
            ),
            RouteDecision::Wait
        );
        // Peer-excluded recompute (the WAN fallback path) can never
        // loop back to a peer.
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                &[],
                &HashMap::new(),
                &empty,
                &req(0.0, 0),
                Some("render")
            ),
            RouteDecision::Cloud {
                provider: "render".to_string()
            }
        );
    }

    /// GPU-aware routing: a GPU job skips a VRAM-less local host
    /// (blind-spot closed) and lands on a fitting peer; peers
    /// missing VRAM or capabilities never match.
    #[test]
    fn routing_matches_gpu_jobs_to_capable_hosts() {
        use runner_core::governor::vram::HostCapabilities;
        use runner_core::mesh::peer::parse_job_requirements;
        use std::collections::HashMap;
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let gpu_req = parse_job_requirements(&labels(&["gpu", "cuda", "vram-8gb"])).unwrap();
        let cpu_req = parse_job_requirements(&labels(&["cpu-2"])).unwrap();
        let gpu_host = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(24576),
            vram_free_mb: Some(20000),
            cuda_devices: vec![runner_core::governor::vram::VramSample {
                id: runner_core::governor::vram::DeviceId::Cuda(0),
                total_mb: 24576,
                free_mb: Some(20000),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            }],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        let gpu_peer = runner_core::config::PeerRecord {
            gpu_skus: Vec::new(),
            gpu_count: None,
            node_id: "gpu1".to_string(),
            public_key: "k".to_string(),
            endpoint: None,
            max_cores: 16,
            max_ram_mb: 65536,
            max_vram_mb: Some(24576),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
            status: "active".to_string(),
            host_id: None,
            node_origin: runner_core::mesh::proto::NodeOrigin::OwnHardware,
            last_seen_unix: None,
        };
        let cpu_peer = runner_core::config::PeerRecord {
            gpu_skus: Vec::new(),
            gpu_count: None,
            node_id: "cpu1".to_string(),
            public_key: "k".to_string(),
            endpoint: None,
            max_cores: 64,
            max_ram_mb: 262144,
            max_vram_mb: None,
            capabilities: Vec::new(),
            status: "active".to_string(),
            host_id: None,
            node_origin: runner_core::mesh::proto::NodeOrigin::OwnHardware,
            last_seen_unix: None,
        };
        let no_load = HashMap::new();
        // Blind-spot closed: free local slots but no VRAM -> peer.
        assert_eq!(
            route_job(
                local(4),
                &plain_host(),
                std::slice::from_ref(&gpu_peer),
                &HashMap::new(),
                &no_load,
                &gpu_req,
                None
            ),
            RouteDecision::WanPeer {
                node_id: "gpu1".to_string()
            }
        );
        // Fitting local host takes it.
        assert_eq!(
            route_job(
                local(4),
                &gpu_host,
                std::slice::from_ref(&gpu_peer),
                &HashMap::new(),
                &no_load,
                &gpu_req,
                None
            ),
            RouteDecision::Local
        );
        // Huge-iron CPU peer never takes a GPU job; CPU-only
        // clouds are no fallback either, so it waits.
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                std::slice::from_ref(&cpu_peer),
                &HashMap::new(),
                &no_load,
                &gpu_req,
                Some("nebius")
            ),
            RouteDecision::Wait
        );
        // Plain CPU jobs still land locally with free slots.
        assert_eq!(
            route_job(
                local(2),
                &plain_host(),
                std::slice::from_ref(&gpu_peer),
                &HashMap::new(),
                &no_load,
                &cpu_req,
                None
            ),
            RouteDecision::Local
        );
    }

    /// Fleet peer with GPU tokens, optional VRAM cap and SKU claims.
    fn fleet_peer(
        id: &str,
        cores: u32,
        ram: u64,
        vram: Option<u64>,
        skus: &[&str],
    ) -> runner_core::config::PeerRecord {
        runner_core::config::PeerRecord {
            node_id: id.to_string(),
            public_key: "k".to_string(),
            endpoint: None,
            max_cores: cores,
            max_ram_mb: ram,
            max_vram_mb: vram,
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
            gpu_skus: skus.iter().map(|sku| sku.to_string()).collect(),
            gpu_count: None,
            status: "active".to_string(),
            host_id: None,
            node_origin: runner_core::mesh::proto::NodeOrigin::OwnHardware,
            last_seen_unix: None,
        }
    }

    fn sized_local(slots: u32, cores: f64, ram: u64) -> LocalCapacity {
        LocalCapacity {
            slots_free: slots,
            total_cores: cores,
            total_ram_mb: ram,
        }
    }

    /// Universal best-fit: the lowest-qualifying candidate wins
    /// across Local + peers on every dimension — local-first is
    /// gone except as a tiebreak.
    #[test]
    fn routing_best_fit_picks_lowest_qualifying_node() {
        use std::collections::HashMap;
        let idle = HashMap::new();
        let drained = HashMap::new();
        let cpu = req(2.0, 4096);
        // Small local beats a big peer.
        let big = fleet_peer("big", 64, 524288, None, &[]);
        assert_eq!(
            route_job(
                sized_local(2, 4.0, 16384),
                &plain_host(),
                std::slice::from_ref(&big),
                &drained,
                &idle,
                &cpu,
                Some("digitalocean"),
            ),
            RouteDecision::Local
        );
        // Big local loses to a small peer (no local-first).
        let small = fleet_peer("small", 4, 16384, None, &[]);
        assert_eq!(
            route_job(
                sized_local(2, 64.0, 524288),
                &plain_host(),
                std::slice::from_ref(&small),
                &drained,
                &idle,
                &cpu,
                Some("digitalocean"),
            ),
            RouteDecision::WanPeer {
                node_id: "small".to_string()
            }
        );
        // Peer-vs-peer: smallest wins regardless of fleet order.
        let peers = [big.clone(), small.clone()];
        assert_eq!(
            route_job(local(0), &plain_host(), &peers, &drained, &idle, &cpu, None),
            RouteDecision::WanPeer {
                node_id: "small".to_string()
            }
        );
        let peers = [small.clone(), big.clone()];
        assert_eq!(
            route_job(local(0), &plain_host(), &peers, &drained, &idle, &cpu, None),
            RouteDecision::WanPeer {
                node_id: "small".to_string()
            }
        );
        // Exact Local/peer tie: Local wins.
        let twin = fleet_peer("twin", 8, 32768, None, &[]);
        assert_eq!(
            route_job(
                local(2),
                &plain_host(),
                std::slice::from_ref(&twin),
                &drained,
                &idle,
                &req(0.0, 0),
                None,
            ),
            RouteDecision::Local
        );
        // Peer/peer tie: first fleet entry wins (stable).
        let twin_b = fleet_peer("twin-b", 8, 32768, None, &[]);
        let peers = [twin.clone(), twin_b];
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                &peers,
                &drained,
                &idle,
                &req(0.0, 0),
                None
            ),
            RouteDecision::WanPeer {
                node_id: "twin".to_string()
            }
        );
    }

    /// Best-fit spans the VRAM dimension: a `vram-8gb` job avoids
    /// the 80 GB card/host while a smaller fit exists.
    #[test]
    fn routing_best_fit_spans_vram() {
        use runner_core::governor::vram::{DeviceId, HostCapabilities, VramSample};
        use runner_core::mesh::peer::parse_job_requirements;
        use std::collections::HashMap;
        let card = |id: u32, total: u64| VramSample {
            id: DeviceId::Cuda(id),
            total_mb: total,
            free_mb: Some(total),
            product_name: None,
            gpu_sku: None,
            compute_cap: None,
        };
        let t4_host = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(16384),
            vram_free_mb: Some(16384),
            cuda_devices: vec![card(0, 16384)],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        let h100_host = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(81920),
            vram_free_mb: Some(81920),
            cuda_devices: vec![card(0, 81920)],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let gpu8 = parse_job_requirements(&labels(&["gpu", "cuda", "vram-8gb"])).unwrap();
        let idle = HashMap::new();
        let drained = HashMap::new();
        // Small local card beats a big VRAM peer.
        let h100_peer = fleet_peer("h100", 16, 131072, Some(81920), &[]);
        assert_eq!(
            route_job(
                sized_local(2, 8.0, 65536),
                &t4_host,
                std::slice::from_ref(&h100_peer),
                &drained,
                &idle,
                &gpu8,
                None,
            ),
            RouteDecision::Local
        );
        // Big local card loses to a small VRAM peer.
        let t4_peer = fleet_peer("t4", 8, 65536, Some(16384), &[]);
        assert_eq!(
            route_job(
                sized_local(2, 8.0, 65536),
                &h100_host,
                std::slice::from_ref(&t4_peer),
                &drained,
                &idle,
                &gpu8,
                None,
            ),
            RouteDecision::WanPeer {
                node_id: "t4".to_string()
            }
        );
    }

    /// `gpu-count-N` routing: peers whose claimed count covers
    /// the pin qualify; unclaimed (pre-S) peers count as one
    /// card, so single-GPU jobs still route to them while
    /// multi-card jobs skip them.
    #[test]
    fn routing_enforces_peer_gpu_count_claims() {
        use runner_core::mesh::peer::parse_job_requirements;
        use std::collections::HashMap;
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let idle = HashMap::new();
        let drained = HashMap::new();
        let mut quad = fleet_peer("quad", 16, 131072, Some(81920), &[]);
        quad.gpu_count = Some(4);
        let mut solo = fleet_peer("solo", 16, 131072, Some(81920), &[]);
        solo.gpu_count = Some(1);
        let legacy = fleet_peer("legacy", 16, 131072, Some(81920), &[]);
        let pair =
            parse_job_requirements(&labels(&["gpu", "cuda", "vram-8gb", "gpu-count-2"])).unwrap();
        // Multi-card job skips the 1-card and unclaimed peers.
        let peers = [legacy.clone(), solo.clone(), quad.clone()];
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                &peers,
                &drained,
                &idle,
                &pair,
                None,
            ),
            RouteDecision::WanPeer {
                node_id: "quad".to_string()
            }
        );
        // No peer covers count 8: wait (never a smaller pin).
        let oct =
            parse_job_requirements(&labels(&["gpu", "cuda", "vram-8gb", "gpu-count-8"])).unwrap();
        assert_eq!(
            route_job(local(0), &plain_host(), &peers, &drained, &idle, &oct, None,),
            RouteDecision::Wait
        );
        // Single-GPU job still takes the unclaimed peer first
        // (fleet order among equal fits).
        let one = parse_job_requirements(&labels(&["gpu", "cuda", "vram-8gb"])).unwrap();
        assert_eq!(
            route_job(local(0), &plain_host(), &peers, &drained, &idle, &one, None,),
            RouteDecision::WanPeer {
                node_id: "legacy".to_string()
            }
        );
    }

    /// Pool-gated GPU offering for routing table tests.
    #[allow(clippy::too_many_arguments)]
    fn gpu_candidate(
        provider: &str,
        instance_sku: &str,
        gpu_sku: Option<&str>,
        gpu_count: u32,
        vram_per_gpu_mb: u64,
        cores: f64,
        ram_mb: u64,
        caps: &[&str],
        hourly_rate_millies: u64,
    ) -> runner_core::mesh::cloud::CloudBurstCandidate {
        runner_core::mesh::cloud::CloudBurstCandidate {
            provider: provider.to_string(),
            instance_sku: instance_sku.to_string(),
            gpu_sku: gpu_sku.map(str::to_string),
            gpu_count,
            vram_per_gpu_mb,
            cores,
            ram_mb,
            capabilities: caps.iter().map(|c| c.to_string()).collect(),
            hourly_rate_millies,
        }
    }

    fn gpu_fleet() -> Vec<runner_core::mesh::cloud::CloudBurstCandidate> {
        vec![
            gpu_candidate(
                "aws",
                "g5.2xlarge",
                Some("a10g"),
                1,
                24576,
                8.0,
                32768,
                &["gpu", "cuda"],
                1210,
            ),
            gpu_candidate(
                "gcp",
                "a2-highgpu-1g",
                Some("a100"),
                1,
                40960,
                12.0,
                87040,
                &["gpu", "cuda"],
                4000,
            ),
            gpu_candidate(
                "aws",
                "p4d.24xlarge",
                Some("a100"),
                8,
                40960,
                96.0,
                1179648,
                &["gpu", "cuda"],
                32000,
            ),
        ]
    }

    /// Cloud GPU routing: only after Local + peers exhaust, only
    /// for accelerator jobs without KVM, only for matching shapes
    /// — and the cheapest sufficient shape wins.
    #[test]
    fn routing_bursts_gpu_to_cheapest_sufficient_shape() {
        use runner_core::mesh::peer::parse_job_requirements;
        use std::collections::HashMap;
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let idle = HashMap::new();
        let drained = HashMap::new();
        let fleet = gpu_fleet();
        let route = |req: &runner_core::mesh::peer::JobRequirements| {
            route_job_with_gpu_cloud(
                local(0),
                &plain_host(),
                &[],
                &drained,
                &idle,
                req,
                Some("hetzner"),
                runner_core::mesh::peer::SelectionPolicy::BestFit,
                &fleet,
            )
        };
        // Small CUDA job: cheapest shape (g5).
        let small = parse_job_requirements(&labels(&["gpu", "cuda", "vram-8gb"])).unwrap();
        assert_eq!(
            route(&small),
            RouteDecision::CloudGpu {
                provider: "aws".to_string(),
                instance_sku: "g5.2xlarge".to_string(),
                gpu_sku: Some("a10g".to_string()),
                gpu_count: 1,
                hourly_rate_millies: 1210,
            }
        );
        // 32 GB floor excludes the 24 GB shape: next cheapest.
        let big = parse_job_requirements(&labels(&["gpu", "cuda", "vram-32gb"])).unwrap();
        assert!(matches!(
            route(&big),
            RouteDecision::CloudGpu { instance_sku, .. } if instance_sku == "a2-highgpu-1g"
        ));
        // SKU pin only the a100 shapes carry.
        let pinned = parse_job_requirements(&labels(&["gpu-a100", "cuda", "vram-8gb"])).unwrap();
        assert!(matches!(
            route(&pinned),
            RouteDecision::CloudGpu { instance_sku, .. } if instance_sku == "a2-highgpu-1g"
        ));
        // Unmatched SKU pin waits (never a wrong card).
        let wrong = parse_job_requirements(&labels(&["gpu-h100", "cuda", "vram-8gb"])).unwrap();
        assert_eq!(route(&wrong), RouteDecision::Wait);
        // Count 2 needs the 8-GPU shape.
        let pair =
            parse_job_requirements(&labels(&["gpu", "cuda", "vram-8gb", "gpu-count-2"])).unwrap();
        assert!(matches!(
            route(&pair),
            RouteDecision::CloudGpu { instance_sku, gpu_count: 8, .. }
                if instance_sku == "p4d.24xlarge"
        ));
        // ROCm job: no ROCm shape offered, waits.
        let rocm = parse_job_requirements(&labels(&["gpu", "rocm", "vram-8gb"])).unwrap();
        assert_eq!(route(&rocm), RouteDecision::Wait);
        // KVM + GPU stays fail-closed (cloud has no KVM).
        let kvm = parse_job_requirements(&labels(&["gpu", "cuda", "vram-8gb", "kvm"])).unwrap();
        assert_eq!(route(&kvm), RouteDecision::Wait);
        // CPU jobs take the CPU burst path, never a GPU shape.
        let cpu = parse_job_requirements(&labels(&["cpu-2"])).unwrap();
        assert_eq!(
            route(&cpu),
            RouteDecision::Cloud {
                provider: "hetzner".to_string()
            }
        );
        // Node pins stay confined (never burst elsewhere).
        let pinned_node =
            parse_job_requirements(&labels(&["gpu", "cuda", "vram-8gb", "node-ghost"])).unwrap();
        assert_eq!(route(&pinned_node), RouteDecision::Wait);
    }

    /// Local + peers always win over cloud GPU shapes.
    #[test]
    fn routing_prefers_local_and_peers_over_cloud_gpu() {
        use runner_core::mesh::peer::parse_job_requirements;
        use std::collections::HashMap;
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let idle = HashMap::new();
        let drained = HashMap::new();
        let fleet = gpu_fleet();
        let req = parse_job_requirements(&labels(&["gpu", "cuda", "vram-8gb"])).unwrap();
        // Qualifying local slot beats every shape.
        let host = {
            use runner_core::governor::vram::{DeviceId, HostCapabilities, VramSample};
            HostCapabilities {
                generic_devices: Vec::new(),
                vram_mb: Some(16384),
                vram_free_mb: Some(16384),
                cuda_devices: vec![VramSample {
                    id: DeviceId::Cuda(0),
                    total_mb: 16384,
                    free_mb: Some(16384),
                    product_name: None,
                    gpu_sku: None,
                    compute_cap: None,
                }],
                rocm_devices: Vec::new(),
                rocm_ordinals: Vec::new(),
                capabilities: vec!["gpu".to_string(), "cuda".to_string()],
            }
        };
        assert_eq!(
            route_job_with_gpu_cloud(
                local(2),
                &host,
                &[],
                &drained,
                &idle,
                &req,
                Some("hetzner"),
                runner_core::mesh::peer::SelectionPolicy::BestFit,
                &fleet,
            ),
            RouteDecision::Local
        );
        // Qualifying peer beats every shape.
        let peer = fleet_peer("n1", 8, 65536, Some(16384), &[]);
        assert_eq!(
            route_job_with_gpu_cloud(
                local(0),
                &plain_host(),
                std::slice::from_ref(&peer),
                &drained,
                &idle,
                &req,
                Some("hetzner"),
                runner_core::mesh::peer::SelectionPolicy::BestFit,
                &fleet,
            ),
            RouteDecision::WanPeer {
                node_id: "n1".to_string()
            }
        );
    }

    /// Max-headroom takes the priciest roomiest GPU shape (the
    /// cost tuple descending); ties keep pool order.
    #[test]
    fn routing_cloud_gpu_max_headroom_reverses() {
        use runner_core::mesh::peer::parse_job_requirements;
        use std::collections::HashMap;
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let idle = HashMap::new();
        let drained = HashMap::new();
        let fleet = gpu_fleet();
        let req = parse_job_requirements(&labels(&["gpu", "cuda", "vram-8gb"])).unwrap();
        assert!(matches!(
            route_job_with_gpu_cloud(
                local(0),
                &plain_host(),
                &[],
                &drained,
                &idle,
                &req,
                Some("hetzner"),
                runner_core::mesh::peer::SelectionPolicy::MaxHeadroom,
                &fleet,
            ),
            RouteDecision::CloudGpu { instance_sku, .. } if instance_sku == "p4d.24xlarge"
        ));
        // Local-first matches best-fit pricing.
        assert!(matches!(
            route_job_with_gpu_cloud(
                local(0),
                &plain_host(),
                &[],
                &drained,
                &idle,
                &req,
                Some("hetzner"),
                runner_core::mesh::peer::SelectionPolicy::LocalFirst,
                &fleet,
            ),
            RouteDecision::CloudGpu { instance_sku, .. } if instance_sku == "g5.2xlarge"
        ));
    }

    /// Unpinned cloud GPU profiles (`gpu_sku: None`) satisfy
    /// unpinned GPU requests on floors + tokens, but never an
    /// explicit `gpu-<sku>` pin (fail closed, like local and
    /// peer SKU matching).
    #[test]
    fn routing_cloud_gpu_unpinned_profiles_skip_explicit_pins() {
        use runner_core::mesh::peer::parse_job_requirements;
        use std::collections::HashMap;
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let idle = HashMap::new();
        let drained = HashMap::new();
        // Local fleet (the shared one pins every SKU): a cheap
        // unpinned shape plus a pricier h100 shape.
        let fleet = vec![
            gpu_candidate(
                "aws",
                "gpu-any",
                None,
                1,
                24576,
                8.0,
                32768,
                &["gpu", "cuda"],
                500,
            ),
            gpu_candidate(
                "aws",
                "p5-h100",
                Some("h100"),
                1,
                81920,
                8.0,
                32768,
                &["gpu", "cuda"],
                5000,
            ),
        ];
        let route = |req: &runner_core::mesh::peer::JobRequirements| {
            route_job_with_gpu_cloud(
                local(0),
                &plain_host(),
                &[],
                &drained,
                &idle,
                req,
                Some("hetzner"),
                runner_core::mesh::peer::SelectionPolicy::BestFit,
                &fleet,
            )
        };
        // Unpinned request takes the cheap unpinned shape.
        let open = parse_job_requirements(&labels(&["gpu", "cuda", "vram-8gb"])).unwrap();
        assert!(matches!(
            route(&open),
            RouteDecision::CloudGpu { instance_sku, .. } if instance_sku == "gpu-any"
        ));
        // Explicit pin skips the unpinned shape for the h100 one.
        let pinned = parse_job_requirements(&labels(&["gpu-h100", "cuda", "vram-8gb"])).unwrap();
        assert!(matches!(
            route(&pinned),
            RouteDecision::CloudGpu { instance_sku, .. } if instance_sku == "p5-h100"
        ));
        // Pin with no matching shape waits (never the unpinned one).
        let wrong = parse_job_requirements(&labels(&["gpu-a100", "cuda", "vram-8gb"])).unwrap();
        assert_eq!(route(&wrong), RouteDecision::Wait);
    }

    /// Policy overrides: max-headroom takes the roomiest, local-first
    /// pins local when it qualifies, else best-fits peers.
    #[test]
    fn routing_policy_overrides_reorder_candidates() {
        use runner_core::mesh::peer::{parse_job_requirements, SelectionPolicy};
        use std::collections::HashMap;
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let idle = HashMap::new();
        let drained = HashMap::new();
        let small = fleet_peer("small", 4, 16384, None, &[]);
        let big = fleet_peer("big", 64, 524288, None, &[]);
        let peers = [small.clone(), big.clone()];
        // Max-headroom reverses best-fit.
        let roomy = parse_job_requirements(&labels(&["cpu-2", "policy-max-headroom"])).unwrap();
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                &peers,
                &drained,
                &idle,
                &roomy,
                None
            ),
            RouteDecision::WanPeer {
                node_id: "big".to_string()
            }
        );
        // Explicit with_policy call matches the label path.
        assert_eq!(
            route_job_with_policy(
                local(0),
                &plain_host(),
                &peers,
                &drained,
                &idle,
                &req(2.0, 4096),
                None,
                SelectionPolicy::MaxHeadroom,
            ),
            RouteDecision::WanPeer {
                node_id: "big".to_string()
            }
        );
        // Local-first pins a big local host over a small peer...
        let pinned = parse_job_requirements(&labels(&["cpu-2", "policy-local-first"])).unwrap();
        assert_eq!(
            route_job(
                sized_local(2, 64.0, 524288),
                &plain_host(),
                std::slice::from_ref(&small),
                &drained,
                &idle,
                &pinned,
                None,
            ),
            RouteDecision::Local
        );
        // ...but falls back to best-fit peers when local is full.
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                &peers,
                &drained,
                &idle,
                &pinned,
                None,
            ),
            RouteDecision::WanPeer {
                node_id: "small".to_string()
            }
        );
        // Label beats the fleet default passed to with_policy.
        assert_eq!(
            route_job_with_policy(
                local(0),
                &plain_host(),
                &peers,
                &drained,
                &idle,
                &roomy,
                None,
                SelectionPolicy::LocalFirst,
            ),
            RouteDecision::WanPeer {
                node_id: "big".to_string()
            }
        );
        // Fleet default applies when the job carries no label.
        assert_eq!(
            resolve_selection_policy(&req(2.0, 4096), Some(SelectionPolicy::MaxHeadroom)),
            SelectionPolicy::MaxHeadroom
        );
        assert_eq!(
            resolve_selection_policy(&req(2.0, 4096), None),
            SelectionPolicy::BestFit
        );
    }

    /// `node-<id>` pins restrict the fleet to one peer; pins never
    /// silently run elsewhere (not even cloud).
    #[test]
    fn routing_node_pin_restricts_and_waits() {
        use runner_core::mesh::peer::parse_job_requirements;
        use std::collections::HashMap;
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let idle = HashMap::new();
        let drained = HashMap::new();
        let small = fleet_peer("small", 4, 16384, None, &[]);
        let big = fleet_peer("big", 64, 524288, None, &[]);
        let peers = [small, big];
        let pinned = parse_job_requirements(&labels(&["cpu-2", "node-big"])).unwrap();
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                &peers,
                &drained,
                &idle,
                &pinned,
                None
            ),
            RouteDecision::WanPeer {
                node_id: "big".to_string()
            }
        );
        // Unknown node: waits (cloud is not a substitute for a pin).
        let ghost = parse_job_requirements(&labels(&["cpu-2", "node-ghost"])).unwrap();
        assert_eq!(
            route_job(
                local(2),
                &plain_host(),
                &peers,
                &drained,
                &idle,
                &ghost,
                Some("digitalocean"),
            ),
            RouteDecision::Wait
        );
        // Pinned but drained: waits too.
        let mut drained = HashMap::new();
        drained.insert("big".to_string(), " examiner".to_string());
        assert_eq!(
            route_job(
                local(2),
                &plain_host(),
                &peers,
                &drained,
                &idle,
                &pinned,
                None
            ),
            RouteDecision::Wait
        );
    }

    /// `gpu-<sku>` pins match advertised peer inventory; legacy
    /// peers without SKU claims never take pinned jobs.
    #[test]
    fn routing_gpu_sku_pin_matches_peer_inventory() {
        use runner_core::mesh::peer::parse_job_requirements;
        use std::collections::HashMap;
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let idle = HashMap::new();
        let drained = HashMap::new();
        let h100 = fleet_peer("h100", 16, 131072, Some(81920), &["h100"]);
        let legacy = fleet_peer("legacy", 16, 131072, Some(81920), &[]);
        let peers = [legacy.clone(), h100.clone()];
        let pinned =
            parse_job_requirements(&labels(&["gpu", "cuda", "vram-8gb", "gpu-h100"])).unwrap();
        // Legacy sorts first but cannot take the pin; h100 does.
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                &peers,
                &drained,
                &idle,
                &pinned,
                None
            ),
            RouteDecision::WanPeer {
                node_id: "h100".to_string()
            }
        );
        // No claimant at all: GPU jobs wait (never cloud).
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                std::slice::from_ref(&legacy),
                &drained,
                &idle,
                &pinned,
                Some("digitalocean"),
            ),
            RouteDecision::Wait
        );
        // Unpinned jobs still use legacy peers (claims only gate pins).
        let open = parse_job_requirements(&labels(&["gpu", "cuda", "vram-8gb"])).unwrap();
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                std::slice::from_ref(&legacy),
                &drained,
                &idle,
                &open,
                None,
            ),
            RouteDecision::WanPeer {
                node_id: "legacy".to_string()
            }
        );
    }

    /// Local-race fallback: re-routing with zero local slots (the
    /// lost-reserve path) still tries idle GPU peers before Cloud.
    /// Cycle settle refreshes liabilities before routing: a
    /// partially-measured hold must route on settled (not stale)
    /// accounting, or allocated VRAM double-counts and Local
    /// deflects forever. The canned settlement stands in for
    /// hardware measurement (uncontrollable in tests); the helper
    /// pins the settle -> refresh -> route chain the fix adds.
    #[tokio::test]
    async fn cycle_settle_refreshes_liabilities_before_route() {
        use runner_core::governor::vram::{
            DeviceId, DevicePick, HostCapabilities, SpawnPidSinks, VramSample,
        };
        use runner_core::mesh::peer::parse_job_requirements;
        use std::collections::HashMap;
        let card = DeviceId::Cuda(0);
        // One 16GB CUDA card, 2GB allocated by our hold (floor
        // 8GB, measured 2GB: 6GB may still materialize).
        let state = new_shared_state();
        let hold = {
            let mut guard = state.write().await;
            guard.last_slots = 8;
            let pick = DevicePick {
                device_id: card.clone(),
                total_mb: 16384,
                live_free_mb: 16384,
            };
            guard
                .try_reserve_gpu_slot(std::slice::from_ref(&pick), 8192, &SpawnPidSinks::new())
                .expect("seed hold fits")
        };
        state
            .write()
            .await
            .settle_gpu_hold(hold, &[(card.clone(), 2048)]);
        let host = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(16384),
            vram_free_mb: Some(14336),
            cuda_devices: vec![VramSample {
                id: card.clone(),
                total_mb: 16384,
                free_mb: Some(14336),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            }],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let job8 = parse_job_requirements(&labels(&["cuda", "vram-8gb"])).unwrap();
        // Stale view (pre-fix ordering): live minus the full 8GB
        // floor leaves 6GB, so the 8GB job deflects to Wait.
        let stale: HashMap<DeviceId, u64> = [(card.clone(), 8192)].into_iter().collect();
        let stale_host = host.with_committed_vram_holds(&stale);
        assert!(!job8.satisfied_by(&stale_host));
        assert_eq!(
            route_job(
                local(4),
                &stale_host,
                &[],
                &HashMap::new(),
                &HashMap::new(),
                &job8,
                None
            ),
            RouteDecision::Wait
        );
        // Reset view: the cycle zeroes the direct settle back to
        // full charge on every platform (pid-0 sinks read dead on
        // Linux; other platforms measure nothing, so the batch
        // resets unconditionally), and the job deflects.
        let (refreshed, refreshed_seq) = settle_cycle_holds(&state).await;
        assert_eq!(refreshed.get(&card).copied(), Some(8192));
        // Direct settle (1) + reset-change bump (1) everywhere;
        // Linux additionally settles the dead entry (+1).
        if cfg!(target_os = "linux") {
            assert_eq!(refreshed_seq, 3);
        } else {
            assert_eq!(refreshed_seq, 2);
        }
        let routed = host.with_committed_vram_holds(&refreshed);
        assert!(!job8.satisfied_by(&routed));
        assert_eq!(
            route_job(
                local(4),
                &routed,
                &[],
                &HashMap::new(),
                &HashMap::new(),
                &job8,
                None
            ),
            RouteDecision::Wait
        );
    }

    /// Exclusion filtering skips tried peers and passes through
    /// untouched with no exclusions; filtered slices route onward
    /// to the next eligible peer (or Wait when all are tried).
    #[test]
    fn filtered_route_peers_skips_tried_prefix() {
        use runner_core::mesh::peer::parse_job_requirements;
        use std::collections::HashMap;
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let gpu_req = parse_job_requirements(&labels(&["gpu", "cuda", "vram-8gb"])).unwrap();
        let gpu_peer = |node_id: &str| runner_core::config::PeerRecord {
            gpu_skus: Vec::new(),
            gpu_count: None,
            node_id: node_id.to_string(),
            public_key: "k".to_string(),
            endpoint: None,
            max_cores: 16,
            max_ram_mb: 65536,
            max_vram_mb: Some(24576),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
            status: "active".to_string(),
            host_id: None,
            node_origin: runner_core::mesh::proto::NodeOrigin::OwnHardware,
            last_seen_unix: None,
        };
        let fleet = vec![gpu_peer("gpu1"), gpu_peer("gpu2")];
        let ids = |peers: &[runner_core::config::PeerRecord]| {
            peers.iter().map(|p| p.node_id.clone()).collect::<Vec<_>>()
        };
        // No exclusions: untouched, order preserved.
        assert_eq!(
            ids(&filtered_route_peers(&fleet, &[])),
            vec!["gpu1".to_string(), "gpu2".to_string()]
        );
        // Saved prefix skipped; unknown ids never match.
        assert_eq!(
            ids(&filtered_route_peers(&fleet, &["gpu1".to_string()])),
            vec!["gpu2".to_string()]
        );
        assert_eq!(
            ids(&filtered_route_peers(&fleet, &["ghost".to_string()])),
            vec!["gpu1".to_string(), "gpu2".to_string()]
        );
        assert!(filtered_route_peers(&fleet, &["gpu1".to_string(), "gpu2".to_string()]).is_empty());
        // Composition: the filtered slice routes onward (next
        // peer) or wraps to Wait when all are tried.
        let route = |remaining: &[runner_core::config::PeerRecord]| {
            route_job(
                local(0),
                &plain_host(),
                remaining,
                &HashMap::new(),
                &HashMap::new(),
                &gpu_req,
                Some("nebius"),
            )
        };
        assert_eq!(
            route(&filtered_route_peers(&fleet, &["gpu1".to_string()])),
            RouteDecision::WanPeer {
                node_id: "gpu2".to_string()
            }
        );
        assert_eq!(
            route(&filtered_route_peers(
                &fleet,
                &["gpu1".to_string(), "gpu2".to_string()]
            )),
            RouteDecision::Wait
        );
    }

    #[test]
    fn local_race_reroute_prefers_peers_over_cloud() {
        use runner_core::mesh::peer::parse_job_requirements;
        use std::collections::HashMap;
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let gpu_req = parse_job_requirements(&labels(&["gpu", "cuda", "vram-8gb"])).unwrap();
        let gpu_peer = runner_core::config::PeerRecord {
            gpu_skus: Vec::new(),
            gpu_count: None,
            node_id: "gpu1".to_string(),
            public_key: "k".to_string(),
            endpoint: None,
            max_cores: 16,
            max_ram_mb: 65536,
            max_vram_mb: Some(24576),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
            status: "active".to_string(),
            host_id: None,
            node_origin: runner_core::mesh::proto::NodeOrigin::OwnHardware,
            last_seen_unix: None,
        };
        // Zero local slots with an idle peer: the re-route still
        // tries the peer instead of Cloud/Wait.
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                std::slice::from_ref(&gpu_peer),
                &HashMap::new(),
                &HashMap::new(),
                &gpu_req,
                Some("nebius")
            ),
            RouteDecision::WanPeer {
                node_id: "gpu1".to_string()
            }
        );
        // Zero slots without peers: GPU jobs wait (cloud pools are
        // CPU-only, never a GPU fallback).
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                &[],
                &HashMap::new(),
                &HashMap::new(),
                &gpu_req,
                Some("nebius")
            ),
            RouteDecision::Wait
        );
    }

    /// Decline-retry fallback: excluding a decliner re-routes to the
    /// next eligible peer; an exhausted fleet falls back to Cloud
    /// for CPU jobs and Wait for GPU jobs.
    #[test]
    fn decline_retry_walks_remaining_peers_then_cloud_or_wait() {
        use runner_core::mesh::peer::parse_job_requirements;
        use std::collections::HashMap;
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let gpu_req = parse_job_requirements(&labels(&["gpu", "cuda", "vram-8gb"])).unwrap();
        let cpu_req = parse_job_requirements(&labels(&["cpu-2"])).unwrap();
        let gpu_peer = |node_id: &str| runner_core::config::PeerRecord {
            gpu_skus: Vec::new(),
            gpu_count: None,
            node_id: node_id.to_string(),
            public_key: "k".to_string(),
            endpoint: None,
            max_cores: 16,
            max_ram_mb: 65536,
            max_vram_mb: Some(24576),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
            status: "active".to_string(),
            host_id: None,
            node_origin: runner_core::mesh::proto::NodeOrigin::OwnHardware,
            last_seen_unix: None,
        };
        let fleet = vec![gpu_peer("gpu1"), gpu_peer("gpu2")];
        // Full fleet: the first eligible peer wins.
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                &fleet,
                &HashMap::new(),
                &HashMap::new(),
                &gpu_req,
                None
            ),
            RouteDecision::WanPeer {
                node_id: "gpu1".to_string()
            }
        );
        // gpu1 declined (excluded from the recompute): gpu2 next.
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                &fleet[1..],
                &HashMap::new(),
                &HashMap::new(),
                &gpu_req,
                None
            ),
            RouteDecision::WanPeer {
                node_id: "gpu2".to_string()
            }
        );
        // Fleet exhausted: GPU jobs wait even with cloud offered...
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                &[],
                &HashMap::new(),
                &HashMap::new(),
                &gpu_req,
                Some("nebius")
            ),
            RouteDecision::Wait
        );
        // ...while CPU jobs burst to cloud.
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                &[],
                &HashMap::new(),
                &HashMap::new(),
                &cpu_req,
                Some("nebius")
            ),
            RouteDecision::Cloud {
                provider: "nebius".to_string()
            }
        );
    }

    /// Committed VRAM nets route-time headroom: a host whose
    /// headroom is fully committed deflects GPU jobs to peers
    /// instead of routing local and losing the reserve race.
    #[test]
    fn committed_vram_deflects_route_time_local() {
        use runner_core::governor::vram::{DeviceId, HostCapabilities};
        use runner_core::mesh::peer::parse_job_requirements;
        use std::collections::HashMap;
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let gpu_req = parse_job_requirements(&labels(&["gpu", "cuda", "vram-8gb"])).unwrap();
        let gpu_peer = runner_core::config::PeerRecord {
            gpu_skus: Vec::new(),
            gpu_count: None,
            node_id: "gpu1".to_string(),
            public_key: "k".to_string(),
            endpoint: None,
            max_cores: 16,
            max_ram_mb: 65536,
            max_vram_mb: Some(24576),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
            status: "active".to_string(),
            host_id: None,
            node_origin: runner_core::mesh::proto::NodeOrigin::OwnHardware,
            last_seen_unix: None,
        };
        let fresh = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(24576),
            vram_free_mb: Some(20000),
            cuda_devices: vec![runner_core::governor::vram::VramSample {
                id: runner_core::governor::vram::DeviceId::Cuda(0),
                total_mb: 24576,
                free_mb: Some(20000),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            }],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        // Uncommitted host takes it locally.
        assert_eq!(
            route_job(
                local(4),
                &fresh.with_committed_vram_holds(&HashMap::new()),
                std::slice::from_ref(&gpu_peer),
                &HashMap::new(),
                &HashMap::new(),
                &gpu_req,
                None
            ),
            RouteDecision::Local
        );
        // 20GB of hold liability on cuda:0: min(20000 live,
        // 24576 - 20000) = 4576MB sits below the 8GB floor, so
        // the peer wins.
        let liabilities: HashMap<DeviceId, u64> =
            [(DeviceId::Cuda(0), 20000)].into_iter().collect();
        assert_eq!(
            route_job(
                local(4),
                &fresh.with_committed_vram_holds(&liabilities),
                std::slice::from_ref(&gpu_peer),
                &HashMap::new(),
                &HashMap::new(),
                &gpu_req,
                None
            ),
            RouteDecision::WanPeer {
                node_id: "gpu1".to_string()
            }
        );
    }

    /// Per-card holds route around siblings: an 8GB hold pinned
    /// to cuda:0 leaves cuda:1 fully routable for bare and
    /// cuda-specific 8GB jobs alike.
    #[test]
    fn card_hold_keeps_sibling_card_routable() {
        use runner_core::governor::vram::{DeviceId, HostCapabilities};
        use runner_core::mesh::peer::parse_job_requirements;
        use std::collections::HashMap;
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let bare = parse_job_requirements(&labels(&["gpu", "vram-8gb"])).unwrap();
        let cuda = parse_job_requirements(&labels(&["cuda", "vram-8gb"])).unwrap();
        let host = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(16384),
            vram_free_mb: Some(16384),
            cuda_devices: vec![
                runner_core::governor::vram::VramSample {
                    id: DeviceId::Cuda(0),
                    total_mb: 8192,
                    free_mb: Some(8192),
                    product_name: None,
                    gpu_sku: None,
                    compute_cap: None,
                },
                runner_core::governor::vram::VramSample {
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
        let liabilities: HashMap<DeviceId, u64> = [(DeviceId::Cuda(0), 8192)].into_iter().collect();
        let capped = host.with_committed_vram_holds(&liabilities);
        assert_eq!(capped.cuda_devices[0].free_mb, Some(0));
        assert_eq!(capped.cuda_devices[1].free_mb, Some(8192));
        for req in [&bare, &cuda] {
            assert_eq!(
                route_job(
                    local(4),
                    &capped,
                    &[],
                    &HashMap::new(),
                    &HashMap::new(),
                    req,
                    None
                ),
                RouteDecision::Local
            );
        }
    }

    /// Steady-state pairing: a settled 12GB job already allocated
    /// (live 4GB on 16GB) leaves a fitting 4GB second job routable
    /// AND reservable — neither leg double-charges the commit.
    #[test]
    fn steady_state_allocated_job_still_routes_and_reserves() {
        use runner_core::governor::supervisor::SupervisorState;
        use runner_core::governor::vram::{DeviceId, HostCapabilities, SpawnPidSinks};
        use runner_core::mesh::peer::parse_job_requirements;
        use std::collections::HashMap;
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let req = parse_job_requirements(&labels(&["cuda", "vram-4gb"])).unwrap();
        let big = parse_job_requirements(&labels(&["cuda", "vram-12gb"])).unwrap();
        let host = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(16384),
            vram_free_mb: Some(4096),
            cuda_devices: vec![runner_core::governor::vram::VramSample {
                id: runner_core::governor::vram::DeviceId::Cuda(0),
                total_mb: 16384,
                free_mb: Some(4096),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            }],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        // Route leg: the settled 12GB hold carries zero liability,
        // so live minus liability leaves the 4GB job routable and
        // Local wins...
        let settled: HashMap<DeviceId, u64> = [(DeviceId::Cuda(0), 0)].into_iter().collect();
        assert_eq!(
            route_job(
                local(4),
                &host.with_committed_vram_holds(&settled),
                &[],
                &HashMap::new(),
                &HashMap::new(),
                &req,
                None
            ),
            RouteDecision::Local
        );
        // ...while the same hold UNSETTLED (12GB liability against
        // 4GB live) double-counts to zero and deflects to Wait.
        let stale: HashMap<DeviceId, u64> = [(DeviceId::Cuda(0), 12288)].into_iter().collect();
        assert_eq!(
            route_job(
                local(4),
                &host.with_committed_vram_holds(&stale),
                &[],
                &HashMap::new(),
                &HashMap::new(),
                &req,
                None
            ),
            RouteDecision::Wait
        );
        // Reserve leg: the first job holds 12GB and its attributed
        // 12GB settles the hold, so the fitting 4GB commits beside
        // the running job.
        let full = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(16384),
            vram_free_mb: Some(16384),
            cuda_devices: vec![runner_core::governor::vram::VramSample {
                id: DeviceId::Cuda(0),
                total_mb: 16384,
                free_mb: Some(16384),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            }],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        let mut state = SupervisorState::new();
        state.last_slots = 8;
        let first = full.pick_devices(&big.capabilities, 12288);
        let hold = state
            .try_reserve_gpu_slot(&first, 12288, &SpawnPidSinks::new())
            .expect("first hold fits");
        state.settle_gpu_hold(hold, &[(DeviceId::Cuda(0), 12288)]);
        let second = host.pick_devices(&req.capabilities, 4096);
        assert!(state
            .try_reserve_gpu_slot(&second, 4096, &SpawnPidSinks::new())
            .is_some());
    }

    /// Decline state machine end to end through the real router:
    /// local-race re-route picks peer1, its decline retries peer2,
    /// and the second decline exhausts the fleet (Cloud for CPU,
    /// Wait for GPU).
    #[test]
    fn decline_state_machine_walks_fleet_then_cloud_or_wait() {
        use runner_core::mesh::peer::parse_job_requirements;
        use std::collections::HashMap;
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let gpu_req = parse_job_requirements(&labels(&["gpu", "cuda", "vram-8gb"])).unwrap();
        let cpu_req = parse_job_requirements(&labels(&["cpu-2"])).unwrap();
        let gpu_peer = |node_id: &str| runner_core::config::PeerRecord {
            gpu_skus: Vec::new(),
            gpu_count: None,
            node_id: node_id.to_string(),
            public_key: "k".to_string(),
            endpoint: None,
            max_cores: 16,
            max_ram_mb: 65536,
            max_vram_mb: Some(24576),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
            status: "active".to_string(),
            host_id: None,
            node_origin: runner_core::mesh::proto::NodeOrigin::OwnHardware,
            last_seen_unix: None,
        };
        let fleet = vec![gpu_peer("gpu1"), gpu_peer("gpu2")];
        // Local-race re-route (zero slots): peer1 wins.
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                &fleet,
                &HashMap::new(),
                &HashMap::new(),
                &gpu_req,
                None
            ),
            RouteDecision::WanPeer {
                node_id: "gpu1".to_string()
            }
        );
        // Peer1 declines: peer2 is next (zero slots stay excluded,
        // so Local can never win the recompute).
        let mut excluded = Vec::new();
        let route_gpu = |remaining: &[runner_core::config::PeerRecord]| {
            route_job(
                local(0),
                &plain_host(),
                remaining,
                &HashMap::new(),
                &HashMap::new(),
                &gpu_req,
                Some("nebius"),
            )
        };
        assert_eq!(
            decline_next_action("gpu1", &mut excluded, &fleet, route_gpu),
            DeclineAction::RetryPeer {
                node_id: "gpu2".to_string()
            }
        );
        // Peer2 declines: fleet exhausted, GPU jobs wait (cloud is
        // CPU-only) while CPU jobs burst.
        let route_gpu = |remaining: &[runner_core::config::PeerRecord]| {
            route_job(
                local(0),
                &plain_host(),
                remaining,
                &HashMap::new(),
                &HashMap::new(),
                &gpu_req,
                Some("nebius"),
            )
        };
        assert_eq!(
            decline_next_action("gpu2", &mut excluded, &fleet, route_gpu),
            DeclineAction::Wait
        );
        let route_cpu = |remaining: &[runner_core::config::PeerRecord]| {
            route_job(
                local(0),
                &plain_host(),
                remaining,
                &HashMap::new(),
                &HashMap::new(),
                &cpu_req,
                Some("nebius"),
            )
        };
        assert_eq!(
            decline_next_action("gpu2", &mut excluded.clone(), &fleet, route_cpu),
            DeclineAction::Cloud {
                provider: "nebius".to_string()
            }
        );
    }

    /// Drained peers never win a recompute: with gpu1 declined and
    /// gpu2 drained, a GPU job waits (cloud is CPU-only) instead
    /// of offering the drained node.
    #[test]
    fn decline_skips_drained_peers() {
        use runner_core::mesh::peer::parse_job_requirements;
        use std::collections::HashMap;
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let gpu_req = parse_job_requirements(&labels(&["gpu", "cuda", "vram-8gb"])).unwrap();
        let gpu_peer = |node_id: &str| runner_core::config::PeerRecord {
            gpu_skus: Vec::new(),
            gpu_count: None,
            node_id: node_id.to_string(),
            public_key: "k".to_string(),
            endpoint: None,
            max_cores: 16,
            max_ram_mb: 65536,
            max_vram_mb: Some(24576),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
            status: "active".to_string(),
            host_id: None,
            node_origin: runner_core::mesh::proto::NodeOrigin::OwnHardware,
            last_seen_unix: None,
        };
        let fleet = vec![gpu_peer("gpu1"), gpu_peer("gpu2")];
        let drained: HashMap<String, String> = [("gpu2".to_string(), "test".to_string())]
            .into_iter()
            .collect();
        let mut excluded = vec!["gpu1".to_string()];
        let route = |remaining: &[runner_core::config::PeerRecord]| {
            route_job(
                local(0),
                &plain_host(),
                remaining,
                &drained,
                &HashMap::new(),
                &gpu_req,
                Some("nebius"),
            )
        };
        assert_eq!(
            decline_next_action("gpu1", &mut excluded, &fleet, route),
            DeclineAction::Wait
        );
    }

    /// Retry recomputes must exclude local with zero slots: when
    /// the host satisfies the job, a stale slot snapshot routes
    /// `Local` (which maps to `Wait`, stranding peers and Cloud),
    /// while zero slots keep trying the fleet.
    #[test]
    fn decline_recompute_excludes_local_with_zero_slots() {
        use runner_core::governor::vram::HostCapabilities;
        use runner_core::mesh::peer::parse_job_requirements;
        use std::collections::HashMap;
        let labels = |ls: &[&str]| ls.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let gpu_req = parse_job_requirements(&labels(&["gpu", "cuda", "vram-8gb"])).unwrap();
        let gpu_peer = |node_id: &str| runner_core::config::PeerRecord {
            gpu_skus: Vec::new(),
            gpu_count: None,
            node_id: node_id.to_string(),
            public_key: "k".to_string(),
            endpoint: None,
            max_cores: 16,
            max_ram_mb: 65536,
            max_vram_mb: Some(24576),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
            status: "active".to_string(),
            host_id: None,
            node_origin: runner_core::mesh::proto::NodeOrigin::OwnHardware,
            last_seen_unix: None,
        };
        let fleet = vec![gpu_peer("gpu1"), gpu_peer("gpu2")];
        let host = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(24576),
            vram_free_mb: Some(20000),
            cuda_devices: vec![runner_core::governor::vram::VramSample {
                id: runner_core::governor::vram::DeviceId::Cuda(0),
                total_mb: 24576,
                free_mb: Some(20000),
                product_name: None,
                gpu_sku: None,
                compute_cap: None,
            }],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        // Stale slots + satisfying host: Local wins the recompute
        // and collapses to Wait (the trap production avoids).
        let mut excluded = Vec::new();
        let stale = |remaining: &[runner_core::config::PeerRecord]| {
            route_job(
                local(4),
                &host,
                remaining,
                &HashMap::new(),
                &HashMap::new(),
                &gpu_req,
                Some("nebius"),
            )
        };
        assert_eq!(
            decline_next_action("gpu1", &mut excluded, &fleet, stale),
            DeclineAction::Wait
        );
        // Zero slots: the remaining peer is tried instead.
        let mut excluded = Vec::new();
        let fresh = |remaining: &[runner_core::config::PeerRecord]| {
            route_job(
                local(0),
                &host,
                remaining,
                &HashMap::new(),
                &HashMap::new(),
                &gpu_req,
                Some("nebius"),
            )
        };
        assert_eq!(
            decline_next_action("gpu1", &mut excluded, &fleet, fresh),
            DeclineAction::RetryPeer {
                node_id: "gpu2".to_string()
            }
        );
    }

    #[test]
    fn routing_selects_render_fallback_provider() {
        use std::collections::HashMap;
        // Render-only pool: the resolved provider flows through
        // instead of a hardcoded DigitalOcean selection.
        assert_eq!(
            route_job(
                local(0),
                &plain_host(),
                &[],
                &HashMap::new(),
                &HashMap::new(),
                &req(0.0, 0),
                Some("render")
            ),
            RouteDecision::Cloud {
                provider: "render".to_string()
            }
        );
    }

    /// A cancel landing after the caller's check must not spend:
    /// `burst_cloud` re-checks cooling under its own write lock
    /// and leaves no dedup record behind.
    #[tokio::test]
    async fn burst_cloud_refuses_cancelled_jobs() {
        use runner_core::governor::supervisor::SupervisorState;
        use runner_core::mesh::cloud::CloudPool;
        let mut state = SupervisorState::default();
        state.set_cloud_pool(CloudPool::from_clients(None, None), 100.0);
        state.job_started("github", "7", "doomed");
        state.job_cancel("7");
        let job = QueuedJob {
            id: 7,
            run_id: 100,
            name: "doomed".to_string(),
            labels: vec!["cpu-2".to_string()],
            event: None,
            head_repo: None,
            base_repo: None,
        };
        let cloud = Some(CloudPool::from_clients(None, None));
        let state = std::sync::Arc::new(tokio::sync::RwLock::new(state));
        burst_cloud(&job, "nebius", &cloud, true, &state).await;
        let guard = state.read().await;
        assert!(guard.in_flight_jobs().is_empty());
        assert!(guard.cloud_nodes().is_empty());
    }

    #[test]
    fn launch_env_merges_cache_and_gpu_placement() {
        // Cache endpoint plus GPU pins, in stable order.
        let cache = Some(("https://cache.invalid".to_string(), "tok".to_string()));
        let gpu = vec![("CUDA_VISIBLE_DEVICES".to_string(), "1".to_string())];
        let mut expected = Vec::new();
        expected.extend(runner_core::cache::server::worker_env(
            &cache.as_ref().unwrap().0,
            &cache.as_ref().unwrap().1,
        ));
        expected.extend(gpu.clone());
        assert_eq!(launch_env_for(&cache, &gpu), expected);
        // GPU-only and empty inputs stay minimal.
        assert_eq!(
            launch_env_for(&None, &[("A".to_string(), "B".to_string())]),
            vec![("A".to_string(), "B".to_string())]
        );
        assert!(launch_env_for(&None, &[]).is_empty());
    }

    #[tokio::test]
    async fn burst_cloud_clears_pending_when_disabled_or_stopped() {
        use runner_core::governor::supervisor::SupervisorState;
        use runner_core::mesh::cloud::CloudPool;
        let job = QueuedJob {
            id: 7,
            run_id: 100,
            name: "cpu-job".to_string(),
            labels: vec!["cpu-2".to_string()],
            event: None,
            head_repo: None,
            base_repo: None,
        };
        // No pool: disabled path clears the pending entry and
        // tried peers, then refuses.
        let mut state = SupervisorState::default();
        state.add_pending_offer("github", "7", "gpu1".to_string());
        state.save_tried_exclusions("github", "7", &["gpu1".to_string()]);
        let state = std::sync::Arc::new(tokio::sync::RwLock::new(state));
        burst_cloud(&job, "nebius", &None, true, &state).await;
        let guard = state.read().await;
        assert!(guard.pending_peer_offers().is_empty());
        assert!(guard.tried_exclusions("github", "7").is_empty());
        assert!(guard.in_flight_jobs().is_empty());
        drop(guard);
        // Disabled auto-dispatch with a pool configured: same cleanup.
        let mut inner = SupervisorState::default();
        inner.set_cloud_pool(CloudPool::from_clients(None, None), 100.0);
        inner.add_pending_offer("github", "7", "gpu1".to_string());
        inner.save_tried_exclusions("github", "7", &["gpu1".to_string()]);
        let state = std::sync::Arc::new(tokio::sync::RwLock::new(inner));
        let cloud = Some(CloudPool::from_clients(None, None));
        burst_cloud(&job, "nebius", &cloud, false, &state).await;
        let guard = state.read().await;
        assert!(guard.pending_peer_offers().is_empty());
        assert!(guard.tried_exclusions("github", "7").is_empty());
        assert!(guard.in_flight_jobs().is_empty());
        drop(guard);
        // Zero cap: budget stop clears pending and tried peers,
        // then refuses spend.
        let mut inner = SupervisorState::default();
        inner.set_cloud_pool(CloudPool::from_clients(None, None), 0.0);
        inner.add_pending_offer("github", "7", "gpu1".to_string());
        inner.save_tried_exclusions("github", "7", &["gpu1".to_string()]);
        let state = std::sync::Arc::new(tokio::sync::RwLock::new(inner));
        burst_cloud(&job, "nebius", &cloud, true, &state).await;
        let guard = state.read().await;
        assert!(guard.pending_peer_offers().is_empty());
        assert!(guard.tried_exclusions("github", "7").is_empty());
        assert!(guard.in_flight_jobs().is_empty());
    }

    #[tokio::test]
    async fn burst_cloud_clears_pending_on_cooling_and_duplicates() {
        use runner_core::governor::supervisor::SupervisorState;
        use runner_core::mesh::cloud::CloudPool;
        let job = |id: u64| QueuedJob {
            id,
            run_id: 100,
            name: "cpu-job".to_string(),
            labels: vec!["cpu-2".to_string()],
            event: None,
            head_repo: None,
            base_repo: None,
        };
        let cloud = Some(CloudPool::from_clients(None, None));
        // Cooling refusal clears pending without starting.
        let mut inner = SupervisorState::default();
        inner.set_cloud_pool(CloudPool::from_clients(None, None), 100.0);
        inner.job_started("github", "7", "doomed");
        inner.job_cancel("7");
        inner.add_pending_offer("github", "7", "gpu1".to_string());
        let state = std::sync::Arc::new(tokio::sync::RwLock::new(inner));
        burst_cloud(&job(7), "nebius", &cloud, true, &state).await;
        let guard = state.read().await;
        assert!(guard.pending_peer_offers().is_empty());
        assert!(guard.in_flight_jobs().is_empty());
        drop(guard);
        // Duplicate refusal (already placed): pending cleared,
        // still exactly one job row, no double start.
        let mut inner = SupervisorState::default();
        inner.set_cloud_pool(CloudPool::from_clients(None, None), 100.0);
        inner.job_started("github", "8", "placed");
        inner.add_pending_offer("github", "8", "gpu2".to_string());
        let state = std::sync::Arc::new(tokio::sync::RwLock::new(inner));
        burst_cloud(&job(8), "nebius", &cloud, true, &state).await;
        let guard = state.read().await;
        assert!(guard.pending_peer_offers().is_empty());
        assert_eq!(guard.in_flight_jobs().len(), 1);
    }

    #[tokio::test]
    async fn burst_cloud_swaps_pending_for_job_row() {
        use runner_core::governor::supervisor::SupervisorState;
        use runner_core::mesh::cloud::CloudPool;
        let mut inner = SupervisorState::default();
        inner.set_cloud_pool(CloudPool::from_clients(None, None), 100.0);
        inner.add_pending_offer("github", "7", "gpu1".to_string());
        let job = QueuedJob {
            id: 7,
            run_id: 100,
            name: "cpu-job".to_string(),
            labels: vec!["cpu-2".to_string()],
            event: None,
            head_repo: None,
            base_repo: None,
        };
        let state = std::sync::Arc::new(tokio::sync::RwLock::new(inner));
        let cloud = Some(CloudPool::from_clients(None, None));
        burst_cloud(&job, "nebius", &cloud, true, &state).await;
        // The swap is synchronous; the detached provision fails
        // closed (no clients) without disturbing it.
        let guard = state.read().await;
        assert!(guard.pending_peer_offers().is_empty());
    }

    #[test]
    fn consecutive_polls_dispatch_once() {
        use runner_core::governor::supervisor::SupervisorState;
        let pending = |state: &SupervisorState| state.pending_peer_offers().clone();
        // Poll 1 observes the job, dispatches, and records it.
        let mut state = SupervisorState::default();
        assert!(!already_in_flight(
            &state.in_flight_jobs(),
            &pending(&state),
            "github",
            "42"
        ));
        state.job_started("github", "42", "ci");
        // Poll 2 observes the same queued job id: skip, no re-dispatch.
        assert!(already_in_flight(
            &state.in_flight_jobs(),
            &pending(&state),
            "github",
            "42"
        ));
        // A different job still dispatches.
        assert!(!already_in_flight(
            &state.in_flight_jobs(),
            &pending(&state),
            "github",
            "43"
        ));
        // Same numeric id from another forge is a different job.
        assert!(!already_in_flight(
            &state.in_flight_jobs(),
            &pending(&state),
            "gitlab",
            "42"
        ));
        // Completion releases the id for future runs.
        state.job_finished("github", "42");
        assert!(!already_in_flight(
            &state.in_flight_jobs(),
            &pending(&state),
            "github",
            "42"
        ));
        // Pre-commit pending offers dedup the same way.
        state.add_pending_offer("github", "44", "peer1".to_string());
        assert!(already_in_flight(
            &state.in_flight_jobs(),
            &pending(&state),
            "github",
            "44"
        ));
    }

    fn capture_risk_notice(notice: &str) {
        RISK_NOTICES
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(notice.to_string());
    }

    static RISK_NOTICES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

    fn serve_queue_and_jit() -> (String, crate::test_stub::StubHandle) {
        const JSON: &[(&str, &str)] = &[("Content-Type", "application/json")];
        crate::test_stub::serve_many(4, |head| {
            let body = if head.contains("generate-jitconfig") {
                r#"{"runner":{"id":1,"name":"r"},"encoded_jit_config":"YmxvYg=="}"#
            } else if head.contains("/jobs") {
                r#"{"jobs":[{"id":7,"run_id":42,"name":"build","labels":["self-hosted","runner"],"status":"queued"}]}"#
            } else {
                r#"{"workflow_runs":[{"id":42,"event":"pull_request_target","head_repository":{"full_name":"forker/repo"},"repository":{"full_name":"acme/repo"}}]}"#
            };
            (200, "OK", JSON, body)
        })
    }

    #[tokio::test]
    async fn poll_hydrates_risk_and_forced_strict_refuses_unsandboxed() {
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        RISK_NOTICES
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clear();
        let (base, server) = serve_queue_and_jit();
        let github = super::super::client::GithubClient::new("tok")
            .unwrap()
            .with_base_url(base);
        let poller = QueuePoller::new(github.clone(), "acme", "repo");
        let jobs = poller.poll_once().await.unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].event.as_deref(), Some("pull_request_target"));
        assert_eq!(jobs[0].head_repo.as_deref(), Some("forker/repo"));
        assert_eq!(jobs[0].base_repo.as_deref(), Some("acme/repo"));

        let ctx = DispatchContext {
            github: github.clone(),
            scope: JitScope::Repo {
                owner: "acme".to_string(),
                repo: "repo".to_string(),
            },
            runner_group_id: 1,
            worker_version: "2.338.2".to_string(),
            worker_sha256: None,
            allow_unverified_worker: true,
            sandboxed: false,
            strict: false,
            network_egress_filtering: false,
            timeout: std::time::Duration::from_secs(5),
            cache_url: None,
            cache_token: None,
            repo_slug: None,
            mirrors: runner_core::config::SandboxMirrorsConfig {
                enabled: false,
                ..runner_core::config::SandboxMirrorsConfig::default()
            },
            workspaces: runner_core::config::SandboxWorkspacesConfig {
                enabled: false,
                ..runner_core::config::SandboxWorkspacesConfig::default()
            },
            tool_cache: None,
            risk_hook: capture_risk_notice,
            trust_scoped: true,
            telemetry: runner_core::config::TelemetryConfig::default(),
            air_gapped: true,
        };
        let target_err = dispatch_local(&jobs[0], &ctx, None, None, Vec::new(), None)
            .await
            .unwrap_err();
        assert!(
            target_err.contains("unsandboxed") || target_err.contains("strict"),
            "{target_err}"
        );

        let fork = QueuedJob {
            id: 8,
            run_id: 43,
            name: "fork".to_string(),
            labels: vec!["self-hosted".to_string(), "runner".to_string()],
            event: Some("pull_request".to_string()),
            head_repo: Some("forker/repo".to_string()),
            base_repo: Some("acme/repo".to_string()),
        };
        let fork_err = dispatch_local(&fork, &ctx, None, None, Vec::new(), None)
            .await
            .unwrap_err();
        assert!(
            fork_err.contains("unsandboxed") || fork_err.contains("strict"),
            "{fork_err}"
        );
        let notices = RISK_NOTICES
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        assert_eq!(notices.len(), 2, "{notices:?}");
        assert!(
            notices.iter().all(|notice| notice.contains("pwn-request")),
            "{notices:?}"
        );
        server.join();
    }

    #[tokio::test]
    async fn poll_returns_empty_on_304_without_parsing() {
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        const JSON: &[(&str, &str)] = &[("Content-Type", "application/json")];
        const ETAG: &[(&str, &str)] = &[
            ("Content-Type", "application/json"),
            ("ETag", "\"run-etag-1\""),
        ];
        let seen: std::sync::Arc<std::sync::Mutex<Vec<String>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_stub = std::sync::Arc::clone(&seen);
        let (base, server) = crate::test_stub::serve_many(2, move |head| {
            seen_stub.lock().unwrap().push(head.to_string());
            if head.contains("if-none-match") {
                // Garbage body: a parse attempt would fail the poll.
                (304, "Not Modified", JSON, "not-json!!!")
            } else {
                (200, "OK", ETAG, r#"{"workflow_runs":[]}"#)
            }
        });
        let github = GithubClient::new("tok").unwrap().with_base_url(base);
        let poller = QueuePoller::new(github, "acme", "repo");
        assert!(poller.poll_once().await.unwrap().is_empty());
        assert!(poller.poll_once().await.unwrap().is_empty());
        server.join();
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(!seen[0].contains("if-none-match"), "{}", seen[0]);
        assert!(seen[1].contains("if-none-match"), "{}", seen[1]);
        assert!(seen[1].contains("run-etag-1"), "{}", seen[1]);
    }

    #[tokio::test]
    async fn poll_follows_same_origin_next_links() {
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        const JSON: &[(&str, &str)] = &[("Content-Type", "application/json")];
        const NEXT: &[(&str, &str)] = &[
            ("Content-Type", "application/json"),
            (
                "Link",
                "</repos/acme/repo/actions/runs?page=2>; rel=\"next\"",
            ),
        ];
        let (base, server) = crate::test_stub::serve_many(4, move |head| {
            // NOTE: match `runs?page=2` (not bare `page=2`):
            // page 1's own `per_page=20` contains that substring.
            if head.contains("runs?page=2") {
                (200, "OK", JSON, r#"{"workflow_runs":[{"id":2}]}"#)
            } else if head.contains("actions/runs?") {
                (200, "OK", NEXT, r#"{"workflow_runs":[{"id":1}]}"#)
            } else if head.contains("/runs/1/jobs") {
                (
                    200,
                    "OK",
                    JSON,
                    r#"{"jobs":[{"id":11,"run_id":1,"name":"j1","labels":["self-hosted","runner"],"status":"queued"}]}"#,
                )
            } else {
                (
                    200,
                    "OK",
                    JSON,
                    r#"{"jobs":[{"id":22,"run_id":2,"name":"j2","labels":["self-hosted","runner"],"status":"queued"}]}"#,
                )
            }
        });
        let github = GithubClient::new("tok").unwrap().with_base_url(base);
        let poller = QueuePoller::new(github, "acme", "repo");
        let jobs = poller.poll_once().await.unwrap();
        server.join();
        assert_eq!(jobs.len(), 2, "{jobs:?}");
        assert_eq!(jobs[0].id, 11);
        assert_eq!(jobs[1].id, 22);
    }

    #[tokio::test]
    async fn poll_refuses_off_origin_next_link() {
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        const EVIL: &[(&str, &str)] = &[
            ("Content-Type", "application/json"),
            ("Link", "<http://127.0.0.1:9/evil>; rel=\"next\""),
        ];
        let (base, server) =
            crate::test_stub::serve_once(200, "OK", EVIL, r#"{"workflow_runs":[{"id":1}]}"#);
        let github = GithubClient::new("tok").unwrap().with_base_url(base);
        let poller = QueuePoller::new(github, "acme", "repo");
        let err = poller.poll_once().await.unwrap_err();
        server.join().unwrap();
        // Refused before any request: a followed redirect would
        // surface as a transport error instead.
        assert!(err.contains("off-origin"), "{err}");
        assert!(!err.contains("127.0.0.1:9"), "{err}");
    }

    #[tokio::test]
    async fn poll_stops_pagination_at_max_pages() {
        assert_eq!(MAX_POLL_PAGES, 5);
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        const NEXT: &[(&str, &str)] = &[
            ("Content-Type", "application/json"),
            (
                "Link",
                "</repos/acme/repo/actions/runs?page=2>; rel=\"next\"",
            ),
        ];
        let seen: std::sync::Arc<std::sync::Mutex<Vec<String>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_stub = std::sync::Arc::clone(&seen);
        // Every page links further: the poller must stop at 5
        // (a 6th fetch would error against the spent stub).
        let (base, server) = crate::test_stub::serve_many(5, move |head| {
            seen_stub.lock().unwrap().push(head.to_string());
            (200, "OK", NEXT, r#"{"workflow_runs":[]}"#)
        });
        let github = GithubClient::new("tok").unwrap().with_base_url(base);
        let poller = QueuePoller::new(github, "acme", "repo");
        assert!(poller.poll_once().await.unwrap().is_empty());
        server.join();
        assert_eq!(seen.lock().unwrap().len(), 5);
    }

    #[tokio::test]
    async fn poll_rejects_hostile_owner_and_repo_before_http() {
        // Unreachable base: a validation miss would surface as a
        // transport error instead of the segment message.
        let github = GithubClient::new("tok")
            .unwrap()
            .with_base_url("http://127.0.0.1:1");
        let err = QueuePoller::new(github.clone(), "../..", "repo")
            .poll_once()
            .await
            .unwrap_err();
        assert!(err.contains("single safe path segment"), "{err}");
        let err = QueuePoller::new(github, "acme", "a/b")
            .poll_once()
            .await
            .unwrap_err();
        assert!(err.contains("single safe path segment"), "{err}");
    }

    #[tokio::test]
    async fn poll_surfaces_rate_limit_hints_on_429() {
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        const LIMITED: &[(&str, &str)] = &[("Retry-After", "120"), ("X-RateLimit-Remaining", "0")];
        let (base, server) = crate::test_stub::serve_once(429, "Too Many Requests", LIMITED, "{}");
        let github = GithubClient::new("tok").unwrap().with_base_url(base);
        let poller = QueuePoller::new(github, "acme", "repo");
        let err = poller.poll_once().await.unwrap_err();
        server.join().unwrap();
        assert!(err.contains("429"), "{err}");
        assert!(err.contains("retry after 120s"), "{err}");
        assert!(err.contains("rate remaining 0"), "{err}");
        // No hints: the legacy message is byte-identical.
        let (base, server) = crate::test_stub::serve_once(403, "Forbidden", &[], "{}");
        let github = GithubClient::new("tok").unwrap().with_base_url(base);
        let poller = QueuePoller::new(github, "acme", "repo");
        let err = poller.poll_once().await.unwrap_err();
        server.join().unwrap();
        assert_eq!(err, "runs poll: HTTP 403 Forbidden");
    }

    #[test]
    fn link_next_parses_first_next_only() {
        use reqwest::header::{HeaderMap, HeaderValue, LINK};
        let with = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(LINK, HeaderValue::from_str(value).unwrap());
            parse_link_next(&headers)
        };
        assert_eq!(parse_link_next(&HeaderMap::new()), None);
        assert_eq!(
            with(r#"</a?page=2>; rel="next", </a?page=5>; rel="last""#).as_deref(),
            Some("/a?page=2")
        );
        assert_eq!(with("</a?page=2>; rel=next").as_deref(), Some("/a?page=2"));
        assert_eq!(with(r#"</a?page=5>; rel="last""#), None);
        assert_eq!(with("not-a-link"), None);
        assert_eq!(with("</unclosed; rel=\"next\""), None);
        assert_eq!(with("<>; rel=\"next\""), None);
    }

    #[test]
    fn poll_origin_verification() {
        // Same origin (explicit-vs-default ports match; WHATWG
        // normalization elides the default port).
        assert_eq!(
            verified_poll_url(
                "https://api.example",
                "https://api.example:443/repos/a?page=2"
            )
            .as_deref(),
            Ok("https://api.example/repos/a?page=2")
        );
        // Relative targets resolve against the base.
        assert_eq!(
            verified_poll_url("http://127.0.0.1:9", "/repos/a?page=2").as_deref(),
            Ok("http://127.0.0.1:9/repos/a?page=2")
        );
        // Off-origin and garbage refuse loudly without echoing.
        for bad in [
            "http://127.0.0.1:9.evil.example/x",
            "http://127.0.0.1:10/x",
            "https://127.0.0.1:9/x",
            "gopher://127.0.0.1:9/x",
            "http://[::1/x",
        ] {
            let err = verified_poll_url("http://127.0.0.1:9", bad).unwrap_err();
            assert_eq!(err, "refusing off-origin poll redirect");
        }
        assert!(verified_poll_url("not a url", "/x").is_err());
    }

    #[tokio::test]
    async fn poll_retry_after_floors_the_next_poll() {
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        let (base, stub) = crate::test_stub::serve_many(2, |request| {
            if request.contains("status=queued") {
                static STEP: std::sync::atomic::AtomicUsize =
                    std::sync::atomic::AtomicUsize::new(0);
                if STEP.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    (429, "Too Many Requests", &[("Retry-After", "1")], "{}")
                } else {
                    (200, "OK", &[], r#"{"workflow_runs":[]}"#)
                }
            } else {
                (200, "OK", &[], r#"{"workflow_runs":[]}"#)
            }
        });
        let github = GithubClient::new("tok").unwrap().with_base_url(base);
        let poller = QueuePoller::new(github, "acme", "repo");
        let err = poller.poll_once().await.unwrap_err();
        assert!(err.contains("429"), "{err}");
        let start = std::time::Instant::now();
        poller.poll_once().await.unwrap();
        assert!(
            start.elapsed() >= std::time::Duration::from_millis(900),
            "next poll ignored Retry-After floor: {:?}",
            start.elapsed()
        );
        stub.join();
    }

    #[tokio::test]
    async fn jobs_url_429_stops_further_job_fetches() {
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        let jobs = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let jobs_seen = jobs.clone();
        let (base, stub) = crate::test_stub::serve_many(2, move |request| {
            if request.contains("/jobs") {
                jobs_seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                (429, "Too Many Requests", &[("Retry-After", "1")], "{}")
            } else {
                (200, "OK", &[], r#"{"workflow_runs":[{"id":1},{"id":2}]}"#)
            }
        });
        let github = GithubClient::new("tok").unwrap().with_base_url(base);
        let poller = QueuePoller::new(github, "acme", "repo");
        let err = poller.poll_once().await.unwrap_err();
        stub.join();
        assert!(err.contains("429"), "{err}");
        assert_eq!(jobs.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}

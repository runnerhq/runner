//! Native GitLab CI runner adapter (REST API v4).
//!
//! Speaks the runner protocol directly: `POST /api/v4/jobs/request`
//! (204 = no work, 201 = claimed job), `PATCH .../trace` for chunked log
//! upload, `PUT ...` for completion. Claimed scripts execute through the
//! same zero-freeze sandbox as every other provider.

use std::sync::Arc;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use super::{placement, JobPayload, ProviderAdapter, ProviderJob};
use crate::github::client::{
    http_client_builder, validate_path_segment, CONNECT_TIMEOUT_SECS, REQUEST_TIMEOUT_SECS,
};

/// Runner system description sent with each job request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitlabSystemInfo {
    pub name: String,
    pub version: String,
    pub os: String,
    pub architecture: String,
    #[serde(default = "default_executor")]
    pub executor: String,
}

fn default_executor() -> String {
    "custom".to_string()
}

impl GitlabSystemInfo {
    pub fn local() -> Self {
        Self {
            name: "runner".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            os: std::env::consts::OS.to_string(),
            architecture: std::env::consts::ARCH.to_string(),
            executor: default_executor(),
        }
    }
}

/// A claimed GitLab CI job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitlabJob {
    pub id: u64,
    pub token: String,
    pub script: Vec<String>,
    pub variables: Vec<(String, String)>,
    pub repo_url: Option<String>,
    pub git_ref: Option<String>,
    /// Job tags from the claim (`runs-on` equivalent); empty when
    /// the server omits them (older stubs route on runner tags).
    pub tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct JobResponse {
    id: u64,
    token: String,
    #[serde(default)]
    steps: Vec<StepRef>,
    #[serde(default)]
    variables: Vec<VarRef>,
    #[serde(default)]
    git_info: Option<GitInfoRef>,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct StepRef {
    #[serde(default)]
    script: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct VarRef {
    key: String,
    #[serde(default)]
    value: String,
}

#[derive(Debug, Deserialize)]
struct GitInfoRef {
    #[serde(default)]
    repo_url: Option<String>,
    #[serde(default)]
    #[serde(rename = "ref")]
    git_ref: Option<String>,
}

impl GitlabJob {
    /// Parse a `201 Created` job request response (pure; unit-tested).
    pub fn from_response(body: &serde_json::Value) -> Result<Self> {
        let res: JobResponse =
            serde_json::from_value(body.clone()).context("malformed gitlab job")?;
        Ok(Self {
            id: res.id,
            token: res.token,
            script: res.steps.into_iter().flat_map(|s| s.script).collect(),
            variables: res
                .variables
                .into_iter()
                .map(|v| (v.key, v.value))
                .collect(),
            repo_url: res.git_info.as_ref().and_then(|g| g.repo_url.clone()),
            git_ref: res.git_info.as_ref().and_then(|g| g.git_ref.clone()),
            tags: res.tags,
        })
    }
}

/// Build the `POST /api/v4/jobs/request` body (pure; unit-tested).
pub fn build_request_body(
    runner_token: &str,
    info: &GitlabSystemInfo,
    tags: &[String],
) -> serde_json::Value {
    serde_json::json!({
        "token": runner_token,
        "info": info,
        "tags": tags,
    })
}

/// Build the `Content-Range` header for a trace chunk (pure; unit-tested).
pub fn content_range(offset: usize, len: usize) -> String {
    format!("bytes {offset}-{}/*", offset + len.saturating_sub(1))
}

/// Thin REST client for the GitLab runner API.
#[derive(Debug, Clone)]
pub struct GitlabClient {
    base_url: String,
    http: reqwest::Client,
    pacer: Arc<super::pacing::ForgePacer>,
    org: String,
}

fn gitlab_org_from_url(gitlab_url: &str) -> String {
    reqwest::Url::parse(gitlab_url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_string))
        .filter(|host| !host.is_empty())
        .unwrap_or_else(|| "gitlab".to_string())
}

impl GitlabClient {
    pub fn new(gitlab_url: impl Into<String>) -> Self {
        Self::new_with_timeouts(
            gitlab_url,
            std::time::Duration::from_secs(CONNECT_TIMEOUT_SECS),
            std::time::Duration::from_secs(REQUEST_TIMEOUT_SECS),
        )
    }

    /// Constructor with explicit budgets (tests prove timeouts on
    /// fast budgets; production uses the shared constants). A
    /// failed build falls back to a bare client rather than
    /// panicking (the pre-hardening behavior).
    pub(crate) fn new_with_timeouts(
        gitlab_url: impl Into<String>,
        connect_timeout: std::time::Duration,
        request_timeout: std::time::Duration,
    ) -> Self {
        let http = http_client_builder(connect_timeout, request_timeout)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let gitlab_url = gitlab_url.into();
        Self {
            org: gitlab_org_from_url(&gitlab_url),
            base_url: format!("{}/api/v4", gitlab_url.trim_end_matches('/')),
            http,
            pacer: Arc::new(super::pacing::ForgePacer::new()),
        }
    }

    pub fn with_pacer(mut self, pacer: Arc<super::pacing::ForgePacer>) -> Self {
        self.pacer = pacer;
        self
    }

    pub fn with_org(mut self, org: impl Into<String>) -> Self {
        self.org = org.into();
        self
    }

    pub fn pacer(&self) -> &Arc<super::pacing::ForgePacer> {
        &self.pacer
    }

    pub fn org(&self) -> &str {
        &self.org
    }

    fn set_pacer(&mut self, pacer: Arc<super::pacing::ForgePacer>) {
        self.pacer = pacer;
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Long-poll for work: `None` on 204, `Some(job)` on 201.
    pub async fn request_job(
        &self,
        runner_token: &str,
        info: &GitlabSystemInfo,
        tags: &[String],
    ) -> Result<Option<GitlabJob>> {
        let _permit = self
            .pacer
            .acquire(&self.org, super::pacing::ForgeLane::Poll)
            .await;
        let res = self
            .http
            .post(format!("{}/jobs/request", self.base_url))
            .json(&build_request_body(runner_token, info, tags))
            .send()
            .await
            .context("gitlab jobs/request failed")?;
        super::pacing::record_if_limited(&self.pacer, &self.org, res.status(), res.headers());
        match res.status() {
            s if s == reqwest::StatusCode::NO_CONTENT => Ok(None),
            s if s == reqwest::StatusCode::CREATED => {
                let body: serde_json::Value = res.json().await.context("gitlab job body")?;
                Ok(Some(GitlabJob::from_response(&body)?))
            }
            s => anyhow::bail!("gitlab jobs/request: HTTP {s}"),
        }
    }

    /// Append a log chunk. Empty chunks are a no-op (no valid range).
    /// The `u64` job id always passes segment validation; the guard
    /// pins the invariant at the URL boundary.
    pub async fn append_trace(
        &self,
        job_id: u64,
        job_token: &str,
        bytes: &[u8],
        offset: usize,
    ) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        validate_path_segment("job_id", &job_id.to_string()).map_err(anyhow::Error::msg)?;
        let _permit = self
            .pacer
            .acquire(&self.org, super::pacing::ForgeLane::Trace)
            .await;
        let res = self
            .http
            .patch(format!("{}/jobs/{job_id}/trace", self.base_url))
            .header("JOB-TOKEN", job_token)
            .header("Content-Range", content_range(offset, bytes.len()))
            .body(bytes.to_vec())
            .send()
            .await
            .context("gitlab trace append failed")?;
        super::pacing::record_if_limited(&self.pacer, &self.org, res.status(), res.headers());
        if !res.status().is_success() {
            anyhow::bail!("gitlab trace append: HTTP {}", res.status());
        }
        Ok(())
    }

    /// Mark the job `success` or `failed`.
    pub async fn update_job(&self, job_id: u64, job_token: &str, state: &str) -> Result<()> {
        if state != "success" && state != "failed" {
            anyhow::bail!("gitlab job state must be success|failed, got {state:?}");
        }
        validate_path_segment("job_id", &job_id.to_string()).map_err(anyhow::Error::msg)?;
        let mut last_status = None;
        for attempt in 0..super::pacing::COMPLETION_MAX_ATTEMPTS {
            let _permit = self
                .pacer
                .acquire(&self.org, super::pacing::ForgeLane::Completion)
                .await;
            let res = self
                .http
                .put(format!("{}/jobs/{job_id}", self.base_url))
                .json(&serde_json::json!({ "token": job_token, "state": state }))
                .send()
                .await
                .context("gitlab job update failed")?;
            super::pacing::record_if_limited(&self.pacer, &self.org, res.status(), res.headers());
            if res.status().is_success() {
                return Ok(());
            }
            last_status = Some(res.status());
            let retry = matches!(
                res.status(),
                reqwest::StatusCode::TOO_MANY_REQUESTS | reqwest::StatusCode::SERVICE_UNAVAILABLE
            ) && attempt + 1 < super::pacing::COMPLETION_MAX_ATTEMPTS;
            drop(_permit);
            if retry {
                self.pacer.wait_floor(&self.org).await;
                continue;
            }
            break;
        }
        anyhow::bail!(
            "gitlab job update: HTTP {}",
            last_status.unwrap_or(reqwest::StatusCode::INTERNAL_SERVER_ERROR)
        );
    }
}

/// Chunk size for trace uploads.
pub const TRACE_CHUNK_SIZE: usize = 64 * 1024;

/// Job token, runner token, and clone-URL credentials for trace scrubbing.
fn gitlab_upload_secrets(job: &GitlabJob, runner_token: &str) -> Vec<String> {
    let authed = job
        .repo_url
        .as_deref()
        .and_then(|url| super::authed_clone_url(url, "gitlab-ci-token", &job.token));
    let mut urls = Vec::new();
    if let Some(url) = job.repo_url.as_deref() {
        urls.push(url);
    }
    if let Some(url) = authed.as_deref() {
        urls.push(url);
    }
    super::collect_upload_secrets(&[job.token.as_str(), runner_token], &urls)
}

/// Execute a claimed job: check out the repo, run the assembled script
/// in the zero-freeze sandbox, upload output in trace chunks, report
/// completion. Returns true on script success.
pub async fn execute_job(
    client: &GitlabClient,
    job: &GitlabJob,
    runner_token: &str,
    no_sandbox: bool,
    strict: bool,
    timeout: std::time::Duration,
) -> Result<bool> {
    // Clone first when the claim carries repo coordinates; the prefix
    // runs in the same workspace cwd, so failures stream + fail cleanly.
    // Token-in-URL argv is briefly ps-visible (accepted: forge convention).
    let mut script = String::new();
    if let (Some(repo_url), Some(git_ref)) = (job.repo_url.as_deref(), job.git_ref.as_deref()) {
        if let Some(prefix) =
            super::checkout_prefix(repo_url, Some(git_ref), "gitlab-ci-token", &job.token)
        {
            script.push_str(&prefix);
        }
    }
    script.push_str(&job.script.join("\n"));
    let output = super::local::execute_captured_with_strict(
        &["sh".to_string(), "-c".to_string(), script],
        &job.variables,
        no_sandbox,
        strict,
        timeout,
    )
    .await?;
    let secrets = gitlab_upload_secrets(job, runner_token);
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let combined = super::scrub_captured_output(&output.stdout, &output.stderr, &secret_refs);
    let mut offset = 0;
    for chunk in combined.chunks(TRACE_CHUNK_SIZE) {
        client
            .append_trace(job.id, &job.token, chunk, offset)
            .await?;
        offset += chunk.len();
    }
    let success = output.code == 0;
    client
        .update_job(
            job.id,
            &job.token,
            if success { "success" } else { "failed" },
        )
        .await?;
    Ok(success)
}

/// GitLab CI provider.
pub struct GitlabProvider {
    client: Option<GitlabClient>,
    runner_token: String,
    info: GitlabSystemInfo,
    tags: Vec<String>,
    timeout: std::time::Duration,
    /// Last polled job, awaiting `claim_job` (GitLab claims at request).
    pending: tokio::sync::Mutex<Option<GitlabJob>>,
}

impl GitlabProvider {
    pub fn new(
        gitlab_url: impl Into<String>,
        runner_token: impl Into<String>,
        tags: Vec<String>,
    ) -> Self {
        Self {
            client: Some(GitlabClient::new(gitlab_url)),
            runner_token: runner_token.into(),
            info: GitlabSystemInfo::local(),
            tags,
            timeout: std::time::Duration::from_secs(3600),
            pending: tokio::sync::Mutex::new(None),
        }
    }

    pub fn with_pacer(mut self, pacer: Arc<super::pacing::ForgePacer>) -> Self {
        if let Some(client) = self.client.as_mut() {
            client.set_pacer(pacer);
        }
        self
    }

    pub fn with_org(mut self, org: impl Into<String>) -> Self {
        if let Some(client) = self.client.as_mut() {
            *client = client.clone().with_org(org);
        }
        self
    }

    pub fn pacer(&self) -> Option<&Arc<super::pacing::ForgePacer>> {
        self.client.as_ref().map(GitlabClient::pacer)
    }

    pub fn org(&self) -> &str {
        self.client
            .as_ref()
            .map(GitlabClient::org)
            .unwrap_or("gitlab")
    }

    pub fn disabled() -> Self {
        Self {
            client: None,
            runner_token: String::new(),
            info: GitlabSystemInfo::local(),
            tags: Vec::new(),
            timeout: std::time::Duration::from_secs(3600),
            pending: tokio::sync::Mutex::new(None),
        }
    }
}

#[async_trait::async_trait]
impl ProviderAdapter for GitlabProvider {
    fn name(&self) -> &'static str {
        "gitlab"
    }

    fn is_enabled(&self) -> bool {
        self.client.is_some() && !self.runner_token.trim().is_empty()
    }

    async fn poll_pending_jobs(&self) -> Result<Vec<ProviderJob>> {
        let (client, token) = match (&self.client, self.is_enabled()) {
            (Some(client), true) => (client, self.runner_token.clone()),
            _ => return Ok(Vec::new()),
        };
        match client.request_job(&token, &self.info, &self.tags).await? {
            Some(job) => {
                let id = job.id.to_string();
                let name = format!("gitlab-job-{id}");
                // The claim's own tags are the routing
                // requirement; runner tags only fill in when the
                // server omits them (older stubs).
                let labels = if job.tags.is_empty() {
                    self.tags.clone()
                } else {
                    job.tags.clone()
                };
                *self.pending.lock().await = Some(job);
                Ok(vec![ProviderJob {
                    id,
                    provider: "gitlab".to_string(),
                    name,
                    labels,
                }])
            }
            None => Ok(Vec::new()),
        }
    }

    async fn claim_job(&self, job_id: &str) -> Result<JobPayload> {
        validate_path_segment("job_id", job_id).map_err(anyhow::Error::msg)?;
        let pending = self.pending.lock().await;
        match pending.as_ref().filter(|job| job.id.to_string() == job_id) {
            Some(job) => Ok(JobPayload {
                job_id: job_id.to_string(),
                steps: job.script.clone(),
                env: job.variables.clone(),
                work_dir: None,
                timeout: self.timeout,
            }),
            None => anyhow::bail!("no pending gitlab claim for job {job_id}; poll again"),
        }
    }

    async fn complete_job(&self, job_id: &str, success: bool) -> Result<()> {
        validate_path_segment("job_id", job_id).map_err(anyhow::Error::msg)?;
        let mut pending = self.pending.lock().await;
        let matches = pending
            .as_ref()
            .is_some_and(|job| job.id.to_string() == job_id);
        if !matches {
            anyhow::bail!("no pending gitlab claim for job {job_id}");
        }
        let Some(job) = pending.take() else {
            drop(pending);
            anyhow::bail!("no pending gitlab claim for job {job_id}");
        };
        drop(pending);
        match &self.client {
            Some(client) => {
                client
                    .update_job(
                        job.id,
                        &job.token,
                        if success { "success" } else { "failed" },
                    )
                    .await
            }
            None => anyhow::bail!("gitlab provider not configured"),
        }
    }
}

/// Fail-closed skip for a claimed job that cannot place: release
/// the pre-poll reservation, upload a one-line diagnostic, and
/// report the job failed server-side so the claim never hangs.
/// Returns 0 dispatches.
async fn fail_claimed_job(
    provider: &Arc<GitlabProvider>,
    state: &runner_core::governor::supervisor::SharedState,
    claimed: &GitlabJob,
    reason: &str,
) -> usize {
    eprintln!("runner: gitlab job {} failing closed: {reason}", claimed.id);
    if let Some(client) = provider.client.as_ref() {
        let diagnostic = format!("runner: job refused: {reason}\n").into_bytes();
        if let Err(e) = client
            .append_trace(claimed.id, &claimed.token, &diagnostic, 0)
            .await
        {
            eprintln!(
                "runner: gitlab job {} diagnostic upload failed: {e:#}",
                claimed.id
            );
        }
        if let Err(e) = client
            .update_job(claimed.id, &claimed.token, "failed")
            .await
        {
            eprintln!(
                "runner: gitlab job {} completion report failed: {e:#}",
                claimed.id
            );
        }
    }
    state.write().await.release_slot_reservation();
    0
}

/// One daemon iteration: reserve → poll → dedup → dispatch.
/// Returns the number of jobs dispatched (0 or 1: each request hands
/// out a single claimed job).
///
/// The slot is reserved BEFORE polling: GitLab claims server-side at
/// request time, so polling while full would abandon claimed jobs,
/// and the atomic reservation keeps concurrent forge loops from
/// over-dispatching a constrained host.
pub async fn poll_gitlab_once(
    provider: &Arc<GitlabProvider>,
    state: &runner_core::governor::supervisor::SharedState,
    no_sandbox: bool,
    strict: bool,
    timeout: std::time::Duration,
) -> usize {
    if !state.write().await.try_reserve_slot() {
        return 0;
    }
    let jobs = match provider.poll_pending_jobs().await {
        Ok(jobs) => jobs,
        Err(e) => {
            eprintln!("runner: gitlab poll failed: {e:#}");
            let mut guard = state.write().await;
            guard.record_forge_poll("gitlab", 0, Some(format!("{e:#}")));
            guard.release_slot_reservation();
            return 0;
        }
    };
    let Some(job) = jobs.into_iter().next() else {
        let mut guard = state.write().await;
        guard.record_forge_poll("gitlab", 0, None);
        guard.release_slot_reservation();
        return 0;
    };
    state.write().await.record_forge_poll("gitlab", 1, None);
    let guard = state.read().await;
    let flying = guard.in_flight_jobs();
    let pending = guard.pending_peer_offers().clone();
    drop(guard);
    if crate::github::webhooks::already_in_flight(&flying, &pending, "gitlab", &job.id) {
        // Drop the duplicate server-side claim; the original execution
        // owns completion reporting.
        provider.pending.lock().await.take();
        eprintln!("runner: gitlab job {} already in flight; skipping", job.id);
        state.write().await.release_slot_reservation();
        return 0;
    }
    let claimed = provider.pending.lock().await.take();
    let Some(claimed) = claimed else {
        state.write().await.release_slot_reservation();
        return 0;
    };
    if claimed.id.to_string() != job.id {
        // Impossible in the sequential loop (poll sets pending just
        // above); restore and bail rather than drop a live claim.
        *provider.pending.lock().await = Some(claimed);
        state.write().await.release_slot_reservation();
        return 0;
    }
    // Route with full GPU semantics before starting: GPU claims
    // pin devices under a hold, and anything that cannot place
    // fails closed (never unconfined on a CPU slot).
    let req = match runner_core::mesh::peer::parse_job_requirements(&job.labels) {
        Ok(req) => req,
        Err(reason) => {
            return fail_claimed_job(
                provider,
                state,
                &claimed,
                &format!("unparsable job labels: {reason}"),
            )
            .await;
        }
    };
    let pool = state.read().await.cloud_pool();
    let (held, gpu_env) =
        match placement::plan_forge_gpu(state, &pool, &req, "gitlab", &job.id, &job.name).await {
            placement::ForgeGpuPlan::Cpu => (None, Vec::new()),
            placement::ForgeGpuPlan::LocalGpu { hold_id, gpu_env } => (Some(hold_id), gpu_env),
            placement::ForgeGpuPlan::NotLocal { reason, .. } => {
                return fail_claimed_job(provider, state, &claimed, &reason).await;
            }
        };
    // Placement pins ride the child env (pins win on key
    // collision); the CPU plan merges nothing.
    let mut claimed = claimed;
    if !gpu_env.is_empty() {
        claimed.variables = placement::merge_placement_env(&claimed.variables, &gpu_env);
    }
    // The reservation (or the GPU hold that replaced it)
    // converts into this job's slot (no second inc).
    state
        .write()
        .await
        .job_started("gitlab", &job.id, &job.name);
    let provider = Arc::clone(provider);
    let state = state.clone();
    let job_id = job.id.clone();
    tokio::spawn(async move {
        let Some(client) = provider.client.as_ref() else {
            eprintln!("runner: gitlab provider disabled mid-flight; dropping job {job_id}");
            let mut guard = state.write().await;
            match held {
                Some(hold) => guard.release_gpu_hold(hold),
                None => guard.in_flight_dec(),
            }
            guard.job_finished_with_outcome("gitlab", &job_id, false);
            return;
        };
        let succeeded = match execute_job(
            client,
            &claimed,
            &provider.runner_token,
            no_sandbox,
            strict,
            timeout,
        )
        .await
        {
            Ok(true) => {
                eprintln!("runner: gitlab job {job_id} succeeded");
                true
            }
            Ok(false) => {
                eprintln!("runner: gitlab job {job_id} failed");
                false
            }
            Err(e) => {
                eprintln!("runner: gitlab job {job_id} error: {e:#}");
                false
            }
        };
        let mut guard = state.write().await;
        match held {
            Some(hold) => guard.release_gpu_hold(hold),
            None => guard.in_flight_dec(),
        }
        guard.job_finished_with_outcome("gitlab", &job_id, succeeded);
    });
    1
}

/// GitLab CI daemon loop: poll on `interval` (or webhook wakeup) and
/// dispatch claimed jobs until shutdown. Mirrors `run_coordinator`.
pub async fn run_gitlab_loop(
    provider: Arc<GitlabProvider>,
    state: runner_core::governor::supervisor::SharedState,
    interval: std::time::Duration,
    no_sandbox: bool,
    strict: bool,
    timeout: std::time::Duration,
) {
    run_gitlab_loop_with_gate(provider, state, interval, no_sandbox, strict, timeout, None).await
}

/// [`run_gitlab_loop`] that skips polls while `ha_gate` is clear.
pub async fn run_gitlab_loop_with_gate(
    provider: Arc<GitlabProvider>,
    state: runner_core::governor::supervisor::SharedState,
    interval: std::time::Duration,
    no_sandbox: bool,
    strict: bool,
    timeout: std::time::Duration,
    ha_gate: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) {
    let wakeup = state.read().await.wakeup();
    eprintln!("runner: gitlab coordinator polling every {interval:?} (webhook wakeups armed)");
    let mut fence_logged = false;
    loop {
        let sleep_for = match provider.pacer() {
            Some(pacer) => interval.max(pacer.remaining_floor(provider.org())),
            None => interval,
        };
        tokio::select! {
            _ = tokio::time::sleep(sleep_for) => {},
            _ = wakeup.notified() => {
                eprintln!("runner: webhook wakeup: polling gitlab immediately");
            }
        }
        if let Some(pacer) = provider.pacer() {
            pacer.wait_floor(provider.org()).await;
        }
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
        poll_gitlab_once(&provider, &state, no_sandbox, strict, timeout).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn request_job_against_stub() {
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        let (base, server) = crate::test_stub::serve_once(204, "No Content", &[], "");
        let client = GitlabClient::new(base);
        assert!(client
            .request_job("tok", &GitlabSystemInfo::local(), &[])
            .await
            .unwrap()
            .is_none());
        server.join().unwrap();

        let (base, server) = crate::test_stub::serve_once(401, "Unauthorized", &[], "{}");
        let client = GitlabClient::new(base);
        assert!(client
            .request_job("bad", &GitlabSystemInfo::local(), &[])
            .await
            .unwrap_err()
            .to_string()
            .contains("401"));
        server.join().unwrap();
    }

    fn info() -> GitlabSystemInfo {
        GitlabSystemInfo {
            name: "t".to_string(),
            version: "0".to_string(),
            os: "linux".to_string(),
            architecture: "x86_64".to_string(),
            executor: "custom".to_string(),
        }
    }

    #[test]
    fn request_body_carries_token_and_tags() {
        let body = build_request_body("RT", &info(), &["a".to_string()]);
        assert_eq!(body["token"], "RT");
        assert_eq!(body["tags"][0], "a");
        assert_eq!(body["info"]["os"], "linux");
    }

    #[test]
    fn trace_ranges_are_inclusive() {
        assert_eq!(content_range(0, 100), "bytes 0-99/*");
        assert_eq!(content_range(100, 50), "bytes 100-149/*");
    }

    #[test]
    fn parses_201_job_response() {
        let body = serde_json::json!({
            "id": 9, "token": "JT",
            "steps": [{ "script": ["echo hi", "make test"] }],
            "variables": [{ "key": "CI", "value": "true" }],
            "git_info": { "repo_url": "https://x/y.git", "ref": "main" },
        });
        let job = GitlabJob::from_response(&body).unwrap();
        assert_eq!(job.id, 9);
        assert_eq!(job.script, vec!["echo hi", "make test"]);
        assert_eq!(job.variables, vec![("CI".to_string(), "true".to_string())]);
        assert_eq!(job.git_ref.as_deref(), Some("main"));
    }

    #[test]
    fn parses_201_job_tags_and_defaults_them_absent() {
        let body = serde_json::json!({
            "id": 9, "token": "JT",
            "tags": ["gpu-h100", "gpu-count-2"],
        });
        let job = GitlabJob::from_response(&body).unwrap();
        assert_eq!(job.tags, vec!["gpu-h100", "gpu-count-2"]);
        let bare = serde_json::json!({ "id": 10, "token": "JT" });
        assert!(GitlabJob::from_response(&bare).unwrap().tags.is_empty());
    }

    #[tokio::test]
    async fn disabled_provider_polls_empty() {
        let provider = GitlabProvider::disabled();
        assert_eq!(provider.name(), "gitlab");
        assert!(!provider.is_enabled());
        assert!(provider.poll_pending_jobs().await.unwrap().is_empty());
        assert!(provider.claim_job("1").await.is_err());
    }

    #[tokio::test]
    async fn trace_request_redacts_echoed_job_token() {
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        let token = "glpat-canary-job-token-0123456789";
        let runner = "glrt-canary-runner-token-abcdef";
        let url_secret = "url-canary-secret-9999";
        let job = GitlabJob {
            id: 7,
            token: token.to_string(),
            script: vec!["echo secret".to_string()],
            variables: vec![],
            repo_url: Some(format!(
                "https://oauthuser:{url_secret}@gitlab.example/group/proj.git"
            )),
            git_ref: Some("main".to_string()),
            tags: Vec::new(),
        };
        let mut stdout = format!("job echoed {token} and {runner}\n").into_bytes();
        stdout.extend_from_slice(
            format!("https://oauthuser:{url_secret}@gitlab.example/group/proj.git\n").as_bytes(),
        );
        stdout.extend_from_slice(&[0xff, 0xfe]);
        let stderr = format!("gitlab-ci-token:{token}").into_bytes();
        let secrets = gitlab_upload_secrets(&job, runner);
        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
        let body = super::super::scrub_captured_output(&stdout, &stderr, &refs);
        let preview = String::from_utf8_lossy(&body);
        assert!(!preview.contains(token), "{preview}");
        assert!(!preview.contains(runner), "{preview}");
        assert!(!preview.contains(url_secret), "{preview}");
        assert!(preview.contains("[redacted]"), "{preview}");

        let (base, captured, server) = crate::test_stub::serve_capture();
        let client = GitlabClient::new(base);
        client
            .append_trace(job.id, &job.token, &body, 0)
            .await
            .unwrap();
        server.join().unwrap();
        let raw = captured.lock().unwrap().clone();
        let uploaded = String::from_utf8_lossy(crate::test_stub::request_body(&raw));
        assert!(uploaded.contains("[redacted]"), "{uploaded}");
        assert!(!uploaded.contains(token), "{uploaded}");
        assert!(!uploaded.contains(runner), "{uploaded}");
        assert!(!uploaded.contains(url_secret), "{uploaded}");
    }

    #[tokio::test]
    async fn poll_gitlab_once_fails_closed_on_unavailable_gpu() {
        // CI runners carry no H100s, so the claimed GPU job
        // routes to Wait and fails closed server-side. (On a
        // real twin-H100 box this claim would dispatch — the
        // fail-closed shape is environment-determined.)
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        const JSON: &[(&str, &str)] = &[("Content-Type", "application/json")];
        let seen: std::sync::Arc<std::sync::Mutex<Vec<String>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_stub = std::sync::Arc::clone(&seen);
        let (base, server) = crate::test_stub::serve_many(3, move |head| {
            seen_stub.lock().unwrap().push(head.to_string());
            if head.contains("POST ") && head.contains("jobs/request") {
                (
                    201,
                    "Created",
                    JSON,
                    r#"{"id":11,"token":"JT-11","tags":["gpu-h100","gpu-count-2"],"steps":[{"script":["true"]}]}"#,
                )
            } else {
                (200, "OK", JSON, "{}")
            }
        });
        let provider = std::sync::Arc::new(GitlabProvider::new(base, "RT", Vec::new()));
        let state = runner_core::governor::supervisor::new_shared_state();
        let dispatched = poll_gitlab_once(
            &provider,
            &state,
            true,
            false,
            std::time::Duration::from_secs(5),
        )
        .await;
        server.join();
        assert_eq!(dispatched, 0);
        assert_eq!(state.read().await.in_flight(), 0);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 3, "{seen:?}");
        let trace = seen.iter().find(|h| h.contains("PATCH ")).expect("trace");
        assert!(trace.contains("refused"), "{trace}");
        let update = seen
            .iter()
            .find(|h| h.contains("PUT ") && h.contains("/jobs/11"))
            .expect("update");
        assert!(update.contains(r#""state":"failed""#), "{update}");
    }

    #[test]
    fn job_ids_format_as_plain_integers() {
        // Dynamic URL segments are u64-typed: injection-proof by
        // construction, pinned here at the URL boundary.
        for id in [0u64, 1, 7, u64::MAX] {
            assert!(validate_path_segment("job_id", &id.to_string()).is_ok());
        }
    }

    #[tokio::test]
    async fn provider_rejects_hostile_claim_ids() {
        let provider = GitlabProvider::new("http://127.0.0.1:1", "tok", Vec::new());
        let err = provider.claim_job("../..").await.unwrap_err();
        assert!(
            err.to_string().contains("single safe path segment"),
            "{err:?}"
        );
        let err = provider.complete_job("a/b", true).await.unwrap_err();
        assert!(
            err.to_string().contains("single safe path segment"),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn client_timeouts_bound_stalled_sockets() {
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        // Stalled socket: accepts and holds without a byte.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let _held = listener.accept();
            std::thread::sleep(std::time::Duration::from_secs(30));
        });
        let client = GitlabClient::new_with_timeouts(
            format!("http://127.0.0.1:{port}"),
            std::time::Duration::from_secs(2),
            std::time::Duration::from_secs(1),
        );
        let started = std::time::Instant::now();
        let err = client
            .request_job("tok", &GitlabSystemInfo::local(), &[])
            .await
            .expect_err("stalled socket unexpectedly answered");
        let elapsed = started.elapsed();
        assert!(format!("{err:?}").contains("timed out"), "{err:?}");
        assert!(
            elapsed >= std::time::Duration::from_secs(1),
            "returned before the budget burned ({}ms)",
            elapsed.as_millis()
        );
        assert!(
            elapsed < std::time::Duration::from_secs(6),
            "hung past its timeout ({}ms)",
            elapsed.as_millis()
        );
    }

    #[tokio::test]
    async fn update_job_retries_through_429_retry_after() {
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        let (base, stub) = crate::test_stub::serve_many(2, |_| {
            static STEP: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            if STEP.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                (429, "Too Many Requests", &[("Retry-After", "1")], "{}")
            } else {
                (200, "OK", &[], "{}")
            }
        });
        let client = GitlabClient::new(base);
        let start = std::time::Instant::now();
        client.update_job(9, "JT", "success").await.unwrap();
        stub.join();
        assert!(
            start.elapsed() >= std::time::Duration::from_millis(900),
            "completion retry ignored Retry-After floor: {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn request_job_retry_after_floors_the_next_poll() {
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        let (base, stub) = crate::test_stub::serve_many(2, |_| {
            static STEP: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            if STEP.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                (429, "Too Many Requests", &[("Retry-After", "1")], "{}")
            } else {
                (204, "No Content", &[], "")
            }
        });
        let client = GitlabClient::new(base);
        assert!(client
            .request_job("tok", &GitlabSystemInfo::local(), &[])
            .await
            .is_err());
        let start = std::time::Instant::now();
        assert!(client
            .request_job("tok", &GitlabSystemInfo::local(), &[])
            .await
            .unwrap()
            .is_none());
        stub.join();
        assert!(
            start.elapsed() >= std::time::Duration::from_millis(900),
            "next poll ignored Retry-After floor: {:?}",
            start.elapsed()
        );
    }
}

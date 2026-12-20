//! Native Bitbucket Pipelines runner adapter (OAuth + API v2).
//!
//! Authenticates via OAuth 2.0 client credentials, polls the workspace
//! runner step queue, executes claimed steps in the zero-freeze sandbox,
//! and streams logs + completion status back to Bitbucket.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use super::{placement, JobPayload, ProviderAdapter, ProviderJob};
use crate::github::client::{
    http_client_builder, validate_path_segment, CONNECT_TIMEOUT_SECS, REQUEST_TIMEOUT_SECS,
};

/// OAuth token endpoint.
pub const OAUTH_TOKEN_URL: &str = "https://bitbucket.org/site/oauth2/token";
/// API v2 base.
pub const API_BASE: &str = "https://api.bitbucket.org/2.0";
/// Refresh skew: renew tokens expiring within this window.
pub const TOKEN_REFRESH_SKEW_SECS: u64 = 60;
/// Chunk size for log uploads.
pub const LOG_CHUNK_SIZE: usize = 64 * 1024;

/// OAuth 2.0 access token response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitbucketTokenResponse {
    pub access_token: String,
    pub expires_in: u64,
    pub token_type: String,
}

impl BitbucketTokenResponse {
    /// Absolute expiry from receipt time (pure; unit-tested).
    pub fn expires_at(&self, received_at: Instant) -> Instant {
        received_at + Duration::from_secs(self.expires_in)
    }
}

/// True when the token is expired or inside the refresh skew window.
pub fn token_needs_refresh(expires_at: Instant, now: Instant) -> bool {
    now + Duration::from_secs(TOKEN_REFRESH_SKEW_SECS) >= expires_at
}

/// A queued pipeline step claimed for execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitbucketStep {
    pub step_uuid: String,
    pub script: Vec<String>,
    pub env: Vec<(String, String)>,
    pub work_dir: Option<String>,
    /// Step labels from the claim (`runs-on` equivalent); empty
    /// when the server omits them (older stubs route on runner
    /// labels).
    pub labels: Vec<String>,
}

/// Trim + drop empty script lines (pure; unit-tested).
pub fn normalize_script(lines: Vec<String>) -> Vec<String> {
    lines
        .into_iter()
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty())
        .collect()
}

#[derive(Debug, Deserialize)]
struct StepsEnvelope {
    #[serde(default)]
    values: Vec<StepValue>,
}

#[derive(Debug, Deserialize)]
struct StepValue {
    uuid: String,
    #[serde(default)]
    script: Vec<String>,
    #[serde(default)]
    variables: serde_json::Value,
    #[serde(default)]
    working_directory: Option<String>,
    #[serde(default)]
    labels: Vec<String>,
}

fn parse_variables(value: &serde_json::Value) -> Vec<(String, String)> {
    match value {
        serde_json::Value::Object(map) => map
            .iter()
            .map(|(k, v)| {
                let s = v
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| v.to_string());
                (k.clone(), s)
            })
            .collect(),
        serde_json::Value::Array(items) => items
            .iter()
            .filter_map(|item| {
                Some((
                    item.get("key")?.as_str()?.to_string(),
                    item.get("value")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                ))
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Parse the first queued step from a steps-list response (pure).
/// Returns `None` on an empty queue.
pub fn parse_step_response(body: &serde_json::Value) -> Result<Option<BitbucketStep>> {
    let envelope: StepsEnvelope =
        serde_json::from_value(body.clone()).context("malformed bitbucket steps")?;
    Ok(envelope
        .values
        .into_iter()
        .next()
        .map(|step| BitbucketStep {
            step_uuid: step.uuid,
            script: normalize_script(step.script),
            env: parse_variables(&step.variables),
            work_dir: step.working_directory,
            labels: step.labels,
        }))
}

/// Step completion payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BitbucketStepStatus {
    pub state: String,
    pub result: String,
}

impl BitbucketStepStatus {
    pub fn completed(success: bool) -> Self {
        Self {
            state: "COMPLETED".to_string(),
            result: if success {
                "SUCCESS".to_string()
            } else {
                "FAILED".to_string()
            },
        }
    }
}

/// Steps queue endpoint for one self-hosted runner.
pub fn steps_url(workspace: &str, repo_slug: &str, runner_uuid: &str) -> String {
    format!(
        "{API_BASE}/repositories/{workspace}/{repo_slug}/pipelines-config/runners/{runner_uuid}/steps"
    )
}

/// Log upload endpoint for one step.
pub fn step_log_url(workspace: &str, repo_slug: &str, step_uuid: &str) -> String {
    format!("{API_BASE}/repositories/{workspace}/{repo_slug}/pipelines/steps/{step_uuid}/log")
}

/// Status endpoint for one step.
pub fn step_status_url(workspace: &str, repo_slug: &str, step_uuid: &str) -> String {
    format!("{API_BASE}/repositories/{workspace}/{repo_slug}/pipelines/steps/{step_uuid}/status")
}

/// OAuth-authenticated API client with cached bearer token.
pub struct BitbucketClient {
    oauth_client_id: String,
    oauth_client_secret: String,
    token_url: String,
    api_base: String,
    http: reqwest::Client,
    cached: tokio::sync::Mutex<Option<(String, Instant)>>,
    pacer: Arc<super::pacing::ForgePacer>,
    org: String,
}

impl BitbucketClient {
    pub fn new(oauth_client_id: impl Into<String>, oauth_client_secret: impl Into<String>) -> Self {
        Self::new_with_timeouts(
            oauth_client_id,
            oauth_client_secret,
            std::time::Duration::from_secs(CONNECT_TIMEOUT_SECS),
            std::time::Duration::from_secs(REQUEST_TIMEOUT_SECS),
        )
    }

    /// Constructor with explicit budgets (tests prove timeouts on
    /// fast budgets; production uses the shared constants). A
    /// failed build falls back to a bare client rather than
    /// panicking (the pre-hardening behavior).
    pub(crate) fn new_with_timeouts(
        oauth_client_id: impl Into<String>,
        oauth_client_secret: impl Into<String>,
        connect_timeout: std::time::Duration,
        request_timeout: std::time::Duration,
    ) -> Self {
        let http = http_client_builder(connect_timeout, request_timeout)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            oauth_client_id: oauth_client_id.into(),
            oauth_client_secret: oauth_client_secret.into(),
            token_url: OAUTH_TOKEN_URL.to_string(),
            api_base: API_BASE.to_string(),
            http,
            cached: tokio::sync::Mutex::new(None),
            pacer: Arc::new(super::pacing::ForgePacer::new()),
            org: "bitbucket".to_string(),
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

    /// Point the OAuth grant at a custom token URL (tests).
    pub fn with_token_url(mut self, token_url: impl Into<String>) -> Self {
        self.token_url = token_url.into();
        self
    }

    /// Point steps/log/status calls at a custom API base (tests).
    pub fn with_api_base(mut self, api_base: impl Into<String>) -> Self {
        self.api_base = api_base.into();
        self
    }

    fn steps_endpoint(
        &self,
        workspace: &str,
        repo_slug: &str,
        runner_uuid: &str,
    ) -> Result<String, String> {
        validate_path_segment("workspace", workspace)?;
        validate_path_segment("repo_slug", repo_slug)?;
        validate_path_segment("runner_uuid", runner_uuid)?;
        Ok(format!(
            "{}/repositories/{workspace}/{repo_slug}/pipelines-config/runners/{runner_uuid}/steps",
            self.api_base
        ))
    }

    fn log_endpoint(
        &self,
        workspace: &str,
        repo_slug: &str,
        step_uuid: &str,
    ) -> Result<String, String> {
        validate_path_segment("workspace", workspace)?;
        validate_path_segment("repo_slug", repo_slug)?;
        validate_path_segment("step_uuid", step_uuid)?;
        Ok(format!(
            "{}/repositories/{workspace}/{repo_slug}/pipelines/steps/{step_uuid}/log",
            self.api_base
        ))
    }

    fn status_endpoint(
        &self,
        workspace: &str,
        repo_slug: &str,
        step_uuid: &str,
    ) -> Result<String, String> {
        validate_path_segment("workspace", workspace)?;
        validate_path_segment("repo_slug", repo_slug)?;
        validate_path_segment("step_uuid", step_uuid)?;
        Ok(format!(
            "{}/repositories/{workspace}/{repo_slug}/pipelines/steps/{step_uuid}/status",
            self.api_base
        ))
    }

    /// Validate credentials by performing the client-credentials grant.
    /// Returns the token expiry on success.
    pub async fn test_credentials(&self) -> Result<Instant> {
        let (_, expires_at) = self.refresh_token().await?;
        Ok(expires_at)
    }

    /// Fetch a fresh OAuth token (client credentials grant).
    async fn refresh_token(&self) -> Result<(String, Instant)> {
        let _permit = self
            .pacer
            .acquire(&self.org, super::pacing::ForgeLane::Claim)
            .await;
        let res = self
            .http
            .post(&self.token_url)
            .basic_auth(&self.oauth_client_id, Some(&self.oauth_client_secret))
            .form(&[("grant_type", "client_credentials")])
            .send()
            .await
            .context("bitbucket oauth failed")?;
        super::pacing::record_if_limited(&self.pacer, &self.org, res.status(), res.headers());
        if !res.status().is_success() {
            anyhow::bail!("bitbucket oauth: HTTP {}", res.status());
        }
        let body: BitbucketTokenResponse = res.json().await.context("bitbucket oauth body")?;
        let received = Instant::now();
        Ok((body.access_token.clone(), body.expires_at(received)))
    }

    /// Bearer token, refreshing when missing or near expiry.
    async fn bearer_token(&self) -> Result<String> {
        let mut guard = self.cached.lock().await;
        let needs = guard
            .as_ref()
            .is_none_or(|(_, expires_at)| token_needs_refresh(*expires_at, Instant::now()));
        if needs {
            *guard = Some(self.refresh_token().await?);
        }
        guard
            .as_ref()
            .map(|cached| cached.0.clone())
            .ok_or_else(|| anyhow::anyhow!("bitbucket token missing after refresh"))
    }

    /// Poll one queued step for the runner (`None` = empty queue).
    pub async fn poll_steps(
        &self,
        workspace: &str,
        repo_slug: &str,
        runner_uuid: &str,
    ) -> Result<Option<BitbucketStep>> {
        let url = self
            .steps_endpoint(workspace, repo_slug, runner_uuid)
            .map_err(anyhow::Error::msg)?;
        let token = self.bearer_token().await?;
        let _permit = self
            .pacer
            .acquire(&self.org, super::pacing::ForgeLane::Poll)
            .await;
        let res = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await
            .context("bitbucket steps poll failed")?;
        super::pacing::record_if_limited(&self.pacer, &self.org, res.status(), res.headers());
        if res.status() == reqwest::StatusCode::NO_CONTENT {
            return Ok(None);
        }
        if !res.status().is_success() {
            anyhow::bail!("bitbucket steps poll: HTTP {}", res.status());
        }
        let body: serde_json::Value = res.json().await.context("bitbucket steps body")?;
        parse_step_response(&body)
    }

    /// Append one log chunk (empty chunks are a no-op).
    pub async fn append_log(
        &self,
        workspace: &str,
        repo_slug: &str,
        step_uuid: &str,
        log_chunk: &[u8],
    ) -> Result<()> {
        if log_chunk.is_empty() {
            return Ok(());
        }
        let url = self
            .log_endpoint(workspace, repo_slug, step_uuid)
            .map_err(anyhow::Error::msg)?;
        let token = self.bearer_token().await?;
        let _permit = self
            .pacer
            .acquire(&self.org, super::pacing::ForgeLane::Trace)
            .await;
        let res = self
            .http
            .post(url)
            .bearer_auth(token)
            .body(log_chunk.to_vec())
            .send()
            .await
            .context("bitbucket log append failed")?;
        super::pacing::record_if_limited(&self.pacer, &self.org, res.status(), res.headers());
        if !res.status().is_success() {
            anyhow::bail!("bitbucket log append: HTTP {}", res.status());
        }
        Ok(())
    }

    /// Mark the step `SUCCESS` or `FAILED`.
    pub async fn complete_step(
        &self,
        workspace: &str,
        repo_slug: &str,
        step_uuid: &str,
        success: bool,
    ) -> Result<()> {
        let url = self
            .status_endpoint(workspace, repo_slug, step_uuid)
            .map_err(anyhow::Error::msg)?;
        let token = self.bearer_token().await?;
        let mut last_status = None;
        for attempt in 0..super::pacing::COMPLETION_MAX_ATTEMPTS {
            let _permit = self
                .pacer
                .acquire(&self.org, super::pacing::ForgeLane::Completion)
                .await;
            let res = self
                .http
                .put(url.clone())
                .bearer_auth(&token)
                .json(&BitbucketStepStatus::completed(success))
                .send()
                .await
                .context("bitbucket step update failed")?;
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
            "bitbucket step update: HTTP {}",
            last_status.unwrap_or(reqwest::StatusCode::INTERNAL_SERVER_ERROR)
        );
    }
}

/// Execute a claimed step: check out the repo, sandboxed `sh -c` run,
/// chunked log upload, status report. Returns true on script success.
pub async fn execute_step(
    client: &BitbucketClient,
    workspace: &str,
    repo_slug: &str,
    step: &BitbucketStep,
    no_sandbox: bool,
    strict: bool,
    timeout: Duration,
) -> Result<bool> {
    execute_step_inner(
        client, workspace, repo_slug, step, no_sandbox, strict, timeout, true,
    )
    .await
}

/// Shared step body: `checkout == false` skips the clone prefix so
/// offline hermetic stubs can run a valid non-empty `repo_slug`
/// without touching the network.
#[allow(clippy::too_many_arguments)]
async fn execute_step_inner(
    client: &BitbucketClient,
    workspace: &str,
    repo_slug: &str,
    step: &BitbucketStep,
    no_sandbox: bool,
    strict: bool,
    timeout: Duration,
    checkout: bool,
) -> Result<bool> {
    // Steps carry no repo/ref: clone the default branch from the
    // workspace coordinates with the OAuth bearer token.
    let mut script = String::new();
    let mut tokens = vec![
        client.oauth_client_id.clone(),
        client.oauth_client_secret.clone(),
    ];
    let mut urls = Vec::new();
    if checkout && !workspace.trim().is_empty() && !repo_slug.trim().is_empty() {
        let repo_url = format!("https://bitbucket.org/{workspace}/{repo_slug}.git");
        let token = client.bearer_token().await?;
        if let Some(authed) = super::authed_clone_url(&repo_url, "x-token-auth", &token) {
            urls.push(authed);
        }
        if let Some(prefix) = super::checkout_prefix(&repo_url, None, "x-token-auth", &token) {
            script.push_str(&prefix);
        }
        urls.push(repo_url);
        tokens.push(token);
    }
    script.push_str(&step.script.join("\n"));
    let output = super::local::execute_captured_with_strict(
        &["sh".to_string(), "-c".to_string(), script],
        &step.env,
        no_sandbox,
        strict,
        timeout,
    )
    .await?;
    let token_refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
    let url_refs: Vec<&str> = urls.iter().map(String::as_str).collect();
    let secrets = super::collect_upload_secrets(&token_refs, &url_refs);
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let combined = super::scrub_captured_output(&output.stdout, &output.stderr, &secret_refs);
    for chunk in combined.chunks(LOG_CHUNK_SIZE) {
        client
            .append_log(workspace, repo_slug, &step.step_uuid, chunk)
            .await?;
    }
    let success = output.code == 0;
    client
        .complete_step(workspace, repo_slug, &step.step_uuid, success)
        .await?;
    Ok(success)
}

/// Bitbucket Pipelines provider.
pub struct BitbucketProvider {
    client: Option<BitbucketClient>,
    workspace: String,
    repo_slug: String,
    runner_uuid: String,
    labels: Vec<String>,
    timeout: Duration,
    pending: tokio::sync::Mutex<Option<BitbucketStep>>,
    skip_checkout: bool,
}

impl BitbucketProvider {
    pub fn new(
        oauth_client_id: impl Into<String>,
        oauth_client_secret: impl Into<String>,
        workspace: impl Into<String>,
        repo_slug: impl Into<String>,
        runner_uuid: impl Into<String>,
        labels: Vec<String>,
    ) -> Self {
        let workspace = workspace.into();
        Self {
            client: Some(
                BitbucketClient::new(oauth_client_id, oauth_client_secret)
                    .with_org(workspace.clone()),
            ),
            workspace,
            repo_slug: repo_slug.into(),
            runner_uuid: runner_uuid.into(),
            labels,
            timeout: Duration::from_secs(3600),
            pending: tokio::sync::Mutex::new(None),
            skip_checkout: false,
        }
    }

    pub fn with_pacer(mut self, pacer: Arc<super::pacing::ForgePacer>) -> Self {
        if let Some(client) = self.client.as_mut() {
            client.set_pacer(pacer);
        }
        self
    }

    pub fn with_org(mut self, org: impl Into<String>) -> Self {
        let org = org.into();
        if let Some(client) = self.client.as_mut() {
            client.org = org;
        }
        self
    }

    pub fn pacer(&self) -> Option<&Arc<super::pacing::ForgePacer>> {
        self.client.as_ref().map(BitbucketClient::pacer)
    }

    pub fn org(&self) -> &str {
        self.client
            .as_ref()
            .map(BitbucketClient::org)
            .unwrap_or(self.workspace.as_str())
    }

    pub fn disabled() -> Self {
        Self {
            client: None,
            workspace: String::new(),
            repo_slug: String::new(),
            runner_uuid: String::new(),
            labels: Vec::new(),
            timeout: Duration::from_secs(3600),
            pending: tokio::sync::Mutex::new(None),
            skip_checkout: false,
        }
    }

    /// Skip git checkout during step execution (for offline hermetic
    /// stub tests while still passing a valid non-empty `repo_slug`).
    pub fn without_checkout(mut self) -> Self {
        self.skip_checkout = true;
        self
    }

    /// Point OAuth + API at one loopback stub (tests): the token grant
    /// goes to `{base}/site/oauth2/token`, API calls to `{base}/2.0`.
    pub fn with_base_url(mut self, base_url: &str) -> Self {
        if let Some(client) = self.client.take() {
            let base = base_url.trim_end_matches('/');
            self.client = Some(
                client
                    .with_token_url(format!("{base}/site/oauth2/token"))
                    .with_api_base(format!("{base}/2.0")),
            );
        }
        self
    }
}

#[async_trait::async_trait]
impl ProviderAdapter for BitbucketProvider {
    fn name(&self) -> &'static str {
        "bitbucket"
    }

    fn is_enabled(&self) -> bool {
        self.client.is_some() && !self.workspace.is_empty() && !self.runner_uuid.is_empty()
    }

    async fn poll_pending_jobs(&self) -> Result<Vec<ProviderJob>> {
        let client = match (&self.client, self.is_enabled()) {
            (Some(client), true) => client,
            _ => return Ok(Vec::new()),
        };
        match client
            .poll_steps(&self.workspace, &self.repo_slug, &self.runner_uuid)
            .await?
        {
            Some(step) => {
                let id = step.step_uuid.clone();
                // The claim's own labels are the routing
                // requirement; runner labels only fill in when
                // the server omits them (older stubs).
                let labels = if step.labels.is_empty() {
                    self.labels.clone()
                } else {
                    step.labels.clone()
                };
                *self.pending.lock().await = Some(step);
                Ok(vec![ProviderJob {
                    id: id.clone(),
                    provider: "bitbucket".to_string(),
                    name: format!("bitbucket-step-{id}"),
                    labels,
                }])
            }
            None => Ok(Vec::new()),
        }
    }

    async fn claim_job(&self, job_id: &str) -> Result<JobPayload> {
        validate_path_segment("job_id", job_id).map_err(anyhow::Error::msg)?;
        let pending = self.pending.lock().await;
        match pending.as_ref().filter(|step| step.step_uuid == job_id) {
            Some(step) => Ok(JobPayload {
                job_id: job_id.to_string(),
                steps: step.script.clone(),
                env: step.env.clone(),
                work_dir: step.work_dir.clone().map(std::path::PathBuf::from),
                timeout: self.timeout,
            }),
            None => anyhow::bail!("no pending bitbucket claim for job {job_id}; poll again"),
        }
    }

    async fn complete_job(&self, job_id: &str, success: bool) -> Result<()> {
        validate_path_segment("job_id", job_id).map_err(anyhow::Error::msg)?;
        let mut pending = self.pending.lock().await;
        let matches = pending
            .as_ref()
            .is_some_and(|step| step.step_uuid == job_id);
        if !matches {
            anyhow::bail!("no pending bitbucket claim for job {job_id}");
        }
        let Some(step) = pending.take() else {
            drop(pending);
            anyhow::bail!("no pending bitbucket claim for job {job_id}");
        };
        drop(pending);
        match &self.client {
            Some(client) => {
                client
                    .complete_step(&self.workspace, &self.repo_slug, &step.step_uuid, success)
                    .await
            }
            None => anyhow::bail!("bitbucket provider not configured"),
        }
    }
}

/// Fail-closed skip for a claimed step that cannot place:
/// release the pre-poll reservation, upload a one-line
/// diagnostic, and report the step failed server-side so the
/// claim never hangs. Returns 0 dispatches.
async fn fail_claimed_step(
    provider: &Arc<BitbucketProvider>,
    state: &runner_core::governor::supervisor::SharedState,
    claimed: &BitbucketStep,
    reason: &str,
) -> usize {
    eprintln!(
        "runner: bitbucket step {} failing closed: {reason}",
        claimed.step_uuid
    );
    if let Some(client) = provider.client.as_ref() {
        let diagnostic = format!("runner: step refused: {reason}\n").into_bytes();
        if let Err(e) = client
            .append_log(
                &provider.workspace,
                &provider.repo_slug,
                &claimed.step_uuid,
                &diagnostic,
            )
            .await
        {
            eprintln!(
                "runner: bitbucket step {} diagnostic upload failed: {e:#}",
                claimed.step_uuid
            );
        }
        if let Err(e) = client
            .complete_step(
                &provider.workspace,
                &provider.repo_slug,
                &claimed.step_uuid,
                false,
            )
            .await
        {
            eprintln!(
                "runner: bitbucket step {} completion report failed: {e:#}",
                claimed.step_uuid
            );
        }
    }
    state.write().await.release_slot_reservation();
    0
}

/// One daemon iteration: reserve → poll → dedup → dispatch.
/// Returns the number of steps dispatched (0 or 1: each poll hands
/// out a single queued step).
///
/// The slot is reserved BEFORE polling so a claimed step is never
/// abandoned for lack of a local slot, and concurrent forge loops
/// cannot over-dispatch a constrained host.
pub async fn poll_bitbucket_once(
    provider: &Arc<BitbucketProvider>,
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
            eprintln!("runner: bitbucket poll failed: {e:#}");
            let mut guard = state.write().await;
            guard.record_forge_poll("bitbucket", 0, Some(format!("{e:#}")));
            guard.release_slot_reservation();
            return 0;
        }
    };
    let Some(job) = jobs.into_iter().next() else {
        let mut guard = state.write().await;
        guard.record_forge_poll("bitbucket", 0, None);
        guard.release_slot_reservation();
        return 0;
    };
    state.write().await.record_forge_poll("bitbucket", 1, None);
    let guard = state.read().await;
    let flying = guard.in_flight_jobs();
    let pending = guard.pending_peer_offers().clone();
    drop(guard);
    if crate::github::webhooks::already_in_flight(&flying, &pending, "bitbucket", &job.id) {
        // Drop the duplicate claim; the original execution owns
        // completion reporting.
        provider.pending.lock().await.take();
        eprintln!(
            "runner: bitbucket step {} already in flight; skipping",
            job.id
        );
        state.write().await.release_slot_reservation();
        return 0;
    }
    let claimed = provider.pending.lock().await.take();
    let Some(claimed) = claimed else {
        state.write().await.release_slot_reservation();
        return 0;
    };
    if claimed.step_uuid != job.id {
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
            return fail_claimed_step(
                provider,
                state,
                &claimed,
                &format!("unparsable step labels: {reason}"),
            )
            .await;
        }
    };
    let pool = state.read().await.cloud_pool();
    let (held, gpu_env) = match placement::plan_forge_gpu(
        state,
        &pool,
        &req,
        "bitbucket",
        &job.id,
        &job.name,
    )
    .await
    {
        placement::ForgeGpuPlan::Cpu => (None, Vec::new()),
        placement::ForgeGpuPlan::LocalGpu { hold_id, gpu_env } => (Some(hold_id), gpu_env),
        placement::ForgeGpuPlan::NotLocal { reason, .. } => {
            return fail_claimed_step(provider, state, &claimed, &reason).await;
        }
    };
    // Placement pins ride the child env (pins win on key
    // collision); the CPU plan merges nothing.
    let mut claimed = claimed;
    if !gpu_env.is_empty() {
        claimed.env = placement::merge_placement_env(&claimed.env, &gpu_env);
    }
    // The reservation (or the GPU hold that replaced it)
    // converts into this step's slot (no second inc).
    state
        .write()
        .await
        .job_started("bitbucket", &job.id, &job.name);
    let provider = Arc::clone(provider);
    let state = state.clone();
    let job_id = job.id.clone();
    tokio::spawn(async move {
        let workspace = provider.workspace.clone();
        let repo_slug = provider.repo_slug.clone();
        let Some(client) = provider.client.as_ref() else {
            eprintln!("runner: bitbucket provider disabled mid-flight; dropping step {job_id}");
            let mut guard = state.write().await;
            match held {
                Some(hold) => guard.release_gpu_hold(hold),
                None => guard.in_flight_dec(),
            }
            guard.job_finished_with_outcome("bitbucket", &job_id, false);
            return;
        };
        let succeeded = match execute_step_inner(
            client,
            &workspace,
            &repo_slug,
            &claimed,
            no_sandbox,
            strict,
            timeout,
            !provider.skip_checkout,
        )
        .await
        {
            Ok(true) => {
                eprintln!("runner: bitbucket step {job_id} succeeded");
                true
            }
            Ok(false) => {
                eprintln!("runner: bitbucket step {job_id} failed");
                false
            }
            Err(e) => {
                eprintln!("runner: bitbucket step {job_id} error: {e:#}");
                false
            }
        };
        let mut guard = state.write().await;
        match held {
            Some(hold) => guard.release_gpu_hold(hold),
            None => guard.in_flight_dec(),
        }
        guard.job_finished_with_outcome("bitbucket", &job_id, succeeded);
    });
    1
}

/// Bitbucket Pipelines daemon loop: poll on `interval` (or webhook
/// wakeup) and dispatch claimed steps until shutdown.
pub async fn run_bitbucket_loop(
    provider: Arc<BitbucketProvider>,
    state: runner_core::governor::supervisor::SharedState,
    interval: std::time::Duration,
    no_sandbox: bool,
    strict: bool,
    timeout: std::time::Duration,
) {
    run_bitbucket_loop_with_gate(provider, state, interval, no_sandbox, strict, timeout, None).await
}

/// [`run_bitbucket_loop`] that skips polls while `ha_gate` is clear.
pub async fn run_bitbucket_loop_with_gate(
    provider: Arc<BitbucketProvider>,
    state: runner_core::governor::supervisor::SharedState,
    interval: std::time::Duration,
    no_sandbox: bool,
    strict: bool,
    timeout: std::time::Duration,
    ha_gate: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) {
    let wakeup = state.read().await.wakeup();
    eprintln!("runner: bitbucket coordinator polling every {interval:?} (webhook wakeups armed)");
    let mut fence_logged = false;
    loop {
        let sleep_for = match provider.pacer() {
            Some(pacer) => interval.max(pacer.remaining_floor(provider.org())),
            None => interval,
        };
        tokio::select! {
            _ = tokio::time::sleep(sleep_for) => {},
            _ = wakeup.notified() => {
                eprintln!("runner: webhook wakeup: polling bitbucket immediately");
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
        poll_bitbucket_once(&provider, &state, no_sandbox, strict, timeout).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn credentials_grant_against_stub() {
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        let (base, server) = crate::test_stub::serve_once(
            200,
            "OK",
            &[],
            r#"{"access_token":"tok","expires_in":3600,"token_type":"Bearer"}"#,
        );
        let client = BitbucketClient::new("id", "secret").with_token_url(base);
        let expiry = client.test_credentials().await.unwrap();
        assert!(expiry > Instant::now());
        server.join().unwrap();

        let (base, server) = crate::test_stub::serve_once(401, "Unauthorized", &[], "{}");
        let client = BitbucketClient::new("id", "bad").with_token_url(base);
        assert!(client.test_credentials().await.is_err());
        server.join().unwrap();
    }

    #[test]
    fn token_expiry_and_refresh_window() {
        let token = BitbucketTokenResponse {
            access_token: "abc".to_string(),
            expires_in: 3600,
            token_type: "Bearer".to_string(),
        };
        let received = Instant::now();
        let expires_at = token.expires_at(received);
        assert!(!token_needs_refresh(expires_at, received));
        assert!(token_needs_refresh(
            expires_at,
            received + Duration::from_secs(3600)
        ));
        assert!(token_needs_refresh(
            expires_at,
            received + Duration::from_secs(3600 - TOKEN_REFRESH_SKEW_SECS + 1)
        ));
    }

    #[tokio::test]
    async fn log_request_redacts_echoed_bearer_token() {
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        let bearer = "bb-canary-bearer-token-zzzz";
        let secret = "oauth-client-secret-canary";
        let client_id = "oauth-client-id-canary";
        let (token_base, token_server) = crate::test_stub::serve_once(
            200,
            "OK",
            &[],
            r#"{"access_token":"bb-canary-bearer-token-zzzz","expires_in":3600,"token_type":"Bearer"}"#,
        );
        let (api_base, captured, api_server) = crate::test_stub::serve_capture();
        let client = BitbucketClient::new(client_id, secret)
            .with_token_url(token_base)
            .with_api_base(api_base);
        let repo_url = "https://bitbucket.org/acme/web.git";
        let authed = super::super::authed_clone_url(repo_url, "x-token-auth", bearer).unwrap();
        let secrets = super::super::collect_upload_secrets(
            &[client_id, secret, bearer],
            &[authed.as_str(), repo_url],
        );
        let mut stdout = format!("bearer {bearer} secret {secret}\n{authed}\n").into_bytes();
        stdout.extend_from_slice(&[0xff, 0xfe]);
        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
        let body = super::super::scrub_captured_output(&stdout, b"stderr", &refs);
        let preview = String::from_utf8_lossy(&body);
        assert!(!preview.contains(bearer), "{preview}");
        assert!(!preview.contains(secret), "{preview}");
        assert!(preview.contains("[redacted]"), "{preview}");

        client
            .append_log("acme", "web", "step-1", &body)
            .await
            .unwrap();
        token_server.join().unwrap();
        api_server.join().unwrap();
        let raw = captured.lock().unwrap().clone();
        let uploaded = String::from_utf8_lossy(crate::test_stub::request_body(&raw));
        assert!(uploaded.contains("[redacted]"), "{uploaded}");
        assert!(!uploaded.contains(bearer), "{uploaded}");
        assert!(!uploaded.contains(secret), "{uploaded}");
    }

    #[test]
    fn script_normalization_trims_and_drops_empties() {
        assert_eq!(
            normalize_script(vec![
                "  echo hi  ".to_string(),
                String::new(),
                "  ".to_string()
            ]),
            vec!["echo hi".to_string()]
        );
    }

    #[test]
    fn parses_queued_step_and_empty_queue() {
        let body = serde_json::json!({
            "values": [{
                "uuid": "step-1",
                "script": ["npm test", ""],
                "variables": { "NODE_ENV": "ci" },
                "working_directory": "/opt/build",
            }],
        });
        let step = parse_step_response(&body).unwrap().expect("step");
        assert_eq!(step.step_uuid, "step-1");
        assert_eq!(step.script, vec!["npm test".to_string()]);
        assert_eq!(step.env, vec![("NODE_ENV".to_string(), "ci".to_string())]);
        assert_eq!(step.work_dir.as_deref(), Some("/opt/build"));

        let empty = serde_json::json!({ "values": [] });
        assert!(parse_step_response(&empty).unwrap().is_none());
    }

    #[test]
    fn parses_step_labels_and_defaults_them_absent() {
        let body = serde_json::json!({
            "values": [{
                "uuid": "step-9",
                "labels": ["vram-16gb", "policy-max-headroom"],
            }],
        });
        let step = parse_step_response(&body).unwrap().expect("step");
        assert_eq!(step.labels, vec!["vram-16gb", "policy-max-headroom"]);
        let bare = serde_json::json!({ "values": [{ "uuid": "step-10" }] });
        let step = parse_step_response(&bare).unwrap().expect("step");
        assert!(step.labels.is_empty());
    }

    #[test]
    fn completion_payload_states() {
        assert_eq!(
            BitbucketStepStatus::completed(true),
            BitbucketStepStatus {
                state: "COMPLETED".to_string(),
                result: "SUCCESS".to_string()
            }
        );
        assert_eq!(BitbucketStepStatus::completed(false).result, "FAILED");
    }

    #[tokio::test]
    async fn disabled_provider_polls_empty() {
        let provider = BitbucketProvider::disabled();
        assert_eq!(provider.name(), "bitbucket");
        assert!(!provider.is_enabled());
        assert!(provider.poll_pending_jobs().await.unwrap().is_empty());
        assert!(provider.claim_job("x").await.is_err());
    }

    #[tokio::test]
    async fn poll_bitbucket_once_fails_closed_on_unavailable_gpu() {
        // CI runners carry no H100s, so the claimed GPU step
        // routes to Wait and fails closed server-side. (On a
        // real twin-H100 box this claim would dispatch — the
        // fail-closed shape is environment-determined.)
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        const JSON: &[(&str, &str)] = &[("Content-Type", "application/json")];
        let seen: std::sync::Arc<std::sync::Mutex<Vec<String>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_stub = std::sync::Arc::clone(&seen);
        let (base, server) = crate::test_stub::serve_many(4, move |head| {
            seen_stub.lock().unwrap().push(head.to_string());
            if head.contains("/site/oauth2/token") {
                (
                    200,
                    "OK",
                    JSON,
                    r#"{"access_token":"bb-test-token","expires_in":3600,"token_type":"Bearer"}"#,
                )
            } else if head.contains("GET ") {
                (
                    200,
                    "OK",
                    JSON,
                    r#"{"values":[{"uuid":"step-11","script":["true"],"labels":["gpu-h100","gpu-count-2"]}]}"#,
                )
            } else {
                (200, "OK", JSON, "{}")
            }
        });
        let provider = std::sync::Arc::new(
            BitbucketProvider::new("id", "secret", "acme", "web", "runner-1", Vec::new())
                .with_base_url(&base),
        );
        let state = runner_core::governor::supervisor::new_shared_state();
        let dispatched = poll_bitbucket_once(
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
        assert_eq!(seen.len(), 4, "{seen:?}");
        let log = seen
            .iter()
            .find(|h| h.starts_with("POST ") && !h.contains("oauth2/token"))
            .expect("log upload");
        assert!(log.contains("refused"), "{log}");
        let status = seen.iter().find(|h| h.starts_with("PUT ")).expect("status");
        assert!(status.contains(r#""result":"FAILED""#), "{status}");
    }

    #[test]
    fn endpoints_validate_segments_before_interpolation() {
        let client = BitbucketClient::new("id", "secret");
        assert!(client.steps_endpoint("acme", "web", "runner-1").is_ok());
        assert!(client
            .log_endpoint("acme", "web", "{a1b2c3d4-9abc-4def-8123-456789abcdef}")
            .is_ok());
        for (label, workspace, repo, step) in [
            ("workspace", "..", "web", "step-1"),
            ("repo_slug", "acme", "a/b", "step-1"),
            ("step_uuid", "acme", "web", "a?b"),
        ] {
            let err = client.log_endpoint(workspace, repo, step).unwrap_err();
            assert!(err.contains(label), "{err}");
            assert!(err.contains("single safe path segment"), "{err}");
        }
        // Pure formatters stay infallible and byte-identical.
        assert_eq!(
            steps_url("acme", "web", "runner-1"),
            "https://api.bitbucket.org/2.0/repositories/acme/web/pipelines-config/runners/runner-1/steps"
        );
        assert_eq!(
            step_log_url("acme", "web", "step-1"),
            "https://api.bitbucket.org/2.0/repositories/acme/web/pipelines/steps/step-1/log"
        );
        assert_eq!(
            step_status_url("acme", "web", "step-1"),
            "https://api.bitbucket.org/2.0/repositories/acme/web/pipelines/steps/step-1/status"
        );
    }

    #[tokio::test]
    async fn hostile_segments_fail_before_any_http() {
        // Unreachable bases: a validation miss would surface as a
        // transport error instead of the segment message.
        let client = BitbucketClient::new("id", "secret")
            .with_token_url("http://127.0.0.1:1/token")
            .with_api_base("http://127.0.0.1:1/api");
        let err = client
            .poll_steps("..", "web", "runner-1")
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("single safe path segment"),
            "{err:?}"
        );
        let err = client
            .append_log("acme", "web", "a/b", b"x")
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("single safe path segment"),
            "{err:?}"
        );
        let err = client
            .complete_step("acme", "web", "", true)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("single safe path segment"),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn provider_rejects_hostile_claim_ids() {
        let provider = BitbucketProvider::disabled();
        let err = provider.claim_job("../..").await.unwrap_err();
        assert!(
            err.to_string().contains("single safe path segment"),
            "{err:?}"
        );
        let err = provider.complete_job("a#b", true).await.unwrap_err();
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
        let client = BitbucketClient::new_with_timeouts(
            "id",
            "secret",
            std::time::Duration::from_secs(2),
            std::time::Duration::from_secs(1),
        )
        .with_token_url(format!("http://127.0.0.1:{port}/token"));
        let started = std::time::Instant::now();
        let err = client
            .test_credentials()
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
    async fn complete_step_retries_through_429_retry_after() {
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        let (token_base, token_server) = crate::test_stub::serve_once(
            200,
            "OK",
            &[],
            r#"{"access_token":"tok","expires_in":3600,"token_type":"Bearer"}"#,
        );
        let (api_base, stub) = crate::test_stub::serve_many(2, |_| {
            static STEP: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            if STEP.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                (429, "Too Many Requests", &[("Retry-After", "1")], "{}")
            } else {
                (200, "OK", &[], "{}")
            }
        });
        let client = BitbucketClient::new("id", "secret")
            .with_token_url(token_base)
            .with_api_base(api_base)
            .with_org("acme");
        let start = Instant::now();
        client
            .complete_step("acme", "web", "step-1", true)
            .await
            .unwrap();
        token_server.join().unwrap();
        stub.join();
        assert!(
            start.elapsed() >= Duration::from_millis(900),
            "completion retry ignored Retry-After floor: {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn poll_steps_retry_after_floors_the_next_poll() {
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        let (token_base, token_server) = crate::test_stub::serve_once(
            200,
            "OK",
            &[],
            r#"{"access_token":"tok","expires_in":3600,"token_type":"Bearer"}"#,
        );
        let (api_base, stub) = crate::test_stub::serve_many(2, |_| {
            static STEP: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            if STEP.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                (429, "Too Many Requests", &[("Retry-After", "1")], "{}")
            } else {
                (204, "No Content", &[], "")
            }
        });
        let client = BitbucketClient::new("id", "secret")
            .with_token_url(token_base)
            .with_api_base(api_base)
            .with_org("acme");
        assert!(client.poll_steps("acme", "web", "runner").await.is_err());
        let start = Instant::now();
        assert!(client
            .poll_steps("acme", "web", "runner")
            .await
            .unwrap()
            .is_none());
        token_server.join().unwrap();
        stub.join();
        assert!(
            start.elapsed() >= Duration::from_millis(900),
            "next poll ignored Retry-After floor: {:?}",
            start.elapsed()
        );
    }
}

//! Ephemeral cloud credit bursting with scale-to-zero.

pub mod autoscale;
pub mod aws;
pub mod azure;
pub mod digitalocean;
pub mod gcp;
pub mod hetzner;
pub mod ledger;
pub mod redact;
pub mod render;
pub mod webhook;

#[cfg(test)]
mod burst_http;

/// Burst provider ids, DigitalOcean first.
pub const BURST_PROVIDERS: &[&str] = &[
    "digitalocean",
    "render",
    "hetzner",
    "aws",
    "gcp",
    "azure",
    "webhook",
];

pub use ledger::{hourly_rate, SpendLedger};

use serde::{Deserialize, Serialize};

/// A live cloud worker node tracked by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudNode {
    pub id: String,
    pub provider: String,
    pub status: String,
    /// Launch time as Unix epoch seconds (0 = unknown, pre-upgrade node).
    #[serde(default)]
    pub launched_at: u64,
    /// Provider-side name (`runner-ci-{run}-{job}` for our nodes).
    #[serde(default)]
    pub name: String,
}

fn env_secret(primary: &str, fallback: Option<&str>) -> Option<String> {
    let read = |key: &str| {
        std::env::var(key)
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    };
    read(primary).or_else(|| fallback.and_then(read))
}

fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl CloudNode {
    /// Seconds since launch (saturating; 0 when unknown).
    pub fn uptime_secs(&self, now_secs: u64) -> u64 {
        now_secs.saturating_sub(self.launched_at)
    }
}

/// Extract the CI job id from one of our node names
/// (`runner-ci-{run_id}-{job_id}`). Anything else yields `None`.
pub fn cloud_job_id_from_node_name(name: &str) -> Option<String> {
    let rest = name.strip_prefix(CloudPool::NODE_PREFIX)?;
    let (run, job) = rest.split_once('-')?;
    let numeric = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    (numeric(run) && numeric(job) && !job.contains('-')).then(|| job.to_string())
}

/// Compact human duration: `45s`, `3m`, `2h12m`, `4d`.
pub fn format_uptime(secs: u64) -> String {
    if secs < 60 {
        return format!("{secs}s");
    }
    if secs < 3_600 {
        return format!("{}m", secs / 60);
    }
    if secs < 86_400 {
        return format!("{}h{:02}m", secs / 3_600, (secs % 3_600) / 60);
    }
    format!("{}d", secs / 86_400)
}

/// Provider clients built from Super Admin config. A missing token means
/// that provider is unavailable (no silent fallback, no crash).
#[derive(Debug, Clone, Default)]
pub struct CloudPool {
    digitalocean: Option<digitalocean::DoClient>,
    render: Option<(render::RenderClient, String)>,
    hetzner: Option<hetzner::HetznerClient>,
    aws: Option<aws::AwsClient>,
    gcp: Option<gcp::GcpClient>,
    azure: Option<azure::AzureClient>,
    webhook: Option<webhook::WebhookClient>,
    air_gapped: bool,
    ledger: Option<SpendLedger>,
    spend_cap: f64,
    rate_overrides: std::collections::HashMap<String, f64>,
}

impl CloudPool {
    pub fn from_config(config: &crate::config::RunnerConfig) -> Self {
        let digitalocean = config
            .cloud
            .digitalocean_token
            .as_deref()
            .and_then(|token| digitalocean::DoClient::new(token).ok());
        let render = config
            .cloud
            .render_token
            .as_deref()
            .zip(config.cloud.render_owner_id.as_deref())
            .and_then(|(token, owner)| {
                render::RenderClient::new(token)
                    .ok()
                    .map(|client| (client, owner.to_string()))
            });
        let hetzner = env_secret("RUNNER_HETZNER_TOKEN", None).and_then(|token| {
            hetzner::HetznerClient::new(token, config.cloud.hetzner.clone()).ok()
        });
        let aws = match (
            env_secret("RUNNER_AWS_ACCESS_KEY_ID", Some("AWS_ACCESS_KEY_ID")),
            env_secret(
                "RUNNER_AWS_SECRET_ACCESS_KEY",
                Some("AWS_SECRET_ACCESS_KEY"),
            ),
        ) {
            (Some(access_key), Some(secret_key)) => aws::AwsClient::new(
                aws::AwsCreds {
                    access_key,
                    secret_key,
                    session_token: env_secret(
                        "RUNNER_AWS_SESSION_TOKEN",
                        Some("AWS_SESSION_TOKEN"),
                    ),
                },
                config.cloud.aws.clone(),
            )
            .ok(),
            _ => None,
        };
        let gcp = env_secret("RUNNER_GCP_ACCESS_TOKEN", None)
            .and_then(|token| gcp::GcpClient::new(token, config.cloud.gcp.clone()).ok());
        let azure = env_secret("RUNNER_AZURE_ACCESS_TOKEN", None)
            .and_then(|token| azure::AzureClient::new(token, config.cloud.azure.clone()).ok());
        let webhook = env_secret("RUNNER_CLOUD_WEBHOOK_SECRET", None).and_then(|secret| {
            webhook::WebhookClient::new(secret, config.cloud.webhook.clone()).ok()
        });
        let mut rate_overrides = std::collections::HashMap::new();
        for (provider, rate) in [
            ("hetzner", config.cloud.hetzner.hourly_rate_usd),
            ("aws", config.cloud.aws.hourly_rate_usd),
            ("gcp", config.cloud.gcp.hourly_rate_usd),
            ("azure", config.cloud.azure.hourly_rate_usd),
            ("webhook", config.cloud.webhook.hourly_rate_usd),
        ] {
            if let Some(rate) = rate {
                rate_overrides.insert(provider.to_string(), rate);
            }
        }
        Self {
            digitalocean,
            render,
            hetzner,
            aws,
            gcp,
            azure,
            webhook,
            air_gapped: config.security.air_gapped,
            ledger: ledger::default_ledger_path().map(SpendLedger::new),
            spend_cap: config.cloud.max_monthly_spend,
            rate_overrides,
        }
    }

    /// Pool from explicit clients (mock harness, tests). No ledger: the
    /// harness asserts API traffic, never touches the real spend file.
    pub fn from_clients(
        digitalocean: Option<digitalocean::DoClient>,
        render: Option<(render::RenderClient, String)>,
    ) -> Self {
        Self {
            digitalocean,
            render,
            hetzner: None,
            aws: None,
            gcp: None,
            azure: None,
            webhook: None,
            air_gapped: false,
            ledger: None,
            // Harness pools assert API traffic. The operator cap is
            // applied by `from_config` and `with_spend_cap`.
            spend_cap: f64::MAX,
            rate_overrides: std::collections::HashMap::new(),
        }
    }

    pub fn with_hetzner(mut self, client: hetzner::HetznerClient) -> Self {
        self.hetzner = Some(client);
        self
    }

    pub fn with_aws(mut self, client: aws::AwsClient) -> Self {
        self.aws = Some(client);
        self
    }

    pub fn with_gcp(mut self, client: gcp::GcpClient) -> Self {
        self.gcp = Some(client);
        self
    }

    pub fn with_azure(mut self, client: azure::AzureClient) -> Self {
        self.azure = Some(client);
        self
    }

    pub fn with_webhook(mut self, client: webhook::WebhookClient) -> Self {
        self.webhook = Some(client);
        self
    }

    pub fn with_spend_cap(mut self, cap: f64) -> Self {
        self.spend_cap = cap;
        self
    }

    /// Attach a spend ledger (tests point this at a temp path).
    pub fn with_ledger(mut self, ledger: SpendLedger) -> Self {
        self.ledger = Some(ledger);
        self
    }

    /// True when lifecycle events are being recorded.
    pub fn spend_tracked(&self) -> bool {
        self.ledger.is_some()
    }

    /// USD accrued in the current calendar month. No ledger (mock
    /// harness pools) reads as zero; an unreadable or corrupt ledger is
    /// an error so callers fail closed instead of spending blind.
    pub fn month_spend(&self) -> Result<f64, String> {
        let Some(ledger) = self.ledger.as_ref() else {
            return Ok(0.0);
        };
        ledger.current_month_spend(now_epoch_secs())
    }

    /// Record a lifecycle event; ledger failures are loud but never
    /// fail the cloud operation itself.
    fn record(&self, node: &CloudNode, terminated: bool) {
        let Some(ledger) = self.ledger.as_ref() else {
            return;
        };
        let now = now_epoch_secs();
        let result = if terminated {
            ledger.record_termination(&node.id, now)
        } else {
            ledger.record_launch_with_rate(
                &node.id,
                &node.provider,
                node.launched_at,
                Some(self.rate_for(&node.provider)),
            )
        };
        if let Err(e) = result {
            eprintln!("runner: spend ledger write failed ({e})");
        }
    }

    pub fn has_provider(&self, provider: &str) -> bool {
        match provider {
            "digitalocean" => self.digitalocean.is_some(),
            "render" => self.render.is_some(),
            "hetzner" => self.hetzner.is_some(),
            "aws" => self.aws.is_some(),
            "gcp" => self.gcp.is_some(),
            "azure" => self.azure.is_some(),
            "webhook" => self.webhook.is_some(),
            _ => false,
        }
    }

    /// First configured burst provider. DigitalOcean, then Render, then
    /// the REST providers. `None` when no client is configured.
    pub fn preferred_provider(&self) -> Option<String> {
        BURST_PROVIDERS
            .iter()
            .copied()
            .find(|provider| self.has_provider(provider))
            .map(str::to_string)
    }

    fn rate_for(&self, provider: &str) -> f64 {
        self.rate_overrides
            .get(provider)
            .copied()
            .unwrap_or_else(|| ledger::hourly_rate(provider))
    }

    /// Refuse before any provider HTTP when spend is not approved or
    /// the month is already at the cap.
    fn ensure_budget(&self) -> Result<(), String> {
        if self.spend_cap <= 0.0 {
            return Err(
                "no cloud spend pre-approved: cloud.max_monthly_spend must be > 0".to_string(),
            );
        }
        let spend = self.month_spend()?;
        if spend >= self.spend_cap {
            return Err(format!(
                "monthly cloud spend ${spend:.2} has reached the ${:.2} cap",
                self.spend_cap
            ));
        }
        Ok(())
    }

    /// Provision one ephemeral worker on the named provider.
    /// Refused outright when the security profile is air-gapped.
    pub async fn provision(&self, provider: &str, name: &str) -> Result<CloudNode, String> {
        if self.air_gapped {
            return Err("air-gapped mode: cloud bursting is disabled".to_string());
        }
        match provider {
            "digitalocean" => {
                let client = self
                    .digitalocean
                    .as_ref()
                    .ok_or_else(|| "digitalocean token not configured".to_string())?;
                self.ensure_budget()?;
                let id = client
                    .create_droplet(&digitalocean::CreateDroplet::ci_worker(name))
                    .await?;
                Ok(self.launched(provider, id.to_string(), name))
            }
            "render" => {
                let (client, owner) = self
                    .render
                    .as_ref()
                    .ok_or_else(|| "render token/owner not configured".to_string())?;
                self.ensure_budget()?;
                let id = client
                    .create_worker(&render::CreateWorker::ci_worker(name, owner))
                    .await?;
                Ok(self.launched(provider, id, name))
            }
            "hetzner" => {
                let client = self
                    .hetzner
                    .as_ref()
                    .ok_or_else(|| "hetzner token not configured".to_string())?;
                self.ensure_budget()?;
                let id = client.create_server(name).await?;
                Ok(self.launched(provider, id, name))
            }
            "aws" => {
                let client = self
                    .aws
                    .as_ref()
                    .ok_or_else(|| "aws credentials not configured".to_string())?;
                self.ensure_budget()?;
                let id = client.run_instances(name).await?;
                Ok(self.launched(provider, id, name))
            }
            "gcp" => {
                let client = self
                    .gcp
                    .as_ref()
                    .ok_or_else(|| "gcp access token not configured".to_string())?;
                self.ensure_budget()?;
                let id = client.insert_instance(name).await?;
                Ok(self.launched(provider, id, name))
            }
            "azure" => {
                let client = self
                    .azure
                    .as_ref()
                    .ok_or_else(|| "azure access token not configured".to_string())?;
                self.ensure_budget()?;
                let id = client.put_vm(name).await?;
                Ok(self.launched(provider, id, name))
            }
            "webhook" => {
                let client = self
                    .webhook
                    .as_ref()
                    .ok_or_else(|| "webhook secret not configured".to_string())?;
                self.ensure_budget()?;
                let id = client.provision(name).await?;
                Ok(self.launched(provider, id, name))
            }
            _ => Err(format!("unknown provider: {provider}")),
        }
    }

    fn launched(&self, provider: &str, id: String, name: &str) -> CloudNode {
        let node = CloudNode {
            id,
            provider: provider.to_string(),
            status: "provisioning".to_string(),
            launched_at: now_epoch_secs(),
            name: name.to_string(),
        };
        self.record(&node, false);
        node
    }

    /// Name prefix for nodes this daemon created (`runner-ci-{run}-{job}`).
    pub const NODE_PREFIX: &'static str = "runner-ci-";

    /// Discover live nodes we created (startup orphan reconciliation).
    /// Queries each configured provider for `runner-ci-` instances;
    /// a failing provider logs loudly and yields nothing rather than
    /// failing the whole pass (reconcile must never kill startup).
    /// Launches are ledger-recorded (idempotent per node id).
    pub async fn reconcile_active_nodes(&self) -> Result<Vec<CloudNode>, String> {
        let mut nodes = Vec::new();
        if let Some(client) = self.digitalocean.as_ref() {
            match client.list_droplets().await {
                Ok(droplets) => {
                    for droplet in droplets {
                        if !droplet.name.starts_with(Self::NODE_PREFIX) {
                            continue;
                        }
                        let node = CloudNode {
                            id: droplet.id.to_string(),
                            provider: "digitalocean".to_string(),
                            status: droplet.status,
                            launched_at: ledger::parse_rfc3339_utc(&droplet.created_at)
                                .unwrap_or_else(now_epoch_secs),
                            name: droplet.name,
                        };
                        self.record(&node, false);
                        nodes.push(node);
                    }
                }
                Err(e) => eprintln!("runner: reconcile digitalocean failed ({e})"),
            }
        }
        if let Some((client, _)) = self.render.as_ref() {
            match client.list_services().await {
                Ok(services) => {
                    for service in services {
                        if !service.name.starts_with(Self::NODE_PREFIX)
                            || service.service_type != render::BACKGROUND_WORKER_TYPE
                            || service.suspended
                        {
                            continue;
                        }
                        let node = CloudNode {
                            id: service.id,
                            provider: "render".to_string(),
                            status: "active".to_string(),
                            launched_at: ledger::parse_rfc3339_utc(&service.created_at)
                                .unwrap_or_else(now_epoch_secs),
                            name: service.name,
                        };
                        self.record(&node, false);
                        nodes.push(node);
                    }
                }
                Err(e) => eprintln!("runner: reconcile render failed ({e})"),
            }
        }
        if let Some(client) = self.hetzner.as_ref() {
            match client.list_servers().await {
                Ok(servers) => {
                    for server in servers {
                        self.push_reconciled(
                            &mut nodes,
                            "hetzner",
                            server.id,
                            server.name,
                            server.status,
                        );
                    }
                }
                Err(e) => eprintln!("runner: reconcile hetzner failed ({e})"),
            }
        }
        if let Some(client) = self.aws.as_ref() {
            match client.describe_runner_instances().await {
                Ok(ids) => {
                    for id in ids {
                        self.push_reconciled(
                            &mut nodes,
                            "aws",
                            id.clone(),
                            id,
                            "running".to_string(),
                        );
                    }
                }
                Err(e) => eprintln!("runner: reconcile aws failed ({e})"),
            }
        }
        if let Some(client) = self.gcp.as_ref() {
            match client.list_instances().await {
                Ok(instances) => {
                    for instance in instances {
                        self.push_reconciled(
                            &mut nodes,
                            "gcp",
                            instance.name.clone(),
                            instance.name,
                            instance.status,
                        );
                    }
                }
                Err(e) => eprintln!("runner: reconcile gcp failed ({e})"),
            }
        }
        if let Some(client) = self.azure.as_ref() {
            match client.list_vms().await {
                Ok(vms) => {
                    for vm in vms {
                        self.push_reconciled(
                            &mut nodes,
                            "azure",
                            vm.name.clone(),
                            vm.name,
                            vm.status,
                        );
                    }
                }
                Err(e) => eprintln!("runner: reconcile azure failed ({e})"),
            }
        }
        if let Some(client) = self.webhook.as_ref() {
            match client.list().await {
                Ok(listed) => {
                    for node in listed {
                        self.push_reconciled(
                            &mut nodes,
                            "webhook",
                            node.id,
                            node.name,
                            node.status,
                        );
                    }
                }
                Err(e) => eprintln!("runner: reconcile webhook failed ({e})"),
            }
        }
        Ok(nodes)
    }

    fn push_reconciled(
        &self,
        nodes: &mut Vec<CloudNode>,
        provider: &str,
        id: String,
        name: String,
        status: String,
    ) {
        let node = CloudNode {
            id,
            provider: provider.to_string(),
            status,
            launched_at: now_epoch_secs(),
            name,
        };
        self.record(&node, false);
        nodes.push(node);
    }

    /// Terminate one worker (full cleanup on DigitalOcean).
    pub async fn terminate(&self, node: &CloudNode) -> Result<Vec<String>, String> {
        let cleanup = match node.provider.as_str() {
            "digitalocean" => {
                let client = self
                    .digitalocean
                    .as_ref()
                    .ok_or_else(|| "digitalocean token not configured".to_string())?;
                let id: u64 = node
                    .id
                    .parse()
                    .map_err(|_| format!("bad droplet id: {}", node.id))?;
                client.destroy_droplet_full(id).await
            }
            "render" => {
                let (client, _) = self
                    .render
                    .as_ref()
                    .ok_or_else(|| "render token not configured".to_string())?;
                client.delete(&node.id).await?;
                Ok(Vec::new())
            }
            "hetzner" => {
                let client = self
                    .hetzner
                    .as_ref()
                    .ok_or_else(|| "hetzner token not configured".to_string())?;
                client.delete_server(&node.id).await?;
                Ok(Vec::new())
            }
            "aws" => {
                let client = self
                    .aws
                    .as_ref()
                    .ok_or_else(|| "aws credentials not configured".to_string())?;
                client.terminate_instances(&node.id).await?;
                Ok(Vec::new())
            }
            "gcp" => {
                let client = self
                    .gcp
                    .as_ref()
                    .ok_or_else(|| "gcp access token not configured".to_string())?;
                client.delete_instance(&node.id).await?;
                Ok(Vec::new())
            }
            "azure" => {
                let client = self
                    .azure
                    .as_ref()
                    .ok_or_else(|| "azure access token not configured".to_string())?;
                client.delete_vm(&node.id).await?;
                Ok(Vec::new())
            }
            "webhook" => {
                let client = self
                    .webhook
                    .as_ref()
                    .ok_or_else(|| "webhook secret not configured".to_string())?;
                client.terminate(&node.id).await?;
                Ok(Vec::new())
            }
            _ => Err(format!("unknown provider: {}", node.provider)),
        }?;
        self.record(node, true);
        Ok(cleanup)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn air_gapped_pool_refuses_provisioning() {
        let mut config = crate::config::RunnerConfig::default();
        config.security.air_gapped = true;
        let pool = CloudPool::from_config(&config);
        let err = pool.provision("digitalocean", "ci-1").await.unwrap_err();
        assert!(err.contains("air-gapped"), "unexpected: {err}");

        // Non-gapped pool without tokens fails on credentials instead.
        let open = CloudPool::from_config(&crate::config::RunnerConfig::default());
        let err = open.provision("digitalocean", "ci-1").await.unwrap_err();
        assert!(err.contains("not configured"), "unexpected: {err}");
    }

    #[test]
    fn node_name_job_ids_parse_strictly() {
        assert_eq!(
            cloud_job_id_from_node_name("runner-ci-12-34").as_deref(),
            Some("34")
        );
        for bad in [
            "",
            "runner-ci-12",
            "runner-ci--34",
            "runner-ci-12-",
            "runner-ci-x-34",
            "runner-ci-12-3x",
            "runner-ci-12-34-56",
            "other-12-34",
        ] {
            assert_eq!(cloud_job_id_from_node_name(bad), None, "input: {bad}");
        }
    }

    #[test]
    fn preferred_provider_prefers_do_then_render() {
        let pool = CloudPool::from_clients(None, None);
        assert_eq!(pool.preferred_provider(), None);

        let render_only = CloudPool::from_clients(
            None,
            Some((
                render::RenderClient::new("t").unwrap(),
                "owner-id".to_string(),
            )),
        );
        assert_eq!(render_only.preferred_provider().as_deref(), Some("render"));

        let both = CloudPool::from_clients(
            Some(digitalocean::DoClient::new("t").unwrap()),
            Some((
                render::RenderClient::new("t").unwrap(),
                "owner-id".to_string(),
            )),
        );
        assert_eq!(both.preferred_provider().as_deref(), Some("digitalocean"));
    }

    #[test]
    fn uptime_formats_compactly_and_saturates() {
        assert_eq!(format_uptime(45), "45s");
        assert_eq!(format_uptime(125), "2m");
        assert_eq!(format_uptime(7_500), "2h05m");
        assert_eq!(format_uptime(200_000), "2d");
        let node = CloudNode {
            id: "i".to_string(),
            provider: "render".to_string(),
            status: "active".to_string(),
            launched_at: 1_000,
            name: String::new(),
        };
        assert_eq!(node.uptime_secs(1_100), 100);
        assert_eq!(node.uptime_secs(999), 0);
        // Old payloads without the field still parse (launched_at = 0).
        let legacy: CloudNode = serde_json::from_value(serde_json::json!({
            "id": "i", "provider": "render", "status": "active",
        }))
        .unwrap();
        assert_eq!(legacy.launched_at, 0);
    }
}

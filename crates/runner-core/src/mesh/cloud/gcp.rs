//! GCP Compute Engine spot burst client.
//!
//! Auth is `RUNNER_GCP_ACCESS_TOKEN` (Bearer). Non-secret shape lives
//! in `[cloud.gcp]`. Instances are labeled `runner=true`.

use serde_json::json;

use super::redact::{http_error, redact_secrets};

pub const API_BASE: &str = "https://compute.googleapis.com/compute/v1";

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct GcpConfig {
    #[serde(default)]
    pub project: String,
    #[serde(default)]
    pub zone: String,
    #[serde(default = "default_machine_type")]
    pub machine_type: String,
    #[serde(default)]
    pub source_image: String,
    #[serde(default = "default_provisioning_model")]
    pub provisioning_model: String,
    #[serde(default = "default_network")]
    pub network: String,
    #[serde(default)]
    pub hourly_rate_usd: Option<f64>,
    /// GPU instance shapes (`[[cloud.gcp.gpu_profiles]]`).
    /// Empty (default) disables GPU bursting on GCP.
    #[serde(default)]
    pub gpu_profiles: Vec<super::CloudGpuProfile>,
}

fn default_machine_type() -> String {
    "e2-medium".to_string()
}
fn default_provisioning_model() -> String {
    "SPOT".to_string()
}
fn default_network() -> String {
    "global/networks/default".to_string()
}

impl Default for GcpConfig {
    fn default() -> Self {
        Self {
            project: String::new(),
            zone: String::new(),
            machine_type: default_machine_type(),
            source_image: String::new(),
            provisioning_model: default_provisioning_model(),
            network: default_network(),
            hourly_rate_usd: None,
            gpu_profiles: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcpInstance {
    pub name: String,
    pub status: String,
}

#[derive(Debug, Clone)]
pub struct GcpClient {
    token: String,
    http: reqwest::Client,
    base_url: String,
    config: GcpConfig,
}

impl GcpClient {
    pub fn new(token: impl Into<String>, config: GcpConfig) -> Result<Self, String> {
        let token = token.into();
        if token.trim().is_empty() {
            return Err("gcp access token must not be empty".to_string());
        }
        if config.project.trim().is_empty() || config.zone.trim().is_empty() {
            return Err("gcp project and zone are required".to_string());
        }
        Ok(Self {
            token,
            http: reqwest::Client::new(),
            base_url: API_BASE.to_string(),
            config,
        })
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    pub fn hourly_rate_usd(&self) -> Option<f64> {
        self.config.hourly_rate_usd
    }

    /// Configured GPU instance shapes.
    pub fn gpu_profiles(&self) -> &[super::CloudGpuProfile] {
        &self.config.gpu_profiles
    }

    fn collection(&self) -> String {
        format!(
            "{}/projects/{}/zones/{}/instances",
            self.base_url, self.config.project, self.config.zone
        )
    }

    pub async fn insert_instance(&self, name: &str) -> Result<String, String> {
        self.insert_instance_with_type(name, &self.config.machine_type)
            .await
    }

    /// [`Self::insert_instance`] with an explicit machine type
    /// (GPU profiles provision their own shape; labels,
    /// scheduling, disks, and networking stay shared).
    pub async fn insert_instance_with_type(
        &self,
        name: &str,
        machine_type: &str,
    ) -> Result<String, String> {
        self.insert_instance_impl(name, machine_type, None).await
    }

    /// [`Self::insert_instance`] carrying cloud-init bootstrap
    /// as a `startup-script` metadata item.
    pub async fn insert_instance_with_bootstrap(
        &self,
        name: &str,
        bootstrap: &super::bootstrap::RenderedBootstrap,
    ) -> Result<String, String> {
        let machine_type = self.config.machine_type.clone();
        self.insert_instance_impl(name, &machine_type, Some(bootstrap))
            .await
    }

    /// [`Self::insert_instance_with_type`] carrying cloud-init
    /// bootstrap as a `startup-script` metadata item.
    pub async fn insert_instance_with_type_and_bootstrap(
        &self,
        name: &str,
        machine_type: &str,
        bootstrap: &super::bootstrap::RenderedBootstrap,
    ) -> Result<String, String> {
        self.insert_instance_impl(name, machine_type, Some(bootstrap))
            .await
    }

    async fn insert_instance_impl(
        &self,
        name: &str,
        machine_type: &str,
        bootstrap: Option<&super::bootstrap::RenderedBootstrap>,
    ) -> Result<String, String> {
        let machine = format!("zones/{}/machineTypes/{machine_type}", self.config.zone);
        let mut body = json!({
            "name": name,
            "machineType": machine,
            "labels": { "runner": "true" },
            "scheduling": {
                "provisioningModel": self.config.provisioning_model,
                "onHostMaintenance": "TERMINATE",
            },
            "disks": [{
                "boot": true,
                "autoDelete": true,
                "initializeParams": { "sourceImage": self.config.source_image },
            }],
            "networkInterfaces": [{ "network": self.config.network }],
        });
        if let Some(boot) = bootstrap {
            body["metadata"] = json!({
                "items": [{ "key": "startup-script", "value": boot.user_data }],
            });
        }
        let mut secrets = vec![self.token.as_str()];
        if let Some(boot) = bootstrap {
            secrets.push(boot.user_data.as_str());
            secrets.push(boot.join_token.as_str());
        }
        let response = self
            .http
            .post(self.collection())
            .bearer_auth(&self.token)
            .json(&body)
            .send()
            .await
            .map_err(|err| redact_secrets(&err.to_string(), &secrets))?;
        let status = response.status();
        let text = response
            .text()
            .await
            .map_err(|err| redact_secrets(&err.to_string(), &secrets))?;
        if !status.is_success() {
            return Err(http_error("gcp insert", status.as_u16(), &text, &secrets));
        }
        Ok(name.to_string())
    }

    pub async fn list_instances(&self) -> Result<Vec<GcpInstance>, String> {
        let url = format!("{}?filter=labels.runner%3Dtrue", self.collection());
        let response = self
            .http
            .get(url)
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|err| redact_secrets(&err.to_string(), &[&self.token]))?;
        let status = response.status();
        let text = response
            .text()
            .await
            .map_err(|err| redact_secrets(&err.to_string(), &[&self.token]))?;
        if !status.is_success() {
            return Err(http_error(
                "gcp list",
                status.as_u16(),
                &text,
                &[&self.token],
            ));
        }
        Ok(parse_instance_list(
            &serde_json::from_str(&text).unwrap_or(serde_json::Value::Null),
        ))
    }

    pub async fn delete_instance(&self, name: &str) -> Result<(), String> {
        let url = format!("{}/{name}", self.collection());
        let response = self
            .http
            .delete(url)
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|err| redact_secrets(&err.to_string(), &[&self.token]))?;
        if response.status().is_success() {
            return Ok(());
        }
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        Err(http_error(
            "gcp delete",
            status.as_u16(),
            &text,
            &[&self.token],
        ))
    }
}

pub fn parse_instance_list(body: &serde_json::Value) -> Vec<GcpInstance> {
    body.get("items")
        .and_then(|value| value.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    Some(GcpInstance {
                        name: item.get("name")?.as_str()?.to_string(),
                        status: item
                            .get("status")
                            .and_then(|status| status.as_str())
                            .unwrap_or("UNKNOWN")
                            .to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

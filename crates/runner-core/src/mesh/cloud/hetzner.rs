//! Hetzner Cloud server burst client.
//!
//! Auth is `RUNNER_HETZNER_TOKEN` (Bearer). Non-secret shape lives in
//! `[cloud.hetzner]`. Servers are labeled `runner=true`.

use serde_json::json;

use super::redact::{http_error, redact_secrets};

pub const API_BASE: &str = "https://api.hetzner.cloud/v1";

/// Non-secret Hetzner shape. The token never lives here.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct HetznerConfig {
    #[serde(default = "default_server_type")]
    pub server_type: String,
    #[serde(default = "default_image")]
    pub image: String,
    #[serde(default = "default_location")]
    pub location: String,
    #[serde(default)]
    pub ssh_keys: Vec<String>,
    #[serde(default)]
    pub hourly_rate_usd: Option<f64>,
}

fn default_server_type() -> String {
    "cx22".to_string()
}
fn default_image() -> String {
    "ubuntu-24.04".to_string()
}
fn default_location() -> String {
    "fsn1".to_string()
}

impl Default for HetznerConfig {
    fn default() -> Self {
        Self {
            server_type: default_server_type(),
            image: default_image(),
            location: default_location(),
            ssh_keys: Vec::new(),
            hourly_rate_usd: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HetznerClient {
    token: String,
    http: reqwest::Client,
    base_url: String,
    config: HetznerConfig,
}

impl HetznerClient {
    pub fn new(token: impl Into<String>, config: HetznerConfig) -> Result<Self, String> {
        let token = token.into();
        if token.trim().is_empty() {
            return Err("hetzner token must not be empty".to_string());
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

    pub async fn create_server(&self, name: &str) -> Result<String, String> {
        self.create_server_impl(name, None).await
    }

    /// [`Self::create_server`] carrying cloud-init bootstrap as
    /// the `user_data` field.
    pub async fn create_server_with_bootstrap(
        &self,
        name: &str,
        bootstrap: &super::bootstrap::RenderedBootstrap,
    ) -> Result<String, String> {
        self.create_server_impl(name, Some(bootstrap)).await
    }

    async fn create_server_impl(
        &self,
        name: &str,
        bootstrap: Option<&super::bootstrap::RenderedBootstrap>,
    ) -> Result<String, String> {
        let mut body = json!({
            "name": name,
            "server_type": self.config.server_type,
            "image": self.config.image,
            "location": self.config.location,
            "ssh_keys": self.config.ssh_keys,
            "labels": { "runner": "true" },
        });
        if let Some(boot) = bootstrap {
            body["user_data"] = json!(boot.user_data);
        }
        let mut secrets = vec![self.token.as_str()];
        if let Some(boot) = bootstrap {
            secrets.push(boot.user_data.as_str());
            secrets.push(boot.join_token.as_str());
        }
        let url = format!("{}/servers", self.base_url);
        let response = self
            .http
            .post(&url)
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
            return Err(http_error(
                "hetzner create",
                status.as_u16(),
                &text,
                &secrets,
            ));
        }
        parse_server_id(&serde_json::from_str(&text).unwrap_or(serde_json::Value::Null))
    }

    pub async fn list_servers(&self) -> Result<Vec<HetznerServer>, String> {
        let url = format!("{}/servers?label_selector=runner%3Dtrue", self.base_url);
        let response = self
            .http
            .get(&url)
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
                "hetzner list",
                status.as_u16(),
                &text,
                &[&self.token],
            ));
        }
        Ok(parse_server_list(
            &serde_json::from_str(&text).unwrap_or(serde_json::Value::Null),
        ))
    }

    pub async fn delete_server(&self, id: &str) -> Result<(), String> {
        let url = format!("{}/servers/{id}", self.base_url);
        let response = self
            .http
            .delete(&url)
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|err| redact_secrets(&err.to_string(), &[&self.token]))?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let text = response
            .text()
            .await
            .map_err(|err| redact_secrets(&err.to_string(), &[&self.token]))?;
        Err(http_error(
            "hetzner delete",
            status.as_u16(),
            &text,
            &[&self.token],
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HetznerServer {
    pub id: String,
    pub name: String,
    pub status: String,
}

pub fn parse_server_id(body: &serde_json::Value) -> Result<String, String> {
    body.get("server")
        .and_then(|server| server.get("id"))
        .and_then(id_string)
        .ok_or_else(|| "hetzner create response has no server id".to_string())
}

pub fn parse_server_list(body: &serde_json::Value) -> Vec<HetznerServer> {
    body.get("servers")
        .and_then(|value| value.as_array())
        .map(|servers| {
            servers
                .iter()
                .filter_map(|server| {
                    Some(HetznerServer {
                        id: id_string(server.get("id")?)?,
                        name: server.get("name")?.as_str()?.to_string(),
                        status: server
                            .get("status")
                            .and_then(|status| status.as_str())
                            .unwrap_or("unknown")
                            .to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn id_string(value: &serde_json::Value) -> Option<String> {
    value
        .as_str()
        .map(str::to_string)
        .or_else(|| value.as_u64().map(|id| id.to_string()))
        .or_else(|| value.as_i64().map(|id| id.to_string()))
}

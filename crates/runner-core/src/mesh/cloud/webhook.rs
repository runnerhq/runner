//! Generic HMAC burst webhook.
//!
//! `POST` JSON actions `provision`, `list`, and `terminate`. The body
//! is signed with `HMAC-SHA256` and sent as
//! `X-Runner-Signature-256: sha256=<hex>` plus `X-Runner-Timestamp`.

use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;

use super::redact::{hex_encode, http_error, redact_secrets};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct WebhookConfig {
    #[serde(default)]
    pub endpoint: String,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub hourly_rate_usd: Option<f64>,
    /// GPU instance shapes (`[[cloud.webhook.gpu_profiles]]`).
    /// Empty (default) disables GPU bursting on the webhook.
    #[serde(default)]
    pub gpu_profiles: Vec<super::CloudGpuProfile>,
}

fn default_timeout_secs() -> u64 {
    30
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            endpoint: String::new(),
            timeout_secs: default_timeout_secs(),
            hourly_rate_usd: None,
            gpu_profiles: Vec::new(),
        }
    }
}

/// Reject anything that is not an `http` or `https` URL with a host.
pub fn validate_endpoint(endpoint: &str) -> Result<(), String> {
    let rest = endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("http://"))
        .ok_or_else(|| "webhook endpoint must be http or https".to_string())?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() || host == ":" {
        return Err("webhook endpoint must include a host".to_string());
    }
    Ok(())
}

/// `sha256=<hex>` over the raw request bytes.
pub fn sign_body(secret: &str, body: &[u8]) -> Result<String, String> {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|err| format!("webhook hmac: {err}"))?;
    mac.update(body);
    let digest = mac.finalize().into_bytes();
    Ok(format!("sha256={}", hex_encode(&digest)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookNode {
    pub id: String,
    pub name: String,
    pub status: String,
}

#[derive(Debug, Clone)]
pub struct WebhookClient {
    secret: String,
    http: reqwest::Client,
    endpoint: String,
    timeout_secs: u64,
    hourly_rate_usd: Option<f64>,
    gpu_profiles: Vec<super::CloudGpuProfile>,
}

impl WebhookClient {
    pub fn new(secret: impl Into<String>, config: WebhookConfig) -> Result<Self, String> {
        let secret = secret.into();
        if secret.trim().is_empty() {
            return Err("webhook secret must not be empty".to_string());
        }
        validate_endpoint(&config.endpoint)?;
        Ok(Self {
            secret,
            http: reqwest::Client::new(),
            endpoint: config.endpoint,
            timeout_secs: config.timeout_secs.max(1),
            hourly_rate_usd: config.hourly_rate_usd,
            gpu_profiles: config.gpu_profiles,
        })
    }

    /// Point the client at a loopback mock. The endpoint was already
    /// validated; tests replace it after construction.
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self
    }

    pub fn hourly_rate_usd(&self) -> Option<f64> {
        self.hourly_rate_usd
    }

    /// Configured GPU instance shapes.
    pub fn gpu_profiles(&self) -> &[super::CloudGpuProfile] {
        &self.gpu_profiles
    }

    pub async fn provision(&self, name: &str) -> Result<String, String> {
        let body = json!({ "action": "provision", "name": name });
        let value = self.post(&body).await?;
        value
            .get("id")
            .and_then(|id| id.as_str())
            .map(str::to_string)
            .ok_or_else(|| "webhook provision response has no id".to_string())
    }

    /// [`Self::provision`] forwarding the GPU shape: the same
    /// `provision` action plus the full `gpu` profile, so the
    /// operator's endpoint picks the right instance type.
    pub async fn provision_with_spec(
        &self,
        name: &str,
        spec: &super::CloudGpuProfile,
    ) -> Result<String, String> {
        let body = json!({ "action": "provision", "name": name, "gpu": spec });
        let value = self.post(&body).await?;
        value
            .get("id")
            .and_then(|id| id.as_str())
            .map(str::to_string)
            .ok_or_else(|| "webhook provision response has no id".to_string())
    }

    /// [`Self::provision`] carrying cloud-init bootstrap as an
    /// optional `user_data` field.
    pub async fn provision_with_bootstrap(
        &self,
        name: &str,
        bootstrap: &super::bootstrap::RenderedBootstrap,
    ) -> Result<String, String> {
        let body = json!({
            "action": "provision",
            "name": name,
            "user_data": bootstrap.user_data,
        });
        let value = self.post_with_bootstrap(&body, Some(bootstrap)).await?;
        value
            .get("id")
            .and_then(|id| id.as_str())
            .map(str::to_string)
            .ok_or_else(|| "webhook provision response has no id".to_string())
    }

    /// [`Self::provision_with_spec`] carrying cloud-init
    /// bootstrap as an optional `user_data` field.
    pub async fn provision_with_spec_and_bootstrap(
        &self,
        name: &str,
        spec: &super::CloudGpuProfile,
        bootstrap: &super::bootstrap::RenderedBootstrap,
    ) -> Result<String, String> {
        let body = json!({
            "action": "provision",
            "name": name,
            "gpu": spec,
            "user_data": bootstrap.user_data,
        });
        let value = self.post_with_bootstrap(&body, Some(bootstrap)).await?;
        value
            .get("id")
            .and_then(|id| id.as_str())
            .map(str::to_string)
            .ok_or_else(|| "webhook provision response has no id".to_string())
    }

    pub async fn list(&self) -> Result<Vec<WebhookNode>, String> {
        let value = self.post(&json!({ "action": "list" })).await?;
        Ok(parse_nodes(&value))
    }

    pub async fn terminate(&self, id: &str) -> Result<(), String> {
        let _value = self
            .post(&json!({ "action": "terminate", "id": id }))
            .await?;
        Ok(())
    }

    async fn post(&self, body: &Value) -> Result<Value, String> {
        self.post_with_bootstrap(body, None).await
    }

    /// [`Self::post`] redacting a bootstrap payload from every
    /// error: the script and the join secret it embeds never
    /// appear in logs even when the endpoint echoes the request.
    async fn post_with_bootstrap(
        &self,
        body: &Value,
        bootstrap: Option<&super::bootstrap::RenderedBootstrap>,
    ) -> Result<Value, String> {
        let bytes = serde_json::to_vec(body).map_err(|err| format!("webhook body: {err}"))?;
        let signature = sign_body(&self.secret, &bytes)?;
        let timestamp = super::now_epoch_secs().to_string();
        let mut secrets = vec![self.secret.as_str(), signature.as_str()];
        if let Some(boot) = bootstrap {
            secrets.push(boot.user_data.as_str());
            secrets.push(boot.join_token.as_str());
        }
        let response = self
            .http
            .post(&self.endpoint)
            .timeout(std::time::Duration::from_secs(self.timeout_secs))
            .header("content-type", "application/json")
            .header("X-Runner-Signature-256", &signature)
            .header("X-Runner-Timestamp", &timestamp)
            .body(bytes)
            .send()
            .await
            .map_err(|err| redact_secrets(&err.to_string(), &secrets))?;
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(http_error("webhook", status.as_u16(), &text, &secrets));
        }
        serde_json::from_str(&text)
            .map_err(|err| redact_secrets(&format!("webhook response: {err}"), &secrets))
    }
}

pub fn parse_nodes(body: &Value) -> Vec<WebhookNode> {
    body.get("nodes")
        .and_then(|value| value.as_array())
        .map(|nodes| {
            nodes
                .iter()
                .filter_map(|node| {
                    Some(WebhookNode {
                        id: node.get("id")?.as_str()?.to_string(),
                        name: node
                            .get("name")
                            .and_then(|name| name.as_str())
                            .unwrap_or("")
                            .to_string(),
                        status: node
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_must_be_http_or_https() {
        assert!(validate_endpoint("https://burst.example/hook").is_ok());
        assert!(validate_endpoint("http://127.0.0.1:9/hook").is_ok());
        assert!(validate_endpoint("ftp://burst.example").is_err());
        assert!(validate_endpoint("https://").is_err());
    }

    #[test]
    fn signature_is_hmac_sha256_of_the_raw_body() {
        let body = br#"{"action":"list"}"#;
        let header = sign_body("secret", body).unwrap();
        assert!(header.starts_with("sha256="), "{header}");
        assert_eq!(header, sign_body("secret", body).unwrap());
        assert_ne!(header, sign_body("other", body).unwrap());
    }
}

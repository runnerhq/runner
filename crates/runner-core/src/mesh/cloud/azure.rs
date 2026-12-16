//! Azure Resource Manager spot VM burst client.
//!
//! One VM is one [`CloudNode`](super::CloudNode). Auth is
//! `RUNNER_AZURE_ACCESS_TOKEN`. Optional `vmss_name` attaches the VM
//! to a Flexible scale set. API version is `2024-07-01`.

use serde_json::{json, Value};

use super::redact::{base64_encode, http_error, redact_secrets};
use super::webhook::{build_cloud_http_client, read_bounded_cloud_text, validate_cloud_segment};

pub const API_VERSION: &str = "2024-07-01";
pub const API_BASE: &str = "https://management.azure.com";

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct AzureConfig {
    #[serde(default)]
    pub subscription_id: String,
    #[serde(default)]
    pub resource_group: String,
    #[serde(default = "default_location")]
    pub location: String,
    #[serde(default = "default_vm_sku")]
    pub vm_sku: String,
    #[serde(default)]
    pub vmss_name: Option<String>,
    #[serde(default = "default_priority")]
    pub priority: String,
    #[serde(default)]
    pub image_reference: AzureImage,
    #[serde(default)]
    pub hourly_rate_usd: Option<f64>,
    /// GPU instance shapes (`[[cloud.azure.gpu_profiles]]`).
    /// Empty (default) disables GPU bursting on Azure.
    #[serde(default)]
    pub gpu_profiles: Vec<super::CloudGpuProfile>,
}

fn default_location() -> String {
    "eastus".to_string()
}
fn default_vm_sku() -> String {
    "Standard_B2s".to_string()
}
fn default_priority() -> String {
    "Spot".to_string()
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct AzureImage {
    #[serde(default = "default_publisher")]
    pub publisher: String,
    #[serde(default = "default_offer")]
    pub offer: String,
    #[serde(default = "default_sku")]
    pub sku: String,
    #[serde(default = "default_version")]
    pub version: String,
}

fn default_publisher() -> String {
    "Canonical".to_string()
}
fn default_offer() -> String {
    "ubuntu-24_04-lts".to_string()
}
fn default_sku() -> String {
    "server".to_string()
}
fn default_version() -> String {
    "latest".to_string()
}

impl Default for AzureImage {
    fn default() -> Self {
        Self {
            publisher: default_publisher(),
            offer: default_offer(),
            sku: default_sku(),
            version: default_version(),
        }
    }
}

impl Default for AzureConfig {
    fn default() -> Self {
        Self {
            subscription_id: String::new(),
            resource_group: String::new(),
            location: default_location(),
            vm_sku: default_vm_sku(),
            vmss_name: None,
            priority: default_priority(),
            image_reference: AzureImage::default(),
            hourly_rate_usd: None,
            gpu_profiles: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AzureVm {
    pub name: String,
    pub status: String,
}

#[derive(Debug, Clone)]
pub struct AzureClient {
    token: String,
    http: reqwest::Client,
    base_url: String,
    config: AzureConfig,
}

impl AzureClient {
    pub fn new(token: impl Into<String>, config: AzureConfig) -> Result<Self, String> {
        let token = token.into();
        if token.trim().is_empty() {
            return Err("azure access token must not be empty".to_string());
        }
        if config.subscription_id.trim().is_empty() || config.resource_group.trim().is_empty() {
            return Err("azure subscription_id and resource_group are required".to_string());
        }
        // ARM path parameters: reject traversal/injection before any
        // URL is built. An empty `vmss_name` means "no scale set"
        // and stays allowed.
        validate_cloud_segment(&config.subscription_id, "subscription_id")?;
        validate_cloud_segment(&config.resource_group, "resource_group")?;
        if let Some(vmss) = config.vmss_name.as_deref().filter(|v| !v.is_empty()) {
            validate_cloud_segment(vmss, "vmss_name")?;
        }
        Ok(Self {
            token,
            http: build_cloud_http_client(None)?,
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

    fn vm_url(&self, name: &str) -> String {
        format!(
            "{}/subscriptions/{}/resourceGroups/{}/providers/Microsoft.Compute/virtualMachines/{name}?api-version={API_VERSION}",
            self.base_url, self.config.subscription_id, self.config.resource_group
        )
    }

    fn list_url(&self) -> String {
        format!(
            "{}/subscriptions/{}/resourceGroups/{}/providers/Microsoft.Compute/virtualMachines?api-version={API_VERSION}",
            self.base_url, self.config.subscription_id, self.config.resource_group
        )
    }

    pub fn vm_body(&self, name: &str) -> Value {
        self.vm_body_with_sku(name, &self.config.vm_sku)
    }

    /// [`Self::vm_body`] with an explicit VM size (GPU profiles
    /// provision their own shape; priority, image, networking,
    /// and scale-set attachment stay shared).
    pub fn vm_body_with_sku(&self, name: &str, vm_sku: &str) -> Value {
        let mut properties = json!({
            "priority": self.config.priority,
            "evictionPolicy": "Delete",
            "hardwareProfile": { "vmSize": vm_sku },
            "storageProfile": {
                "imageReference": {
                    "publisher": self.config.image_reference.publisher,
                    "offer": self.config.image_reference.offer,
                    "sku": self.config.image_reference.sku,
                    "version": self.config.image_reference.version,
                }
            },
            "osProfile": {
                "computerName": name,
                "adminUsername": "runner",
                "linuxConfiguration": { "disablePasswordAuthentication": true }
            },
        });
        if let Some(vmss) = self
            .config
            .vmss_name
            .as_deref()
            .filter(|name| !name.is_empty())
        {
            properties["virtualMachineScaleSet"] = json!({
                "id": format!(
                    "/subscriptions/{}/resourceGroups/{}/providers/Microsoft.Compute/virtualMachineScaleSets/{vmss}",
                    self.config.subscription_id, self.config.resource_group
                )
            });
        }
        json!({
            "location": self.config.location,
            "tags": { "runner": "true" },
            "properties": properties,
        })
    }

    /// [`Self::vm_body_with_sku`] with cloud-init bootstrap
    /// merged as base64 `properties.osProfile.customData`.
    pub fn vm_body_with_sku_and_bootstrap(
        &self,
        name: &str,
        vm_sku: &str,
        bootstrap: &super::bootstrap::RenderedBootstrap,
    ) -> Value {
        let mut body = self.vm_body_with_sku(name, vm_sku);
        body["properties"]["osProfile"]["customData"] =
            json!(base64_encode(bootstrap.user_data.as_bytes()));
        body
    }

    pub async fn put_vm(&self, name: &str) -> Result<String, String> {
        let vm_sku = self.config.vm_sku.clone();
        self.put_vm_with_sku(name, &vm_sku).await
    }

    /// [`Self::put_vm`] with an explicit VM size (GPU profiles
    /// provision their own shape).
    pub async fn put_vm_with_sku(&self, name: &str, vm_sku: &str) -> Result<String, String> {
        self.put_vm_impl(name, vm_sku, None).await
    }

    /// [`Self::put_vm`] carrying cloud-init bootstrap as
    /// base64 `osProfile.customData`.
    pub async fn put_vm_with_bootstrap(
        &self,
        name: &str,
        bootstrap: &super::bootstrap::RenderedBootstrap,
    ) -> Result<String, String> {
        let vm_sku = self.config.vm_sku.clone();
        self.put_vm_impl(name, &vm_sku, Some(bootstrap)).await
    }

    /// [`Self::put_vm_with_sku`] carrying cloud-init bootstrap
    /// as base64 `osProfile.customData`.
    pub async fn put_vm_with_sku_and_bootstrap(
        &self,
        name: &str,
        vm_sku: &str,
        bootstrap: &super::bootstrap::RenderedBootstrap,
    ) -> Result<String, String> {
        self.put_vm_impl(name, vm_sku, Some(bootstrap)).await
    }

    async fn put_vm_impl(
        &self,
        name: &str,
        vm_sku: &str,
        bootstrap: Option<&super::bootstrap::RenderedBootstrap>,
    ) -> Result<String, String> {
        validate_cloud_segment(name, "name")?;
        let body = match bootstrap {
            Some(boot) => self.vm_body_with_sku_and_bootstrap(name, vm_sku, boot),
            None => self.vm_body_with_sku(name, vm_sku),
        };
        let mut secrets = vec![self.token.as_str()];
        // Azure echoes the PUT body (base64 customData) in error
        // payloads: redact the exact transmitted form, since the
        // encoded script embeds the join token in a form the
        // plaintext redacts never match.
        let user_data_b64 = bootstrap.map(|boot| base64_encode(boot.user_data.as_bytes()));
        if let Some(boot) = bootstrap {
            secrets.push(boot.user_data.as_str());
            secrets.push(boot.join_token.as_str());
        }
        if let Some(encoded) = user_data_b64.as_deref() {
            secrets.push(encoded);
        }
        let response = self
            .http
            .put(self.vm_url(name))
            .bearer_auth(&self.token)
            .json(&body)
            .send()
            .await
            .map_err(|err| redact_secrets(&err.to_string(), &secrets))?;
        let (status, text) = read_bounded_cloud_text(response, "azure put", &secrets).await?;
        if !status.is_success() {
            return Err(http_error("azure put", status.as_u16(), &text, &secrets));
        }
        Ok(name.to_string())
    }

    pub async fn get_vm(&self, name: &str) -> Result<AzureVm, String> {
        validate_cloud_segment(name, "name")?;
        let response = self
            .http
            .get(self.vm_url(name))
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|err| redact_secrets(&err.to_string(), &[&self.token]))?;
        let (status, text) = read_bounded_cloud_text(response, "azure get", &[&self.token]).await?;
        if !status.is_success() {
            return Err(http_error(
                "azure get",
                status.as_u16(),
                &text,
                &[&self.token],
            ));
        }
        let body: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        Ok(AzureVm {
            name: body
                .get("name")
                .and_then(|value| value.as_str())
                .unwrap_or(name)
                .to_string(),
            status: body
                .pointer("/properties/provisioningState")
                .and_then(|value| value.as_str())
                .unwrap_or("unknown")
                .to_string(),
        })
    }

    pub async fn list_vms(&self) -> Result<Vec<AzureVm>, String> {
        let response = self
            .http
            .get(self.list_url())
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|err| redact_secrets(&err.to_string(), &[&self.token]))?;
        let (status, text) =
            read_bounded_cloud_text(response, "azure list", &[&self.token]).await?;
        if !status.is_success() {
            return Err(http_error(
                "azure list",
                status.as_u16(),
                &text,
                &[&self.token],
            ));
        }
        Ok(parse_vm_list(
            &serde_json::from_str(&text).unwrap_or(Value::Null),
        ))
    }

    pub async fn delete_vm(&self, name: &str) -> Result<(), String> {
        validate_cloud_segment(name, "name")?;
        let response = self
            .http
            .delete(self.vm_url(name))
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|err| redact_secrets(&err.to_string(), &[&self.token]))?;
        if response.status().is_success() {
            return Ok(());
        }
        let (status, text) =
            read_bounded_cloud_text(response, "azure delete", &[&self.token]).await?;
        Err(http_error(
            "azure delete",
            status.as_u16(),
            &text,
            &[&self.token],
        ))
    }
}

pub fn parse_vm_list(body: &Value) -> Vec<AzureVm> {
    body.get("value")
        .and_then(|value| value.as_array())
        .map(|vms| {
            vms.iter()
                .filter(|vm| {
                    vm.pointer("/tags/runner").and_then(|tag| tag.as_str()) == Some("true")
                })
                .filter_map(|vm| {
                    Some(AzureVm {
                        name: vm.get("name")?.as_str()?.to_string(),
                        status: vm
                            .pointer("/properties/provisioningState")
                            .and_then(|state| state.as_str())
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
    use std::sync::{Arc, Mutex};

    /// Raw loopback script recording each full request so tests can
    /// prove where bearer tokens and bootstrap secrets did (not) go.
    async fn spawn_raw(responses: Vec<String>) -> (String, Arc<Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(Mutex::new(Vec::new()));
        let recorded = hits.clone();
        tokio::spawn(async move {
            let mut responses = responses.into_iter().cycle();
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let raw = loop {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    let Some(split) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let headers = String::from_utf8_lossy(&buf[..split]).to_string();
                    let need = headers
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    let mut body = buf[split + 4..].to_vec();
                    while body.len() < need {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                    body.truncate(need);
                    break format!("{headers}\r\n\r\n{}", String::from_utf8_lossy(&body));
                };
                recorded.lock().unwrap().push(raw);
                let response = responses.next().unwrap();
                let _ = sock.write_all(response.as_bytes()).await;
            }
        });
        (format!("http://{addr}"), hits)
    }

    fn azure_test_client(base: &str) -> AzureClient {
        AzureClient::new(
            "azure-token",
            AzureConfig {
                subscription_id: "sub".to_string(),
                resource_group: "rg".to_string(),
                ..AzureConfig::default()
            },
        )
        .unwrap()
        .with_base_url(base)
    }

    #[test]
    fn config_segments_reject_traversal() {
        for (subscription_id, resource_group, vmss_name) in [
            ("../x", "rg", None),
            ("sub", "rg?x=1", None),
            ("sub", "rg", Some("../fleet")),
            ("sub", "rg#x", Some("fleet")),
        ] {
            let err = AzureClient::new(
                "t",
                AzureConfig {
                    subscription_id: subscription_id.to_string(),
                    resource_group: resource_group.to_string(),
                    vmss_name: vmss_name.map(str::to_string),
                    ..AzureConfig::default()
                },
            )
            .unwrap_err();
            assert!(err.contains("invalid cloud"), "{err}");
        }
        // Missing or empty `vmss_name` means "no scale set": allowed.
        for vmss_name in [None, Some(""), Some("fleet")] {
            assert!(AzureClient::new(
                "t",
                AzureConfig {
                    subscription_id: "sub".to_string(),
                    resource_group: "rg".to_string(),
                    vmss_name: vmss_name.map(str::to_string),
                    ..AzureConfig::default()
                },
            )
            .is_ok());
        }
    }

    #[tokio::test]
    async fn hostile_name_fails_before_http() {
        let (base, hits) = spawn_raw(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string(),
        ])
        .await;
        let client = azure_test_client(&base);
        assert!(client.put_vm("../evil").await.is_err());
        assert!(client.get_vm("a?x=1").await.is_err());
        assert!(client.delete_vm("a#b").await.is_err());
        // No request ever left the client.
        assert!(hits.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn redirect_302_never_follows_or_leaks_bearer() {
        let (trap, trap_hits) = spawn_raw(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string(),
        ])
        .await;
        let (base, hits) = spawn_raw(vec![format!(
            "HTTP/1.1 302 Found\r\nLocation: {trap}/trap\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )])
        .await;
        let client = azure_test_client(&base);
        let err = client
            .put_vm_with_bootstrap(
                "runner-ci-1",
                &super::super::bootstrap::RenderedBootstrap {
                    user_data: "azure-user-data".to_string(),
                    join_token: "azure-join-abc123".to_string(),
                    require_imdsv2: true,
                },
            )
            .await
            .unwrap_err();
        assert!(err.contains("redirect refused"), "{err}");
        assert!(!err.contains("azure-token"), "{err}");
        assert!(!err.contains("azure-join-abc123"), "{err}");
        assert!(!err.contains("azure-user-data"), "{err}");
        let hits = hits.lock().unwrap();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].to_lowercase().contains("authorization"));
        assert!(hits[0].contains("customData"));
        assert!(trap_hits.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn oversized_get_response_fails_closed() {
        let (base, _) = spawn_raw(vec![format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n[]",
            super::super::webhook::MAX_CLOUD_RESPONSE_BYTES + 1
        )])
        .await;
        let client = azure_test_client(&base);
        let err = client.get_vm("runner-ci-1").await.unwrap_err();
        assert!(err.contains("exceeded"), "{err}");
        assert!(!err.contains("azure-token"), "{err}");
    }
}

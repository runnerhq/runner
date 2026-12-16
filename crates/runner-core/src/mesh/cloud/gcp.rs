//! GCP Compute Engine spot burst client.
//!
//! Auth is `RUNNER_GCP_ACCESS_TOKEN` (Bearer). Non-secret shape lives
//! in `[cloud.gcp]`. Instances are labeled `runner=true`.

use serde_json::json;

use super::redact::{http_error, redact_secrets};
use super::webhook::{build_cloud_http_client, read_bounded_cloud_text, validate_cloud_segment};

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
        // Path parameters: reject traversal/injection before any URL
        // is built. `network` and `source_image` legitimately
        // contain `/` and stay unrestricted.
        validate_cloud_segment(&config.project, "project")?;
        validate_cloud_segment(&config.zone, "zone")?;
        validate_cloud_segment(&config.machine_type, "machine_type")?;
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
        validate_cloud_segment(name, "name")?;
        validate_cloud_segment(machine_type, "machine_type")?;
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
        let (status, text) = read_bounded_cloud_text(response, "gcp insert", &secrets).await?;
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
        let (status, text) = read_bounded_cloud_text(response, "gcp list", &[&self.token]).await?;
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
        validate_cloud_segment(name, "name")?;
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
        let (status, text) =
            read_bounded_cloud_text(response, "gcp delete", &[&self.token]).await?;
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

    fn gcp_test_client(base: &str) -> GcpClient {
        GcpClient::new(
            "gcp-token",
            GcpConfig {
                project: "proj".to_string(),
                zone: "us-central1-a".to_string(),
                ..GcpConfig::default()
            },
        )
        .unwrap()
        .with_base_url(base)
    }

    #[test]
    fn config_segments_reject_traversal() {
        for (project, zone, machine_type) in [
            ("../x", "z", "e2-medium"),
            ("p", "z?x=1", "e2-medium"),
            ("p", "z", "a/b"),
            ("p", "..", "e2-medium"),
        ] {
            let err = GcpClient::new(
                "t",
                GcpConfig {
                    project: project.to_string(),
                    zone: zone.to_string(),
                    machine_type: machine_type.to_string(),
                    ..GcpConfig::default()
                },
            )
            .unwrap_err();
            assert!(err.contains("invalid cloud"), "{err}");
        }
        // `network` and `source_image` keep their slashes.
        assert!(GcpClient::new(
            "t",
            GcpConfig {
                project: "p".to_string(),
                zone: "z".to_string(),
                network: "global/networks/default".to_string(),
                source_image: "projects/debian/global/images/x".to_string(),
                ..GcpConfig::default()
            },
        )
        .is_ok());
    }

    #[tokio::test]
    async fn hostile_name_fails_before_http() {
        let (base, hits) = spawn_raw(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string(),
        ])
        .await;
        let client = gcp_test_client(&base);
        assert!(client
            .insert_instance_with_type("runner-ci-1", "../evil")
            .await
            .is_err());
        assert!(client.insert_instance("a?x=1").await.is_err());
        assert!(client.delete_instance("..").await.is_err());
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
        let client = gcp_test_client(&base);
        let err = client
            .insert_instance_with_bootstrap(
                "runner-ci-1",
                &super::super::bootstrap::RenderedBootstrap {
                    user_data: "gcp-startup-script".to_string(),
                    join_token: "gcp-join-abc123".to_string(),
                    require_imdsv2: true,
                },
            )
            .await
            .unwrap_err();
        assert!(err.contains("redirect refused"), "{err}");
        assert!(!err.contains("gcp-token"), "{err}");
        assert!(!err.contains("gcp-join-abc123"), "{err}");
        assert!(!err.contains("gcp-startup-script"), "{err}");
        let hits = hits.lock().unwrap();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].to_lowercase().contains("authorization"));
        assert!(hits[0].contains("startup-script"));
        assert!(trap_hits.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn oversized_list_response_fails_closed() {
        let (base, _) = spawn_raw(vec![format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n[]",
            super::super::webhook::MAX_CLOUD_RESPONSE_BYTES + 1
        )])
        .await;
        let client = gcp_test_client(&base);
        let err = client.list_instances().await.unwrap_err();
        assert!(err.contains("exceeded"), "{err}");
        assert!(!err.contains("gcp-token"), "{err}");
    }
}

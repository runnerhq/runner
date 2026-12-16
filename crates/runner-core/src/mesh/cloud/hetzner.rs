//! Hetzner Cloud server burst client.
//!
//! Auth is `RUNNER_HETZNER_TOKEN` (Bearer). Non-secret shape lives in
//! `[cloud.hetzner]`. Servers are labeled `runner=true`.

use serde_json::json;

use super::redact::{http_error, redact_secrets};
use super::webhook::{build_cloud_http_client, read_bounded_cloud_text, validate_cloud_segment};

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
        let (status, text) = read_bounded_cloud_text(response, "hetzner create", &secrets).await?;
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
        let (status, text) =
            read_bounded_cloud_text(response, "hetzner list", &[&self.token]).await?;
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
        validate_cloud_segment(id, "id")?;
        let url = format!("{}/servers/{id}", self.base_url);
        let response = self
            .http
            .delete(&url)
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|err| redact_secrets(&err.to_string(), &[&self.token]))?;
        if response.status().is_success() {
            return Ok(());
        }
        // Non-2xx (including 3xx) goes through the bounded reader
        // so redirects refuse cleanly and error reads stay capped.
        let (status, text) =
            read_bounded_cloud_text(response, "hetzner delete", &[&self.token]).await?;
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

    fn hetzner_test_client(base: &str) -> HetznerClient {
        HetznerClient::new("hetzner-token", HetznerConfig::default())
            .unwrap()
            .with_base_url(base)
    }

    #[tokio::test]
    async fn delete_server_rejects_hostile_id_before_dialing() {
        let (base, hits) = spawn_raw(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string(),
        ])
        .await;
        let client = hetzner_test_client(&base);
        for hostile in ["../evil", "42?x=1", "a#b", "..", ""] {
            let err = client.delete_server(hostile).await.unwrap_err();
            assert!(err.contains("invalid cloud"), "{err}");
        }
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
        let client = hetzner_test_client(&base);
        let err = client
            .create_server_with_bootstrap(
                "runner-ci-1",
                &super::super::bootstrap::RenderedBootstrap {
                    user_data: "hetzner-user-data".to_string(),
                    join_token: "hetzner-join-abc123".to_string(),
                    require_imdsv2: true,
                },
            )
            .await
            .unwrap_err();
        assert!(err.contains("redirect refused"), "{err}");
        assert!(!err.contains("hetzner-token"), "{err}");
        assert!(!err.contains("hetzner-join-abc123"), "{err}");
        assert!(!err.contains("hetzner-user-data"), "{err}");
        let hits = hits.lock().unwrap();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].to_lowercase().contains("authorization"));
        assert!(hits[0].contains("user_data"));
        assert!(trap_hits.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn oversized_list_response_fails_closed() {
        let (base, _) = spawn_raw(vec![format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n[]",
            super::super::webhook::MAX_CLOUD_RESPONSE_BYTES + 1
        )])
        .await;
        let client = hetzner_test_client(&base);
        let err = client.list_servers().await.unwrap_err();
        assert!(err.contains("exceeded"), "{err}");
        assert!(!err.contains("hetzner-token"), "{err}");
    }
}

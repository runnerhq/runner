//! DigitalOcean droplet provisioner.
//!
//! Create: `POST /v2/droplets` → `202 Accepted`, poll `links.actions`.
//! Destroy: `DELETE /v2/droplets/{id}` → `204`, irreversible. Volumes,
//! snapshots, and reserved IPs are NOT deleted automatically, so full
//! teardown cleans them explicitly to preserve credits.

use serde::{Deserialize, Serialize};

use super::redact::redact_secrets;
use super::webhook::{build_cloud_http_client, read_bounded_cloud_text, validate_cloud_segment};

/// API base for droplet operations.
pub const API_BASE: &str = "https://api.digitalocean.com";
/// Droplet create endpoint.
pub const DROPLETS_PATH: &str = "/v2/droplets";

/// Droplet destroy endpoint for one id.
pub fn droplet_path(id: u64) -> String {
    format!("/v2/droplets/{id}")
}

/// Droplet creation request (pure builder; unit-tested).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CreateDroplet {
    pub name: String,
    pub region: String,
    pub size: String,
    pub image: String,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub ssh_keys: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub tags: Vec<String>,
    /// Cloud-init script (`None` omits the key: zero-bootstrap
    /// bodies stay byte-for-byte identical).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub user_data: Option<String>,
}

impl CreateDroplet {
    /// Ephemeral CI worker droplet tagged for the mesh.
    pub fn ci_worker(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            region: "nyc3".to_string(),
            size: "s-2vcpu-4gb".to_string(),
            image: "ubuntu-24-04-x64".to_string(),
            ssh_keys: Vec::new(),
            tags: vec!["runner".to_string(), "ephemeral".to_string()],
            user_data: None,
        }
    }

    pub fn body(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

#[derive(Debug, Clone, Deserialize)]
struct DropletEnvelope {
    droplet: DropletRef,
}

#[derive(Debug, Clone, Deserialize)]
struct DropletRef {
    id: u64,
}

/// Extract the droplet id from a create response body (pure).
pub fn parse_created_id(body: &serde_json::Value) -> Result<u64, String> {
    serde_json::from_value::<DropletEnvelope>(body.clone())
        .map(|env| env.droplet.id)
        .map_err(|e| format!("unexpected droplet response: {e}"))
}

/// One droplet row from the list endpoint (reconciliation input).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropletSummary {
    pub id: u64,
    pub name: String,
    pub status: String,
    pub created_at: String,
}

/// Parse `GET /v2/droplets` (pure; malformed rows are skipped, never
/// fatal — one odd droplet must not block orphan discovery).
pub fn parse_droplets_list(body: &serde_json::Value) -> Vec<DropletSummary> {
    body.get("droplets")
        .and_then(|v| v.as_array())
        .map(|droplets| {
            droplets
                .iter()
                .filter_map(|d| {
                    Some(DropletSummary {
                        id: d.get("id")?.as_u64()?,
                        name: d.get("name")?.as_str()?.to_string(),
                        status: d
                            .get("status")
                            .and_then(|s| s.as_str())
                            .unwrap_or("unknown")
                            .to_string(),
                        created_at: d
                            .get("created_at")
                            .and_then(|s| s.as_str())
                            .unwrap_or("")
                            .to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Live API client (Bearer token).
#[derive(Debug, Clone)]
pub struct DoClient {
    token: String,
    http: reqwest::Client,
    base_url: String,
}

impl DoClient {
    pub fn new(token: impl Into<String>) -> Result<Self, String> {
        let token = token.into();
        if token.trim().is_empty() {
            return Err("digitalocean token must not be empty".to_string());
        }
        Ok(Self {
            token,
            http: build_cloud_http_client(None)?,
            base_url: API_BASE.to_string(),
        })
    }

    /// Override the API base (mock harness, private mirrors).
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    fn auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        req.bearer_auth(&self.token)
    }

    /// Create a droplet; returns its id on `202 Accepted`.
    pub async fn create_droplet(&self, spec: &CreateDroplet) -> Result<u64, String> {
        self.create_droplet_impl(spec, None).await
    }

    /// [`Self::create_droplet`] with cloud-init bootstrap on the
    /// spec (`spec.user_data`) plus the join token for error
    /// redaction: the script and the secret it embeds never
    /// appear in logs even when the API echoes the request.
    pub async fn create_droplet_with_bootstrap(
        &self,
        spec: &CreateDroplet,
        join_token: &str,
    ) -> Result<u64, String> {
        self.create_droplet_impl(spec, Some(join_token)).await
    }

    async fn create_droplet_impl(
        &self,
        spec: &CreateDroplet,
        join_token: Option<&str>,
    ) -> Result<u64, String> {
        let mut secrets: Vec<&str> = vec![self.token.as_str()];
        if let Some(user_data) = spec.user_data.as_deref() {
            secrets.push(user_data);
        }
        if let Some(token) = join_token {
            secrets.push(token);
        }
        let scrub = |text: String| redact_secrets(&text, &secrets);
        let base = self.base_url.as_str();
        let res = self
            .auth(self.http.post(format!("{base}{DROPLETS_PATH}")))
            .json(&spec.body())
            .send()
            .await
            .map_err(|e| scrub(format!("droplet create failed: {e}")))?;
        let (status, text) = read_bounded_cloud_text(res, "droplet create", &secrets).await?;
        if status != reqwest::StatusCode::ACCEPTED {
            return Err(scrub(format!("droplet create: HTTP {status}")));
        }
        let body: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| scrub(format!("droplet create body: {e}")))?;
        parse_created_id(&body)
    }

    /// List droplets (first page, 200 max) for orphan reconciliation.
    pub async fn list_droplets(&self) -> Result<Vec<DropletSummary>, String> {
        let secrets = [self.token.as_str()];
        let scrub = |text: String| redact_secrets(&text, &secrets);
        let base = self.base_url.as_str();
        let res = self
            .auth(self.http.get(format!("{base}{DROPLETS_PATH}?per_page=200")))
            .send()
            .await
            .map_err(|e| scrub(format!("droplets list failed: {e}")))?;
        let (status, text) = read_bounded_cloud_text(res, "droplets list", &secrets).await?;
        if !status.is_success() {
            return Err(scrub(format!("droplets list: HTTP {status}")));
        }
        let body: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| scrub(format!("droplets list body: {e}")))?;
        Ok(parse_droplets_list(&body))
    }

    /// Destroy a droplet (`204`, irreversible).
    pub async fn destroy_droplet(&self, id: u64) -> Result<(), String> {
        let secrets = [self.token.as_str()];
        let scrub = |text: String| redact_secrets(&text, &secrets);
        let base = self.base_url.as_str();
        let res = self
            .auth(self.http.delete(format!("{base}{}", droplet_path(id))))
            .send()
            .await
            .map_err(|e| scrub(format!("droplet destroy failed: {e}")))?;
        if res.status() != reqwest::StatusCode::NO_CONTENT {
            // Non-204 (including 3xx) goes through the bounded
            // reader so redirects refuse cleanly and error reads
            // stay capped.
            let (status, _) = read_bounded_cloud_text(res, "droplet destroy", &secrets).await?;
            return Err(scrub(format!("droplet destroy: HTTP {status}")));
        }
        Ok(())
    }

    /// Full teardown: droplet + its snapshots + volumes that were attached.
    /// Snapshot/volume cleanup is best-effort; failures are returned as
    /// warnings without failing the destroy.
    pub async fn destroy_droplet_full(&self, id: u64) -> Result<Vec<String>, String> {
        let mut warnings = Vec::new();
        // Snapshots must be listed BEFORE the droplet is gone.
        let snapshot_ids = self.list_droplet_snapshots(id).await.unwrap_or_else(|e| {
            warnings.push(format!("snapshots list: {e}"));
            Vec::new()
        });
        let volume_ids = self.attached_volumes(id).await.unwrap_or_else(|e| {
            warnings.push(format!("volumes list: {e}"));
            Vec::new()
        });
        self.destroy_droplet(id).await?;
        for snap_id in snapshot_ids {
            if let Err(e) = self.delete_snapshot(&snap_id).await {
                warnings.push(format!("snapshot {snap_id}: {e}"));
            }
        }
        for vol_id in volume_ids {
            if let Err(e) = self.delete_volume(&vol_id).await {
                warnings.push(format!("volume {vol_id}: {e}"));
            }
        }
        Ok(warnings)
    }

    async fn list_droplet_snapshots(&self, id: u64) -> Result<Vec<String>, String> {
        #[derive(Deserialize)]
        struct Snaps {
            #[serde(default)]
            snapshots: Vec<IdRef>,
        }
        #[derive(Deserialize)]
        struct IdRef {
            id: serde_json::Value,
        }
        let secrets = [self.token.as_str()];
        let scrub = |text: String| redact_secrets(&text, &secrets);
        let base = self.base_url.as_str();
        let res = self
            .auth(self.http.get(format!("{base}/v2/droplets/{id}/snapshots")))
            .send()
            .await
            .map_err(|e| scrub(format!("snapshots: {e}")))?;
        let (status, text) = read_bounded_cloud_text(res, "snapshots", &secrets).await?;
        if !status.is_success() {
            return Err(scrub(format!("snapshots: HTTP {status}")));
        }
        let body: Snaps =
            serde_json::from_str(&text).map_err(|e| scrub(format!("snapshots body: {e}")))?;
        Ok(body
            .snapshots
            .iter()
            .map(|s| s.id.to_string().trim_matches('"').to_string())
            .collect())
    }

    async fn attached_volumes(&self, droplet_id: u64) -> Result<Vec<String>, String> {
        #[derive(Deserialize)]
        struct Vols {
            #[serde(default)]
            volumes: Vec<Vol>,
        }
        #[derive(Deserialize)]
        struct Vol {
            id: String,
            #[serde(default)]
            droplet_ids: Vec<u64>,
        }
        let secrets = [self.token.as_str()];
        let scrub = |text: String| redact_secrets(&text, &secrets);
        let base = self.base_url.as_str();
        let res = self
            .auth(self.http.get(format!("{base}/v2/volumes?per_page=200")))
            .send()
            .await
            .map_err(|e| scrub(format!("volumes: {e}")))?;
        let (status, text) = read_bounded_cloud_text(res, "volumes", &secrets).await?;
        if !status.is_success() {
            return Err(scrub(format!("volumes: HTTP {status}")));
        }
        let body: Vols =
            serde_json::from_str(&text).map_err(|e| scrub(format!("volumes body: {e}")))?;
        Ok(body
            .volumes
            .iter()
            .filter(|v| v.droplet_ids.contains(&droplet_id))
            .map(|v| v.id.clone())
            .collect())
    }

    async fn delete_snapshot(&self, snapshot_id: &str) -> Result<(), String> {
        // Ids flow in from list responses: validate before they
        // reach a teardown URL.
        validate_cloud_segment(snapshot_id, "snapshot_id")?;
        let secrets = [self.token.as_str()];
        let scrub = |text: String| redact_secrets(&text, &secrets);
        let res = self
            .auth(self.http.delete({
                let base = self.base_url.as_str();
                format!("{base}/v2/snapshots/{snapshot_id}")
            }))
            .send()
            .await
            .map_err(|e| scrub(format!("snapshot delete: {e}")))?;
        if res.status() != reqwest::StatusCode::NO_CONTENT {
            let (status, _) = read_bounded_cloud_text(res, "snapshot delete", &secrets).await?;
            return Err(scrub(format!("snapshot delete: HTTP {status}")));
        }
        Ok(())
    }

    async fn delete_volume(&self, volume_id: &str) -> Result<(), String> {
        // Ids flow in from list responses: validate before they
        // reach a teardown URL.
        validate_cloud_segment(volume_id, "volume_id")?;
        let secrets = [self.token.as_str()];
        let scrub = |text: String| redact_secrets(&text, &secrets);
        let res = self
            .auth(self.http.delete({
                let base = self.base_url.as_str();
                format!("{base}/v2/volumes/{volume_id}")
            }))
            .send()
            .await
            .map_err(|e| scrub(format!("volume delete: {e}")))?;
        if res.status() != reqwest::StatusCode::NO_CONTENT {
            let (status, _) = read_bounded_cloud_text(res, "volume delete", &secrets).await?;
            return Err(scrub(format!("volume delete: HTTP {status}")));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destroy_path_matches_api() {
        assert_eq!(droplet_path(42), "/v2/droplets/42");
    }

    #[test]
    fn droplets_list_parses_and_skips_malformed_rows() {
        let body = serde_json::json!({
            "droplets": [
                {"id": 7, "name": "runner-ci-1-2", "status": "active",
                 "created_at": "2026-11-17T10:00:00Z"},
                {"id": "nan", "name": "broken"},
                {"name": "no-id"},
            ],
        });
        let rows = parse_droplets_list(&body);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, 7);
        assert_eq!(rows[0].name, "runner-ci-1-2");
        assert_eq!(rows[0].created_at, "2026-11-17T10:00:00Z");
        assert!(parse_droplets_list(&serde_json::json!({})).is_empty());
    }

    #[test]
    fn worker_body_has_required_fields() {
        let body = CreateDroplet::ci_worker("runner-ci-1").body();
        assert_eq!(body["name"], "runner-ci-1");
        assert_eq!(body["size"], "s-2vcpu-4gb");
        assert!(body["tags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t == "runner"));
    }

    #[test]
    fn parses_created_droplet_id() {
        let body = serde_json::json!({
            "droplet": { "id": 12345, "name": "x" },
            "links": { "actions": [{ "id": 1 }] },
        });
        assert_eq!(parse_created_id(&body).unwrap(), 12345);
        assert!(parse_created_id(&serde_json::json!({})).is_err());
    }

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

    fn do_test_client(base: &str) -> DoClient {
        DoClient::new("do-token").unwrap().with_base_url(base)
    }

    #[tokio::test]
    async fn hostile_teardown_ids_fail_before_delete() {
        let (base, hits) = spawn_raw(vec![
            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
        ])
        .await;
        let client = do_test_client(&base);
        for hostile in ["../evil", "1?x=1", "a#b", "..", ""] {
            let err = client.delete_snapshot(hostile).await.unwrap_err();
            assert!(err.contains("invalid cloud"), "{err}");
            let err = client.delete_volume(hostile).await.unwrap_err();
            assert!(err.contains("invalid cloud"), "{err}");
        }
        // No DELETE ever left the client.
        assert!(hits.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn redirect_302_never_follows_or_leaks_bearer() {
        let (trap, trap_hits) = spawn_raw(vec![
            "HTTP/1.1 202 Accepted\r\nContent-Length: 24\r\nConnection: close\r\n\r\n{\"droplet\":{\"id\":1}}".to_string(),
        ])
        .await;
        let (base, hits) = spawn_raw(vec![format!(
            "HTTP/1.1 302 Found\r\nLocation: {trap}/trap\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )])
        .await;
        let client = do_test_client(&base);
        let mut spec = CreateDroplet::ci_worker("runner-ci-1");
        spec.user_data = Some("do-user-data".to_string());
        let err = client
            .create_droplet_with_bootstrap(&spec, "do-join-abc123")
            .await
            .unwrap_err();
        assert!(err.contains("redirect refused"), "{err}");
        assert!(!err.contains("do-token"), "{err}");
        assert!(!err.contains("do-join-abc123"), "{err}");
        assert!(!err.contains("do-user-data"), "{err}");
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
        let client = do_test_client(&base);
        let err = client.list_droplets().await.unwrap_err();
        assert!(err.contains("exceeded"), "{err}");
        assert!(!err.contains("do-token"), "{err}");
    }
}

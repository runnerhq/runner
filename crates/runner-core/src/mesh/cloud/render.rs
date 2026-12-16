//! Render.com background worker provisioner.
//!
//! Create: `POST https://api.render.com/v1/services` with Bearer auth and
//! `type: "background_worker"`. Teardown via suspend + delete. Paid
//! compute is prorated per second, so prompt supervisor-driven teardown
//! preserves credits.

use serde::Serialize;

use super::redact::redact_secrets;
use super::webhook::{build_cloud_http_client, read_bounded_cloud_text, validate_cloud_segment};

/// Services collection endpoint.
pub const SERVICES_URL: &str = "https://api.render.com/v1/services";
/// Service type for queue-consuming CI workers.
pub const BACKGROUND_WORKER_TYPE: &str = "background_worker";

/// Service teardown endpoint.
pub fn service_path(id: &str) -> String {
    format!("{SERVICES_URL}/{id}")
}

/// One service row from the list endpoint (reconciliation input).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSummary {
    pub id: String,
    pub name: String,
    pub service_type: String,
    pub suspended: bool,
    pub created_at: String,
}

/// Parse `GET /v1/services` (pure; malformed rows are skipped, never
/// fatal — one odd service must not block orphan discovery).
pub fn parse_services_list(body: &serde_json::Value) -> Vec<ServiceSummary> {
    body.as_array()
        .map(|services| {
            services
                .iter()
                .filter_map(|entry| {
                    let service = entry.get("service")?;
                    Some(ServiceSummary {
                        id: service.get("id")?.as_str()?.to_string(),
                        name: service.get("name")?.as_str()?.to_string(),
                        service_type: service
                            .get("type")
                            .and_then(|t| t.as_str())
                            .unwrap_or("")
                            .to_string(),
                        suspended: service
                            .get("suspended")
                            .and_then(|s| s.as_str())
                            .is_some_and(|s| s == "suspended"),
                        created_at: service
                            .get("createdAt")
                            .and_then(|s| s.as_str())
                            .unwrap_or("")
                            .to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Service suspend endpoint.
pub fn suspend_path(id: &str) -> String {
    format!("{}/suspend", service_path(id))
}

/// Background worker creation request (pure builder; unit-tested).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CreateWorker {
    #[serde(rename = "type")]
    pub service_type: String,
    pub name: String,
    #[serde(rename = "ownerId")]
    pub owner_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_url: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub env_vars: Vec<EnvVar>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EnvVar {
    pub key: String,
    pub value: String,
}

impl CreateWorker {
    pub fn ci_worker(name: impl Into<String>, owner_id: impl Into<String>) -> Self {
        Self {
            service_type: BACKGROUND_WORKER_TYPE.to_string(),
            name: name.into(),
            owner_id: owner_id.into(),
            image_url: None,
            env_vars: Vec::new(),
        }
    }

    pub fn body(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

/// Live API client (Bearer key).
#[derive(Debug, Clone)]
pub struct RenderClient {
    token: String,
    http: reqwest::Client,
    base_url: String,
}

impl RenderClient {
    pub fn new(token: impl Into<String>) -> Result<Self, String> {
        let token = token.into();
        if token.trim().is_empty() {
            return Err("render token must not be empty".to_string());
        }
        Ok(Self {
            token,
            http: build_cloud_http_client(None)?,
            base_url: SERVICES_URL.to_string(),
        })
    }

    /// Override the API base (mock harness, private mirrors).
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    fn service_url(&self, id: &str) -> String {
        format!("{}/{}", self.base_url, id)
    }

    fn auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        req.bearer_auth(&self.token)
    }

    /// Create a background worker; returns the service id.
    pub async fn create_worker(&self, spec: &CreateWorker) -> Result<String, String> {
        let secrets = [self.token.as_str()];
        let scrub = |text: String| redact_secrets(&text, &secrets);
        let res = self
            .auth(self.http.post(self.base_url.clone()))
            .json(&spec.body())
            .send()
            .await
            .map_err(|e| scrub(format!("worker create failed: {e}")))?;
        let (status, text) = read_bounded_cloud_text(res, "worker create", &secrets).await?;
        if !status.is_success() {
            return Err(scrub(format!("worker create: HTTP {status}")));
        }
        let body: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| scrub(format!("worker create body: {e}")))?;
        body.get("id")
            .and_then(|id| id.as_str().map(str::to_string))
            .ok_or_else(|| "worker create: missing service id".to_string())
    }

    /// List services for orphan reconciliation.
    pub async fn list_services(&self) -> Result<Vec<ServiceSummary>, String> {
        let secrets = [self.token.as_str()];
        let scrub = |text: String| redact_secrets(&text, &secrets);
        let res = self
            .auth(self.http.get(self.base_url.clone()))
            .send()
            .await
            .map_err(|e| scrub(format!("services list failed: {e}")))?;
        let (status, text) = read_bounded_cloud_text(res, "services list", &secrets).await?;
        if !status.is_success() {
            return Err(scrub(format!("services list: HTTP {status}")));
        }
        let body: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| scrub(format!("services list body: {e}")))?;
        Ok(parse_services_list(&body))
    }

    /// Suspend a service (stops billing accrual on paid instances).
    pub async fn suspend(&self, id: &str) -> Result<(), String> {
        validate_cloud_segment(id, "id")?;
        let secrets = [self.token.as_str()];
        let scrub = |text: String| redact_secrets(&text, &secrets);
        let res = self
            .auth(self.http.post(format!("{}/suspend", self.service_url(id))))
            .send()
            .await
            .map_err(|e| scrub(format!("worker suspend failed: {e}")))?;
        if !res.status().is_success() {
            // Non-2xx (including 3xx) goes through the bounded
            // reader so redirects refuse cleanly and error reads
            // stay capped.
            let (status, _) = read_bounded_cloud_text(res, "worker suspend", &secrets).await?;
            return Err(scrub(format!("worker suspend: HTTP {status}")));
        }
        Ok(())
    }

    /// Delete a service permanently.
    pub async fn delete(&self, id: &str) -> Result<(), String> {
        validate_cloud_segment(id, "id")?;
        let secrets = [self.token.as_str()];
        let scrub = |text: String| redact_secrets(&text, &secrets);
        let res = self
            .auth(self.http.delete(self.service_url(id)))
            .send()
            .await
            .map_err(|e| scrub(format!("worker delete failed: {e}")))?;
        if !(res.status().is_success() || res.status() == reqwest::StatusCode::NO_CONTENT) {
            let (status, _) = read_bounded_cloud_text(res, "worker delete", &secrets).await?;
            return Err(scrub(format!("worker delete: HTTP {status}")));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn services_list_parses_and_skips_malformed_rows() {
        let body = serde_json::json!([
            {"service": {"id": "srv-1", "name": "runner-ci-1-2",
             "type": "background_worker", "suspended": "not_suspended",
             "createdAt": "2026-11-17T10:00:00Z"}},
            {"service": {"id": "srv-2", "name": "runner-ci-3-4",
             "type": "background_worker", "suspended": "suspended"}},
            {"service": {"name": "no-id"}},
            {"nope": true},
        ]);
        let rows = parse_services_list(&body);
        assert_eq!(rows.len(), 2);
        assert!(!rows[0].suspended);
        assert_eq!(rows[0].created_at, "2026-11-17T10:00:00Z");
        assert!(rows[1].suspended);
        assert!(parse_services_list(&serde_json::json!({})).is_empty());
    }

    #[test]
    fn worker_body_has_required_fields() {
        let body = CreateWorker::ci_worker("runner-ci-1", "owner-1").body();
        assert_eq!(body["type"], "background_worker");
        assert_eq!(body["name"], "runner-ci-1");
        assert_eq!(body["ownerId"], "owner-1");
    }

    #[test]
    fn teardown_paths_match_api() {
        assert_eq!(
            service_path("srv-1"),
            "https://api.render.com/v1/services/srv-1"
        );
        assert_eq!(
            suspend_path("srv-1"),
            "https://api.render.com/v1/services/srv-1/suspend"
        );
    }

    use std::sync::{Arc, Mutex};

    /// Raw loopback script recording each full request so tests can
    /// prove where the bearer token did (not) go.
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

    fn render_test_client(base: &str) -> RenderClient {
        RenderClient::new("render-token")
            .unwrap()
            .with_base_url(base)
    }

    #[tokio::test]
    async fn teardown_rejects_hostile_id_before_dialing() {
        let (base, hits) = spawn_raw(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string(),
        ])
        .await;
        let client = render_test_client(&base);
        for hostile in ["../evil", "srv-1?x=1", "a#b", "..", ""] {
            let err = client.suspend(hostile).await.unwrap_err();
            assert!(err.contains("invalid cloud"), "{err}");
            let err = client.delete(hostile).await.unwrap_err();
            assert!(err.contains("invalid cloud"), "{err}");
        }
        // Pure path helpers stay unvalidated (unchanged contract).
        assert!(service_path("../evil").contains("../evil"));
        // No request ever left the client.
        assert!(hits.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn redirect_302_never_follows_or_leaks_bearer() {
        let (trap, trap_hits) = spawn_raw(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"id\":\"srv-9\"}"
                .to_string(),
        ])
        .await;
        let (base, hits) = spawn_raw(vec![format!(
            "HTTP/1.1 302 Found\r\nLocation: {trap}/trap\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )])
        .await;
        let client = render_test_client(&base);
        let err = client
            .create_worker(&CreateWorker::ci_worker("runner-ci-1", "owner-1"))
            .await
            .unwrap_err();
        assert!(err.contains("redirect refused"), "{err}");
        assert!(!err.contains("render-token"), "{err}");
        let hits = hits.lock().unwrap();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].to_lowercase().contains("authorization"));
        assert!(trap_hits.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn oversized_list_response_fails_closed() {
        let (base, _) = spawn_raw(vec![format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n[]",
            super::super::webhook::MAX_CLOUD_RESPONSE_BYTES + 1
        )])
        .await;
        let client = render_test_client(&base);
        let err = client.list_services().await.unwrap_err();
        assert!(err.contains("exceeded"), "{err}");
        assert!(!err.contains("render-token"), "{err}");
    }
}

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

/// Shared cloud HTTP budgets and body caps (one definition for the
/// webhook, GCP, and Azure clients; `redact.rs` stays the only other
/// shared cloud surface).
pub(super) const CLOUD_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
pub(super) const CLOUD_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// Cap on cloud success bodies (instance JSON, node lists).
pub(super) const MAX_CLOUD_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Cap on cloud error bodies: enough for any diagnostic payload,
/// never enough for an allocation bomb.
pub(super) const MAX_CLOUD_ERROR_BYTES: usize = 64 * 1024;

/// Shared cloud HTTP client. Redirects are disabled: a `302` from a
/// cloud endpoint must surface as an error, never carry bearer
/// tokens or bootstrap secrets to the redirect target. Builder
/// failures surface as errors (never a fallback `Client::new()`).
pub(super) fn build_cloud_http_client(
    timeout: Option<std::time::Duration>,
) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CLOUD_CONNECT_TIMEOUT)
        .timeout(timeout.unwrap_or(CLOUD_REQUEST_TIMEOUT))
        .build()
        .map_err(|err| format!("cloud http client build failed: {err}"))
}

/// One URL path parameter (`project`, `name`, ...): non-empty, no
/// traversal, no separators, no query/fragment or encoding
/// smuggling, no whitespace or control bytes. Static errors: the
/// value is caller-influenced and never echoed.
pub(super) fn validate_cloud_segment(value: &str, field: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("invalid cloud {field}: must not be empty"));
    }
    if value == "." || value == ".." {
        return Err(format!(
            "invalid cloud {field}: must not be a path traversal"
        ));
    }
    if value.bytes().any(|b| {
        b == b'/'
            || b == b'\\'
            || b == b'?'
            || b == b'#'
            || b == b'%'
            || b.is_ascii_whitespace()
            || b.is_ascii_control()
    }) {
        return Err(format!("invalid cloud {field}: illegal characters"));
    }
    Ok(())
}

/// Bounded cloud response read returning `(status, text)` so
/// callers keep their `http_error` labels and JSON parsing
/// untouched. Redirects fail closed first (the `Location` is never
/// echoed); success bodies cap at [`MAX_CLOUD_RESPONSE_BYTES`]
/// (declared or streamed overruns fail closed); error bodies cap at
/// [`MAX_CLOUD_ERROR_BYTES`] (declared-huge errors read empty,
/// streamed overruns truncate) so diagnostics stay bounded.
/// Every failure is scrubbed of `secrets`.
pub(super) async fn read_bounded_cloud_text(
    mut response: reqwest::Response,
    label: &str,
    secrets: &[&str],
) -> Result<(reqwest::StatusCode, String), String> {
    let status = response.status();
    if status.is_redirection() {
        return Err(redact_secrets(
            &format!("{label} redirect refused: HTTP {status}"),
            secrets,
        ));
    }
    let cap = if status.is_success() {
        MAX_CLOUD_RESPONSE_BYTES
    } else {
        MAX_CLOUD_ERROR_BYTES
    };
    if let Some(declared) = response.content_length() {
        let declared = usize::try_from(declared).unwrap_or(usize::MAX);
        if declared > cap {
            if status.is_success() {
                return Err(redact_secrets(
                    &format!("{label} response exceeded {cap} bytes"),
                    secrets,
                ));
            }
            // Declared-huge error body: report the status with no
            // body read at all rather than staging megabytes.
            return Ok((status, String::new()));
        }
    }
    let mut buf = Vec::new();
    loop {
        let chunk = response
            .chunk()
            .await
            .map_err(|err| redact_secrets(&err.to_string(), secrets))?;
        let Some(chunk) = chunk else {
            break;
        };
        if buf.len() + chunk.len() > cap {
            if status.is_success() {
                return Err(redact_secrets(
                    &format!("{label} response exceeded {cap} bytes"),
                    secrets,
                ));
            }
            break;
        }
        buf.extend_from_slice(&chunk);
    }
    Ok((status, String::from_utf8_lossy(&buf).into_owned()))
}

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

/// Reject anything that is not an `http` or `https` URL with a
/// host. Embedded userinfo (`user:pass@host`) is refused so it
/// cannot smuggle credentials or a false host past the operator,
/// fragments and whitespace/control bytes are refused so they
/// cannot hide the true target from logs, and unparseable inputs
/// fail closed.
pub fn validate_endpoint(endpoint: &str) -> Result<(), String> {
    if endpoint
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err("webhook endpoint must be http or https".to_string());
    }
    let url = reqwest::Url::parse(endpoint)
        .map_err(|_| "webhook endpoint must be http or https".to_string())?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err("webhook endpoint must be http or https".to_string());
    }
    if url.host_str().unwrap_or("").is_empty() {
        return Err("webhook endpoint must include a host".to_string());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("webhook endpoint must not embed userinfo".to_string());
    }
    if url.fragment().is_some() {
        return Err("webhook endpoint must not carry a fragment".to_string());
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
        let timeout_secs = config.timeout_secs.max(1);
        let http = build_cloud_http_client(Some(std::time::Duration::from_secs(timeout_secs)))?;
        Ok(Self {
            secret,
            http,
            endpoint: config.endpoint,
            timeout_secs,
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
        let (status, text) = read_bounded_cloud_text(response, "webhook", &secrets).await?;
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

    #[test]
    fn endpoint_rejects_userinfo_fragment_and_control_bytes() {
        assert!(validate_endpoint("https://user:pass@burst.example/hook").is_err());
        assert!(validate_endpoint("https://user@burst.example/hook").is_err());
        assert!(validate_endpoint("https://burst.example/hook#frag").is_err());
        assert!(validate_endpoint("https://burst.example/hook ev").is_err());
        assert!(validate_endpoint("https://burst.example/hook\n").is_err());
        assert!(validate_endpoint("https://burst.example\t/hook").is_err());
        assert!(validate_endpoint("https://").is_err());
        assert!(validate_endpoint("http://").is_err());
        assert!(validate_endpoint("ftp://burst.example/hook").is_err());
        assert!(validate_endpoint("not a url").is_err());
        assert!(validate_endpoint("").is_err());
        // Queries stay allowed: they name the hook, not the host.
        assert!(validate_endpoint("https://burst.example/hook?key=1").is_ok());
    }

    #[test]
    fn cloud_segment_rejects_traversal_and_injection() {
        assert!(validate_cloud_segment("proj-1", "project").is_ok());
        assert!(validate_cloud_segment("", "name").is_err());
        assert!(validate_cloud_segment("   ", "name").is_err());
        for hostile in [
            ".", "..", "../x", "a/b", "a\\b", "a?b", "a#b", "a%b", "a b", "a\nb", "a\tb",
        ] {
            assert!(
                validate_cloud_segment(hostile, "name").is_err(),
                "{hostile:?} must be rejected"
            );
        }
        // The hostile value is never echoed back.
        let err = validate_cloud_segment("../evil?x=1", "name").unwrap_err();
        assert!(!err.contains("evil"), "{err}");
    }

    struct Hit {
        headers: String,
        body: String,
    }

    /// Raw loopback script: each connection consumes the next verbatim
    /// response so tests control status lines, `Location`, and framing.
    async fn spawn_raw(
        responses: Vec<String>,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<Hit>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = hits.clone();
        tokio::spawn(async move {
            let mut responses = responses.into_iter().cycle();
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let (headers, body) = loop {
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
                    break (headers, String::from_utf8_lossy(&body).to_string());
                };
                recorded.lock().unwrap().push(Hit { headers, body });
                let raw = responses.next().unwrap();
                let _ = sock.write_all(raw.as_bytes()).await;
            }
        });
        (format!("http://{addr}"), hits)
    }

    fn webhook_test_client(endpoint: &str) -> WebhookClient {
        WebhookClient::new(
            "webhook-secret",
            WebhookConfig {
                endpoint: "https://burst.example/hook".to_string(),
                ..WebhookConfig::default()
            },
        )
        .unwrap()
        .with_endpoint(format!("{endpoint}/hook"))
    }

    #[tokio::test]
    async fn redirect_302_is_refused_and_never_followed() {
        let (trap, trap_hits) = spawn_raw(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\n{\"id\":\"x\"}"
                .to_string(),
        ])
        .await;
        let (base, hits) = spawn_raw(vec![format!(
            "HTTP/1.1 302 Found\r\nLocation: {trap}/trap\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )])
        .await;
        let client = webhook_test_client(&base);
        let err = client
            .provision_with_bootstrap(
                "n",
                &super::super::bootstrap::RenderedBootstrap {
                    user_data: "bootstrap-user-data".to_string(),
                    join_token: "join-token-abc123".to_string(),
                    require_imdsv2: true,
                },
            )
            .await
            .unwrap_err();
        assert!(err.contains("redirect refused"), "{err}");
        assert!(!err.contains("join-token-abc123"), "{err}");
        assert!(!err.contains("bootstrap-user-data"), "{err}");
        let hits = hits.lock().unwrap();
        assert_eq!(hits.len(), 1);
        // The signed bootstrap request reached only the real endpoint.
        assert!(hits[0]
            .headers
            .to_lowercase()
            .contains("x-runner-signature-256"));
        assert!(hits[0].body.contains("user_data"));
        // The trap never saw a request: no signature, no join token leaked.
        assert!(trap_hits.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn redirect_307_is_refused_and_never_followed() {
        let (trap, trap_hits) = spawn_raw(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\n{\"id\":\"x\"}"
                .to_string(),
        ])
        .await;
        let (base, hits) = spawn_raw(vec![format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {trap}/trap\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )])
        .await;
        let client = webhook_test_client(&base);
        let err = client.list().await.unwrap_err();
        assert!(err.contains("redirect refused"), "{err}");
        assert!(!err.contains("webhook-secret"), "{err}");
        let hits = hits.lock().unwrap();
        assert_eq!(hits.len(), 1);
        assert!(hits[0]
            .headers
            .to_lowercase()
            .contains("x-runner-signature-256"));
        assert!(hits[0].body.contains("list"));
        assert!(trap_hits.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn oversized_declared_body_fails_closed() {
        let (base, _) = spawn_raw(vec![format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{{\"id\":\"x\"}}",
            MAX_CLOUD_RESPONSE_BYTES + 1
        )])
        .await;
        let client = webhook_test_client(&base);
        let err = client.provision("n").await.unwrap_err();
        assert!(err.contains("exceeded"), "{err}");
    }

    #[tokio::test]
    async fn oversized_chunked_body_without_length_fails_closed() {
        // Chunked framing (no Content-Length): the stream must still cap.
        let chunk = "a".repeat(1024 * 1024);
        let mut raw = String::from(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        );
        for _ in 0..(MAX_CLOUD_RESPONSE_BYTES / (1024 * 1024) + 1) {
            raw.push_str(&format!("{:x}\r\n", chunk.len()));
            raw.push_str(&chunk);
            raw.push_str("\r\n");
        }
        raw.push_str("0\r\n\r\n");
        let (base, _) = spawn_raw(vec![raw]).await;
        let client = webhook_test_client(&base);
        let err = client.provision("n").await.unwrap_err();
        assert!(err.contains("exceeded"), "{err}");
    }
}

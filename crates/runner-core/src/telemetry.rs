//! Bounded OTLP/HTTP JSON export. The body is built by the caller
//! (`runner-telemetry`); this module only posts it. A disabled or
//! air-gapped host never opens a socket.

use std::sync::OnceLock;
use std::time::Duration;

use crate::config::TelemetryConfig;

/// Export budget. A slow collector must not stall a job.
pub const OTLP_TIMEOUT: Duration = Duration::from_secs(2);

/// `http` or `https` with a host.
pub fn validate_otlp_endpoint(endpoint: &str) -> Result<(), String> {
    let rest = endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("http://"))
        .ok_or_else(|| "otlp endpoint must be http or https".to_string())?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() {
        return Err("otlp endpoint must include a host".to_string());
    }
    Ok(())
}

/// POST `body` when export is enabled and the host is not air-gapped.
/// Disabled export and a missing endpoint succeed without I/O.
pub async fn export_otlp_json(
    enabled: bool,
    air_gapped: bool,
    endpoint: Option<&str>,
    body: &str,
) -> Result<(), String> {
    if !enabled {
        return Ok(());
    }
    if air_gapped {
        return Err("air-gapped mode: OTLP export is disabled".to_string());
    }
    let Some(endpoint) = endpoint.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(());
    };
    validate_otlp_endpoint(endpoint)?;
    let response = otlp_client()
        .post(endpoint)
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .map_err(|err| format!("otlp export: {err}"))?;
    if response.status().is_success() {
        Ok(())
    } else {
        Err(format!("otlp export: HTTP {}", response.status()))
    }
}

fn otlp_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(OTLP_TIMEOUT)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    })
}

/// Shared HTTP client used by OTLP export. Tests compare the pointer.
pub fn shared_otlp_client() -> &'static reqwest::Client {
    otlp_client()
}

/// OTLP `resourceSpans` document. Job names are JSON strings, so quotes
/// and backslashes stay inside one valid document.
pub fn job_span_document(
    name: &str,
    trace_id: &str,
    span_id: &str,
    start_ns: u64,
    end_ns: u64,
    ok: bool,
) -> String {
    let status = if ok {
        "STATUS_CODE_OK"
    } else {
        "STATUS_CODE_ERROR"
    };
    serde_json::json!({
        "resourceSpans": [{
            "scopeSpans": [{
                "spans": [{
                    "traceId": trace_id,
                    "spanId": span_id,
                    "name": name,
                    "startTimeUnixNano": start_ns.to_string(),
                    "endTimeUnixNano": end_ns.to_string(),
                    "status": { "code": status }
                }]
            }]
        }]
    })
    .to_string()
}

/// Export one job span in the background. A disabled, air-gapped, or
/// endpoint-less config returns immediately and never stalls the job.
#[allow(clippy::too_many_arguments)]
pub fn emit_job_span(
    config: &TelemetryConfig,
    air_gapped: bool,
    name: &str,
    trace_id: &str,
    span_id: &str,
    start_ns: u64,
    end_ns: u64,
    ok: bool,
) {
    if !config.enabled || air_gapped || config.otlp_endpoint.is_none() {
        return;
    }
    let Some(endpoint) = config
        .otlp_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
    else {
        return;
    };
    let body = job_span_document(name, trace_id, span_id, start_ns, end_ns, ok);
    tokio::spawn(async move {
        if let Err(err) = export_otlp_json(true, false, Some(&endpoint), &body).await {
            eprintln!("runner: otlp span export failed: {err}");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disabled_export_does_not_touch_the_network() {
        export_otlp_json(false, false, Some("http://127.0.0.1:1/v1/traces"), "{}")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn air_gapped_export_refuses_before_connect() {
        let err = export_otlp_json(true, true, Some("http://127.0.0.1:1/v1/traces"), "{}")
            .await
            .unwrap_err();
        assert!(err.contains("air-gapped"), "{err}");
    }

    #[tokio::test]
    async fn export_posts_json_to_a_loopback_collector() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 2048];
            let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf)
                .await
                .unwrap();
            let text = String::from_utf8_lossy(&buf[..n]).to_string();
            let raw = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, raw.as_bytes()).await;
            text
        });
        export_otlp_json(
            true,
            false,
            Some(&format!("http://{addr}/v1/traces")),
            "{\"resourceSpans\":[]}",
        )
        .await
        .unwrap();
        let request = body.await.unwrap();
        assert!(request.starts_with("POST /v1/traces"));
        assert!(request
            .to_ascii_lowercase()
            .contains("content-type: application/json"));
        assert!(request.contains("{\"resourceSpans\":[]}"));
    }

    #[test]
    fn job_span_document_escapes_quotes_and_backslashes() {
        let name = "job \"quoted\" \\ name";
        let body = job_span_document(name, "aa", "bb", 1, 2, false);
        let value: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            value["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["name"],
            name
        );
        assert!(body.contains("STATUS_CODE_ERROR"), "{body}");
    }

    #[test]
    fn otlp_client_is_reused() {
        let first = shared_otlp_client() as *const reqwest::Client;
        let second = shared_otlp_client() as *const reqwest::Client;
        assert_eq!(first, second);
    }

    #[tokio::test]
    async fn emit_job_span_posts_to_loopback_and_skips_when_disabled() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf)
                .await
                .unwrap();
            let text = String::from_utf8_lossy(&buf[..n]).to_string();
            let raw = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, raw.as_bytes()).await;
            text
        });
        let config = TelemetryConfig {
            enabled: true,
            otlp_endpoint: Some(format!("http://{addr}/v1/traces")),
            ..TelemetryConfig::default()
        };
        emit_job_span(
            &TelemetryConfig::default(),
            false,
            "skipped",
            "0",
            "0",
            1,
            2,
            true,
        );
        emit_job_span(&config, true, "air", "0", "0", 1, 2, false);
        emit_job_span(
            &config,
            false,
            "github.job",
            &format!("{:032x}", 7u128),
            &format!("{:016x}", 9u64),
            10,
            20,
            true,
        );
        let request = tokio::time::timeout(std::time::Duration::from_secs(2), body)
            .await
            .unwrap()
            .unwrap();
        assert!(request.contains("resourceSpans"), "{request}");
        assert!(request.contains("github.job"), "{request}");
        assert!(request.contains(&format!("{:032x}", 7u128)), "{request}");
        assert!(request.contains("STATUS_CODE_OK"), "{request}");
        assert!(!request.contains("\"name\":\"skipped\""), "{request}");
        assert!(!request.contains("\"name\":\"air\""), "{request}");
    }

    #[test]
    fn endpoint_must_be_http_or_https() {
        assert!(validate_otlp_endpoint("https://otlp.example/v1/traces").is_ok());
        assert!(validate_otlp_endpoint("http://127.0.0.1:9/v1/traces").is_ok());
        assert!(validate_otlp_endpoint("grpc://otlp.example").is_err());
        assert!(validate_otlp_endpoint("https://").is_err());
    }
}

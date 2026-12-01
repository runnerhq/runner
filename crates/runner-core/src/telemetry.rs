//! Bounded OTLP/HTTP JSON export. The body is built by the caller
//! (`runner-telemetry`); this module only posts it. A disabled or
//! air-gapped host never opens a socket.

use std::time::Duration;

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
    let client = reqwest::Client::builder()
        .timeout(OTLP_TIMEOUT)
        .build()
        .map_err(|err| format!("otlp client: {err}"))?;
    let response = client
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
    fn endpoint_must_be_http_or_https() {
        assert!(validate_otlp_endpoint("https://otlp.example/v1/traces").is_ok());
        assert!(validate_otlp_endpoint("http://127.0.0.1:9/v1/traces").is_ok());
        assert!(validate_otlp_endpoint("grpc://otlp.example").is_err());
        assert!(validate_otlp_endpoint("https://").is_err());
    }
}

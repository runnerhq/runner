//! Bounded OTLP/HTTP JSON export. The body is built by the caller
//! (`runner-telemetry`); this module only posts it. A disabled or
//! air-gapped host never opens a socket.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::sync::mpsc;

use crate::config::TelemetryConfig;

/// Export budget. A slow collector must not stall a job.
pub const OTLP_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum queued spans waiting for the dedicated exporter worker.
pub const OTLP_QUEUE_CAP: usize = 256;
/// Maximum spans merged into one collector POST.
pub const OTLP_BATCH_MAX: usize = 32;
/// Longest wait for a partial batch before flushing.
pub const OTLP_FLUSH_INTERVAL: Duration = Duration::from_millis(100);
/// First retry delay after a collector failure.
pub const OTLP_BACKOFF_BASE: Duration = Duration::from_millis(200);
/// Ceiling for exponential retry backoff.
pub const OTLP_BACKOFF_MAX: Duration = Duration::from_secs(10);
/// Attempts per batch, including the first POST.
pub const OTLP_MAX_ATTEMPTS: u32 = 3;

static EXPORTER: OnceLock<OtlpExporter> = OnceLock::new();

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

#[derive(Debug)]
struct QueuedSpan {
    endpoint: String,
    body: String,
    air_gapped: bool,
}

#[derive(Debug, Default)]
struct OtlpStats {
    dropped_spans: AtomicU64,
    exported_batches: AtomicU64,
    exported_spans: AtomicU64,
}

/// Bounded exporter: non-blocking enqueue onto a dedicated worker thread.
#[derive(Clone)]
pub struct OtlpExporter {
    tx: mpsc::Sender<QueuedSpan>,
    stats: Arc<OtlpStats>,
}

impl OtlpExporter {
    fn spawn_worker() -> Self {
        let (tx, rx) = mpsc::channel(OTLP_QUEUE_CAP);
        let stats = Arc::new(OtlpStats::default());
        let worker_stats = Arc::clone(&stats);
        let _ = std::thread::Builder::new()
            .name("runner-otlp".to_string())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build();
                let Ok(runtime) = runtime else {
                    return;
                };
                runtime.block_on(run_worker(rx, worker_stats));
            });
        Self { tx, stats }
    }

    /// Isolated exporter for unit tests. Does not touch global counters.
    #[cfg(test)]
    pub fn new_for_test() -> Self {
        Self::spawn_worker()
    }

    /// Channel-only exporter for deterministic overflow tests. No worker thread.
    #[cfg(test)]
    fn new_for_overflow_test() -> (Self, mpsc::Receiver<QueuedSpan>) {
        let (tx, rx) = mpsc::channel(OTLP_QUEUE_CAP);
        (
            Self {
                tx,
                stats: Arc::new(OtlpStats::default()),
            },
            rx,
        )
    }

    fn try_enqueue(&self, span: QueuedSpan) {
        if self.tx.try_send(span).is_err() {
            self.stats.dropped_spans.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn dropped_spans(&self) -> u64 {
        self.stats.dropped_spans.load(Ordering::Relaxed)
    }

    fn exported_spans(&self) -> u64 {
        self.stats.exported_spans.load(Ordering::Relaxed)
    }
}

fn global_exporter() -> &'static OtlpExporter {
    EXPORTER.get_or_init(OtlpExporter::spawn_worker)
}

/// Spans dropped because the queue was full, closed, or a batch exhausted retries.
pub fn otlp_dropped_spans() -> u64 {
    EXPORTER.get().map(OtlpExporter::dropped_spans).unwrap_or(0)
}

/// Spans successfully posted by the dedicated exporter worker.
pub fn otlp_exported_spans() -> u64 {
    EXPORTER
        .get()
        .map(OtlpExporter::exported_spans)
        .unwrap_or(0)
}

async fn run_worker(mut rx: mpsc::Receiver<QueuedSpan>, stats: Arc<OtlpStats>) {
    let client = reqwest::Client::builder()
        .timeout(OTLP_TIMEOUT)
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    while let Some(first) = rx.recv().await {
        let mut batch = vec![first];
        let deadline = tokio::time::Instant::now() + OTLP_FLUSH_INTERVAL;
        while batch.len() < OTLP_BATCH_MAX {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, rx.recv()).await {
                Ok(Some(span)) => batch.push(span),
                Ok(None) | Err(_) => break,
            }
        }
        flush_batch(&client, batch, &stats).await;
    }
}

async fn flush_batch(client: &reqwest::Client, batch: Vec<QueuedSpan>, stats: &OtlpStats) {
    let mut groups: Vec<(String, Vec<QueuedSpan>)> = Vec::new();
    for span in batch {
        if let Some((_, group)) = groups
            .iter_mut()
            .find(|(endpoint, _)| *endpoint == span.endpoint)
        {
            group.push(span);
        } else {
            groups.push((span.endpoint.clone(), vec![span]));
        }
    }
    for (endpoint, group) in groups {
        let batch_len = group.len() as u64;
        if group.iter().any(|span| span.air_gapped) || validate_otlp_endpoint(&endpoint).is_err() {
            stats.dropped_spans.fetch_add(batch_len, Ordering::Relaxed);
            continue;
        }
        let Some(body) = merge_resource_spans(&group) else {
            stats.dropped_spans.fetch_add(batch_len, Ordering::Relaxed);
            continue;
        };
        if post_with_retry(client, &endpoint, &body).await {
            stats.exported_batches.fetch_add(1, Ordering::Relaxed);
            stats.exported_spans.fetch_add(batch_len, Ordering::Relaxed);
        } else {
            stats.dropped_spans.fetch_add(batch_len, Ordering::Relaxed);
        }
    }
}

fn merge_resource_spans(group: &[QueuedSpan]) -> Option<String> {
    let mut merged = Vec::new();
    for span in group {
        let value: serde_json::Value = serde_json::from_str(&span.body).ok()?;
        let spans = value.get("resourceSpans")?.as_array()?;
        merged.extend(spans.iter().cloned());
    }
    Some(serde_json::json!({ "resourceSpans": merged }).to_string())
}

async fn post_with_retry(client: &reqwest::Client, endpoint: &str, body: &str) -> bool {
    let mut delay = OTLP_BACKOFF_BASE;
    for attempt in 1..=OTLP_MAX_ATTEMPTS {
        match client
            .post(endpoint)
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
        {
            Ok(response) if response.status().is_success() => return true,
            Ok(response) => {
                let code = response.status().as_u16();
                let retryable = code == 429 || (500..600).contains(&code);
                if !retryable || attempt == OTLP_MAX_ATTEMPTS {
                    return false;
                }
            }
            Err(_) => {
                if attempt == OTLP_MAX_ATTEMPTS {
                    return false;
                }
            }
        }
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(OTLP_BACKOFF_MAX);
    }
    false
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
    if validate_otlp_endpoint(&endpoint).is_err() {
        return;
    }
    let body = job_span_document(name, trace_id, span_id, start_ns, end_ns, ok);
    global_exporter().try_enqueue(QueuedSpan {
        endpoint,
        body,
        air_gapped,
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

    #[test]
    fn unused_otlp_counters_do_not_start_the_worker() {
        let _ = otlp_dropped_spans();
        let _ = otlp_exported_spans();
    }

    #[test]
    fn queue_overflow_drops_excess_spans_non_blocking() {
        let (exporter, _rx) = OtlpExporter::new_for_overflow_test();
        let body = job_span_document("q", "aa", "bb", 1, 2, true);
        for _ in 0..OTLP_QUEUE_CAP {
            exporter.try_enqueue(QueuedSpan {
                endpoint: "http://127.0.0.1:9/v1/traces".to_string(),
                body: body.clone(),
                air_gapped: false,
            });
        }
        assert_eq!(exporter.dropped_spans(), 0);
        for _ in 0..8 {
            exporter.try_enqueue(QueuedSpan {
                endpoint: "http://127.0.0.1:9/v1/traces".to_string(),
                body: body.clone(),
                air_gapped: false,
            });
        }
        assert_eq!(exporter.dropped_spans(), 8);
    }

    #[tokio::test]
    async fn batching_merges_same_endpoint_into_one_post() {
        let exporter = OtlpExporter::new_for_test();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf)
                .await
                .unwrap();
            let text = String::from_utf8_lossy(&buf[..n]).to_string();
            let raw = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, raw.as_bytes()).await;
            text
        });
        let endpoint = format!("http://{addr}/v1/traces");
        exporter.try_enqueue(QueuedSpan {
            endpoint: endpoint.clone(),
            body: job_span_document("one", "aa", "bb", 1, 2, true),
            air_gapped: false,
        });
        exporter.try_enqueue(QueuedSpan {
            endpoint,
            body: job_span_document("two", "cc", "dd", 3, 4, true),
            air_gapped: false,
        });
        let request = tokio::time::timeout(Duration::from_secs(2), body)
            .await
            .unwrap()
            .unwrap();
        assert!(request.contains("\"name\":\"one\""), "{request}");
        assert!(request.contains("\"name\":\"two\""), "{request}");
        let payload = request.split("\r\n\r\n").nth(1).unwrap_or("");
        let value: serde_json::Value = serde_json::from_str(payload).unwrap();
        assert_eq!(value["resourceSpans"].as_array().unwrap().len(), 2);
        let start = std::time::Instant::now();
        while exporter.exported_spans() < 2 {
            if start.elapsed() > Duration::from_secs(2) {
                panic!("exported_spans {}", exporter.exported_spans());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(exporter.exported_spans(), 2);
    }

    #[tokio::test]
    async fn failing_collector_retries_then_records_drops() {
        let exporter = OtlpExporter::new_for_test();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..OTLP_MAX_ATTEMPTS {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 1024];
                let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
                let raw =
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, raw.as_bytes()).await;
            }
        });
        exporter.try_enqueue(QueuedSpan {
            endpoint: format!("http://{addr}/v1/traces"),
            body: job_span_document("fail", "aa", "bb", 1, 2, false),
            air_gapped: false,
        });
        let start = std::time::Instant::now();
        loop {
            if exporter.dropped_spans() >= 1 {
                break;
            }
            if start.elapsed() > Duration::from_secs(5) {
                panic!("failing collector did not record dropped_spans");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(exporter.exported_spans(), 0);
    }
}

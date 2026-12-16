//! Loopback HTTP scripts for the REST burst clients.

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::aws::{AwsClient, AwsConfig, AwsCreds};
use super::azure::{AzureClient, AzureConfig};
use super::bootstrap::{render_cloud_init_script, CloudBootstrapConfig, RenderedBootstrap};
use super::digitalocean::{CreateDroplet, DoClient};
use super::gcp::{GcpClient, GcpConfig};
use super::hetzner::{HetznerClient, HetznerConfig};
use super::redact::base64_encode;
use super::render::RenderClient;
use super::webhook::{sign_body, WebhookClient, WebhookConfig};
use super::{CloudGpuProfile, CloudPool, SpendLedger};

struct Hit {
    method: String,
    path: String,
    headers: String,
    body: String,
}

async fn spawn(responses: Vec<(u16, &'static str)>) -> (String, Arc<Mutex<Vec<Hit>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(Mutex::new(Vec::new()));
    let recorded = hits.clone();
    tokio::spawn(async move {
        let mut responses = responses.into_iter();
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = Vec::new();
            let mut tmp = [0u8; 2048];
            let (method, path, headers, body) = loop {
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
                let header = String::from_utf8_lossy(&buf[..split]).to_string();
                let mut body = buf[split + 4..].to_vec();
                let need = content_length(&header);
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
                let mut parts = header.lines().next().unwrap_or("").split_whitespace();
                break (
                    parts.next().unwrap_or("").to_string(),
                    parts.next().unwrap_or("").to_string(),
                    header,
                    String::from_utf8_lossy(&body).to_string(),
                );
            };
            recorded.lock().unwrap().push(Hit {
                method,
                path,
                headers,
                body,
            });
            let (status, payload) = responses.next().unwrap_or((500, "missing"));
            let raw = format!(
                "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            );
            let _ = sock.write_all(raw.as_bytes()).await;
        }
    });
    (format!("http://{addr}"), hits)
}

fn content_length(header: &str) -> usize {
    header
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().ok())
                .flatten()
        })
        .unwrap_or(0)
}

#[tokio::test]
async fn hetzner_round_trip_uses_the_runner_label() {
    let (base, hits) = spawn(vec![
        (201, r#"{"server":{"id":42,"name":"runner-ci-1"}}"#),
        (
            200,
            r#"{"servers":[{"id":42,"name":"runner-ci-1","status":"running"}]}"#,
        ),
        (200, ""),
    ])
    .await;
    let client = HetznerClient::new("hetzner-token", HetznerConfig::default())
        .unwrap()
        .with_base_url(base);
    assert_eq!(client.create_server("runner-ci-1").await.unwrap(), "42");
    let listed = client.list_servers().await.unwrap();
    assert_eq!(listed[0].name, "runner-ci-1");
    client.delete_server("42").await.unwrap();
    let hits = hits.lock().unwrap();
    assert_eq!(hits[0].method, "POST");
    assert_eq!(hits[0].path, "/servers");
    assert!(
        hits[0].body.contains("\"runner\":\"true\""),
        "{}",
        hits[0].body
    );
    assert!(hits[0]
        .headers
        .to_ascii_lowercase()
        .contains("bearer hetzner-token"));
    assert!(
        hits[1].path.contains("label_selector=runner%3Dtrue"),
        "{}",
        hits[1].path
    );
    assert_eq!(hits[2].method, "DELETE");
    assert_eq!(hits[2].path, "/servers/42");
}

#[tokio::test]
async fn aws_spot_query_is_signed_and_tagged() {
    let (base, hits) = spawn(vec![
        (
            200,
            "<RunInstancesResponse><instanceId>i-1</instanceId></RunInstancesResponse>",
        ),
        (
            200,
            "<DescribeInstancesResponse><instanceId>i-1</instanceId></DescribeInstancesResponse>",
        ),
        (
            200,
            "<TerminateInstancesResponse></TerminateInstancesResponse>",
        ),
    ])
    .await;
    let client = AwsClient::new(
        AwsCreds {
            access_key: "AKIATEST".to_string(),
            secret_key: "secret-key-value".to_string(),
            session_token: None,
        },
        AwsConfig {
            ami_id: "ami-1".to_string(),
            subnet_id: "subnet-1".to_string(),
            security_group_id: "sg-1".to_string(),
            ..AwsConfig::default()
        },
    )
    .unwrap()
    .with_base_url(base);
    assert_eq!(client.run_instances("runner-ci-1").await.unwrap(), "i-1");
    assert_eq!(
        client.describe_runner_instances().await.unwrap(),
        vec!["i-1".to_string()]
    );
    client.terminate_instances("i-1").await.unwrap();
    let hits = hits.lock().unwrap();
    assert!(
        hits[0].path.contains("Action=RunInstances"),
        "{}",
        hits[0].path
    );
    assert!(hits[0].path.contains("MarketType=spot"), "{}", hits[0].path);
    assert!(hits[0].path.contains("runner"), "{}", hits[0].path);
    assert!(hits[0]
        .headers
        .to_ascii_lowercase()
        .contains("authorization: aws4-hmac-sha256"));
    assert!(hits[1].path.contains("tag%3Arunner"), "{}", hits[1].path);
    assert!(
        hits[2].path.contains("Action=TerminateInstances"),
        "{}",
        hits[2].path
    );
    assert!(!hits[0].headers.contains("secret-key-value"));
}

#[tokio::test]
async fn gcp_lists_with_the_runner_label_filter() {
    let (base, hits) = spawn(vec![
        (200, r#"{"name":"runner-ci-1"}"#),
        (
            200,
            r#"{"items":[{"name":"runner-ci-1","status":"RUNNING"}]}"#,
        ),
        (200, ""),
    ])
    .await;
    let client = GcpClient::new(
        "gcp-token",
        GcpConfig {
            project: "proj".to_string(),
            zone: "us-central1-a".to_string(),
            ..GcpConfig::default()
        },
    )
    .unwrap()
    .with_base_url(base);
    assert_eq!(
        client.insert_instance("runner-ci-1").await.unwrap(),
        "runner-ci-1"
    );
    let listed = client.list_instances().await.unwrap();
    assert_eq!(listed[0].status, "RUNNING");
    client.delete_instance("runner-ci-1").await.unwrap();
    let hits = hits.lock().unwrap();
    assert!(
        hits[0].body.contains("\"provisioningModel\":\"SPOT\""),
        "{}",
        hits[0].body
    );
    assert!(
        hits[0].body.contains("\"runner\":\"true\""),
        "{}",
        hits[0].body
    );
    assert!(
        hits[1].path.contains("filter=labels.runner%3Dtrue"),
        "{}",
        hits[1].path
    );
    assert!(hits[0]
        .headers
        .to_ascii_lowercase()
        .contains("bearer gcp-token"));
}

#[tokio::test]
async fn azure_spot_vm_put_lists_and_deletes() {
    let (base, hits) = spawn(vec![
        (201, r#"{"name":"runner-ci-1"}"#),
        (
            200,
            r#"{"value":[{"name":"runner-ci-1","tags":{"runner":"true"},"properties":{"provisioningState":"Succeeded"}},{"name":"other","tags":{}}]}"#,
        ),
        (202, ""),
    ])
    .await;
    let client = AzureClient::new(
        "azure-token",
        AzureConfig {
            subscription_id: "sub".to_string(),
            resource_group: "rg".to_string(),
            vmss_name: Some("fleet".to_string()),
            ..AzureConfig::default()
        },
    )
    .unwrap()
    .with_base_url(base);
    assert_eq!(client.put_vm("runner-ci-1").await.unwrap(), "runner-ci-1");
    let listed = client.list_vms().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "runner-ci-1");
    client.delete_vm("runner-ci-1").await.unwrap();
    let hits = hits.lock().unwrap();
    assert_eq!(hits[0].method, "PUT");
    assert!(
        hits[0].path.contains("api-version=2024-07-01"),
        "{}",
        hits[0].path
    );
    assert!(
        hits[0].body.contains("\"priority\":\"Spot\""),
        "{}",
        hits[0].body
    );
    assert!(
        hits[0].body.contains("\"runner\":\"true\""),
        "{}",
        hits[0].body
    );
    assert!(
        hits[0].body.contains("virtualMachineScaleSets/fleet"),
        "{}",
        hits[0].body
    );
    assert_eq!(hits[2].method, "DELETE");
}

#[tokio::test]
async fn webhook_signs_the_raw_body() {
    let (base, hits) = spawn(vec![
        (200, r#"{"id":"n-1"}"#),
        (
            200,
            r#"{"nodes":[{"id":"n-1","name":"runner-ci-1","status":"active"}]}"#,
        ),
        (200, r#"{"ok":true}"#),
    ])
    .await;
    let client = WebhookClient::new(
        "hook-secret",
        WebhookConfig {
            endpoint: "https://burst.example/hook".to_string(),
            ..WebhookConfig::default()
        },
    )
    .unwrap()
    .with_endpoint(base);
    assert_eq!(client.provision("runner-ci-1").await.unwrap(), "n-1");
    assert_eq!(client.list().await.unwrap()[0].id, "n-1");
    client.terminate("n-1").await.unwrap();
    let hits = hits.lock().unwrap();
    let signature = header_value(&hits[0].headers, "x-runner-signature-256");
    assert_eq!(
        signature,
        sign_body("hook-secret", hits[0].body.as_bytes()).unwrap()
    );
    assert!(header_value(&hits[0].headers, "x-runner-timestamp")
        .chars()
        .all(|ch| ch.is_ascii_digit()));
    assert!(hits[0].body.contains("\"action\":\"provision\""));
    assert!(hits[2].body.contains("\"action\":\"terminate\""));
    assert!(!hits[0].headers.contains("hook-secret"));
}

#[tokio::test]
async fn spend_cap_refuses_before_the_provider_is_contacted() {
    let client = HetznerClient::new("tok", HetznerConfig::default())
        .unwrap()
        .with_base_url("http://127.0.0.1:1");
    let pool = CloudPool::from_clients(None, None)
        .with_hetzner(client)
        .with_spend_cap(0.0);
    let err = pool.provision("hetzner", "runner-ci-1").await.unwrap_err();
    assert!(err.contains("pre-approved"), "{err}");
}

fn gpu_profile(sku: &str, rate: f64) -> CloudGpuProfile {
    CloudGpuProfile {
        instance_sku: sku.to_string(),
        gpu_sku: Some("H100".to_string()),
        gpu_count: 1,
        vram_per_gpu_mb: 81920,
        cores: 8.0,
        ram_mb: 65536,
        capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        hourly_rate_usd: rate,
    }
}

fn aws_test_client(profiles: Vec<CloudGpuProfile>) -> AwsClient {
    AwsClient::new(
        AwsCreds {
            access_key: "AKIATEST".to_string(),
            secret_key: "secret-key-value".to_string(),
            session_token: None,
        },
        AwsConfig {
            ami_id: "ami-1".to_string(),
            subnet_id: "subnet-1".to_string(),
            security_group_id: "sg-1".to_string(),
            gpu_profiles: profiles,
            ..AwsConfig::default()
        },
    )
    .unwrap()
}

#[tokio::test]
async fn gpu_typed_helpers_send_the_profile_shape() {
    // AWS: the profile SKU lands in InstanceType.
    let (base, hits) = spawn(vec![(
        200,
        "<RunInstancesResponse><instanceId>i-9</instanceId></RunInstancesResponse>",
    )])
    .await;
    let client = aws_test_client(vec![]).with_base_url(base);
    assert_eq!(
        client
            .run_instances_with_type("runner-ci-9", "g5.2xlarge")
            .await
            .unwrap(),
        "i-9"
    );
    {
        let hits = hits.lock().unwrap();
        assert!(
            hits[0].path.contains("InstanceType=g5.2xlarge"),
            "{}",
            hits[0].path
        );
        assert!(
            hits[0].path.contains("Action=RunInstances"),
            "{}",
            hits[0].path
        );
    }
    // GCP: the profile SKU lands in machineType.
    let (base, hits) = spawn(vec![(200, r#"{"name":"runner-ci-9"}"#)]).await;
    let client = GcpClient::new(
        "gcp-token",
        GcpConfig {
            project: "proj".to_string(),
            zone: "us-central1-a".to_string(),
            ..GcpConfig::default()
        },
    )
    .unwrap()
    .with_base_url(base);
    client
        .insert_instance_with_type("runner-ci-9", "n1-standard-8")
        .await
        .unwrap();
    {
        let hits = hits.lock().unwrap();
        assert!(
            hits[0].body.contains("machineTypes/n1-standard-8"),
            "{}",
            hits[0].body
        );
    }
    // Azure: the profile SKU lands in vmSize.
    let (base, hits) = spawn(vec![(201, r#"{"name":"runner-ci-9"}"#)]).await;
    let client = AzureClient::new(
        "azure-token",
        AzureConfig {
            subscription_id: "sub".to_string(),
            resource_group: "rg".to_string(),
            ..AzureConfig::default()
        },
    )
    .unwrap()
    .with_base_url(base);
    client
        .put_vm_with_sku("runner-ci-9", "Standard_NC6s_v3")
        .await
        .unwrap();
    {
        let hits = hits.lock().unwrap();
        assert!(
            hits[0].body.contains("\"vmSize\":\"Standard_NC6s_v3\""),
            "{}",
            hits[0].body
        );
    }
    // Webhook: the full GPU spec rides in the provision body.
    let (base, hits) = spawn(vec![(200, r#"{"id":"n-9"}"#)]).await;
    let client = WebhookClient::new(
        "hook-secret",
        WebhookConfig {
            endpoint: "https://burst.example/hook".to_string(),
            ..WebhookConfig::default()
        },
    )
    .unwrap()
    .with_endpoint(base);
    let profile = gpu_profile("hook-gpu-1", 1.25);
    assert_eq!(
        client
            .provision_with_spec("runner-ci-9", &profile)
            .await
            .unwrap(),
        "n-9"
    );
    let hits = hits.lock().unwrap();
    assert!(
        hits[0].body.contains("\"action\":\"provision\""),
        "{}",
        hits[0].body
    );
    assert!(hits[0].body.contains("\"gpu\":"), "{}", hits[0].body);
    assert!(hits[0].body.contains("hook-gpu-1"), "{}", hits[0].body);
    assert!(hits[0].body.contains("81920"), "{}", hits[0].body);
}

#[test]
fn gpu_candidates_gate_on_opt_in_budget_and_shape() {
    // Opt-in off: no candidates even with profiles + cap.
    let pool = CloudPool::from_clients(None, None)
        .with_aws(aws_test_client(vec![gpu_profile("g5.2xlarge", 1.0)]))
        .with_spend_cap(100.0);
    assert!(pool.qualifying_gpu_candidates().is_empty());
    // Opted in: the sane profile qualifies (SKU normalized,
    // rate converted to millies once).
    let pool = CloudPool::from_clients(None, None)
        .with_aws(aws_test_client(vec![gpu_profile("g5.2xlarge", 1.0)]))
        .with_spend_cap(100.0)
        .with_gpu_burst(true);
    let candidates = pool.qualifying_gpu_candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].provider, "aws");
    assert_eq!(candidates[0].instance_sku, "g5.2xlarge");
    assert_eq!(candidates[0].gpu_sku.as_deref(), Some("h100"));
    assert_eq!(candidates[0].hourly_rate_millies, 1000);
    // Malformed profiles drop loudly; the good one survives.
    let bad_rate = gpu_profile("bad-rate", f64::NAN);
    let no_sku = gpu_profile("", 1.0);
    let mut no_count = gpu_profile("no-count", 1.0);
    no_count.gpu_count = 0;
    let mut no_cores = gpu_profile("no-cores", 1.0);
    no_cores.cores = 0.0;
    let mut bad_sku = gpu_profile("bad-sku", 1.0);
    bad_sku.gpu_sku = Some("tpu-v4".to_string());
    let zero_rate = gpu_profile("zero-rate", 0.0);
    let pool = CloudPool::from_clients(None, None)
        .with_aws(aws_test_client(vec![
            bad_rate,
            no_sku,
            no_count,
            no_cores,
            bad_sku,
            zero_rate,
            gpu_profile("g5.2xlarge", 1.0),
        ]))
        .with_spend_cap(100.0)
        .with_gpu_burst(true);
    let candidates = pool.qualifying_gpu_candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].instance_sku, "g5.2xlarge");
    // The GPU rate cap excludes expensive profiles silently
    // (operator policy, not operator error).
    let pool = CloudPool::from_clients(None, None)
        .with_aws(aws_test_client(vec![gpu_profile("g5.2xlarge", 1.0)]))
        .with_spend_cap(100.0)
        .with_gpu_burst(true)
        .with_max_gpu_hourly_rate(Some(0.5));
    assert!(pool.qualifying_gpu_candidates().is_empty());
    // No pre-approved spend: nothing qualifies.
    let pool = CloudPool::from_clients(None, None)
        .with_aws(aws_test_client(vec![gpu_profile("g5.2xlarge", 1.0)]))
        .with_spend_cap(0.0)
        .with_gpu_burst(true);
    assert!(pool.qualifying_gpu_candidates().is_empty());
}

#[tokio::test]
async fn nan_gpu_rate_cap_fails_closed() {
    // `rate > NaN` is false, so a non-finite cap must refuse
    // explicitly — otherwise it would admit every profile.
    // Both gates fail before any HTTP (unreachable endpoint).
    let pool = CloudPool::from_clients(None, None)
        .with_aws(
            aws_test_client(vec![gpu_profile("g5.2xlarge", 1.0)])
                .with_base_url("http://127.0.0.1:1"),
        )
        .with_spend_cap(100.0)
        .with_gpu_burst(true)
        .with_max_gpu_hourly_rate(Some(f64::NAN));
    assert!(pool.qualifying_gpu_candidates().is_empty());
    let err = pool
        .provision_gpu("aws", "g5.2xlarge", "runner-ci-1")
        .await
        .unwrap_err();
    assert!(err.contains("rate cap"), "{err}");
    for bad in [f64::INFINITY, f64::NEG_INFINITY] {
        let pool = CloudPool::from_clients(None, None)
            .with_aws(aws_test_client(vec![gpu_profile("g5.2xlarge", 1.0)]))
            .with_spend_cap(100.0)
            .with_gpu_burst(true)
            .with_max_gpu_hourly_rate(Some(bad));
        assert!(pool.qualifying_gpu_candidates().is_empty());
    }
}

#[tokio::test]
async fn provision_gpu_records_the_profile_rate() {
    let dir = crate::test_support::TempDir::new("gpu-spend").unwrap();
    let ledger_path = dir.path().join("spend.json");
    let ledger = SpendLedger::new(ledger_path);
    let (base, _hits) = spawn(vec![(
        200,
        "<RunInstancesResponse><instanceId>i-9</instanceId></RunInstancesResponse>",
    )])
    .await;
    let pool = CloudPool::from_clients(None, None)
        .with_aws(aws_test_client(vec![gpu_profile("g5.2xlarge", 1.25)]).with_base_url(base))
        .with_spend_cap(100.0)
        .with_gpu_burst(true)
        .with_ledger(ledger.clone());
    let node = pool
        .provision_gpu("aws", "g5.2xlarge", "runner-ci-9")
        .await
        .unwrap();
    assert_eq!(node.id, "i-9");
    assert_eq!(node.provider, "aws");
    // The ledger carries the profile's actual rate (not the CPU
    // override, not the built-in default).
    let entries = ledger.load().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].rate_usd, Some(1.25));
}

#[tokio::test]
async fn provision_gpu_rechecks_every_gate() {
    let pool = CloudPool::from_clients(None, None)
        .with_aws(aws_test_client(vec![gpu_profile("g5.2xlarge", 1.25)]))
        .with_spend_cap(100.0)
        .with_gpu_burst(true);
    // Unknown shape fails before any HTTP.
    let err = pool
        .provision_gpu("aws", "p4d.24xlarge", "runner-ci-1")
        .await
        .unwrap_err();
    assert!(err.contains("no gpu profile"), "{err}");
    // Unknown provider too.
    let err = pool
        .provision_gpu("hetzner", "g5.2xlarge", "runner-ci-1")
        .await
        .unwrap_err();
    assert!(err.contains("no gpu profile"), "{err}");
    // Disabled burst refuses without touching the provider.
    let pool = CloudPool::from_clients(None, None)
        .with_aws(
            aws_test_client(vec![gpu_profile("g5.2xlarge", 1.25)])
                .with_base_url("http://127.0.0.1:1"),
        )
        .with_spend_cap(100.0);
    let err = pool
        .provision_gpu("aws", "g5.2xlarge", "runner-ci-1")
        .await
        .unwrap_err();
    assert!(err.contains("not enabled"), "{err}");
    // Spend already at the cap refuses before HTTP.
    let pool = CloudPool::from_clients(None, None)
        .with_aws(
            aws_test_client(vec![gpu_profile("g5.2xlarge", 1.25)])
                .with_base_url("http://127.0.0.1:1"),
        )
        .with_spend_cap(0.5)
        .with_gpu_burst(true);
    let err = pool
        .provision_gpu("aws", "g5.2xlarge", "runner-ci-1")
        .await
        .unwrap_err();
    assert!(err.contains("cap"), "{err}");
}

fn header_value(headers: &str, name: &str) -> String {
    headers
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name)
                .then(|| value.trim().to_string())
        })
        .unwrap_or_default()
}

// --- Cloud-init bootstrap (Candidate T Phase 2) ---

const BOOTSTRAP_PUBKEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn bootstrap_config() -> CloudBootstrapConfig {
    CloudBootstrapConfig {
        enabled: true,
        coordinator_url: "coord.example:8443".to_string(),
        coordinator_pubkey: BOOTSTRAP_PUBKEY.to_string(),
        release_version: Some("2.25.0".to_string()),
        idle_shutdown_mins: 5,
        extra_labels: Vec::new(),
        sha256_x86_64: None,
        sha256_aarch64: None,
        artifact_base_url: None,
        require_imdsv2: true,
    }
}

fn test_bootstrap() -> RenderedBootstrap {
    let user_data =
        render_cloud_init_script(&bootstrap_config(), "runner-ci-1", "join-secret-1", false)
            .expect("test inputs render");
    RenderedBootstrap {
        user_data,
        join_token: "join-secret-1".to_string(),
        require_imdsv2: true,
    }
}

fn shaped_gcp_config() -> GcpConfig {
    GcpConfig {
        project: "proj".to_string(),
        zone: "us-central1-a".to_string(),
        ..GcpConfig::default()
    }
}

fn shaped_azure_config() -> AzureConfig {
    AzureConfig {
        subscription_id: "sub".to_string(),
        resource_group: "rg".to_string(),
        ..AzureConfig::default()
    }
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Percent-decode a query value (test-only inverse of the `%XX`
/// escapes in the AWS canonical query string).
fn percent_decode(encoded: &str) -> String {
    let bytes = encoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push(hi * 16 + lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn base64_decode(text: &str) -> String {
    use base64::Engine;
    String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .expect("valid base64"),
    )
    .expect("valid utf-8")
}

#[tokio::test]
async fn aws_user_data_is_signed_base64() {
    let (base, hits) = spawn(vec![(
        200,
        "<RunInstancesResponse><instanceId>i-1</instanceId></RunInstancesResponse>",
    )])
    .await;
    let client = aws_test_client(vec![]).with_base_url(base);
    let boot = test_bootstrap();
    assert_eq!(
        client
            .run_instances_with_bootstrap("runner-ci-1", &boot)
            .await
            .unwrap(),
        "i-1"
    );
    let hits = hits.lock().unwrap();
    let encoded = hits[0]
        .path
        .split("UserData=")
        .nth(1)
        .expect("UserData param")
        .split('&')
        .next()
        .unwrap();
    let script = base64_decode(&percent_decode(encoded));
    assert!(script.contains("runner join 'join-secret-1'"), "{script}");
    assert!(script.contains("sha256sum -c"), "{script}");
    // Still a signed Query call.
    assert!(hits[0]
        .headers
        .to_ascii_lowercase()
        .contains("authorization: aws4-hmac-sha256"));
}

#[tokio::test]
async fn metadata_isolation_defaults_on_and_opts_out() {
    // Default (required): tokens enforced, single hop.
    let (base, hits) = spawn(vec![(
        200,
        "<RunInstancesResponse><instanceId>i-1</instanceId></RunInstancesResponse>",
    )])
    .await;
    aws_test_client(vec![])
        .with_base_url(base)
        .run_instances_with_bootstrap("runner-ci-1", &test_bootstrap())
        .await
        .unwrap();
    let path = hits.lock().unwrap()[0].path.clone();
    assert!(
        path.contains("MetadataOptions.HttpEndpoint=enabled"),
        "{path}"
    );
    assert!(
        path.contains("MetadataOptions.HttpTokens=required"),
        "{path}"
    );
    assert!(
        path.contains("MetadataOptions.HttpPutResponseHopLimit=1"),
        "{path}"
    );
    // Opt-out: user-data still flows, metadata options omitted.
    let (base, hits) = spawn(vec![(
        200,
        "<RunInstancesResponse><instanceId>i-2</instanceId></RunInstancesResponse>",
    )])
    .await;
    let mut boot = test_bootstrap();
    boot.require_imdsv2 = false;
    aws_test_client(vec![])
        .with_base_url(base)
        .run_instances_with_bootstrap("runner-ci-1", &boot)
        .await
        .unwrap();
    let path = hits.lock().unwrap()[0].path.clone();
    assert!(path.contains("UserData="), "{path}");
    assert!(!path.contains("MetadataOptions"), "{path}");
}

#[tokio::test]
async fn hetzner_user_data_field_and_redacted_errors() {
    let (base, hits) = spawn(vec![(201, r#"{"server":{"id":42,"name":"runner-ci-1"}}"#)]).await;
    let client = HetznerClient::new("hetzner-token", HetznerConfig::default())
        .unwrap()
        .with_base_url(base);
    let boot = test_bootstrap();
    assert_eq!(
        client
            .create_server_with_bootstrap("runner-ci-1", &boot)
            .await
            .unwrap(),
        "42"
    );
    {
        let hits = hits.lock().unwrap();
        let body: serde_json::Value = serde_json::from_str(&hits[0].body).unwrap();
        let user_data = body
            .get("user_data")
            .and_then(|value| value.as_str())
            .unwrap();
        assert!(
            user_data.contains("runner join 'join-secret-1'"),
            "{user_data}"
        );
    }
    // ... but never in errors, even when the API echoes it back.
    let (base, _hits) = spawn(vec![(500, "rejected token join-secret-1 for this project")]).await;
    let client = HetznerClient::new("hetzner-token", HetznerConfig::default())
        .unwrap()
        .with_base_url(base);
    let err = client
        .create_server_with_bootstrap("runner-ci-1", &boot)
        .await
        .unwrap_err();
    assert!(!err.contains("join-secret-1"), "{err}");
    assert!(err.contains("[redacted]"), "{err}");
}

#[tokio::test]
async fn gcp_startup_script_metadata() {
    let (base, hits) = spawn(vec![(200, r#"{"name":"runner-ci-1"}"#)]).await;
    let client = GcpClient::new("gcp-token", shaped_gcp_config())
        .unwrap()
        .with_base_url(base);
    let boot = test_bootstrap();
    client
        .insert_instance_with_bootstrap("runner-ci-1", &boot)
        .await
        .unwrap();
    let hits = hits.lock().unwrap();
    let body: serde_json::Value = serde_json::from_str(&hits[0].body).unwrap();
    let items = body
        .pointer("/metadata/items")
        .and_then(|value| value.as_array())
        .unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(
        items[0].get("key").and_then(|value| value.as_str()),
        Some("startup-script")
    );
    let script = items[0]
        .get("value")
        .and_then(|value| value.as_str())
        .unwrap();
    assert!(script.contains("runner join 'join-secret-1'"), "{script}");
}

#[tokio::test]
async fn azure_custom_data_is_base64() {
    let (base, hits) = spawn(vec![(200, "{}")]).await;
    let client = AzureClient::new("azure-token", shaped_azure_config())
        .unwrap()
        .with_base_url(base);
    let boot = test_bootstrap();
    client
        .put_vm_with_bootstrap("runner-ci-1", &boot)
        .await
        .unwrap();
    let hits = hits.lock().unwrap();
    let body: serde_json::Value = serde_json::from_str(&hits[0].body).unwrap();
    let custom = body
        .pointer("/properties/osProfile/customData")
        .and_then(|value| value.as_str())
        .unwrap();
    let script = base64_decode(custom);
    assert!(script.contains("runner join 'join-secret-1'"), "{script}");
}

#[tokio::test]
async fn digitalocean_user_data_flows_through_the_pool() {
    let (base, hits) = spawn(vec![(202, r#"{"droplet":{"id":7}}"#)]).await;
    let client = DoClient::new("do-token").unwrap().with_base_url(base);
    let pool = CloudPool::from_clients(Some(client), None)
        .with_bootstrap_config(bootstrap_config())
        .with_join_token("join-secret-1");
    let node = pool.provision("digitalocean", "runner-ci-1").await.unwrap();
    assert_eq!(node.id, "7");
    let hits = hits.lock().unwrap();
    let body: serde_json::Value = serde_json::from_str(&hits[0].body).unwrap();
    let user_data = body
        .get("user_data")
        .and_then(|value| value.as_str())
        .unwrap();
    assert!(
        user_data.contains("runner join 'join-secret-1'"),
        "{user_data}"
    );
}

#[tokio::test]
async fn webhook_user_data_field() {
    let (base, hits) = spawn(vec![(200, r#"{"id":"w-1"}"#)]).await;
    let client = WebhookClient::new(
        "hook-secret",
        WebhookConfig {
            endpoint: "https://burst.example/hook".to_string(),
            ..WebhookConfig::default()
        },
    )
    .unwrap()
    .with_endpoint(base);
    let boot = test_bootstrap();
    assert_eq!(
        client
            .provision_with_bootstrap("runner-ci-1", &boot)
            .await
            .unwrap(),
        "w-1"
    );
    let hits = hits.lock().unwrap();
    let body: serde_json::Value = serde_json::from_str(&hits[0].body).unwrap();
    assert_eq!(
        body.get("action").and_then(|value| value.as_str()),
        Some("provision")
    );
    let user_data = body
        .get("user_data")
        .and_then(|value| value.as_str())
        .unwrap();
    assert!(
        user_data.contains("runner join 'join-secret-1'"),
        "{user_data}"
    );
}

#[tokio::test]
async fn disabled_bootstrap_leaves_requests_byte_identical() {
    // AWS legacy call carries no UserData param.
    let (base, hits) = spawn(vec![(
        200,
        "<RunInstancesResponse><instanceId>i-1</instanceId></RunInstancesResponse>",
    )])
    .await;
    aws_test_client(vec![])
        .with_base_url(base)
        .run_instances("runner-ci-1")
        .await
        .unwrap();
    assert!(
        !hits.lock().unwrap()[0].path.contains("UserData"),
        "{}",
        hits.lock().unwrap()[0].path
    );
    assert!(
        !hits.lock().unwrap()[0].path.contains("MetadataOptions"),
        "{}",
        hits.lock().unwrap()[0].path
    );
    // Hetzner legacy body has no user_data key.
    let (base, hits) = spawn(vec![(201, r#"{"server":{"id":42,"name":"runner-ci-1"}}"#)]).await;
    HetznerClient::new("hetzner-token", HetznerConfig::default())
        .unwrap()
        .with_base_url(base)
        .create_server("runner-ci-1")
        .await
        .unwrap();
    assert!(
        !hits.lock().unwrap()[0].body.contains("user_data"),
        "{}",
        hits.lock().unwrap()[0].body
    );
    // GCP legacy body has no metadata key.
    let (base, hits) = spawn(vec![(200, r#"{"name":"runner-ci-1"}"#)]).await;
    GcpClient::new("gcp-token", shaped_gcp_config())
        .unwrap()
        .with_base_url(base)
        .insert_instance("runner-ci-1")
        .await
        .unwrap();
    assert!(
        !hits.lock().unwrap()[0].body.contains("metadata"),
        "{}",
        hits.lock().unwrap()[0].body
    );
    // Webhook legacy body has no user_data key.
    let (base, hits) = spawn(vec![(200, r#"{"id":"w-1"}"#)]).await;
    WebhookClient::new(
        "hook-secret",
        WebhookConfig {
            endpoint: "https://burst.example/hook".to_string(),
            ..WebhookConfig::default()
        },
    )
    .unwrap()
    .with_endpoint(base)
    .provision("runner-ci-1")
    .await
    .unwrap();
    assert!(
        !hits.lock().unwrap()[0].body.contains("user_data"),
        "{}",
        hits.lock().unwrap()[0].body
    );
    // Builder-level: DO omits user_data when None ...
    let spec = CreateDroplet::ci_worker("runner-ci-1");
    assert!(spec.body().get("user_data").is_none());
    let mut bootstrapped = spec.clone();
    bootstrapped.user_data = Some("#!/bin/sh".to_string());
    assert_eq!(
        bootstrapped
            .body()
            .get("user_data")
            .and_then(|value| value.as_str()),
        Some("#!/bin/sh")
    );
    // ... and Azure omits customData without bootstrap.
    let azure = AzureClient::new("azure-token", shaped_azure_config()).unwrap();
    assert!(azure
        .vm_body_with_sku("runner-ci-1", "Standard_D2s_v3")
        .pointer("/properties/osProfile/customData")
        .is_none());
    let custom = azure
        .vm_body_with_sku_and_bootstrap("runner-ci-1", "Standard_D2s_v3", &test_bootstrap())
        .pointer("/properties/osProfile/customData")
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap();
    assert!(base64_decode(&custom).contains("runner join 'join-secret-1'"));
}

#[tokio::test]
async fn pool_refuses_bootstrap_without_a_token_before_http() {
    let client = HetznerClient::new("tok", HetznerConfig::default())
        .unwrap()
        .with_base_url("http://127.0.0.1:1");
    let pool = CloudPool::from_clients(None, None)
        .with_hetzner(client)
        .with_bootstrap_config(bootstrap_config());
    let err = pool.provision("hetzner", "runner-ci-1").await.unwrap_err();
    assert!(err.contains("RUNNER_CLOUD_JOIN_TOKEN"), "{err}");
    // GPU path too.
    let pool = CloudPool::from_clients(None, None)
        .with_aws(
            aws_test_client(vec![gpu_profile("g5.2xlarge", 1.0)])
                .with_base_url("http://127.0.0.1:1"),
        )
        .with_spend_cap(100.0)
        .with_gpu_burst(true)
        .with_bootstrap_config(bootstrap_config());
    let err = pool
        .provision_gpu("aws", "g5.2xlarge", "runner-ci-9")
        .await
        .unwrap_err();
    assert!(err.contains("RUNNER_CLOUD_JOIN_TOKEN"), "{err}");
}

#[tokio::test]
async fn aws_redacts_the_encoded_user_data_echo() {
    let boot = test_bootstrap();
    let encoded = base64_encode(boot.user_data.as_bytes());
    let echo: &'static str = Box::leak(format!("rejected UserData {encoded}").into_boxed_str());
    let (base, _hits) = spawn(vec![(400, echo)]).await;
    let client = aws_test_client(vec![]).with_base_url(base);
    let err = client
        .run_instances_with_bootstrap("runner-ci-1", &boot)
        .await
        .unwrap_err();
    // The echo carries the join token in encoded form only —
    // the exact transmitted blob must redact, not just the
    // plaintext the request never contained.
    assert!(!err.contains(&encoded), "{err}");
    assert!(!err.contains("join-secret-1"), "{err}");
    assert!(err.contains("[redacted]"), "{err}");
}

#[tokio::test]
async fn azure_redacts_the_encoded_custom_data_echo() {
    let boot = test_bootstrap();
    let encoded = base64_encode(boot.user_data.as_bytes());
    let echo: &'static str = Box::leak(format!("rejected customData {encoded}").into_boxed_str());
    let (base, _hits) = spawn(vec![(400, echo)]).await;
    let client = AzureClient::new("azure-token", shaped_azure_config())
        .unwrap()
        .with_base_url(base);
    let err = client
        .put_vm_with_bootstrap("runner-ci-1", &boot)
        .await
        .unwrap_err();
    assert!(!err.contains(&encoded), "{err}");
    assert!(!err.contains("join-secret-1"), "{err}");
    assert!(err.contains("[redacted]"), "{err}");
}

#[tokio::test]
async fn aws_transport_error_redacts_all_three_user_data_forms() {
    use super::aws::aws_encode;
    let boot = test_bootstrap();
    let encoded = base64_encode(boot.user_data.as_bytes());
    let client = aws_test_client(vec![]).with_base_url("http://127.0.0.1:1");
    let err = client
        .run_instances_with_bootstrap("runner-ci-1", &boot)
        .await
        .unwrap_err();
    // reqwest prints the full GET URL: the percent-encoded
    // query form, the base64 blob, and the plaintext must all
    // redact (the URL carries only the first).
    assert!(!err.contains(&aws_encode(&encoded)), "{err}");
    assert!(!err.contains(&encoded), "{err}");
    assert!(!err.contains("join-secret-1"), "{err}");
    assert!(err.contains("[redacted]"), "{err}");
}

#[tokio::test]
async fn gcp_redacts_the_echoed_startup_script() {
    let boot = test_bootstrap();
    let echo: &'static str =
        Box::leak(format!("rejected startup-script {}", boot.user_data).into_boxed_str());
    let (base, _hits) = spawn(vec![(500, echo)]).await;
    let client = GcpClient::new("gcp-token", shaped_gcp_config())
        .unwrap()
        .with_base_url(base);
    let err = client
        .insert_instance_with_bootstrap("runner-ci-1", &boot)
        .await
        .unwrap_err();
    assert!(!err.contains("join-secret-1"), "{err}");
    assert!(err.contains("[redacted]"), "{err}");
}

#[tokio::test]
async fn webhook_redacts_the_echoed_user_data() {
    let boot = test_bootstrap();
    let echo: &'static str =
        Box::leak(format!("rejected user_data {}", boot.user_data).into_boxed_str());
    let (base, _hits) = spawn(vec![(500, echo)]).await;
    let client = WebhookClient::new(
        "hook-secret",
        WebhookConfig {
            endpoint: "https://burst.example/hook".to_string(),
            ..WebhookConfig::default()
        },
    )
    .unwrap()
    .with_endpoint(base);
    let err = client
        .provision_with_bootstrap("runner-ci-1", &boot)
        .await
        .unwrap_err();
    assert!(!err.contains("join-secret-1"), "{err}");
    assert!(err.contains("[redacted]"), "{err}");
}

#[tokio::test]
async fn render_refuses_bootstrap() {
    let client = RenderClient::new("render-token")
        .unwrap()
        .with_base_url("http://127.0.0.1:1");
    let pool = CloudPool::from_clients(None, Some((client, "owner-1".to_string())))
        .with_bootstrap_config(bootstrap_config())
        .with_join_token("join-secret-1");
    let err = pool.provision("render", "runner-ci-1").await.unwrap_err();
    assert!(
        err.contains("does not support cloud-init bootstrap"),
        "{err}"
    );
}

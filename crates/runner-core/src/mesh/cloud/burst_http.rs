//! Loopback HTTP scripts for the REST burst clients.

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::aws::{AwsClient, AwsConfig, AwsCreds};
use super::azure::{AzureClient, AzureConfig};
use super::gcp::{GcpClient, GcpConfig};
use super::hetzner::{HetznerClient, HetznerConfig};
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

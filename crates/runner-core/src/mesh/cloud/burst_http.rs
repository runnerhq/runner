//! Loopback HTTP scripts for the REST burst clients.

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::aws::{AwsClient, AwsConfig, AwsCreds};
use super::azure::{AzureClient, AzureConfig};
use super::gcp::{GcpClient, GcpConfig};
use super::hetzner::{HetznerClient, HetznerConfig};
use super::webhook::{sign_body, WebhookClient, WebhookConfig};
use super::CloudPool;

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

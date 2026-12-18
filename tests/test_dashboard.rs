//! Dashboard console tests: SSE metrics emission and role
//! gating over loopback TCP (no external network).

use base64::Engine;
use runner::control_plane::auth::{Role, SessionStore};
use runner::control_plane::fleet::FleetRegistry;
use runner::control_plane::server::{serve_on, AppState};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;

/// Hermetic audit trail: the guard keeps the dir alive while the
/// test holds it, so ledger writes never touch the real trail.
fn hermetic_ledger(tag: &str) -> (runner::test_support::TempDir, std::path::PathBuf) {
    let dir = runner::test_support::TempDir::new(tag).unwrap();
    let path = dir.path().join("audit.jsonl");
    (dir, path)
}

/// Spawn the app on an ephemeral loopback port; returns the base
/// URL plus the session store handle for minting test sessions.
/// Pins `RUNNER_SOCK` to a path nothing ever serves, so test
/// mutations can never reach a live production daemon (same
/// value on every call — safe under parallel tests). The audit
/// trail is always caller-owned: no test may write the default.
async fn spawn_dashboard(
    local_token: Option<String>,
    ttl: Duration,
    cache_dir: Option<std::path::PathBuf>,
    audit_log: std::path::PathBuf,
) -> (String, Arc<SessionStore>) {
    std::env::set_var(
        "RUNNER_SOCK",
        std::env::temp_dir().join("runner-test-no-daemon.sock"),
    );
    // Backstop sink: any default-trail resolution lands hermetic
    // (same value on every call — safe under parallel tests).
    std::env::set_var(
        "RUNNER_AUDIT_LOG",
        std::env::temp_dir().join("runner-test-audit-sink.jsonl"),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let state = AppState::new(
        FleetRegistry::new(),
        SessionStore::new(ttl),
        None,
        local_token,
        cache_dir,
        Some(audit_log),
    );
    let sessions = state.sessions.clone();
    tokio::spawn(async move { serve_on(listener, state).await });
    // Wait for readiness.
    for _ in 0..50 {
        if reqwest::get(format!("{base}/health")).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    (base, sessions)
}

/// Read the first SSE event payload, accumulating wire chunks
/// until the event terminator (bounded wait, never hangs CI).
/// Borrows the response so callers can keep reading after it.
async fn read_first_event(response: &mut reqwest::Response) -> serde_json::Value {
    let mut buf = Vec::new();
    let read = async {
        for _ in 0..32 {
            let Some(chunk) = response.chunk().await.unwrap() else {
                break;
            };
            buf.extend_from_slice(&chunk);
            if buf.windows(2).any(|window| window == b"\n\n") {
                break;
            }
        }
        buf
    };
    let buf = tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .expect("first SSE event");
    let text = String::from_utf8(buf).expect("utf8 event");
    let line = text
        .lines()
        .find(|line| line.starts_with("data: "))
        .expect("data line");
    serde_json::from_str(line.trim_start_matches("data: ")).expect("json event")
}

#[tokio::test]
async fn metrics_requires_a_viewer_and_serves_prometheus_text() {
    let (_audit_dir, ledger) = hermetic_ledger("metrics-requires-a-viewer");
    let (base, sessions) = spawn_dashboard(
        Some("local-secret".to_string()),
        Duration::from_secs(60),
        None,
        ledger,
    )
    .await;
    let http = reqwest::Client::new();
    let missing = http.get(format!("{base}/metrics")).send().await.unwrap();
    assert_eq!(missing.status(), reqwest::StatusCode::UNAUTHORIZED);
    let res = http
        .get(format!("{base}/metrics"))
        .bearer_auth("local-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::OK);
    let content_type = res
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    assert_eq!(content_type, "text/plain; version=0.0.4; charset=utf-8");
    let body = res.text().await.unwrap();
    assert!(body.contains("# HELP runner_jobs_completed"), "{body}");
    assert!(body.contains("# TYPE runner_mesh_peers gauge"), "{body}");
    let viewer = sessions.create(Some("v@x.y".to_string()), vec![]).await;
    let res = http
        .get(format!("{base}/metrics"))
        .bearer_auth(&viewer.token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::OK);
}

#[tokio::test]
async fn stream_rejects_missing_and_unknown_bearers() {
    let (_audit_dir, ledger) = hermetic_ledger("stream-rejects-missing-and-unknown-bearers");
    let (base, _) = spawn_dashboard(None, Duration::from_secs(60), None, ledger).await;
    let http = reqwest::Client::new();
    let res = http
        .get(format!("{base}/api/v1/stream"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::UNAUTHORIZED);
    let res = http
        .get(format!("{base}/api/v1/stream"))
        .bearer_auth("bogus")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn stream_serves_every_role_with_shaped_events() {
    let (_audit_dir, ledger) = hermetic_ledger("stream-serves-every-role-with-shaped-events");
    let (base, sessions) = spawn_dashboard(None, Duration::from_secs(60), None, ledger).await;
    let http = reqwest::Client::new();
    // Viewers observe: the lowest role streams 200 with shape.
    let viewer = sessions.create(Some("v@x.y".to_string()), vec![]).await;
    assert_eq!(viewer.role, Role::Viewer);
    let mut res = http
        .get(format!("{base}/api/v1/stream"))
        .bearer_auth(&viewer.token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::OK);
    assert_eq!(
        res.headers().get("content-type").unwrap().to_str().unwrap(),
        "text/event-stream"
    );
    let event = read_first_event(&mut res).await;
    for key in [
        "ts_secs",
        "psi",
        "governor",
        "jobs",
        "oci_cache",
        "swarms",
        "selection_policy",
        "gpu_devices",
        "wan_peers",
        "drained_nodes",
        "cloud",
    ] {
        assert!(event.get(key).is_some(), "missing {key}");
    }
    assert!(event["ts_secs"].as_u64().unwrap() > 0);
    assert!(event["oci_cache"]["images"].as_u64().is_some());
    // WireGuard key material never rides the stream: peer
    // entries project to display keys only (null-safe when the
    // daemon is absent).
    let wire = serde_json::to_string(&event).unwrap();
    assert!(!wire.contains("public_key"), "{wire}");
    assert!(!wire.contains("endpoint"), "{wire}");
    if let Some(peers) = event["wan_peers"].as_array() {
        for peer in peers {
            let mut keys: Vec<String> = peer
                .as_object()
                .unwrap()
                .keys()
                .map(|key| key.to_string())
                .collect();
            keys.sort();
            assert_eq!(
                keys,
                vec![
                    "gpu_count".to_string(),
                    "gpu_skus".to_string(),
                    "max_cores".to_string(),
                    "node_id".to_string(),
                    "status".to_string(),
                ],
                "{peer}"
            );
        }
    }

    // Operators and admins stream too.
    for (groups, role) in [
        (vec!["ops".to_string()], Role::Operator),
        (vec!["admins".to_string()], Role::Admin),
    ] {
        let session = sessions.create(Some("x@x.y".to_string()), groups).await;
        assert_eq!(session.role, role);
        let mut res = http
            .get(format!("{base}/api/v1/stream"))
            .bearer_auth(&session.token)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::OK);
        let event = read_first_event(&mut res).await;
        assert!(event.get("ts_secs").is_some());
    }
}

#[tokio::test]
async fn stream_ends_when_session_lapses() {
    let (_audit_dir, ledger) = hermetic_ledger("stream-ends-when-session-lapses");
    let (base, sessions) = spawn_dashboard(None, Duration::from_millis(150), None, ledger).await;
    let http = reqwest::Client::new();
    let session = sessions.create(Some("e@x.y".to_string()), vec![]).await;
    let mut res = http
        .get(format!("{base}/api/v1/stream"))
        .bearer_auth(&session.token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::OK);
    // The first tick fires immediately on the live grant.
    let event = read_first_event(&mut res).await;
    assert!(event.get("ts_secs").is_some());
    // The grant lapses at 150ms, so the 500ms tick ends the
    // stream instead of emitting (bounded wait, never hangs).
    let rest = tokio::time::timeout(Duration::from_secs(10), async {
        while res.chunk().await.unwrap().is_some() {}
    })
    .await;
    assert!(rest.is_ok(), "stream did not end after lapse");
}

#[tokio::test]
async fn stream_accepts_local_console_token_as_admin() {
    let (_audit_dir, ledger) = hermetic_ledger("stream-accepts-local-console-token-as-admin");
    let (base, _) = spawn_dashboard(
        Some("console-secret".to_string()),
        Duration::from_secs(60),
        None,
        ledger,
    )
    .await;
    let http = reqwest::Client::new();
    let mut res = http
        .get(format!("{base}/api/v1/stream"))
        .bearer_auth("console-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::OK);
    let event = read_first_event(&mut res).await;
    assert!(event.get("governor").is_some());
    // A wrong token is still rejected when a local token exists.
    let res = http
        .get(format!("{base}/api/v1/stream"))
        .bearer_auth("wrong")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn dashboard_page_serves_single_bundle_airgapped() {
    let (_audit_dir, ledger) = hermetic_ledger("dashboard-page-serves-single-bundle-airgapped");
    let (base, _) = spawn_dashboard(None, Duration::from_secs(60), None, ledger).await;
    let page = reqwest::get(format!("{base}/"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    // Stream wiring contract: consumer endpoint plus every
    // element id the script binds.
    for marker in [
        "/api/v1/stream",
        "id=\"token\"",
        "id=\"stream\"",
        "id=\"g-cpu\"",
        "id=\"m-weight\"",
        "id=\"jobs\"",
        "id=\"oci-images\"",
        "id=\"swarms\"",
        "id=\"tick\"",
        "id=\"gpus\"",
        "id=\"policy-select\"",
        "id=\"peers\"",
        "id=\"cloud-nodes\"",
        "id=\"spend-now\"",
        "id=\"spend-cap\"",
        "id=\"btn-purge\"",
        "actionButton(\"drain\"",
        "actionButton(\"undrain\"",
        "actionButton(\"terminate\"",
        "data-action=\"purge-cloud\"",
        "doDrain(",
        "doUndrain(",
        "doTerminate(",
        "doPurgeCloud()",
        "doPolicy(",
        "/api/v1/policy/selection",
        "/api/v1/cloud/purge",
        "Purge idle cloud nodes",
        "sessionStorage",
        "clearToken()",
        "id=\"role\"",
        "id=\"theme-toggle\"",
        "id=\"rbac-role\"",
        "identity lookup failed",
    ] {
        assert!(page.contains(marker), "missing {marker}");
    }
    // Air-gapped: no remote URLs, no external scripts.
    for banned in [
        "https://",
        "http://",
        "<script src",
        "<link href",
        "style=",
        "innerHTML",
        "eval(",
    ] {
        assert!(!page.contains(banned), "leaks {banned}");
    }
}

fn header_str<'a>(res: &'a reqwest::Response, name: &str) -> &'a str {
    res.headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
}

fn assert_common_security_headers(res: &reqwest::Response) {
    let csp = header_str(res, "content-security-policy");
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    assert!(!csp.contains("'unsafe-inline'"), "{csp}");
    assert!(!csp.contains("'unsafe-eval'"), "{csp}");
    assert!(!csp.contains("'unsafe-hashes'"), "{csp}");
    assert_eq!(header_str(res, "x-frame-options"), "DENY");
    assert_eq!(header_str(res, "x-content-type-options"), "nosniff");
    assert_eq!(header_str(res, "referrer-policy"), "no-referrer");
    assert_eq!(header_str(res, "cache-control"), "no-store");
}

/// Exact inner bytes of every inline `<script>` or `<style>` block.
fn inline_block_bodies(html: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut bodies = Vec::new();
    let mut rest = html;
    while let Some(start) = rest.find(&open) {
        let after_name = &rest[start + open.len()..];
        let Some(gt) = after_name.find('>') else {
            break;
        };
        let body_and = &after_name[gt + 1..];
        let Some(end) = body_and.find(&close) else {
            break;
        };
        bodies.push(body_and[..end].to_string());
        rest = &body_and[end + close.len()..];
    }
    bodies
}

fn csp_sha256_token(body: &str) -> String {
    let digest = Sha256::digest(body.as_bytes());
    format!(
        "'sha256-{}'",
        base64::engine::general_purpose::STANDARD.encode(digest)
    )
}

#[tokio::test]
async fn security_headers_hash_dashboard_and_lock_down_api() {
    let (_audit_dir, ledger) = hermetic_ledger("security-headers-hash-dashboard-and-lock-down-api");
    let (base, _) = spawn_dashboard(
        Some("local-secret".to_string()),
        Duration::from_secs(60),
        None,
        ledger,
    )
    .await;
    let http = reqwest::Client::new();
    let api_csp = "default-src 'none'; frame-ancestors 'none'";

    for path in ["/", "/dashboard"] {
        let res = http.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::OK, "{path}");
        assert_common_security_headers(&res);
        let csp = header_str(&res, "content-security-policy").to_string();
        assert!(csp.contains("script-src 'self'"), "{csp}");
        assert!(csp.contains("style-src 'self'"), "{csp}");
        let page = res.text().await.unwrap();
        let scripts = inline_block_bodies(&page, "script");
        let styles = inline_block_bodies(&page, "style");
        assert_eq!(scripts.len(), 2, "{path}");
        assert_eq!(styles.len(), 1, "{path}");
        for body in scripts.iter().chain(styles.iter()) {
            let token = csp_sha256_token(body);
            assert!(csp.contains(&token), "{token} missing from {csp}");
        }
        assert_eq!(csp.matches("'sha256-").count(), 3, "{csp}");
    }

    for path in ["/api/v1/fleet", "/health"] {
        let res = http.get(format!("{base}{path}")).send().await.unwrap();
        assert_common_security_headers(&res);
        assert_eq!(
            header_str(&res, "content-security-policy"),
            api_csp,
            "{path}"
        );
    }

    let stream = http
        .get(format!("{base}/api/v1/stream"))
        .send()
        .await
        .unwrap();
    assert_common_security_headers(&stream);
    assert_eq!(header_str(&stream, "content-security-policy"), api_csp);
    assert_eq!(header_str(&stream, "x-accel-buffering"), "no");
    drop(stream);

    let metrics = http
        .get(format!("{base}/metrics"))
        .bearer_auth("local-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(metrics.status(), reqwest::StatusCode::OK);
    assert_common_security_headers(&metrics);
    assert_eq!(header_str(&metrics, "content-security-policy"), api_csp);
    assert_eq!(
        header_str(&metrics, "content-type"),
        "text/plain; version=0.0.4; charset=utf-8"
    );
}

#[tokio::test]
async fn mutations_gate_by_role_then_proxy_daemon() {
    let (_audit_dir, ledger) = hermetic_ledger("mutations-gate-by-role-then-proxy-daemon");
    let (base, sessions) = spawn_dashboard(None, Duration::from_secs(60), None, ledger).await;
    let http = reqwest::Client::new();
    let viewer = sessions.create(Some("v@x.y".to_string()), vec![]).await;
    let operator = sessions
        .create(Some("o@x.y".to_string()), vec!["ops".to_string()])
        .await;
    let admin = sessions
        .create(Some("a@x.y".to_string()), vec!["admins".to_string()])
        .await;
    // Cancel is Operator+: viewer forbidden, operator/admin
    // reach the (absent) daemon.
    let res = http
        .post(format!("{base}/api/v1/jobs/7/cancel"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::UNAUTHORIZED);
    let res = http
        .post(format!("{base}/api/v1/jobs/7/cancel"))
        .bearer_auth(&viewer.token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::FORBIDDEN);
    for session in [&operator, &admin] {
        let res = http
            .post(format!("{base}/api/v1/jobs/7/cancel"))
            .bearer_auth(&session.token)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    }
    // Kill is Admin+: operators are forbidden too.
    for (session, want) in [
        (&viewer, reqwest::StatusCode::FORBIDDEN),
        (&operator, reqwest::StatusCode::FORBIDDEN),
        (&admin, reqwest::StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let res = http
            .post(format!("{base}/api/v1/swarms/s1/kill"))
            .bearer_auth(&session.token)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), want);
    }
}

#[tokio::test]
async fn prune_dry_run_reports_shape_without_deleting() {
    let (_audit_dir, ledger) = hermetic_ledger("prune-dry-run-reports-shape-without-deleting");
    let (base, sessions) = spawn_dashboard(None, Duration::from_secs(60), None, ledger).await;
    let http = reqwest::Client::new();
    let viewer = sessions.create(Some("v@x.y".to_string()), vec![]).await;
    let operator = sessions
        .create(Some("o@x.y".to_string()), vec!["ops".to_string()])
        .await;
    let res = http
        .post(format!("{base}/api/v1/cache/prune"))
        .bearer_auth(&viewer.token)
        .json(&serde_json::json!({ "dry_run": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::FORBIDDEN);
    let res = http
        .post(format!("{base}/api/v1/cache/prune"))
        .bearer_auth(&operator.token)
        .json(&serde_json::json!({ "dry_run": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = res.json().await.unwrap();
    assert_eq!(body["dry_run"], true);
    for key in ["blobs_removed", "blobs_bytes", "tmps_removed", "tmps_bytes"] {
        assert!(
            body.get(key).and_then(|v| v.as_u64()).is_some(),
            "missing {key}"
        );
    }
    // A missing body fails loudly (exact code is axum's).
    let res = http
        .post(format!("{base}/api/v1/cache/prune"))
        .bearer_auth(&operator.token)
        .send()
        .await
        .unwrap();
    assert!(res.status().is_client_error());
}

#[tokio::test]
async fn prune_real_run_removes_only_orphans_in_custom_dir() {
    use runner::sandbox::oci::cache::{ImageStore, LayerCache, StoredLayer, StoredManifest};
    let tmp = runner::test_support::TempDir::new("prune-dir").unwrap();
    let dir = tmp.path().join("layers");
    let cache = LayerCache::new(dir.clone());
    std::fs::create_dir_all(cache.dir()).unwrap();
    std::fs::write(cache.dir().join("a".repeat(64)), vec![1u8; 16]).unwrap();
    std::fs::write(cache.dir().join("b".repeat(64)), vec![2u8; 32]).unwrap();
    let store = ImageStore::new(cache.dir());
    store
        .write_manifest(
            "img:1",
            &StoredManifest {
                reference: "img:1".to_string(),
                manifest_digest: "sha256:bbbb".to_string(),
                layers: vec![StoredLayer {
                    digest: format!("sha256:{}", "a".repeat(64)),
                    size: 16,
                }],
                pulled_at_secs: 1,
            },
        )
        .unwrap();
    let (base, sessions) = spawn_dashboard(
        None,
        Duration::from_secs(60),
        Some(dir.clone()),
        tmp.path().join("audit.jsonl"),
    )
    .await;
    let http = reqwest::Client::new();
    let operator = sessions
        .create(Some("o@x.y".to_string()), vec!["ops".to_string()])
        .await;
    let res = http
        .post(format!("{base}/api/v1/cache/prune"))
        .bearer_auth(&operator.token)
        .json(&serde_json::json!({ "dry_run": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = res.json().await.unwrap();
    assert_eq!(body["dry_run"], false);
    assert_eq!(body["blobs_removed"], 1);
    assert_eq!(body["blobs_bytes"], 32);
    assert!(!cache.dir().join("b".repeat(64)).exists());
    assert!(cache.dir().join("a".repeat(64)).exists());
}

#[tokio::test]
async fn whoami_reports_role_and_identity() {
    let (_audit_dir, ledger) = hermetic_ledger("whoami-reports-role-and-identity");
    let (base, sessions) =
        spawn_dashboard(None, Duration::from_secs(60), None, ledger.clone()).await;
    let http = reqwest::Client::new();
    let res = http
        .get(format!("{base}/api/v1/whoami"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::UNAUTHORIZED);
    for (groups, email, role) in [
        (vec![], Some("v@x.y".to_string()), "viewer"),
        (
            vec!["ops".to_string()],
            Some("o@x.y".to_string()),
            "operator",
        ),
        (vec!["admins".to_string()], None, "admin"),
    ] {
        let session = sessions.create(email.clone(), groups).await;
        let res = http
            .get(format!("{base}/api/v1/whoami"))
            .bearer_auth(&session.token)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = res.json().await.unwrap();
        assert_eq!(body["role"], role);
        match email {
            Some(email) => assert_eq!(body["email"], email),
            None => assert!(body["email"].is_null()),
        }
    }
    // The local console token reads as admin with no email.
    let (base, _) = spawn_dashboard(
        Some("console-secret".to_string()),
        Duration::from_secs(60),
        None,
        ledger,
    )
    .await;
    let res = http
        .get(format!("{base}/api/v1/whoami"))
        .bearer_auth("console-secret")
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = res.json().await.unwrap();
    assert_eq!(body["role"], "admin");
    assert!(body["email"].is_null());
}

#[tokio::test]
async fn mutations_append_to_audit_trail() {
    use runner::audit::{AuditLog, LogLevel};
    let tmp = runner::test_support::TempDir::new("audit-ledger").unwrap();
    let ledger = tmp.path().join("audit.jsonl");
    let (base, sessions) =
        spawn_dashboard(None, Duration::from_secs(60), None, ledger.clone()).await;
    let http = reqwest::Client::new();
    let viewer = sessions.create(Some("v@x.y".to_string()), vec![]).await;
    let operator = sessions
        .create(Some("o@x.y".to_string()), vec!["ops".to_string()])
        .await;
    let admin = sessions
        .create(Some("a@x.y".to_string()), vec!["admins".to_string()])
        .await;
    // No daemon serves the hermetic socket: authorized attempts
    // fail loud and still record the attempt + outcome.
    let res = http
        .post(format!("{base}/api/v1/jobs/7/cancel"))
        .bearer_auth(&operator.token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    let res = http
        .post(format!("{base}/api/v1/swarms/s1/kill"))
        .bearer_auth(&admin.token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    let res = http
        .post(format!("{base}/api/v1/cache/prune"))
        .bearer_auth(&operator.token)
        .json(&serde_json::json!({ "dry_run": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::OK);
    let log = AuditLog::open(&ledger).unwrap();
    assert!(log.verify());
    assert_eq!(log.len(), 3);
    let body = std::fs::read_to_string(&ledger).unwrap();
    assert!(body.contains("cancel job '7' by o@x.y [operator]: daemon unreachable"));
    assert!(body.contains("kill swarm 's1' by a@x.y [admin]: daemon unreachable"));
    assert!(body.contains("prune cache by o@x.y [operator]: dry_run=true"));
    // Denied attempts leave no record.
    let res = http
        .post(format!("{base}/api/v1/jobs/7/cancel"))
        .bearer_auth(&viewer.token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::FORBIDDEN);
    assert_eq!(AuditLog::open(&ledger).unwrap().len(), 3);
    // Levels type-check through the ledger schema.
    let levels: Vec<LogLevel> = body
        .lines()
        .map(|line| {
            serde_json::from_str::<runner::audit::AuditEntry>(line)
                .unwrap()
                .event
                .level
        })
        .collect();
    assert_eq!(
        levels,
        vec![LogLevel::Error, LogLevel::Error, LogLevel::Info]
    );
}

#[tokio::test]
async fn audit_attributes_emailless_sso_by_subject() {
    let (_audit_dir, ledger) = hermetic_ledger("audit-sso-subject");
    let (base, sessions) =
        spawn_dashboard(None, Duration::from_secs(60), None, ledger.clone()).await;
    let http = reqwest::Client::new();
    // No email claim: attribution falls back to the SSO subject,
    // never to the local console identity.
    let session = sessions
        .create_with_sub(None, vec!["ops".to_string()], Some("user-123".to_string()))
        .await;
    let res = http
        .post(format!("{base}/api/v1/jobs/7/cancel"))
        .bearer_auth(&session.token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    let body = std::fs::read_to_string(&ledger).unwrap();
    assert!(body.contains("by sso:user-123 [operator]"), "{body}");
    assert!(!body.contains("local console"), "{body}");
}

async fn spawn_machines(
    tag: &str,
    ha: Option<runner::ha::HaCoordinator>,
    tenant_file: Option<std::path::PathBuf>,
) -> (
    runner::test_support::TempDir,
    String,
    std::sync::Arc<runner::control_plane::auth::SessionStore>,
    std::path::PathBuf,
) {
    let (dir_guard, ledger) = hermetic_ledger(tag);
    let machines = dir_guard.path().join("machines");
    std::fs::create_dir_all(&machines).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let mut state = runner::control_plane::server::AppState::new(
        runner::control_plane::fleet::FleetRegistry::new(),
        runner::control_plane::auth::SessionStore::new(Duration::from_secs(60)),
        None,
        None,
        None,
        Some(ledger),
    )
    .with_machines_dir(machines.clone());
    if let Some(path) = tenant_file {
        state = state.with_tenant_file(path);
    }
    if let Some(ha) = ha {
        state = state.with_ha(ha);
    }
    let sessions = state.sessions.clone();
    tokio::spawn(async move { runner::control_plane::server::serve_on(listener, state).await });
    for _ in 0..50 {
        if reqwest::get(format!("{base}/health")).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    (dir_guard, base, sessions, machines)
}

fn plant_microvm(dir: &std::path::Path, name: &str, running: bool, tenant: Option<&str>) {
    use runner::fs::machine::{
        MachineBackend, MachineState, MachineStore, NewMachineSpec, WorkloadProfile,
    };
    let store = MachineStore::open(dir.to_path_buf(), 16, 4).unwrap();
    let mut spec = NewMachineSpec::named(
        name,
        MachineBackend::Microvm,
        WorkloadProfile::AgentWorkspace,
    );
    spec.tenant_id = tenant.map(str::to_string);
    store.create_machine(&spec).unwrap();
    if running {
        store.update_state(name, MachineState::Running).unwrap();
        let run = dir.join(name).join("run");
        std::fs::create_dir_all(&run).unwrap();
        std::fs::File::create(run.join("v.sock")).unwrap();
    }
}

fn pty_stream_query(base: &str, name: &str, cols: u16) -> String {
    format!("{base}/api/v1/machines/{name}/pty/stream?client_id=browser&cols={cols}&rows=24")
}

#[tokio::test]
async fn pty_routes_gate_auth_role_size_state_tenant_and_ha() {
    let (_dir, base, sessions, machines) = spawn_machines("pty-gates", None, None).await;
    let http = reqwest::Client::new();
    let missing = http
        .get(pty_stream_query(&base, "box", 80))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), reqwest::StatusCode::UNAUTHORIZED);

    let viewer = sessions.create(Some("v@x.y".to_string()), vec![]).await;
    let viewer_res = http
        .get(pty_stream_query(&base, "box", 80))
        .bearer_auth(&viewer.token)
        .send()
        .await
        .unwrap();
    assert_eq!(viewer_res.status(), reqwest::StatusCode::FORBIDDEN);

    let operator = sessions
        .create(Some("o@x.y".to_string()), vec!["ops".to_string()])
        .await;
    let bad_size = http
        .get(pty_stream_query(&base, "box", 0))
        .bearer_auth(&operator.token)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_size.status(), reqwest::StatusCode::BAD_REQUEST);

    let unknown = http
        .get(pty_stream_query(&base, "box", 80))
        .bearer_auth(&operator.token)
        .send()
        .await
        .unwrap();
    assert_eq!(unknown.status(), reqwest::StatusCode::NOT_FOUND);

    plant_microvm(&machines, "box", false, None);
    let stopped = http
        .get(pty_stream_query(&base, "box", 80))
        .bearer_auth(&operator.token)
        .send()
        .await
        .unwrap();
    assert_eq!(stopped.status(), reqwest::StatusCode::CONFLICT);

    let tenant_path = _dir.path().join("tenants.json");
    let mut tenants =
        runner::control_plane::tenants::TenantStore::open(tenant_path.clone()).unwrap();
    let (_record, beta_key) = tenants
        .create_tenant("beta", "Beta", 4, Vec::new())
        .unwrap();
    drop(tenants);
    let (_dir2, base2, _sessions2, machines2) =
        spawn_machines("pty-tenant", None, Some(tenant_path)).await;
    // The tenant file was created in the first temp dir. Point the
    // second server at a copy next to its own machines.
    let _ = base2;
    let _ = machines2;
    plant_microvm(&machines, "owned", false, Some("acme"));
    // Re-bind is unnecessary: the first server has no tenant file.
    // Open a third plane that shares the planted store and the key.
    let shared_tenants = _dir.path().join("tenants.json");
    let (_dir3, base3, _sessions3, machines3) =
        spawn_machines("pty-tenant-live", None, Some(shared_tenants)).await;
    plant_microvm(&machines3, "owned", false, Some("acme"));
    let foreign = http
        .get(pty_stream_query(&base3, "owned", 80))
        .bearer_auth(&beta_key)
        .send()
        .await
        .unwrap();
    assert_eq!(foreign.status(), reqwest::StatusCode::FORBIDDEN);

    let (_dir4, base4, sessions4, _machines4) = spawn_machines(
        "pty-ha",
        Some(runner::ha::HaCoordinator::memory("standby-1", 30_000)),
        None,
    )
    .await;
    let ha_operator = sessions4
        .create(Some("h@x.y".to_string()), vec!["ops".to_string()])
        .await;
    let fenced = http
        .get(pty_stream_query(&base4, "box", 80))
        .bearer_auth(&ha_operator.token)
        .send()
        .await
        .unwrap();
    assert_eq!(fenced.status(), reqwest::StatusCode::CONFLICT);
}

#[cfg(unix)]
#[tokio::test]
async fn pty_stream_round_trips_ready_data_input_resize_and_takeover() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    let (_dir, base, sessions, machines) = spawn_machines("pty-mux", None, None).await;
    plant_microvm(&machines, "box", true, None);
    let listen =
        runner::sandbox::vsock::guest_listen_path(&machines.join("box").join("run").join("v.sock"));
    let guest = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        while !listen.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "mux listener never bound"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut stream = UnixStream::connect(&listen).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            stream.read_exact(&mut byte).unwrap();
            if byte[0] == b'\n' {
                break;
            }
            line.push(byte[0]);
        }
        assert!(std::str::from_utf8(&line).unwrap().contains("mux/v1"));
        let welcome = runner::guest_agent::mux::ControlMsg::Welcome {
            slot_token: "0123456789abcdef0123456789abcdef".to_string(),
            membership_gen: 1,
            panes: vec![1],
            heartbeat_ms: 30_000,
        }
        .frame(0, 0)
        .unwrap();
        stream.write_all(&welcome.encode()).unwrap();
        let data = runner::guest_agent::mux::MuxFrame {
            pane: 1,
            seq: 4,
            kind: runner::guest_agent::mux::FrameKind::Data,
            payload: b"hi".to_vec(),
        };
        stream.write_all(&data.encode()).unwrap();
        let mut saw_input = false;
        let mut saw_resize = false;
        let mut saw_take = false;
        let mut seen = Vec::new();
        for _ in 0..40 {
            let mut header = [0u8; 15];
            if let Err(err) = stream.read_exact(&mut header) {
                seen.push(format!("read-header: {err}"));
                break;
            }
            let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
            let mut rest = vec![0u8; len - 15];
            stream.read_exact(&mut rest).unwrap();
            let mut bytes = header.to_vec();
            bytes.extend_from_slice(&rest);
            let frame = runner::guest_agent::mux::MuxFrame::decode(&bytes)
                .unwrap()
                .0;
            seen.push(format!("{:?} {}", frame.kind, frame.payload.len()));
            match frame.kind {
                runner::guest_agent::mux::FrameKind::Data if frame.payload == b"abc" => {
                    saw_input = true;
                }
                runner::guest_agent::mux::FrameKind::Resize => {
                    let (cols, rows) =
                        runner::guest_agent::mux::decode_resize(&frame.payload).unwrap();
                    if cols == 100 && rows == 30 {
                        saw_resize = true;
                    }
                }
                runner::guest_agent::mux::FrameKind::Control => {
                    if let Ok(runner::guest_agent::mux::ControlMsg::Takeover { pane: 1 }) =
                        runner::guest_agent::mux::ControlMsg::decode(&frame.payload)
                    {
                        saw_take = true;
                    }
                }
                _ => {}
            }
            if saw_input && saw_resize && saw_take {
                break;
            }
        }
        (saw_input, saw_resize, saw_take, seen)
    });
    let operator = sessions
        .create(Some("o@x.y".to_string()), vec!["ops".to_string()])
        .await;
    let http = reqwest::Client::new();
    let mut res = http
        .get(pty_stream_query(&base, "box", 80))
        .bearer_auth(&operator.token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::OK);
    assert_eq!(header_str(&res, "x-accel-buffering"), "no");
    let mut body = String::new();
    let read = async {
        while !(body.contains("event: ready") && body.contains("event: data")) {
            let Some(chunk) = res.chunk().await.unwrap() else {
                break;
            };
            body.push_str(&String::from_utf8_lossy(&chunk));
        }
        body
    };
    let body = tokio::time::timeout(Duration::from_secs(8), read)
        .await
        .expect("pty sse");
    assert!(body.contains("event: ready"), "{body}");
    assert!(body.contains("aGk="), "{body}");
    let session_id = {
        let pat = "\"session_id\":\"";
        let start = body.find(pat).expect("session") + pat.len();
        let end = body[start..].find('"').unwrap();
        body[start..start + end].to_string()
    };
    let input = http
        .post(format!("{base}/api/v1/machines/box/pty/input"))
        .bearer_auth(&operator.token)
        .json(&serde_json::json!({ "session_id": session_id, "data": "abc" }))
        .send()
        .await
        .unwrap();
    assert_eq!(input.status(), reqwest::StatusCode::OK);
    let resize = http
        .post(format!("{base}/api/v1/machines/box/pty/resize"))
        .bearer_auth(&operator.token)
        .json(&serde_json::json!({ "session_id": session_id, "cols": 100, "rows": 30 }))
        .send()
        .await
        .unwrap();
    assert_eq!(resize.status(), reqwest::StatusCode::OK);
    let takeover = http
        .post(format!("{base}/api/v1/machines/box/pty/takeover"))
        .bearer_auth(&operator.token)
        .json(&serde_json::json!({ "session_id": session_id }))
        .send()
        .await
        .unwrap();
    assert_eq!(takeover.status(), reqwest::StatusCode::OK);
    let (saw_input, saw_resize, saw_take, seen) =
        tokio::task::spawn_blocking(|| guest.join().unwrap())
            .await
            .unwrap();
    assert!(saw_input, "input frame, saw {seen:?}");
    assert!(saw_resize, "resize frame");
    assert!(saw_take, "takeover frame");
}

async fn spawn_computer_use(
    tag: &str,
    ha: Option<runner::ha::HaCoordinator>,
    tenant_file: Option<std::path::PathBuf>,
) -> (
    runner::test_support::TempDir,
    String,
    std::sync::Arc<runner::control_plane::auth::SessionStore>,
    std::path::PathBuf,
    std::sync::Arc<runner::control_plane::computer_use::ComputerUseState>,
) {
    let (dir_guard, ledger) = hermetic_ledger(tag);
    let machines = dir_guard.path().join("machines");
    std::fs::create_dir_all(&machines).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let mut state = runner::control_plane::server::AppState::new(
        runner::control_plane::fleet::FleetRegistry::new(),
        runner::control_plane::auth::SessionStore::new(Duration::from_secs(60)),
        None,
        None,
        None,
        Some(ledger),
    )
    .with_machines_dir(machines.clone());
    if let Some(path) = tenant_file {
        state = state.with_tenant_file(path);
    }
    if let Some(ha) = ha {
        state = state.with_ha(ha);
    }
    let sessions = state.sessions.clone();
    let computer_use = state.computer_use.clone();
    tokio::spawn(async move { runner::control_plane::server::serve_on(listener, state).await });
    for _ in 0..50 {
        if reqwest::get(format!("{base}/health")).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    (dir_guard, base, sessions, machines, computer_use)
}

#[tokio::test]
async fn computer_use_routes_gate_auth_role_tenant_and_ha() {
    let (_dir, base, sessions, machines, _cu) = spawn_computer_use("cu-gates", None, None).await;
    let http = reqwest::Client::new();
    let missing = http
        .get(format!("{base}/api/v1/machines/box/a11y"))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), reqwest::StatusCode::UNAUTHORIZED);
    let viewer = sessions.create(Some("v@x.y".to_string()), vec![]).await;
    let viewer_res = http
        .get(format!("{base}/api/v1/machines/box/screen/stream"))
        .bearer_auth(&viewer.token)
        .send()
        .await
        .unwrap();
    assert_eq!(viewer_res.status(), reqwest::StatusCode::FORBIDDEN);

    let tenant_path = _dir.path().join("tenants.json");
    let mut tenants =
        runner::control_plane::tenants::TenantStore::open(tenant_path.clone()).unwrap();
    let (_record, beta_key) = tenants
        .create_tenant("beta", "Beta", 4, Vec::new())
        .unwrap();
    drop(tenants);
    let (_dir2, base2, _sessions2, machines2, _cu2) =
        spawn_computer_use("cu-tenant", None, Some(tenant_path)).await;
    plant_microvm(&machines2, "owned", false, Some("acme"));
    let foreign = http
        .post(format!("{base2}/api/v1/machines/owned/input"))
        .bearer_auth(&beta_key)
        .json(&serde_json::json!({
            "generation": 1,
            "actor_kind": "agent",
            "action": { "type": "click", "x": 0.0, "y": 0.0, "button": "left" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(foreign.status(), reqwest::StatusCode::FORBIDDEN);
    let _ = machines;

    let (_dir3, base3, sessions3, _machines3, _cu3) = spawn_computer_use(
        "cu-ha",
        Some(runner::ha::HaCoordinator::memory("standby-1", 30_000)),
        None,
    )
    .await;
    let operator = sessions3
        .create(Some("h@x.y".to_string()), vec!["ops".to_string()])
        .await;
    let fenced = http
        .get(format!("{base3}/api/v1/machines/box/arbitration"))
        .bearer_auth(&operator.token)
        .send()
        .await
        .unwrap();
    assert_eq!(fenced.status(), reqwest::StatusCode::CONFLICT);
}

#[tokio::test]
async fn computer_use_fences_stale_generations_and_human_takeover() {
    let (_dir, base, sessions, machines, _cu) = spawn_computer_use("cu-fence", None, None).await;
    plant_microvm(&machines, "box", false, None);
    let operator = sessions
        .create(Some("o@x.y".to_string()), vec!["ops".to_string()])
        .await;
    let http = reqwest::Client::new();
    let acquired = http
        .post(format!("{base}/api/v1/machines/box/arbitration"))
        .bearer_auth(&operator.token)
        .json(&serde_json::json!({ "action": "acquire", "actor_kind": "agent" }))
        .send()
        .await
        .unwrap();
    assert_eq!(acquired.status(), reqwest::StatusCode::OK);
    let acquired: serde_json::Value = acquired.json().await.unwrap();
    assert_eq!(acquired["generation"], 2);

    let stale = http
        .post(format!("{base}/api/v1/machines/box/input"))
        .bearer_auth(&operator.token)
        .json(&serde_json::json!({
            "generation": 1,
            "actor_kind": "agent",
            "action": { "type": "click", "x": 1.0, "y": 1.0, "button": "left" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status(), reqwest::StatusCode::CONFLICT);
    let stale: serde_json::Value = stale.json().await.unwrap();
    assert_eq!(stale["applied"], false);
    assert!(
        stale["fenced_reason"]
            .as_str()
            .unwrap()
            .contains("stale generation"),
        "{stale}"
    );

    let human = http
        .post(format!("{base}/api/v1/machines/box/arbitration"))
        .bearer_auth(&operator.token)
        .json(&serde_json::json!({ "action": "acquire", "actor_kind": "human" }))
        .send()
        .await
        .unwrap();
    assert_eq!(human.status(), reqwest::StatusCode::OK);
    let human: serde_json::Value = human.json().await.unwrap();
    let generation = human["generation"].as_u64().unwrap();
    let blocked = http
        .post(format!("{base}/api/v1/machines/box/input"))
        .bearer_auth(&operator.token)
        .json(&serde_json::json!({
            "generation": generation,
            "actor_kind": "agent",
            "action": { "type": "press_key", "key": "Esc" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), reqwest::StatusCode::CONFLICT);
    let blocked: serde_json::Value = blocked.json().await.unwrap();
    assert_eq!(blocked["applied"], false);
    assert!(
        blocked["fenced_reason"]
            .as_str()
            .unwrap()
            .contains("human takeover"),
        "{blocked}"
    );
}

#[tokio::test]
async fn screen_stream_emits_a_png_tile() {
    let (_dir, base, sessions, machines, computer_use) =
        spawn_computer_use("cu-screen", None, None).await;
    plant_microvm(&machines, "box", false, None);
    let rgba = vec![
        255u8, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 0, 0, 0, 255,
    ];
    computer_use.displays.push("box", 2, 2, &rgba).unwrap();
    let operator = sessions
        .create(Some("o@x.y".to_string()), vec!["ops".to_string()])
        .await;
    let http = reqwest::Client::new();
    let mut res = http
        .get(format!("{base}/api/v1/machines/box/screen/stream"))
        .bearer_auth(&operator.token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::OK);
    assert_eq!(header_str(&res, "x-accel-buffering"), "no");
    let mut body = String::new();
    let read = async {
        while !body.contains("event: frame") {
            let Some(chunk) = res.chunk().await.unwrap() else {
                break;
            };
            body.push_str(&String::from_utf8_lossy(&chunk));
        }
        body
    };
    let body = tokio::time::timeout(Duration::from_secs(5), read)
        .await
        .expect("screen sse");
    assert!(body.contains("event: frame"), "{body}");
    let pat = "\"png_b64\":\"";
    let start = body.find(pat).expect("png") + pat.len();
    let end = body[start..].find('"').unwrap();
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&body[start..start + end])
        .unwrap();
    assert!(bytes.starts_with(b"\x89PNG\r\n\x1a\n"), "{bytes:?}");
}

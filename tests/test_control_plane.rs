//! Control plane tests: fleet lifecycle, OIDC URL shape, and live
//! HTTP route assertions over loopback TCP (no external network).

use runner::control_plane::auth::{OidcConfig, OidcManager, SessionStore};
use runner::control_plane::fleet::{FleetRegistry, HeartbeatPayload, RunnerRegistration};
use runner::control_plane::server::{serve_on, AppState, ControlPlaneEntitlements};
use std::time::Duration;

fn registration(id: &str) -> RunnerRegistration {
    RunnerRegistration {
        runner_id: id.to_string(),
        hostname: "node-1".to_string(),
        capacity: 4,
        supported_providers: vec!["github".to_string(), "gitlab".to_string()],
        compute_units: None,
        gpu_slice_count: None,
    }
}

#[tokio::test]
async fn fleet_register_heartbeat_evict() {
    let fleet = FleetRegistry::with_ttl(Duration::from_millis(60));
    fleet.register(registration("r1")).await;
    fleet
        .heartbeat(&HeartbeatPayload {
            runner_id: "r1".to_string(),
            cpu_usage: 0.4,
            psi_pressure: 18.5,
            active_jobs: 1,
            compute_units: None,
            gpu_slice_count: None,
        })
        .await
        .unwrap();
    let active = fleet.active_runners().await;
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].psi_pressure, 18.5);
    tokio::time::sleep(Duration::from_millis(90)).await;
    assert_eq!(fleet.evict_stale().await, 1);
}

#[test]
fn oidc_login_url_has_state_nonce_and_scope() {
    let oidc = OidcManager::new(OidcConfig {
        issuer_url: "https://tenant.okta.com".to_string(),
        client_id: "cid".to_string(),
        client_secret: "sec".to_string(),
        redirect_uri: "https://runner.internal/auth/callback".to_string(),
    });
    let url = oidc.authorization_url("st-1", "n-1");
    assert!(url.contains("/oauth/authorize?"));
    assert!(url.contains("state=st-1"));
    assert!(url.contains("nonce=n-1"));
    assert!(url.contains("scope=openid%20email%20profile"));
}

/// Spawn the app on an ephemeral loopback port; returns base URL.
/// Default entitlements are COMMUNITY (fail-closed): HA/OIDC
/// routes 403; open routes stay green.
async fn spawn_app(oidc: Option<OidcManager>) -> String {
    spawn_app_entitled(oidc, ControlPlaneEntitlements::default()).await
}

/// [`spawn_app`] with caller-chosen license entitlements.
async fn spawn_app_entitled(
    oidc: Option<OidcManager>,
    entitlements: ControlPlaneEntitlements,
) -> String {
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
        SessionStore::new(Duration::from_secs(60)),
        oidc,
        Some("test-fleet-operator".to_string()),
        None,
        None,
    )
    .with_entitlements(entitlements);
    tokio::spawn(async move { serve_on(listener, state).await });
    // Wait for readiness.
    for _ in 0..50 {
        if reqwest::get(format!("{base}/health")).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    base
}

#[tokio::test]
async fn http_health_fleet_register_heartbeat() {
    let base = spawn_app(None).await;
    let http = reqwest::Client::new();

    let health: serde_json::Value = http
        .get(format!("{base}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["status"], "healthy");
    assert_eq!(health["version"], env!("CARGO_PKG_VERSION"));
    assert!(health.get("psi").is_none());
    assert!(health.get("governor").is_none());
    let unauth_summary = http
        .get(format!("{base}/api/v1/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_summary.status(), 401);
    let summary: serde_json::Value = http
        .get(format!("{base}/api/v1/health"))
        .bearer_auth("test-fleet-operator")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // PSI enrichment: live numbers on Linux, nulls where unreadable.
    assert!(summary.get("psi").is_some());
    if summary["psi"].is_object() {
        for key in ["cpu", "memory", "io"] {
            assert!(summary["psi"][key].is_number(), "{key}");
        }
        assert!(summary["governor"].is_string());
    } else {
        assert!(summary["psi"].is_null());
    }
    // Cloud count: a live number when the test host runs a daemon,
    // null otherwise (test must pass in both environments).
    assert!(summary.get("cloud_nodes_active").is_some());
    assert!(summary["cloud_nodes_active"].is_u64() || summary["cloud_nodes_active"].is_null());
    // Same duality for ledgered spend.
    assert!(summary.get("cloud_spend_usd").is_some());
    assert!(summary["cloud_spend_usd"].is_number() || summary["cloud_spend_usd"].is_null());

    let unauth_register = http
        .post(format!("{base}/api/v1/runners/register"))
        .json(&registration("r9"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_register.status(), 401);
    let unauth_fleet = http
        .get(format!("{base}/api/v1/fleet"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_fleet.status(), 401);

    let registered: serde_json::Value = http
        .post(format!("{base}/api/v1/runners/register"))
        .bearer_auth("test-fleet-operator")
        .json(&registration("r9"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(registered["runner_id"], "r9");
    let token = registered["token"].as_str().unwrap().to_string();
    assert!(!token.is_empty());

    let heartbeat = http
        .post(format!("{base}/api/v1/runners/heartbeat"))
        .bearer_auth(&token)
        .json(&HeartbeatPayload {
            runner_id: "r9".to_string(),
            cpu_usage: 0.1,
            psi_pressure: 5.0,
            active_jobs: 0,
            compute_units: None,
            gpu_slice_count: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(heartbeat.status(), 200);

    let fleet: serde_json::Value = http
        .get(format!("{base}/api/v1/fleet"))
        .bearer_auth("test-fleet-operator")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fleet["runners"].as_array().unwrap().len(), 1);

    let takeover = http
        .post(format!("{base}/api/v1/runners/register"))
        .bearer_auth("test-fleet-operator")
        .json(&registration("r9"))
        .send()
        .await
        .unwrap();
    assert_eq!(takeover.status(), 401);
    let refresh = http
        .post(format!("{base}/api/v1/runners/register"))
        .bearer_auth(&token)
        .json(&registration("r9"))
        .send()
        .await
        .unwrap();
    assert_eq!(refresh.status(), 200);

    let ghost = http
        .post(format!("{base}/api/v1/runners/heartbeat"))
        .bearer_auth("bogus")
        .json(&HeartbeatPayload {
            runner_id: "ghost".to_string(),
            cpu_usage: 0.0,
            psi_pressure: 0.0,
            active_jobs: 0,
            compute_units: None,
            gpu_slice_count: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(ghost.status(), 401);
}

#[tokio::test]
async fn auth_routes_without_oidc() {
    let licensed = ControlPlaneEntitlements {
        ha: false,
        sso: true,
    };
    let base = spawn_app_entitled(None, licensed).await;
    let http = reqwest::Client::new();
    let login = http.get(format!("{base}/auth/login")).send().await.unwrap();
    assert_eq!(login.status(), 503);
    let callback = http
        .get(format!("{base}/auth/callback"))
        .send()
        .await
        .unwrap();
    assert_eq!(callback.status(), 400);
}

#[tokio::test]
async fn community_hosts_403_ha_and_oidc_with_upgrade_hint() {
    // Closed entitlements (Community default): paid endpoints
    // 403 with an upgrade hint even for entitled role holders.
    let (base, viewer, operator, admin) = spawn_app_ha(runner::ha::HaCoordinator::disabled()).await;
    let http = reqwest::Client::new();
    let gets = [
        (format!("{base}/api/v1/ha/status"), viewer.as_str()),
        (format!("{base}/api/v1/ha/lease"), operator.as_str()),
        (format!("{base}/auth/login"), admin.as_str()),
        (format!("{base}/auth/callback"), admin.as_str()),
    ];
    for (url, token) in gets {
        let res = http.get(&url).bearer_auth(token).send().await.unwrap();
        assert_eq!(res.status(), 403, "{url}");
        let body: serde_json::Value = res.json().await.unwrap();
        assert!(body.get("error").is_some(), "{url}");
        assert!(
            body["upgrade"]
                .as_str()
                .unwrap_or_default()
                .contains("Enterprise"),
            "{url}"
        );
    }
    let promote = http
        .post(format!("{base}/api/v1/ha/promote"))
        .bearer_auth(admin.as_str())
        .json(&serde_json::json!({ "candidate_id": "node-a" }))
        .send()
        .await
        .unwrap();
    assert_eq!(promote.status(), 403);
    // Untouched open routes stay green on the same host.
    let health: serde_json::Value = http
        .get(format!("{base}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["status"], "healthy");
}

#[tokio::test]
async fn dashboard_routes_serve_embedded_html() {
    let base = spawn_app(None).await;
    let http = reqwest::Client::new();
    for path in ["/", "/dashboard"] {
        let res = http.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(res.status(), 200);
        assert_eq!(
            res.headers().get("content-type").unwrap(),
            "text/html; charset=utf-8"
        );
        let body = res.text().await.unwrap();
        assert!(
            body.contains("<title>runner fleet dashboard</title>"),
            "{path}"
        );
        // Zero external assets: no CDN, fonts, or script URLs.
        assert!(!body.contains("https://"), "{path}");
        assert!(!body.contains("http://"), "{path}");
        // Cloud badge mount point + live binding.
        assert!(body.contains("id=\"cloud\""), "{path}");
        assert!(body.contains("cloud_nodes_active"), "{path}");
        // Hardware + HA live panels and bindings.
        assert!(body.contains("Host Hardware"), "{path}");
        assert!(body.contains("id=\"hardware\""), "{path}");
        assert!(body.contains("renderHardware(evt.hardware)"), "{path}");
        assert!(
            body.contains("Memory (total / tier / commit / platform)"),
            "{path}"
        );
        assert!(body.contains("HA Lease"), "{path}");
        assert!(body.contains("id=\"ha\""), "{path}");
        assert!(body.contains("renderHa(evt.ha)"), "{path}");
    }
}

#[tokio::test]
async fn hardware_route_serves_memory_storage_and_vm_caps() {
    let (base, viewer, _, _) = spawn_app_ha(runner::ha::HaCoordinator::disabled()).await;
    let http = reqwest::Client::new();
    let body: serde_json::Value = http
        .get(format!("{base}/api/v1/hardware"))
        .bearer_auth(&viewer)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    for key in [
        "total_mb",
        "swap_total_mb",
        "numa_nodes",
        "tier",
        "commit_pct",
        "psi_some_avg10",
        "commit_charge_mb",
        "commit_limit_mb",
        "memory_pressure",
    ] {
        assert!(body["memory"].get(key).is_some(), "{body}");
    }
    assert!(body["storage"].get("filesystem").is_some(), "{body}");
    assert!(body["storage"].get("cow_native").is_some(), "{body}");
    for key in ["kvm", "userfaultfd", "ebpf", "seatbelt", "wfp"] {
        assert!(body["vm_caps"].get(key).is_some(), "{body}");
    }
    // Untouched legs still ride along.
    assert!(body.get("compute_units").is_some(), "{body}");
    assert!(body["slices"].get("xe_vf").is_some(), "{body}");
}

#[tokio::test]
async fn ha_status_reports_fence_term_deadline_and_backend() {
    let licensed = ControlPlaneEntitlements {
        ha: true,
        sso: false,
    };
    let (base, viewer, _, _) =
        spawn_app_ha_entitled(runner::ha::HaCoordinator::disabled(), licensed).await;
    let http = reqwest::Client::new();
    let body: serde_json::Value = http
        .get(format!("{base}/api/v1/ha/status"))
        .bearer_auth(&viewer)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(body["fence_term"].is_null(), "{body}");
    assert_eq!(body["local_deadline_active"], false);
    assert_eq!(body["backend_kind"], "memory");
    assert!(body.get("term").is_some(), "{body}");
}

/// App with minted per-role sessions and a caller-chosen HA
/// coordinator (solo by default: `HaCoordinator::disabled()`).
/// Default entitlements are COMMUNITY (fail-closed).
async fn spawn_app_ha(ha: runner::ha::HaCoordinator) -> (String, String, String, String) {
    spawn_app_ha_entitled(ha, ControlPlaneEntitlements::default()).await
}

/// [`spawn_app_ha`] with caller-chosen license entitlements.
async fn spawn_app_ha_entitled(
    ha: runner::ha::HaCoordinator,
    entitlements: ControlPlaneEntitlements,
) -> (String, String, String, String) {
    std::env::set_var(
        "RUNNER_AUDIT_LOG",
        std::env::temp_dir().join("runner-test-audit-sink.jsonl"),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let mut state = AppState::new(
        FleetRegistry::new(),
        SessionStore::new(Duration::from_secs(60)),
        None,
        None,
        None,
        None,
    )
    .with_entitlements(entitlements);
    state.ha = ha;
    let viewer = state
        .sessions
        .create(Some("v@x.y".to_string()), vec![])
        .await
        .token;
    let operator = state
        .sessions
        .create(Some("o@x.y".to_string()), vec!["operator".to_string()])
        .await
        .token;
    let admin = state
        .sessions
        .create(Some("a@x.y".to_string()), vec!["admin".to_string()])
        .await
        .token;
    tokio::spawn(async move { serve_on(listener, state).await });
    for _ in 0..50 {
        if reqwest::get(format!("{base}/health")).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    (base, viewer, operator, admin)
}

#[tokio::test]
async fn lease_endpoints_gate_rbac_and_cas_conflict() {
    let licensed = ControlPlaneEntitlements {
        ha: true,
        sso: false,
    };
    let (base, viewer, operator, admin) =
        spawn_app_ha_entitled(runner::ha::HaCoordinator::disabled(), licensed).await;
    let http = reqwest::Client::new();
    let endpoint = format!("{base}/api/v1/ha/lease");
    // Missing bearer → 401; viewer → 403 (operator floor).
    assert_eq!(http.get(&endpoint).send().await.unwrap().status(), 401);
    assert_eq!(
        http.get(&endpoint)
            .bearer_auth(&viewer)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        http.post(&endpoint)
            .bearer_auth(&viewer)
            .json(&serde_json::json!({ "expected_term": 0, "now_ms": 0 }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        http.post(&endpoint)
            .bearer_auth(&operator)
            .json(&serde_json::json!({ "expected_term": 0, "now_ms": 0 }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    // Fresh store reads term 0 with an empty holder.
    let pair: serde_json::Value = http
        .get(&endpoint)
        .bearer_auth(&operator)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pair["lease"]["term"], 0);
    // Commit term 1 as a live primary.
    let now_ms = runner::ha::unix_ms();
    let committed: serde_json::Value = http
        .post(&endpoint)
        .bearer_auth(&admin)
        .json(&serde_json::json!({
            "expected_term": 0,
            "lease": { "term": 1, "holder_id": "node-a", "role": "active",
                       "leased_until_ms": now_ms + 60_000 },
            "now_ms": now_ms,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(committed["lease"]["holder_id"], "node-a");
    // Stale basis → 409 with the machine-readable legs.
    let stale = http
        .post(&endpoint)
        .bearer_auth(&admin)
        .json(&serde_json::json!({
            "expected_term": 0,
            "lease": { "term": 1, "holder_id": "node-b", "role": "active",
                       "leased_until_ms": now_ms + 60_000 },
            "now_ms": now_ms,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status(), 409);
    let stale: serde_json::Value = stale.json().await.unwrap();
    assert_eq!(stale["code"], "stale_term");
    assert_eq!(stale["have"], 1);
    assert_eq!(stale["got"], 0);
    // Live foreign holder at the current term → 409.
    let foreign = http
        .post(&endpoint)
        .bearer_auth(&admin)
        .json(&serde_json::json!({
            "expected_term": 1,
            "lease": { "term": 2, "holder_id": "node-b", "role": "active",
                       "leased_until_ms": now_ms + 60_000 },
            "now_ms": now_ms,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(foreign.status(), 409);
    let foreign: serde_json::Value = foreign.json().await.unwrap();
    assert_eq!(foreign["code"], "foreign_holder");
    assert_eq!(foreign["holder"], "node-a");
}

#[tokio::test]
async fn mutation_endpoints_gate_rbac_then_ha_then_daemon() {
    let (solo, viewer, operator, admin) = spawn_app_ha(runner::ha::HaCoordinator::disabled()).await;
    let (fenced, fenced_viewer, fenced_operator, fenced_admin) =
        spawn_app_ha(runner::ha::HaCoordinator::memory("standby-1", 60_000)).await;
    let http = reqwest::Client::new();
    // Every mutation: anonymous → 401, viewer → 403.
    let mutations = [
        (format!("{solo}/api/v1/nodes/n1/drain"), true),
        (format!("{solo}/api/v1/nodes/n1/undrain"), false),
        (format!("{solo}/api/v1/policy/selection"), true),
        (format!("{solo}/api/v1/cloud/i-1/terminate"), false),
        (format!("{solo}/api/v1/cloud/purge"), false),
    ];
    for (url, has_body) in &mutations {
        let mut anonymous = http.post(url);
        let mut viewed = http.post(url).bearer_auth(&viewer);
        if *has_body {
            anonymous = anonymous.json(&serde_json::json!({}));
            viewed = viewed.json(&serde_json::json!({}));
        }
        assert_eq!(anonymous.send().await.unwrap().status(), 401, "{url}");
        assert_eq!(viewed.send().await.unwrap().status(), 403, "{url}");
    }
    // Admin-only mutations refuse operators.
    let policy = http
        .post(format!("{solo}/api/v1/policy/selection"))
        .bearer_auth(&operator)
        .json(&serde_json::json!({ "policy": "best-fit" }))
        .send()
        .await
        .unwrap();
    assert_eq!(policy.status(), 403);
    let purge = http
        .post(format!("{solo}/api/v1/cloud/purge"))
        .bearer_auth(&operator)
        .send()
        .await
        .unwrap();
    assert_eq!(purge.status(), 403);
    // Auth precedes the HA gate: anonymous and viewer calls
    // fail 401/403 even against the fenced standby.
    for url in [
        format!("{fenced}/api/v1/nodes/n1/drain"),
        format!("{fenced}/api/v1/nodes/n1/undrain"),
        format!("{fenced}/api/v1/policy/selection"),
        format!("{fenced}/api/v1/cloud/i-1/terminate"),
        format!("{fenced}/api/v1/cloud/purge"),
    ] {
        assert_eq!(
            http.post(&url)
                .json(&serde_json::json!({}))
                .send()
                .await
                .unwrap()
                .status(),
            401,
            "{url}"
        );
        assert_eq!(
            http.post(&url)
                .bearer_auth(&fenced_viewer)
                .json(&serde_json::json!({}))
                .send()
                .await
                .unwrap()
                .status(),
            403,
            "{url}"
        );
    }
    // Standby coordinators fence every mutation with 409.
    let fenced_calls = [
        http.post(format!("{fenced}/api/v1/nodes/n1/drain"))
            .bearer_auth(&fenced_operator)
            .json(&serde_json::json!({ "reason": "x" })),
        http.post(format!("{fenced}/api/v1/nodes/n1/undrain"))
            .bearer_auth(&fenced_operator),
        http.post(format!("{fenced}/api/v1/policy/selection"))
            .bearer_auth(&fenced_admin)
            .json(&serde_json::json!({ "policy": "best-fit" })),
        http.post(format!("{fenced}/api/v1/cloud/i-1/terminate"))
            .bearer_auth(&fenced_operator),
        http.post(format!("{fenced}/api/v1/cloud/purge"))
            .bearer_auth(&fenced_admin),
    ];
    for call in fenced_calls {
        assert_eq!(call.send().await.unwrap().status(), 409);
    }
    // Solo mode passes the gate and reaches the (absent) daemon.
    let drain = http
        .post(format!("{solo}/api/v1/nodes/n1/drain"))
        .bearer_auth(&operator)
        .json(&serde_json::json!({ "reason": "x" }))
        .send()
        .await
        .unwrap();
    assert_eq!(drain.status(), 503);
    let undrain = http
        .post(format!("{solo}/api/v1/nodes/n1/undrain"))
        .bearer_auth(&operator)
        .send()
        .await
        .unwrap();
    assert_eq!(undrain.status(), 503);
    let purge = http
        .post(format!("{solo}/api/v1/cloud/purge"))
        .bearer_auth(&admin)
        .send()
        .await
        .unwrap();
    assert_eq!(purge.status(), 503);
}

#[tokio::test]
async fn health_exposes_summaries_but_never_fleet_detail() {
    let (base, viewer, _, _) = spawn_app_ha(runner::ha::HaCoordinator::disabled()).await;
    let raw = reqwest::get(format!("{base}/health"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let health: serde_json::Value = serde_json::from_str(&raw).unwrap();
    // Unauthenticated /health stays minimal.
    assert_eq!(health["status"], "healthy");
    assert!(health.get("version").is_some());
    for key in [
        "psi",
        "governor",
        "cloud_nodes_active",
        "cloud_spend_usd",
        "cache",
    ] {
        assert!(health.get(key).is_none(), "unexpected {key}");
    }
    let summary: serde_json::Value = reqwest::Client::new()
        .get(format!("{base}/api/v1/health"))
        .bearer_auth(&viewer)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    for key in [
        "version",
        "psi",
        "governor",
        "cloud_nodes_active",
        "cloud_spend_usd",
        "cache",
    ] {
        assert!(summary.get(key).is_some(), "missing {key}");
    }
    // Unauthenticated endpoint: fleet detail must never appear,
    // neither as keys nor nested inside any value. (`cloud` is
    // matched as an exact key so the summary scalars
    // `cloud_nodes_active` / `cloud_spend_usd` still pass.)
    for leaked in [
        "wan_peers",
        "drained_nodes",
        "gpu_devices",
        "selection_policy",
        "\"cloud\":",
        "public_key",
        "endpoint",
    ] {
        assert!(!raw.contains(leaked), "leaks {leaked}: {raw}");
    }
}

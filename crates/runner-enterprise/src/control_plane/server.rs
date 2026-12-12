//! Embedded Axum control plane: fleet API + OIDC login.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Json};
use axum::routing::{get, post};
use runner_sandbox::oci::cache;
use serde::Deserialize;

use super::auth::{grant_expired, Grant, OidcManager, Role, SessionStore};
use super::fleet::{FleetRegistry, HeartbeatPayload, RunnerRegistration};

/// Shared server state (cloneable handle).
#[derive(Clone)]
pub struct AppState {
    pub fleet: Arc<FleetRegistry>,
    pub sessions: Arc<SessionStore>,
    pub oidc: Option<Arc<OidcManager>>,
    /// Pre-shared local-console bearer (grants Admin when matched).
    pub local_token: Option<String>,
    /// OCI cache root override (custom container cache dirs);
    /// `None` reads the default location.
    pub cache_dir: Option<PathBuf>,
    /// Audit trail override (tests pin a hermetic file);
    /// `None` writes the default trail.
    pub audit_log: Option<PathBuf>,
    /// Memoized OCI summary + stamp (shared across viewer ticks).
    pub oci_memo: Arc<Mutex<Option<(Instant, cache::CacheSummary)>>>,
    /// When false, `GET /metrics` is not served.
    pub prometheus_enabled: bool,
    /// Fenced HA lease. Disabled coordinators reject mutations.
    pub ha: crate::ha::HaCoordinator,
    /// Shared CAS lease register behind `/api/v1/ha/lease`: the
    /// NFS-free meeting point for HTTP-backend coordinators.
    pub ha_leases: std::sync::Arc<HaLeaseStore>,
    /// Fleet policy file for chargeback budgets. `None` is permissive.
    pub fleet_policy: Option<PathBuf>,
    /// Chargeback ledger file. `None` is an empty ledger.
    pub chargeback_ledger: Option<PathBuf>,
}

impl AppState {
    pub fn new(
        fleet: FleetRegistry,
        sessions: SessionStore,
        oidc: Option<OidcManager>,
        local_token: Option<String>,
        cache_dir: Option<PathBuf>,
        audit_log: Option<PathBuf>,
    ) -> Self {
        Self {
            fleet: Arc::new(fleet),
            sessions: Arc::new(sessions),
            oidc: oidc.map(Arc::new),
            local_token,
            cache_dir,
            audit_log,
            oci_memo: Arc::new(Mutex::new(None)),
            prometheus_enabled: true,
            ha: crate::ha::HaCoordinator::disabled(),
            ha_leases: std::sync::Arc::new(HaLeaseStore::default()),
            fleet_policy: None,
            chargeback_ledger: None,
        }
    }

    pub fn with_prometheus(mut self, enabled: bool) -> Self {
        self.prometheus_enabled = enabled;
        self
    }

    pub fn with_ha(mut self, ha: crate::ha::HaCoordinator) -> Self {
        self.ha = ha;
        self
    }

    pub fn with_chargeback(
        mut self,
        fleet_policy: Option<PathBuf>,
        chargeback_ledger: Option<PathBuf>,
    ) -> Self {
        self.fleet_policy = fleet_policy;
        self.chargeback_ledger = chargeback_ledger;
        self
    }
}

async fn health() -> impl IntoResponse {
    // PSI is best-effort: containers without /proc/pressure still
    // report healthy with null gauges.
    let snapshot = runner_core::governor::psi::read_snapshot().ok();
    let psi = snapshot.map(|s| {
        serde_json::json!({
            "cpu": s.cpu.some.avg10,
            "memory": s.memory.some.avg10,
            "io": s.io.full.avg10,
        })
    });
    let governor = snapshot.map(|s| match s.cpu_pressure() {
        runner_core::governor::psi::PressureLevel::Normal => "normal",
        runner_core::governor::psi::PressureLevel::Warning => "warning",
        runner_core::governor::psi::PressureLevel::Critical => "critical",
    });
    // Cloud stats are best-effort: the daemon owns cloud nodes, and
    // this server may run on a host without one (nulls, still healthy).
    let (cloud_nodes_active, cloud_spend_usd) = cloud_stats().await;
    let cache = cache_stats().await;
    // Unauthenticated by design: summary scalars only. Fleet
    // detail (peers, drains, GPUs, policy, cloud nodes) rides
    // the authenticated event stream, never this endpoint.
    Json(serde_json::json!({
        "status": "healthy",
        "version": env!("CARGO_PKG_VERSION"),
        "psi": psi,
        "governor": governor,
        "cloud_nodes_active": cloud_nodes_active,
        "cloud_spend_usd": cloud_spend_usd,
        "cache": cache,
    }))
}

/// Daemon LAN-cache stats over IPC (`None` when the daemon or the
/// cache proxy is unreachable).
async fn cache_stats() -> Option<serde_json::Value> {
    ipc_result("cache_stats").await
}

/// Daemon cloud stats over the local IPC socket: active node count +
/// ledgered month spend (both `None` when unreachable).
async fn cloud_stats() -> (Option<usize>, Option<f64>) {
    let Some(result) = ipc_result("cloud_list").await else {
        return (None, None);
    };
    let count = result
        .get("nodes")
        .and_then(|n| n.as_array())
        .map(|nodes| nodes.len());
    // A ledger error means spend is unknown, not zero.
    if result.get("spend_error").and_then(|e| e.as_str()).is_some() {
        return (count, None);
    }
    let spend = result.get("spend_usd").and_then(|s| s.as_f64());
    (count, spend)
}

/// Embedded fleet dashboard (single file, zero external assets).
const DASHBOARD_HTML: &str = include_str!("dashboard.html");

async fn dashboard() -> impl IntoResponse {
    Html(DASHBOARD_HTML)
}

async fn fleet_inventory(State(state): State<AppState>) -> impl IntoResponse {
    Json(serde_json::json!({ "runners": state.fleet.active_runners().await }))
}

fn require_ha_active(state: &AppState) -> Result<(), Box<axum::response::Response>> {
    match state.ha.require_active(crate::ha::unix_ms()) {
        Ok(()) => Ok(()),
        Err(reject) => Err(Box::new(ha_conflict(reject))),
    }
}

async fn register_runner(
    State(state): State<AppState>,
    Json(registration): Json<RunnerRegistration>,
) -> axum::response::Response {
    if let Err(response) = require_ha_active(&state) {
        return *response;
    }
    if registration.runner_id.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "runner_id must not be empty" })),
        )
            .into_response();
    }
    let token = match state.fleet.try_register(registration.clone()).await {
        Ok(token) => token,
        Err(err) => {
            audit_mutation(
                state.audit_log.as_ref(),
                crate::audit::LogLevel::Warn,
                format!(
                    "register runner '{}' refused: {err}",
                    registration.runner_id
                ),
            )
            .await;
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": err })),
            )
                .into_response();
        }
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({ "runner_id": registration.runner_id, "token": token })),
    )
        .into_response()
}

async fn runner_heartbeat(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(payload): Json<HeartbeatPayload>,
) -> axum::response::Response {
    if let Err(response) = require_ha_active(&state) {
        return *response;
    }
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if !state.fleet.authenticate(&payload.runner_id, token).await {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "bad or missing bearer token" })),
        )
            .into_response();
    }
    match state.fleet.heartbeat(&payload).await {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response(),
        Err(e) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response(),
    }
}

async fn auth_login(State(state): State<AppState>) -> impl IntoResponse {
    match &state.oidc {
        Some(oidc) => {
            let oidc = oidc.clone();
            let state_token = super::auth::random_hex(16);
            let nonce = super::auth::random_hex(16);
            state.sessions.remember_state(state_token.clone()).await;
            let url = oidc.authorization_url(&state_token, &nonce);
            (
                StatusCode::FOUND,
                [(axum::http::header::LOCATION, url)],
                String::new(),
            )
                .into_response()
        }
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "oidc not configured" })),
        )
            .into_response(),
    }
}

async fn auth_callback(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let (Some(code), Some(oauth_state)) =
        (params.get("code").cloned(), params.get("state").cloned())
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "missing code/state" })),
        )
            .into_response();
    };
    if !state.sessions.take_state(&oauth_state).await {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "unknown or replayed state" })),
        )
            .into_response();
    }
    let Some(oidc) = &state.oidc else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "oidc not configured" })),
        )
            .into_response();
    };
    let (id_token, _access) = match oidc.exchange_code(&code).await {
        Ok(tokens) => tokens,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({ "error": e })),
            )
                .into_response();
        }
    };
    let claims = match oidc.verify_id_token(&id_token).await {
        Ok(claims) => claims,
        Err(e) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": e })),
            )
                .into_response();
        }
    };
    let session = state
        .sessions
        .create_with_sub(
            claims.email.clone(),
            claims.groups,
            Some(claims.sub.clone()),
        )
        .await;
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "token": session.token,
            "email": session.email,
            "role": session.role,
        })),
    )
        .into_response()
}

/// Authorize one control-plane request: the pre-shared local
/// token grants a never-expiring Admin grant; otherwise a live
/// session must satisfy `min`. Missing or unknown credentials →
/// 401; a valid but under-privileged session → 403.
async fn authorize(
    headers: &axum::http::HeaderMap,
    state: &AppState,
    min: Role,
) -> Result<Grant, Box<axum::response::Response>> {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or("");
    // Empty local tokens never match, so an absent bearer can
    // never equal an absent secret.
    if let Some(local) = &state.local_token {
        if !local.is_empty() && token == local {
            return Ok(Grant {
                role: Role::Admin,
                actor: None,
                expires_at: None,
            });
        }
    }
    let session = match state.sessions.validate(token).await {
        Some(session) => session,
        None => {
            return Err(Box::new(
                (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({ "error": "bad or missing bearer token" })),
                )
                    .into_response(),
            ));
        }
    };
    let allowed = match min {
        Role::Viewer => true,
        Role::Operator => session.role.can_operate(),
        Role::Admin => session.role.can_admin(),
    };
    if !allowed {
        let need = match min {
            Role::Viewer => "viewer",
            Role::Operator => "operator",
            Role::Admin => "admin",
        };
        return Err(Box::new(
            (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": format!("{need} role required") })),
            )
                .into_response(),
        ));
    }
    Ok(Grant {
        role: session.role,
        actor: session.actor(),
        expires_at: Some(session.expires_at),
    })
}

/// Caller identity for audit messages (`None` email and the
/// local console token both read as the local console).
fn actor_display(grant: &Grant) -> String {
    let who = grant.actor.as_deref().unwrap_or("local console");
    let role = match grant.role {
        Role::Viewer => "viewer",
        Role::Operator => "operator",
        Role::Admin => "admin",
    };
    format!("{who} [{role}]")
}

/// Append one control-plane mutation to the tamper-evident trail
/// (explicit path, else the default). Fail-open and loud: audit
/// must never block console mutations, so an unwritable trail
/// reports to stderr instead. Opens fresh per call so concurrent
/// CLI writers are picked up; a process-wide mutex serializes
/// open-append pairs so simultaneous mutations can't fork the
/// chain (cross-process same-millisecond interleavings remain a
/// pre-existing multi-writer limitation shared with every CLI
/// appender, not introduced here).
async fn audit_mutation(
    audit_log: Option<&PathBuf>,
    level: crate::audit::LogLevel,
    message: String,
) {
    let path = match audit_log {
        Some(path) => path.clone(),
        None => match crate::audit::default_audit_path() {
            Some(path) => path,
            None => {
                eprintln!("runner: audit trail has no path; skipping record");
                return;
            }
        },
    };
    // Full-history replay off the async runtime; the mutex holds
    // across open-append so simultaneous mutations can't fork.
    let wrote = tokio::task::spawn_blocking(move || {
        use std::sync::LazyLock;
        static WRITE_LOCK: LazyLock<std::sync::Mutex<()>> =
            LazyLock::new(|| std::sync::Mutex::new(()));
        let _held = lock_mutex(&WRITE_LOCK);
        match crate::audit::AuditLog::open(&path) {
            Ok(mut log) => {
                log.append(level, "console", &message);
            }
            Err(e) => {
                eprintln!("runner: audit trail unwritable ({}): {e}", path.display());
            }
        }
    })
    .await;
    if let Err(e) = wrote {
        eprintln!("runner: audit task failed: {e}");
    }
}

/// Fill a Prometheus snapshot from a daemon IPC `snapshot` result and
/// a cache-stats object. A missing daemon yields zeros, including
/// `mesh_peers` (that gauge is `wan_peers.len()` only when IPC answers).
fn metrics_snapshot_from(
    ipc: Option<&serde_json::Value>,
    cache: Option<&serde_json::Value>,
    governor_cpu_ratio: f64,
) -> runner_telemetry::MetricsSnapshot {
    let metric = |name: &str| {
        ipc.and_then(|value| value.get("metrics"))
            .and_then(|value| value.get(name))
            .and_then(|value| value.as_u64())
            .unwrap_or(0)
    };
    let cache_u64 = |name: &str| {
        cache
            .and_then(|value| value.get(name))
            .and_then(|value| value.as_u64())
            .unwrap_or(0)
    };
    let hist = |name: &str| {
        let Some(value) = ipc
            .and_then(|snap| snap.get("metrics"))
            .and_then(|metrics| metrics.get(name))
        else {
            return runner_telemetry::LatencyHistogram::default();
        };
        let mut buckets = [0u64; 7];
        if let Some(raw) = value.get("buckets").and_then(|item| item.as_array()) {
            for (index, bucket) in raw.iter().take(7).enumerate() {
                buckets[index] = bucket.as_u64().unwrap_or(0);
            }
        }
        runner_telemetry::LatencyHistogram {
            buckets,
            count: value
                .get("count")
                .and_then(|item| item.as_u64())
                .unwrap_or(0),
            sum_secs: value
                .get("sum_secs")
                .and_then(|item| item.as_f64())
                .unwrap_or(0.0),
        }
    };
    let mesh_peers = ipc
        .and_then(|value| value.get("wan_peers"))
        .and_then(|value| value.as_array())
        .map(|peers| peers.len() as u64)
        .unwrap_or(0);
    runner_telemetry::MetricsSnapshot {
        jobs_completed: metric("jobs_completed"),
        jobs_failed: metric("jobs_failed"),
        cache_hits: cache_u64("hits"),
        cache_misses: cache_u64("misses"),
        cache_bytes: cache_u64("size_bytes"),
        cas_puts: cache_u64("cas_puts"),
        cas_gets: cache_u64("cas_gets"),
        governor_cpu_ratio,
        governor_vram_bytes: metric("governor_vram_bytes"),
        mesh_peers,
        queue_wait: hist("queue_wait"),
        sandbox_start: hist("sandbox_start"),
        cas_op: hist("cas_op"),
        ..runner_telemetry::MetricsSnapshot::default()
    }
}

/// Prometheus text exposition (Viewer+). Disabled servers answer 404
/// before any snapshot work.
async fn prometheus_metrics(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    if !state.prometheus_enabled {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "prometheus metrics disabled" })),
        )
            .into_response();
    }
    if let Err(response) = authorize(&headers, &state, Role::Viewer).await {
        return *response;
    }
    let (ipc, cache) = tokio::join!(ipc_result("snapshot"), cache_stats());
    let governor_cpu_ratio = runner_core::governor::psi::read_snapshot()
        .map(|psi| psi.cpu.some.avg10 / 100.0)
        .unwrap_or(0.0);
    let snapshot = metrics_snapshot_from(ipc.as_ref(), cache.as_ref(), governor_cpu_ratio);
    let body = runner_telemetry::render_prometheus_metrics(&snapshot);
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

/// Authenticated caller's role + identity (Viewer+): lets the
/// console enable only the actions this grant may take.
async fn whoami(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    match authorize(&headers, &state, Role::Viewer).await {
        Ok(grant) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "role": grant.role,
                "email": grant.actor,
            })),
        )
            .into_response(),
        Err(response) => *response,
    }
}

/// Daemon IPC call budget: a hung daemon degrades one source
/// to null instead of stalling the whole event.
const IPC_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(250);

/// Daemon proxy failure, classified for HTTP mapping.
enum ProxyError {
    /// Socket missing, timed out, or otherwise silent.
    Unreachable,
    /// The daemon answered with an error message.
    Daemon(String),
}

/// Proxy one daemon call within budget: the result value or the
/// classified failure (callers map to HTTP).
async fn proxy_ipc(
    method: &str,
    params: Option<serde_json::Value>,
) -> Result<serde_json::Value, ProxyError> {
    let sock = runner_core::ipc::resolve_sock_path();
    let call = runner_core::ipc::ipc_call_with(&sock, method, params);
    let Ok(Ok(res)) = tokio::time::timeout(IPC_TIMEOUT, call).await else {
        return Err(ProxyError::Unreachable);
    };
    if res.get("error").is_some() {
        let message = res
            .get("error")
            .and_then(|error| error.get("message"))
            .and_then(|message| message.as_str())
            .unwrap_or("daemon error")
            .to_string();
        return Err(ProxyError::Daemon(message));
    }
    res.get("result")
        .cloned()
        .ok_or(ProxyError::Daemon("daemon returned no result".to_string()))
}

/// Daemon IPC result value (`None` when the daemon is
/// unreachable, slow, or reports an error).
async fn ipc_result(method: &str) -> Option<serde_json::Value> {
    proxy_ipc(method, None).await.ok()
}

/// Additive fleet fields shared by `/health` and the metrics
/// stream: every leg is null when its source is unreachable.
struct FleetAdditives {
    selection_policy: serde_json::Value,
    gpu_devices: serde_json::Value,
    wan_peers: serde_json::Value,
    drained_nodes: serde_json::Value,
    cloud: serde_json::Value,
}

/// Project fleet fields out of one `snapshot` result plus a
/// `cloud_list` fetch. Callers pass the snapshot they already
/// hold so no path pays for it twice.
async fn fleet_additives(snapshot: &Option<serde_json::Value>) -> FleetAdditives {
    let leg = |key: &str| {
        snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.get(key))
            .cloned()
            .unwrap_or(serde_json::Value::Null)
    };
    let cloud = match ipc_result("cloud_list").await {
        Some(list) => {
            // A ledger error means spend is unknown, not zero.
            let spend_error = list
                .get("spend_error")
                .and_then(|error| error.as_str())
                .is_some();
            let spend_usd = if spend_error {
                serde_json::Value::Null
            } else {
                list.get("spend_usd")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null)
            };
            serde_json::json!({
                "nodes": list.get("nodes").cloned().unwrap_or(serde_json::Value::Null),
                "spend_usd": spend_usd,
                "spend_cap_usd": list.get("max_monthly_spend_usd").cloned().unwrap_or(serde_json::Value::Null),
            })
        }
        None => serde_json::Value::Null,
    };
    // Peer records carry WireGuard key material and endpoints:
    // the stream projects each entry down to the console-safe
    // display keys, dropping everything else.
    let wan_peers = match leg("wan_peers") {
        serde_json::Value::Array(peers) => serde_json::Value::Array(
            peers
                .iter()
                .map(|peer| {
                    serde_json::json!({
                        "node_id": peer.get("node_id").cloned().unwrap_or(serde_json::Value::Null),
                        "status": peer.get("status").cloned().unwrap_or(serde_json::Value::Null),
                        "max_cores": peer.get("max_cores").cloned().unwrap_or(serde_json::Value::Null),
                        "gpu_skus": peer.get("gpu_skus").cloned().unwrap_or(serde_json::Value::Null),
                        "gpu_count": peer.get("gpu_count").cloned().unwrap_or(serde_json::Value::Null),
                    })
                })
                .collect(),
        ),
        other => other,
    };
    FleetAdditives {
        selection_policy: leg("selection_policy"),
        gpu_devices: leg("gpu_devices"),
        wan_peers,
        drained_nodes: leg("drained_nodes"),
        cloud,
    }
}

/// Proxy one daemon mutation: 503 when the daemon is silent, 502
/// on daemon errors, the result JSON on success. Every outcome is
/// audit-logged; `action` names the mutation for the trail.
async fn proxy_mutation(
    state: &AppState,
    who: &str,
    action: String,
    method: &str,
    params: Option<serde_json::Value>,
) -> axum::response::Response {
    match proxy_ipc(method, params).await {
        Err(ProxyError::Unreachable) => {
            audit_mutation(
                state.audit_log.as_ref(),
                crate::audit::LogLevel::Error,
                format!("{action} by {who}: daemon unreachable"),
            )
            .await;
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "error": "daemon unreachable" })),
            )
                .into_response()
        }
        Err(ProxyError::Daemon(message)) => {
            audit_mutation(
                state.audit_log.as_ref(),
                crate::audit::LogLevel::Error,
                format!("{action} by {who}: daemon error: {message}"),
            )
            .await;
            (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({ "error": message })),
            )
                .into_response()
        }
        Ok(result) => {
            audit_mutation(
                state.audit_log.as_ref(),
                crate::audit::LogLevel::Info,
                format!("{action} by {who}"),
            )
            .await;
            (StatusCode::OK, Json(result)).into_response()
        }
    }
}

/// One metrics snapshot: PSI pressure, governor weights, active
/// jobs, OCI cache stats, swarm sessions. Every daemon-owned
/// source is best-effort (null when unreachable); the local OCI
/// cache always summarizes, even when empty.
async fn metrics_payload(state: &AppState) -> serde_json::Value {
    let psi = runner_core::governor::psi::read_snapshot().ok().map(|s| {
        serde_json::json!({
            "cpu": s.cpu.some.avg10,
            "memory": s.memory.some.avg10,
            "io": s.io.full.avg10,
        })
    });
    let snapshot = ipc_result("snapshot").await;
    let governor = snapshot.as_ref().map(|s| {
        serde_json::json!({
            "weight": s.get("weight"),
            "slots": s.get("slots"),
            "in_flight": s.get("in_flight"),
            "queue_depth": s.get("queue_depth"),
        })
    });
    let jobs = snapshot.as_ref().and_then(|s| s.get("jobs").cloned());
    let swarms = ipc_result("swarm_list")
        .await
        .and_then(|v| v.get("swarms").cloned());
    let oci_cache = tokio::time::timeout(OCI_SUMMARY_TIMEOUT, oci_summary_cached(state))
        .await
        .unwrap_or_default();
    let ts_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let fleet = fleet_additives(&snapshot).await;
    serde_json::json!({
        "ts_secs": ts_secs,
        "psi": psi,
        "governor": governor,
        "jobs": jobs,
        "oci_cache": {
            "images": oci_cache.images,
            "layers": oci_cache.layers,
            "present_layers": oci_cache.present_layers,
            "size_bytes": oci_cache.size_bytes,
        },
        "swarms": swarms,
        "selection_policy": fleet.selection_policy,
        "gpu_devices": fleet.gpu_devices,
        "wan_peers": fleet.wan_peers,
        "drained_nodes": fleet.drained_nodes,
        "cloud": fleet.cloud,
    })
}

/// Metrics tick: sub-second live feel without hammering the
/// daemon IPC socket.
const METRICS_INTERVAL: std::time::Duration = std::time::Duration::from_millis(500);

/// OCI summary freshness: disk scans are shared across viewers
/// instead of repeating on every tick.
const OCI_MEMO_TTL: std::time::Duration = std::time::Duration::from_secs(2);

/// OCI summary budget per tick: slow scans degrade to zeros
/// instead of silencing the stream (same value as the daemon
/// IPC budget, independently tunable).
const OCI_SUMMARY_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(250);

/// Lock a poison-tolerant mutex (a panicked holder must not wedge
/// metrics for the rest of the process).
fn lock_mutex<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

/// OCI cache summary for this server's cache root, memoized per
/// state (2s TTL): every viewer tick reads the memo and disk is
/// scanned only once it goes stale. The guard is never held
/// across IO or await; slow scans run off the async runtime
/// (a panicking scan degrades to zeros, never aborts ticks).
async fn oci_summary_cached(state: &AppState) -> cache::CacheSummary {
    if let Some((at, summary)) = lock_mutex(&state.oci_memo).clone() {
        if at.elapsed() < OCI_MEMO_TTL {
            return summary;
        }
    }
    let memo = state.oci_memo.clone();
    let dir = state.cache_dir.clone();
    tokio::task::spawn_blocking(move || {
        let fresh = match &dir {
            Some(dir) => cache::cache_summary_at(dir),
            None => cache::cache_summary(),
        };
        *lock_mutex(&memo) = Some((Instant::now(), fresh.clone()));
        fresh
    })
    .await
    .unwrap_or_default()
}

/// Real-time metrics SSE (Viewer+): one JSON event every
/// 500ms, first tick immediate. Unreachable sources surface
/// as nulls, never break the stream; a lapsed session ends it
/// (the per-run local token never lapses).
async fn metrics_stream(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    let grant = match authorize(&headers, &state, Role::Viewer).await {
        Ok(grant) => grant,
        Err(response) => return *response,
    };
    let events = futures_util::stream::unfold(
        (
            tokio::time::interval(METRICS_INTERVAL),
            grant.expires_at,
            state.clone(),
        ),
        |(mut ticker, expires_at, state)| async move {
            // Sessions lapse mid-stream: end the stream rather
            // than serve a dead credential's metrics. Checked both
            // before and after collection, so a grant lapsing
            // during a slow tick emits nothing fresh.
            if grant_expired(expires_at, Instant::now()) {
                return None;
            }
            ticker.tick().await;
            let payload = metrics_payload(&state).await;
            if grant_expired(expires_at, Instant::now()) {
                return None;
            }
            let event = axum::response::sse::Event::default()
                .json_data(payload)
                .unwrap_or_else(|_| axum::response::sse::Event::default().comment("encode error"));
            Some((Ok::<_, axum::Error>(event), (ticker, expires_at, state)))
        },
    );
    axum::response::Sse::new(events).into_response()
}

/// Drain one WAN peer by node id (Operator+): new jobs avoid
/// it until undrained. Optional JSON `{ "reason" }` is recorded
/// with the mark; a silent daemon 503s.
async fn drain_node(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(node_id): axum::extract::Path<String>,
    body: Option<Json<serde_json::Value>>,
) -> axum::response::Response {
    let grant = match authorize(&headers, &state, Role::Operator).await {
        Ok(grant) => grant,
        Err(response) => return *response,
    };
    if let Err(response) = require_ha_active(&state) {
        return *response;
    }
    if node_id.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "node id must not be empty" })),
        )
            .into_response();
    }
    let who = actor_display(&grant);
    let reason = body
        .as_ref()
        .and_then(|body| body.get("reason"))
        .and_then(|reason| reason.as_str())
        .unwrap_or("")
        .to_string();
    let params = serde_json::json!({ "node_id": node_id, "reason": reason });
    proxy_mutation(
        &state,
        &who,
        format!("drain node '{node_id}'"),
        "drain",
        Some(params),
    )
    .await
}

async fn undrain_node(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(node_id): axum::extract::Path<String>,
) -> axum::response::Response {
    let grant = match authorize(&headers, &state, Role::Operator).await {
        Ok(grant) => grant,
        Err(response) => return *response,
    };
    if let Err(response) = require_ha_active(&state) {
        return *response;
    }
    if node_id.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "node id must not be empty" })),
        )
            .into_response();
    }
    let who = actor_display(&grant);
    let params = serde_json::json!({ "node_id": node_id });
    proxy_mutation(
        &state,
        &who,
        format!("undrain node '{node_id}'"),
        "undrain",
        Some(params),
    )
    .await
}

async fn set_selection(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> axum::response::Response {
    let grant = match authorize(&headers, &state, Role::Admin).await {
        Ok(grant) => grant,
        Err(response) => return *response,
    };
    if let Err(response) = require_ha_active(&state) {
        return *response;
    }
    // The daemon owns policy validation (`-32602` → 502); the
    // console only forwards the claimed value.
    let policy = body
        .get("policy")
        .and_then(|policy| policy.as_str())
        .unwrap_or("")
        .to_string();
    let who = actor_display(&grant);
    let params = serde_json::json!({ "policy": policy });
    proxy_mutation(
        &state,
        &who,
        format!("set selection policy '{policy}'"),
        "set_selection_policy",
        Some(params),
    )
    .await
}

async fn terminate_cloud(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(node_id): axum::extract::Path<String>,
) -> axum::response::Response {
    let grant = match authorize(&headers, &state, Role::Operator).await {
        Ok(grant) => grant,
        Err(response) => return *response,
    };
    if let Err(response) = require_ha_active(&state) {
        return *response;
    }
    if node_id.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "node id must not be empty" })),
        )
            .into_response();
    }
    let who = actor_display(&grant);
    let params = serde_json::json!({ "instance_id": node_id });
    proxy_mutation(
        &state,
        &who,
        format!("terminate cloud node '{node_id}'"),
        "cloud_terminate",
        Some(params),
    )
    .await
}

async fn purge_cloud(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    let grant = match authorize(&headers, &state, Role::Admin).await {
        Ok(grant) => grant,
        Err(response) => return *response,
    };
    if let Err(response) = require_ha_active(&state) {
        return *response;
    }
    let who = actor_display(&grant);
    proxy_mutation(
        &state,
        &who,
        "purge idle cloud nodes".to_string(),
        "cloud_purge",
        None,
    )
    .await
}

/// Cancel one tracked job by id (Operator+): administrative —
/// drops coordinator tracking and leases, never kills remote
/// workers. Unknown ids 404; a silent daemon 503s.
async fn cancel_job(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(job_id): axum::extract::Path<String>,
) -> axum::response::Response {
    if let Err(response) = require_ha_active(&state) {
        return *response;
    }
    let grant = match authorize(&headers, &state, Role::Operator).await {
        Ok(grant) => grant,
        Err(response) => return *response,
    };
    if job_id.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "job id must not be empty" })),
        )
            .into_response();
    }
    let who = actor_display(&grant);
    let params = serde_json::json!({ "job_id": job_id });
    match proxy_ipc("job_cancel", Some(params)).await {
        Err(ProxyError::Unreachable) => {
            audit_mutation(
                state.audit_log.as_ref(),
                crate::audit::LogLevel::Error,
                format!("cancel job '{job_id}' by {who}: daemon unreachable"),
            )
            .await;
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "error": "daemon unreachable" })),
            )
                .into_response()
        }
        Err(ProxyError::Daemon(message)) => {
            audit_mutation(
                state.audit_log.as_ref(),
                crate::audit::LogLevel::Error,
                format!("cancel job '{job_id}' by {who}: daemon error: {message}"),
            )
            .await;
            (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({ "error": message })),
            )
                .into_response()
        }
        Ok(result) => {
            let cancelled = result
                .get("cancelled")
                .and_then(|cancelled| cancelled.as_bool())
                .unwrap_or(false);
            if !cancelled {
                audit_mutation(
                    state.audit_log.as_ref(),
                    crate::audit::LogLevel::Warn,
                    format!("cancel job '{job_id}' by {who}: unknown job"),
                )
                .await;
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({ "error": format!("unknown job: '{job_id}'") })),
                )
                    .into_response();
            }
            let providers = result
                .get("providers")
                .and_then(|providers| providers.as_array())
                .map(|list| {
                    list.iter()
                        .filter_map(|provider| provider.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_default();
            audit_mutation(
                state.audit_log.as_ref(),
                crate::audit::LogLevel::Info,
                format!("cancel job '{job_id}' by {who}: cancelled via {providers}"),
            )
            .await;
            (StatusCode::OK, Json(result)).into_response()
        }
    }
}

/// Terminate one swarm by id (Admin+): reclaims slices and
/// abandons member jobs. Unknown ids 404; a silent daemon 503s.
async fn kill_swarm(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(swarm_id): axum::extract::Path<String>,
) -> axum::response::Response {
    if let Err(response) = require_ha_active(&state) {
        return *response;
    }
    let grant = match authorize(&headers, &state, Role::Admin).await {
        Ok(grant) => grant,
        Err(response) => return *response,
    };
    if swarm_id.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "swarm id must not be empty" })),
        )
            .into_response();
    }
    let who = actor_display(&grant);
    let params = serde_json::json!({ "swarm_id": swarm_id });
    match proxy_ipc("swarm_kill", Some(params)).await {
        Err(ProxyError::Unreachable) => {
            audit_mutation(
                state.audit_log.as_ref(),
                crate::audit::LogLevel::Error,
                format!("kill swarm '{swarm_id}' by {who}: daemon unreachable"),
            )
            .await;
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "error": "daemon unreachable" })),
            )
                .into_response()
        }
        Err(ProxyError::Daemon(message)) => {
            if message.contains("unknown swarm_id") {
                audit_mutation(
                    state.audit_log.as_ref(),
                    crate::audit::LogLevel::Warn,
                    format!("kill swarm '{swarm_id}' by {who}: unknown swarm"),
                )
                .await;
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({ "error": message })),
                )
                    .into_response();
            }
            audit_mutation(
                state.audit_log.as_ref(),
                crate::audit::LogLevel::Error,
                format!("kill swarm '{swarm_id}' by {who}: daemon error: {message}"),
            )
            .await;
            (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({ "error": message })),
            )
                .into_response()
        }
        Ok(result) => {
            audit_mutation(
                state.audit_log.as_ref(),
                crate::audit::LogLevel::Info,
                format!("kill swarm '{swarm_id}' by {who}: terminated"),
            )
            .await;
            (StatusCode::OK, Json(result)).into_response()
        }
    }
}

/// Prune request: dry runs report targets without deleting.
#[derive(serde::Deserialize)]
struct PruneRequest {
    #[serde(default)]
    dry_run: bool,
}

/// Staging grace mirrors the CLI prune default (1h): younger
/// staging files may belong to in-flight pulls.
const PRUNE_GRACE: std::time::Duration = std::time::Duration::from_secs(3600);

/// Prune tallies (dry runs count targets, real runs count
/// removals).
#[derive(Default)]
struct PruneTallies {
    blobs: usize,
    blob_bytes: u64,
    tmps: usize,
    tmp_bytes: u64,
}

/// Collect (+ optionally remove) unreferenced blobs and stale
/// staging at `cache_dir`. Removals continue past individual
/// failures; the first error reports alongside partial tallies.
fn run_prune(dry_run: bool, cache_dir: PathBuf) -> (PruneTallies, Option<String>) {
    let cache = cache::LayerCache::new(cache_dir);
    let store = cache::ImageStore::new(cache.dir());
    let mut tallies = PruneTallies::default();
    let mut first_error: Option<String> = None;
    let mut take = |path: &std::path::PathBuf, is_blob: bool| {
        let bytes = std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
        if !dry_run {
            if let Err(e) = std::fs::remove_file(path) {
                if first_error.is_none() {
                    first_error = Some(format!("cannot remove {}: {e}", path.display()));
                }
                return;
            }
        }
        if is_blob {
            tallies.blobs += 1;
            tallies.blob_bytes += bytes;
        } else {
            tallies.tmps += 1;
            tallies.tmp_bytes += bytes;
        }
    };
    for path in store.unreferenced_blobs(&cache) {
        take(&path, true);
    }
    for path in cache.stale_tmps(PRUNE_GRACE) {
        take(&path, false);
    }
    (tallies, first_error)
}

/// Prune the OCI layer cache (Operator+): unreferenced blobs
/// plus staging older than the grace window. Runs off the
/// async runtime; partial failures 502 with tallies intact.
async fn prune_cache(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(body): Json<PruneRequest>,
) -> axum::response::Response {
    if let Err(response) = require_ha_active(&state) {
        return *response;
    }
    let grant = match authorize(&headers, &state, Role::Operator).await {
        Ok(grant) => grant,
        Err(response) => return *response,
    };
    let dry_run = body.dry_run;
    let dir = state
        .cache_dir
        .clone()
        .unwrap_or_else(cache::LayerCache::default_dir);
    let outcome = tokio::task::spawn_blocking(move || run_prune(dry_run, dir)).await;
    let who = actor_display(&grant);
    let Ok((tallies, error)) = outcome else {
        audit_mutation(
            state.audit_log.as_ref(),
            crate::audit::LogLevel::Error,
            format!("prune cache by {who}: task failed"),
        )
        .await;
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "prune task failed" })),
        )
            .into_response();
    };
    let mut payload = serde_json::json!({
        "dry_run": dry_run,
        "blobs_removed": tallies.blobs,
        "blobs_bytes": tallies.blob_bytes,
        "tmps_removed": tallies.tmps,
        "tmps_bytes": tallies.tmp_bytes,
    });
    if let Some(error) = error {
        payload["error"] = serde_json::json!(error);
        audit_mutation(
            state.audit_log.as_ref(),
            crate::audit::LogLevel::Error,
            format!(
                "prune cache by {who}: failed after {} blobs: {error}",
                tallies.blobs,
            ),
        )
        .await;
        return (StatusCode::BAD_GATEWAY, Json(payload)).into_response();
    }
    audit_mutation(
        state.audit_log.as_ref(),
        crate::audit::LogLevel::Info,
        format!(
            "prune cache by {who}: dry_run={dry_run} removed {} blobs ({} bytes), {} staging files",
            tallies.blobs, tallies.blob_bytes, tallies.tmps,
        ),
    )
    .await;
    (StatusCode::OK, Json(payload)).into_response()
}

/// Mutex-guarded CAS register behind `/api/v1/ha/lease`: one
/// lease plus one snapshot, committed atomically. Fresh stores
/// hold the default pair (term 0, no holder).
#[derive(Debug, Default)]
pub struct HaLeaseStore {
    inner: Mutex<HaLeasePair>,
}

#[derive(Debug, Clone, Default)]
struct HaLeasePair {
    lease: crate::ha::HaLease,
    snapshot: crate::ha::CoordinatorSnapshot,
}

impl HaLeaseStore {
    fn pair(&self) -> HaLeasePair {
        lock_mutex(&self.inner).clone()
    }

    /// Atomic CAS commit. `expected_term` must equal the stored
    /// term; a live stored holder different from the incoming
    /// non-empty holder is a foreign primary. Either half may be
    /// omitted (`None` keeps the stored value).
    fn commit(
        &self,
        expected_term: u64,
        lease: Option<crate::ha::HaLease>,
        snapshot: Option<crate::ha::CoordinatorSnapshot>,
        now_ms: u64,
    ) -> Result<HaLeasePair, crate::ha::HaReject> {
        let mut guard = lock_mutex(&self.inner);
        if expected_term != guard.lease.term {
            return Err(crate::ha::HaReject::StaleTerm {
                have: guard.lease.term,
                got: expected_term,
            });
        }
        if let Some(next) = lease.as_ref() {
            let live = guard.lease.role == crate::ha::HaRole::Active
                && !guard.lease.holder_id.is_empty()
                && now_ms < guard.lease.leased_until_ms;
            // An empty incoming holder clears (step-down, already
            // holder-checked client-side); a different non-empty
            // holder against a live lease is a split-brain attempt.
            if live && !next.holder_id.is_empty() && guard.lease.holder_id != next.holder_id {
                return Err(crate::ha::HaReject::ForeignHolder {
                    holder: guard.lease.holder_id.clone(),
                });
            }
            guard.lease = next.clone();
        }
        if let Some(next) = snapshot {
            guard.snapshot = next;
        }
        Ok(guard.clone())
    }
}

fn ha_conflict(reject: crate::ha::HaReject) -> axum::response::Response {
    let status = if reject.is_conflict() {
        StatusCode::CONFLICT
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    (
        status,
        Json(serde_json::json!({ "error": reject.message() })),
    )
        .into_response()
}

async fn ha_status(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    if let Err(response) = authorize(&headers, &state, Role::Viewer).await {
        return *response;
    }
    (StatusCode::OK, Json(state.ha.status())).into_response()
}

async fn ha_replicate(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(snapshot): Json<crate::ha::CoordinatorSnapshot>,
) -> axum::response::Response {
    let grant = match authorize(&headers, &state, Role::Operator).await {
        Ok(grant) => grant,
        Err(response) => return *response,
    };
    let who = actor_display(&grant);
    let term = snapshot.term;
    let holder = snapshot.holder_id.clone();
    let ha = state.ha.clone();
    let rows = snapshot.fleet_runners.clone();
    let decided =
        tokio::task::spawn_blocking(move || ha.replicate(snapshot, crate::ha::unix_ms())).await;
    let lease = match decided {
        Ok(Ok(lease)) => lease,
        Ok(Err(reject)) => {
            audit_mutation(
                state.audit_log.as_ref(),
                crate::audit::LogLevel::Warn,
                format!(
                    "ha replicate term {term} holder '{holder}' by {who}: {}",
                    reject.message()
                ),
            )
            .await;
            return ha_conflict(reject);
        }
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("ha replicate task: {err}") })),
            )
                .into_response();
        }
    };
    state.fleet.restore_snapshot(&rows).await;
    audit_mutation(
        state.audit_log.as_ref(),
        crate::audit::LogLevel::Info,
        format!(
            "ha replicate term {} holder '{holder}' by {who}",
            lease.term
        ),
    )
    .await;
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "term": lease.term,
            "holder_id": lease.holder_id,
            "role": lease.role,
            "runners": rows.len(),
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct HaPromoteRequest {
    candidate_id: String,
    #[serde(default)]
    expected_term: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct HaStepDownRequest {
    holder_id: String,
    #[serde(default)]
    expected_term: Option<u64>,
}

async fn ha_promote(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(request): Json<HaPromoteRequest>,
) -> axum::response::Response {
    let grant = match authorize(&headers, &state, Role::Admin).await {
        Ok(grant) => grant,
        Err(response) => return *response,
    };
    let candidate = request.candidate_id.trim().to_string();
    if candidate.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "candidate_id must not be empty" })),
        )
            .into_response();
    }
    let who = actor_display(&grant);
    let ha = state.ha.clone();
    let expected = request.expected_term;
    let decided =
        tokio::task::spawn_blocking(move || ha.promote(&candidate, expected, crate::ha::unix_ms()))
            .await;
    let lease = match decided {
        Ok(Ok(lease)) => lease,
        Ok(Err(reject)) => {
            audit_mutation(
                state.audit_log.as_ref(),
                crate::audit::LogLevel::Warn,
                format!("ha promote by {who}: {}", reject.message()),
            )
            .await;
            return ha_conflict(reject);
        }
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("ha promote task: {err}") })),
            )
                .into_response();
        }
    };
    let rows = state.ha.snapshot().fleet_runners;
    state.fleet.restore_snapshot(&rows).await;
    audit_mutation(
        state.audit_log.as_ref(),
        crate::audit::LogLevel::Info,
        format!(
            "ha promote '{}' term {} by {who}",
            lease.holder_id, lease.term
        ),
    )
    .await;
    (StatusCode::OK, Json(state.ha.status())).into_response()
}

async fn ha_step_down(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(request): Json<HaStepDownRequest>,
) -> axum::response::Response {
    let grant = match authorize(&headers, &state, Role::Admin).await {
        Ok(grant) => grant,
        Err(response) => return *response,
    };
    let holder = request.holder_id.trim().to_string();
    if holder.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "holder_id must not be empty" })),
        )
            .into_response();
    }
    if let Some(expected) = request.expected_term {
        let have = state.ha.lease().term;
        if expected != have {
            let reject = crate::ha::HaReject::StaleTerm {
                have,
                got: expected,
            };
            audit_mutation(
                state.audit_log.as_ref(),
                crate::audit::LogLevel::Warn,
                format!(
                    "ha step-down '{holder}' by {}: {}",
                    actor_display(&grant),
                    reject.message()
                ),
            )
            .await;
            return ha_conflict(reject);
        }
    }
    let who = actor_display(&grant);
    let ha = state.ha.clone();
    let holder_for_task = holder.clone();
    let decided = tokio::task::spawn_blocking(move || ha.step_down(&holder_for_task)).await;
    let lease = match decided {
        Ok(Ok(lease)) => lease,
        Ok(Err(reject)) => {
            audit_mutation(
                state.audit_log.as_ref(),
                crate::audit::LogLevel::Warn,
                format!("ha step-down '{holder}' by {who}: {}", reject.message()),
            )
            .await;
            return ha_conflict(reject);
        }
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("ha step-down task: {err}") })),
            )
                .into_response();
        }
    };
    audit_mutation(
        state.audit_log.as_ref(),
        crate::audit::LogLevel::Info,
        format!("ha step-down '{holder}' term {} by {who}", lease.term),
    )
    .await;
    (StatusCode::OK, Json(state.ha.status())).into_response()
}

async fn ha_lease_get(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    if let Err(response) = authorize(&headers, &state, Role::Operator).await {
        return *response;
    }
    let pair = state.ha_leases.pair();
    (
        StatusCode::OK,
        Json(serde_json::json!({ "lease": pair.lease, "snapshot": pair.snapshot })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct HaLeaseCommit {
    expected_term: u64,
    #[serde(default)]
    lease: Option<crate::ha::HaLease>,
    #[serde(default)]
    snapshot: Option<crate::ha::CoordinatorSnapshot>,
    #[serde(default)]
    now_ms: u64,
}

async fn ha_lease_post(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(request): Json<HaLeaseCommit>,
) -> axum::response::Response {
    let grant = match authorize(&headers, &state, Role::Operator).await {
        Ok(grant) => grant,
        Err(response) => return *response,
    };
    let who = actor_display(&grant);
    match state.ha_leases.commit(
        request.expected_term,
        request.lease,
        request.snapshot,
        request.now_ms,
    ) {
        Ok(pair) => {
            audit_mutation(
                state.audit_log.as_ref(),
                crate::audit::LogLevel::Info,
                format!("ha lease CAS term {} by {who}", pair.lease.term),
            )
            .await;
            (
                StatusCode::OK,
                Json(serde_json::json!({ "lease": pair.lease, "snapshot": pair.snapshot })),
            )
                .into_response()
        }
        Err(reject) => {
            audit_mutation(
                state.audit_log.as_ref(),
                crate::audit::LogLevel::Warn,
                format!("ha lease CAS by {who}: {}", reject.message()),
            )
            .await;
            lease_conflict(reject)
        }
    }
}

/// 409 with a machine-readable `code` leg so HTTP backends map
/// conflicts back to typed rejects instead of strings.
fn lease_conflict(reject: crate::ha::HaReject) -> axum::response::Response {
    let body = match &reject {
        crate::ha::HaReject::StaleTerm { have, got } => {
            serde_json::json!({ "error": reject.message(), "code": "stale_term", "have": have, "got": got })
        }
        crate::ha::HaReject::ForeignHolder { holder } => {
            serde_json::json!({ "error": reject.message(), "code": "foreign_holder", "holder": holder })
        }
        _ => serde_json::json!({ "error": reject.message() }),
    };
    (StatusCode::CONFLICT, Json(body)).into_response()
}

#[derive(Debug, Deserialize)]
struct ChargebackQuery {
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    format: Option<String>,
}

async fn chargeback(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Query(query): Query<ChargebackQuery>,
) -> axum::response::Response {
    if let Err(response) = authorize(&headers, &state, Role::Viewer).await {
        return *response;
    }
    let format = query
        .format
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .unwrap_or("json")
        .to_ascii_lowercase();
    if format != "json" && format != "csv" {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "format must be json or csv"
            })),
        )
            .into_response();
    }
    let tenant = query
        .tenant
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string);
    let policy_path = state.fleet_policy.clone();
    let ledger_path = state.chargeback_ledger.clone();
    let rendered = tokio::task::spawn_blocking(move || {
        chargeback_body(
            policy_path.as_deref(),
            ledger_path.as_deref(),
            tenant.as_deref(),
            &format,
        )
    })
    .await;
    match rendered {
        Ok(Ok((body, content_type))) => (
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, content_type)],
            body,
        )
            .into_response(),
        Ok(Err(message)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": message })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("chargeback task: {err}") })),
        )
            .into_response(),
    }
}

fn chargeback_body(
    policy_path: Option<&std::path::Path>,
    ledger_path: Option<&std::path::Path>,
    tenant: Option<&str>,
    format: &str,
) -> Result<(String, &'static str), String> {
    let policy = match policy_path {
        Some(path) => crate::policy::load_checked(path)?.0,
        None => crate::policy::FleetPolicy::permissive(),
    };
    let entries = match ledger_path {
        Some(path) => crate::spend::ChargebackLedger::new(path.to_path_buf()).load()?,
        None => Vec::new(),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    let (year, month) = runner_core::mesh::cloud::ledger::year_month(now);
    let body = crate::spend::chargeback_document(&policy, &entries, year, month, tenant, format)?;
    let content_type = if format == "csv" {
        "text/csv; charset=utf-8"
    } else {
        "application/json"
    };
    Ok((body, content_type))
}

/// Build the router (pure constructor; integration-tested over TCP).
pub fn router(state: AppState) -> axum::Router {
    axum::Router::new()
        .route("/", get(dashboard))
        .route("/dashboard", get(dashboard))
        .route("/health", get(health))
        .route("/api/v1/stream", get(metrics_stream))
        .route("/api/v1/whoami", get(whoami))
        .route("/metrics", get(prometheus_metrics))
        .route("/api/v1/jobs/:id/cancel", post(cancel_job))
        .route("/api/v1/cache/prune", post(prune_cache))
        .route("/api/v1/swarms/:id/kill", post(kill_swarm))
        .route("/api/v1/fleet", get(fleet_inventory))
        .route("/api/v1/runners/register", post(register_runner))
        .route("/api/v1/runners/heartbeat", post(runner_heartbeat))
        .route("/auth/login", get(auth_login))
        .route("/auth/callback", get(auth_callback))
        .route("/api/v1/ha/status", get(ha_status))
        .route("/api/v1/ha/replicate", post(ha_replicate))
        .route("/api/v1/ha/promote", post(ha_promote))
        .route("/api/v1/ha/step-down", post(ha_step_down))
        .route("/api/v1/ha/lease", get(ha_lease_get).post(ha_lease_post))
        .route("/api/v1/nodes/:id/drain", post(drain_node))
        .route("/api/v1/nodes/:id/undrain", post(undrain_node))
        .route("/api/v1/policy/selection", post(set_selection))
        .route("/api/v1/cloud/:id/terminate", post(terminate_cloud))
        .route("/api/v1/cloud/purge", post(purge_cloud))
        .route("/api/v1/chargeback", get(chargeback))
        .with_state(state)
}

/// Serve on a bound listener until error.
pub async fn serve_on(listener: tokio::net::TcpListener, state: AppState) -> anyhow::Result<()> {
    axum::serve(listener, router(state)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::chargeback_body;
    use super::fleet_additives;

    #[test]
    fn metrics_fill_counters_gauges_and_histograms() {
        let ipc = serde_json::json!({
            "wan_peers": [{ "id": "a" }, { "id": "b" }],
            "metrics": {
                "jobs_completed": 4,
                "jobs_failed": 1,
                "governor_vram_bytes": 2048,
                "queue_wait": {"buckets": [1, 2, 2, 2, 2, 3, 3], "count": 3, "sum_secs": 1.5},
                "sandbox_start": {"buckets": [0, 0, 1, 1, 1, 1, 1], "count": 1, "sum_secs": 0.5},
                "cas_op": {"buckets": [5, 5, 5, 5, 5, 5, 5], "count": 5, "sum_secs": 2.0}
            }
        });
        let cache = serde_json::json!({
            "hits": 9,
            "misses": 2,
            "size_bytes": 100,
            "cas_puts": 7,
            "cas_gets": 8
        });
        let snapshot = super::metrics_snapshot_from(Some(&ipc), Some(&cache), 0.5);
        let text = runner_telemetry::render_prometheus_metrics(&snapshot);
        for name in [
            "runner_jobs_completed",
            "runner_jobs_failed",
            "runner_cache_hits",
            "runner_cache_misses",
            "runner_cache_bytes",
            "runner_cas_puts",
            "runner_cas_gets",
            "runner_governor_cpu_ratio",
            "runner_governor_vram_bytes",
            "runner_mesh_peers",
            "runner_queue_wait_seconds",
            "runner_sandbox_start_seconds",
            "runner_cas_op_seconds",
        ] {
            assert!(text.contains(&format!("# HELP {name}")), "{name}\n{text}");
            assert!(text.contains(&format!("# TYPE {name}")), "{name}");
        }
        assert!(text.contains("runner_jobs_completed{service=\"runner\"} 4\n"));
        assert!(text.contains("runner_jobs_failed{service=\"runner\"} 1\n"));
        assert!(text.contains("runner_cache_hits{service=\"runner\"} 9\n"));
        assert!(text.contains("runner_cache_misses{service=\"runner\"} 2\n"));
        assert!(text.contains("runner_cache_bytes{service=\"runner\"} 100\n"));
        assert!(text.contains("runner_cas_puts{service=\"runner\"} 7\n"));
        assert!(text.contains("runner_cas_gets{service=\"runner\"} 8\n"));
        assert!(text.contains("runner_governor_cpu_ratio{service=\"runner\"} 0.5\n"));
        assert!(text.contains("runner_governor_vram_bytes{service=\"runner\"} 2048\n"));
        assert!(text.contains("runner_mesh_peers{service=\"runner\"} 2\n"));
        assert!(
            text.contains("runner_queue_wait_seconds_bucket{service=\"runner\",le=\"0.005\"} 1\n")
        );
        assert!(
            text.contains("runner_queue_wait_seconds_bucket{service=\"runner\",le=\"+Inf\"} 3\n")
        );
        assert!(text.contains("runner_queue_wait_seconds_sum{service=\"runner\"} 1.5\n"));
        assert!(text.contains("runner_queue_wait_seconds_count{service=\"runner\"} 3\n"));
        assert!(text.contains("runner_sandbox_start_seconds_sum{service=\"runner\"} 0.5\n"));
        assert!(text.contains("runner_cas_op_seconds_count{service=\"runner\"} 5\n"));
        assert!(text.contains("runner_cas_op_seconds_bucket{service=\"runner\",le=\"60\"} 5\n"));
        let empty = super::metrics_snapshot_from(None, None, 0.0);
        assert_eq!(empty.jobs_completed, 0);
        assert_eq!(empty.mesh_peers, 0);
        assert_eq!(empty.cache_hits, 0);
        assert_eq!(empty.queue_wait.count, 0);
    }

    #[test]
    fn chargeback_rejects_corrupt_policy() {
        let dir = runner_core::test_support::TempDir::new("cb-policy").unwrap();
        let path = dir.path().join("fleet-policy.toml");
        std::fs::write(&path, "[[tenants\n").unwrap();
        let err = chargeback_body(Some(&path), None, None, "text").unwrap_err();
        assert!(err.contains("rejecting"), "{err}");
        assert!(!err.contains("permissive"), "{err}");
    }

    #[tokio::test]
    async fn fleet_additives_project_peers_to_display_keys() {
        // Full peer record in, display projection out: key
        // material and endpoints never reach the stream.
        let snapshot = serde_json::json!({
            "selection_policy": "best-fit",
            "gpu_devices": [],
            "wan_peers": [{
                "node_id": "peer-1",
                "public_key": "wg-secret",
                "endpoint": "10.0.0.2:51820",
                "max_cores": 8,
                "max_ram_mb": 16384,
                "status": "active",
                "capabilities": ["cuda"],
                "gpu_skus": ["h100"],
                "gpu_count": 2,
            }],
            "drained_nodes": {},
        });
        let fleet = fleet_additives(&Some(snapshot)).await;
        assert_eq!(fleet.selection_policy, "best-fit");
        let peers = fleet.wan_peers.as_array().unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(
            peers[0],
            serde_json::json!({
                "node_id": "peer-1",
                "status": "active",
                "max_cores": 8,
                "gpu_skus": ["h100"],
                "gpu_count": 2,
            })
        );
        let wire = serde_json::to_string(&peers[0]).unwrap();
        assert!(!wire.contains("wg-secret"), "{wire}");
        assert!(!wire.contains("10.0.0.2"), "{wire}");
        // Absent snapshot degrades every leg to null.
        let fleet = fleet_additives(&None).await;
        assert!(fleet.wan_peers.is_null());
        assert!(fleet.selection_policy.is_null());
    }
}

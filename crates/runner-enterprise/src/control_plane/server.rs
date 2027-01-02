//! Embedded Axum control plane: fleet API + OIDC login.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Json};
use axum::routing::{get, post};
use base64::Engine;
use runner_sandbox::oci::cache;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::auth::{grant_expired, Grant, OidcManager, Role, SessionStore};
use super::fleet::{
    FleetRegistry, HeartbeatPayload, LiveRefresh, RegisterRefusal, RunnerRegistration,
};

/// Paid control-plane entitlements, snapshotted from the license
/// at construction. Defaults to none (fail-closed): HA and OIDC
/// endpoints answer 403 until the CLI arms snapshot a real
/// license via [`AppState::with_entitlements`].
#[derive(Debug, Clone, Copy, Default)]
pub struct ControlPlaneEntitlements {
    /// High-availability lease endpoints (`ha` license feature).
    pub ha: bool,
    /// OIDC single sign-on (`enterprise` license feature).
    pub sso: bool,
}

/// Shared server state (cloneable handle).
#[derive(Clone)]
pub struct AppState {
    pub fleet: Arc<FleetRegistry>,
    pub sessions: Arc<SessionStore>,
    pub oidc: Option<Arc<OidcManager>>,
    pub entitlements: ControlPlaneEntitlements,
    /// Pre-shared local-console bearer (grants Admin when matched).
    pub local_token: Option<String>,
    /// HA replication bearer. Accepted only on replicate and lease
    /// routes; never grants general Admin or non-HA access.
    pub ha_token: Option<String>,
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
    /// Tenant file override (defaults to
    /// [`super::tenants::resolve_tenant_file`]).
    pub tenant_file: Option<PathBuf>,
    /// Machine store dir override (defaults to
    /// [`runner_core::fs::machine::resolve_machine_dir`]).
    pub machines_dir: Option<PathBuf>,
    /// Full `[sandbox.machines]` operator config. `None` keeps the
    /// historical default caps; `Some` propagates allowlists and
    /// limits into every machine route.
    pub machines_config: Option<runner_core::config::SandboxMachinesConfig>,
    /// Browser PTY sessions (Fetch SSE + POST, no WebSocket).
    pub web_pty: Arc<super::pty::WebPtyRegistry>,
    /// Computer-use lock and framebuffer fanout.
    pub computer_use: Arc<super::computer_use::ComputerUseState>,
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
            entitlements: ControlPlaneEntitlements::default(),
            local_token,
            ha_token: None,
            cache_dir,
            audit_log,
            oci_memo: Arc::new(Mutex::new(None)),
            prometheus_enabled: true,
            ha: crate::ha::HaCoordinator::disabled(),
            ha_leases: std::sync::Arc::new(HaLeaseStore::default()),
            fleet_policy: None,
            chargeback_ledger: None,
            tenant_file: None,
            machines_dir: None,
            machines_config: None,
            web_pty: Arc::new(super::pty::WebPtyRegistry::new()),
            computer_use: Arc::new(super::computer_use::ComputerUseState::new()),
        }
    }

    pub fn with_tenant_file(mut self, path: PathBuf) -> Self {
        self.tenant_file = Some(path);
        self
    }

    pub fn with_machines_dir(mut self, path: PathBuf) -> Self {
        self.machines_dir = Some(path);
        self
    }

    pub fn with_machines_config(mut self, cfg: runner_core::config::SandboxMachinesConfig) -> Self {
        self.machines_config = Some(cfg);
        self
    }

    pub fn with_prometheus(mut self, enabled: bool) -> Self {
        self.prometheus_enabled = enabled;
        self
    }

    pub fn with_ha(mut self, ha: crate::ha::HaCoordinator) -> Self {
        self.ha = ha;
        self
    }

    pub fn with_ha_token(mut self, token: Option<String>) -> Self {
        self.ha_token = token.filter(|value| !value.trim().is_empty());
        self
    }

    pub fn with_entitlements(mut self, entitlements: ControlPlaneEntitlements) -> Self {
        self.entitlements = entitlements;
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
    Json(serde_json::json!({
        "status": "healthy",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn health_summary(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    if let Err(response) = authorize(&headers, &state, Role::Viewer).await {
        return *response;
    }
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
    Json(serde_json::json!({
        "status": "healthy",
        "version": env!("CARGO_PKG_VERSION"),
        "psi": psi,
        "governor": governor,
        "cloud_nodes_active": cloud_nodes_active,
        "cloud_spend_usd": cloud_spend_usd,
        "cache": cache,
    }))
    .into_response()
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

async fn dashboard(State(state): State<AppState>) -> impl IntoResponse {
    // Only alter markup outside the CSP-hashed blocks.
    if state.oidc.is_some() && state.entitlements.sso {
        Html(DASHBOARD_HTML.replace(r#"href="/auth/login" hidden"#, r#"href="/auth/login""#))
            .into_response()
    } else {
        Html(DASHBOARD_HTML).into_response()
    }
}

/// Inline `<script>` and `<style>` bodies, exact bytes between the tags.
#[derive(Debug)]
struct AssetBlocks {
    scripts: Vec<String>,
    styles: Vec<String>,
}

/// CSP for every non-document route (API, auth, metrics, health, 404).
const API_CONTENT_SECURITY_POLICY: &str = "default-src 'none'; frame-ancestors 'none'";

/// Pull every inline script and style block out of `html`.
///
/// Inner bytes are not trimmed: the CSP hash is the exact text the
/// browser hashes. An unclosed tag, or a page with no script or no
/// style block, is an error so the policy cannot fall open.
fn extract_asset_blocks(html: &str) -> Result<AssetBlocks, String> {
    let mut scripts = Vec::new();
    let mut styles = Vec::new();
    let mut index = 0;
    while index < html.len() {
        let tail = &html[index..];
        let script_at = tail.find("<script");
        let style_at = tail.find("<style");
        let (kind, rel) = match (script_at, style_at) {
            (Some(script), Some(style)) if script <= style => ("script", script),
            (Some(_), Some(style)) => ("style", style),
            (Some(script), None) => ("script", script),
            (None, Some(style)) => ("style", style),
            (None, None) => break,
        };
        let start = index + rel;
        let name_end = start + 1 + kind.len();
        let boundary = html.as_bytes().get(name_end).copied();
        if !matches!(boundary, Some(b'>' | b' ' | b'\t' | b'\n' | b'\r' | b'/')) {
            index = start + 1;
            continue;
        }
        let open_rel = html[name_end..]
            .find('>')
            .ok_or_else(|| format!("unclosed <{kind}>"))?;
        let body_start = name_end + open_rel + 1;
        let closer = format!("</{kind}>");
        let Some(body_rel) = html[body_start..].find(&closer) else {
            return Err(format!("unclosed <{kind}>"));
        };
        let body = html[body_start..body_start + body_rel].to_string();
        if kind == "script" {
            scripts.push(body);
        } else {
            styles.push(body);
        }
        index = body_start + body_rel + closer.len();
    }
    if scripts.is_empty() {
        return Err("missing <script> block".to_string());
    }
    if styles.is_empty() {
        return Err("missing <style> block".to_string());
    }
    Ok(AssetBlocks { scripts, styles })
}

/// CSP Level 3 hash-source token for one inline block.
fn csp_sha256_token(body: &str) -> String {
    let digest = Sha256::digest(body.as_bytes());
    format!(
        "'sha256-{}'",
        base64::engine::general_purpose::STANDARD.encode(digest)
    )
}

fn html_content_security_policy(blocks: &AssetBlocks) -> String {
    let scripts = blocks
        .scripts
        .iter()
        .map(|body| csp_sha256_token(body))
        .collect::<Vec<_>>()
        .join(" ");
    let styles = blocks
        .styles
        .iter()
        .map(|body| csp_sha256_token(body))
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "default-src 'none'; script-src 'self' {scripts}; style-src 'self' {styles}; \
         connect-src 'self'; img-src 'self' data:; font-src 'none'; object-src 'none'; \
         frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
}

/// Memoized document policy. A broken bundle panics rather than
/// serving a policy with `'unsafe-inline'`.
fn dashboard_html_csp() -> &'static str {
    static CSP: OnceLock<String> = OnceLock::new();
    CSP.get_or_init(|| {
        let blocks = extract_asset_blocks(DASHBOARD_HTML).expect("dashboard HTML CSP blocks");
        html_content_security_policy(&blocks)
    })
}

fn content_security_policy(path: &str) -> &'static str {
    if path == "/" || path == "/dashboard" {
        dashboard_html_csp()
    } else {
        API_CONTENT_SECURITY_POLICY
    }
}

fn pty_stream_path(path: &str) -> bool {
    path.starts_with("/api/v1/machines/") && path.ends_with("/pty/stream")
}

fn screen_stream_path(path: &str) -> bool {
    path.starts_with("/api/v1/machines/") && path.ends_with("/screen/stream")
}

/// Stamp every response with a hashed CSP and the anti-framing set.
/// Document routes get the full HTML policy; everything else gets
/// `default-src 'none'`. Does not touch `content-type` or `location`.
async fn security_headers_layer(
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let path = req.uri().path().to_owned();
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    let csp = content_security_policy(&path);
    headers.insert(
        axum::http::header::CONTENT_SECURITY_POLICY,
        axum::http::HeaderValue::from_str(csp).expect("csp is header-safe"),
    );
    headers.insert(
        axum::http::header::X_FRAME_OPTIONS,
        axum::http::HeaderValue::from_static("DENY"),
    );
    headers.insert(
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        axum::http::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        axum::http::header::REFERRER_POLICY,
        axum::http::HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    if path == "/api/v1/stream" || pty_stream_path(&path) || screen_stream_path(&path) {
        headers.insert(
            axum::http::HeaderName::from_static("x-accel-buffering"),
            axum::http::HeaderValue::from_static("no"),
        );
    }
    response
}

async fn fleet_inventory(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    if let Err(response) = authorize(&headers, &state, Role::Viewer).await {
        return *response;
    }
    Json(serde_json::json!({ "runners": state.fleet.active_runners().await })).into_response()
}

/// Paid-endpoint license guard: 403 + upgrade hint when the
/// snapshotted entitlements lack the feature. Runs after
/// [`authorize`] on authenticated routes (so auth failures keep
/// their shape) and first on the pre-auth OIDC routes.
fn require_entitlement(endpoint: &str, allowed: bool) -> Result<(), Box<axum::response::Response>> {
    if allowed {
        return Ok(());
    }
    Err(Box::new(
        (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": format!("{endpoint} is not licensed on this host"),
                "upgrade": "this endpoint needs an Enterprise license (community covers local + mesh)",
            })),
        )
            .into_response(),
    ))
}

fn require_ha_active(state: &AppState) -> Result<(), Box<axum::response::Response>> {
    // Solo mode passes. Enabled nodes admit via the non-blocking
    // fence token: a contended coordinator sheds with 503 instead
    // of queueing a serving thread behind a renewal.
    if !state.ha.enabled() {
        return Ok(());
    }
    let node_id = state.ha.node_id();
    match state
        .ha
        .require_active_token(&node_id, crate::ha::unix_ms())
    {
        Ok(_) => Ok(()),
        Err(reject) => Err(Box::new(ha_conflict(reject))),
    }
}

async fn register_runner(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(registration): Json<RunnerRegistration>,
) -> axum::response::Response {
    if let Err(response) = require_ha_active(&state) {
        return *response;
    }
    // A live id may be refreshed only by the node that already holds
    // its bearer. A new id needs an Operator (or the local console
    // token). Unauthenticated callers never receive a fleet token.
    let presented = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or("");
    // Liveness, the node-bearer check, and the refresh share one
    // write lock. A live id never falls through to Operator auth.
    match state
        .fleet
        .refresh_live_registration(&registration, presented)
        .await
    {
        LiveRefresh::Refreshed(token) => {
            return (
                StatusCode::OK,
                Json(serde_json::json!({ "runner_id": registration.runner_id, "token": token })),
            )
                .into_response();
        }
        LiveRefresh::Unauthorized => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "bad or missing bearer token" })),
            )
                .into_response();
        }
        LiveRefresh::EmptyId => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "runner_id must not be empty" })),
            )
                .into_response();
        }
        LiveRefresh::Absent => {}
    }
    if let Err(response) = authorize(&headers, &state, Role::Operator).await {
        return *response;
    }
    if registration.runner_id.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "runner_id must not be empty" })),
        )
            .into_response();
    }
    let token = match state
        .fleet
        .register_absent_or_refresh_live(registration.clone(), presented)
        .await
    {
        Ok(token) => token,
        Err(RegisterRefusal::Unauthorized) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "bad or missing bearer token" })),
            )
                .into_response();
        }
        Err(RegisterRefusal::CapExceeded(err)) => {
            audit_mutation(
                &state,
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
    if let Err(response) = require_entitlement("oidc login", state.entitlements.sso) {
        return *response;
    }
    match &state.oidc {
        Some(oidc) => {
            let oidc = oidc.clone();
            let state_token = super::auth::random_hex(32);
            let nonce = super::auth::random_hex(32);
            let code_verifier = super::auth::random_hex(32);
            state
                .sessions
                .remember_oauth_challenge(state_token.clone(), nonce.clone(), code_verifier.clone())
                .await;
            let url = oidc.authorization_url_with_pkce(
                &state_token,
                &nonce,
                &super::auth::pkce_challenge(&code_verifier),
            );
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
    if let Err(response) = require_entitlement("oidc callback", state.entitlements.sso) {
        return *response;
    }
    let (Some(code), Some(oauth_state)) =
        (params.get("code").cloned(), params.get("state").cloned())
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "missing code/state" })),
        )
            .into_response();
    };
    let Some((expected_nonce, code_verifier)) =
        state.sessions.take_oauth_challenge(&oauth_state).await
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "unknown or replayed state" })),
        )
            .into_response();
    };
    let Some(oidc) = &state.oidc else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "oidc not configured" })),
        )
            .into_response();
    };
    let (id_token, _access) = match oidc
        .exchange_code_with_verifier(&code, code_verifier.as_deref())
        .await
    {
        Ok(tokens) => tokens,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({ "error": e })),
            )
                .into_response();
        }
    };
    let claims = match oidc
        .verify_id_token_with_nonce(&id_token, Some(&expected_nonce))
        .await
    {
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
        if !local.is_empty() && super::tenants::constant_time_token_eq(token, local) {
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

/// HA replication bearer: accepted only by replicate and lease
/// handlers. A match never satisfies [`authorize`] on other routes.
fn ha_token_grant(headers: &axum::http::HeaderMap, state: &AppState) -> Option<Grant> {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or("");
    let expected = state
        .ha_token
        .as_deref()
        .filter(|value| !value.is_empty())?;
    if super::tenants::constant_time_token_eq(token, expected) {
        Some(Grant {
            role: Role::Admin,
            actor: None,
            expires_at: None,
        })
    } else {
        None
    }
}

async fn authorize_ha_route(
    headers: &axum::http::HeaderMap,
    state: &AppState,
    min: Role,
) -> Result<Grant, Box<axum::response::Response>> {
    if let Some(grant) = ha_token_grant(headers, state) {
        return Ok(grant);
    }
    authorize(headers, state, min).await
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
async fn audit_mutation(state: &AppState, level: crate::audit::LogLevel, message: String) {
    // Fence term from the lock-free broadcast: the term in force
    // when the mutation landed. Solo mode records no term.
    let fence_term = state.ha.enabled().then(|| state.ha.fence_state().term);
    let path = match state.audit_log.as_ref() {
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
            Ok(mut log) => match fence_term {
                Some(term) => {
                    log.append_fenced(level, "console", &message, term);
                }
                None => {
                    log.append(level, "console", &message);
                }
            },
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

/// Host hardware summary (Viewer+): compute units, core-class
/// counts, NUMA nodes, processor groups, cache QoS, `dmem`,
/// driver model, UMA budget, and slice counts. Routing
/// telemetry only — no secrets, no file paths.
async fn hardware(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    match authorize(&headers, &state, Role::Viewer).await {
        Ok(_) => (StatusCode::OK, Json(hardware_summary())).into_response(),
        Err(response) => *response,
    }
}

/// Build the host hardware summary. Every leg fails open to
/// null/zero: unreadable topology, missing sysfs, and absent
/// tooling degrade the report, never the route.
fn hardware_summary() -> serde_json::Value {
    use runner_core::governor::topology::{compute_units, detect_extended_topology, CoreClass};
    let topo = detect_extended_topology().ok();
    let (compute, logical, physical, classes, numa_nodes, groups) = match topo.as_ref() {
        Some(topo) => {
            let mut counts = [0u32; 4];
            for (_, class) in &topo.class_by_cpu {
                counts[match class {
                    CoreClass::Performance => 0,
                    CoreClass::Efficiency => 1,
                    CoreClass::LowPowerEfficiency => 2,
                    CoreClass::Standard => 3,
                }] += 1;
            }
            (
                serde_json::json!(compute_units(topo)),
                serde_json::json!(topo.logical),
                serde_json::json!(topo.physical),
                serde_json::json!({
                    "performance": counts[0],
                    "efficiency": counts[1],
                    "low_power": counts[2],
                    "standard": counts[3],
                }),
                serde_json::json!(topo.numa_nodes.len()),
                serde_json::to_value(&topo.processor_groups).unwrap_or(serde_json::Value::Null),
            )
        }
        None => (
            serde_json::Value::Null,
            serde_json::Value::Null,
            serde_json::Value::Null,
            serde_json::Value::Null,
            serde_json::Value::Null,
            serde_json::Value::Null,
        ),
    };
    let qos = runner_core::governor::cgroup::probe_hw_cache_qos_from(std::path::Path::new("/sys"));
    let dmem = runner_core::governor::cgroup::CgroupSlice::system_default().dmem_available();
    #[cfg(windows)]
    let driver_model = {
        use runner_core::governor::vram::GpuDriverModel;
        match runner_core::governor::windows::detect_gpu_driver_model() {
            GpuDriverModel::Tcc => serde_json::json!("TCC"),
            GpuDriverModel::Wddm => serde_json::json!("WDDM"),
            GpuDriverModel::Unknown => serde_json::json!("Unknown"),
        }
    };
    #[cfg(not(windows))]
    let driver_model = serde_json::Value::Null;
    #[cfg(target_os = "macos")]
    let uma_wired_mib = runner_core::governor::darwin::read_iogpu_wired_limit_mb()
        .ok()
        .map_or(serde_json::Value::Null, |wired| serde_json::json!(wired));
    #[cfg(not(target_os = "macos"))]
    let uma_wired_mib = serde_json::Value::Null;
    let slices = runner_core::governor::vram::count_gpu_slices_from(
        std::path::Path::new("/proc/driver/nvidia"),
        std::path::Path::new("/sys/class/drm"),
    );
    serde_json::json!({
        "compute_units": compute,
        "logical_cpus": logical,
        "physical_cpus": physical,
        "core_classes": classes,
        "numa_nodes": numa_nodes,
        "processor_groups": groups,
        "cache_qos": {
            "intel_rdt": qos.intel_rdt,
            "amd_pqos": qos.amd_pqos,
            "arm_mpam": qos.arm_mpam,
        },
        "dmem_available": dmem,
        "driver_model": driver_model,
        "uma_wired_mib": uma_wired_mib,
        "slices": {
            "mig": slices.mig,
            "amd_partition": slices.amd_partition,
            "xe_vf": slices.xe_vf,
        },
        "memory": memory_hardware_leg(),
        "storage": storage_hardware_leg(),
        "vm_caps": vm_caps_hardware_leg(),
    })
}

/// Host memory leg: capacity, swap, NUMA count, placement
/// tier, commit pressure, and PSI — plus the platform
/// commit-charge reader on Windows and the pressure band on
/// macOS. Every probe fails open; the leg never errors. The
/// platform keys are always present (`null` where the
/// platform does not apply) so stream consumers see one
/// uniform shape.
fn memory_hardware_leg() -> serde_json::Value {
    use runner_core::governor::memory::{
        classify_memory_tier, commit_pct_used, detect_memory_telemetry,
    };
    let telemetry = detect_memory_telemetry();
    let commit_pct = commit_pct_used(telemetry.total_mb, telemetry.available_mb);
    #[cfg(windows)]
    let (commit_charge_mb, commit_limit_mb) =
        match runner_core::governor::windows::read_commit_charge() {
            Ok(charge) => (
                serde_json::json!(charge.commit_total_mb),
                serde_json::json!(charge.commit_limit_mb),
            ),
            Err(_) => (serde_json::Value::Null, serde_json::Value::Null),
        };
    #[cfg(not(windows))]
    let (commit_charge_mb, commit_limit_mb) = (serde_json::Value::Null, serde_json::Value::Null);
    #[cfg(target_os = "macos")]
    let memory_pressure = serde_json::json!(format!(
        "{:?}",
        runner_core::governor::darwin::read_mac_memory_pressure()
    )
    .to_ascii_lowercase());
    #[cfg(not(target_os = "macos"))]
    let memory_pressure = serde_json::Value::Null;
    serde_json::json!({
        "total_mb": telemetry.total_mb,
        "swap_total_mb": telemetry.swap.swap_total_mb,
        "numa_nodes": telemetry.numa.len(),
        "tier": classify_memory_tier(&telemetry).name(),
        "commit_pct": commit_pct,
        "psi_some_avg10": telemetry.psi_some_avg10,
        "commit_charge_mb": commit_charge_mb,
        "commit_limit_mb": commit_limit_mb,
        "memory_pressure": memory_pressure,
    })
}

/// Cache-volume storage leg: filesystem label plus native-CoW
/// capability (probed on the default cache dir; a missing dir
/// reports non-native, never errors).
fn storage_hardware_leg() -> serde_json::Value {
    use runner_core::fs::cow::{filesystem_type, probe_cow_capability, CowCapability};
    let dir = runner_sandbox::oci::cache::LayerCache::default_dir();
    let cow_native = matches!(probe_cow_capability(&dir), Ok(CowCapability::Native));
    serde_json::json!({
        "filesystem": filesystem_type(&dir),
        "cow_native": cow_native,
    })
}

/// Virtualization-capability leg: live KVM / userfaultfd /
/// eBPF probes plus the Seatbelt (macOS) and WFP (Windows)
/// platform signals. The static legs report platform
/// availability, not a live apply test.
fn vm_caps_hardware_leg() -> serde_json::Value {
    serde_json::json!({
        "kvm": runner_sandbox::microvm::probe_kvm(),
        "userfaultfd": runner_sandbox::microvm::probe_userfaultfd(),
        "ebpf": runner_sandbox::ebpf::probe_ebpf(),
        "seatbelt": cfg!(target_os = "macos"),
        "wfp": cfg!(windows),
        "cloud_hypervisor": runner_sandbox::microvm::probe_cloud_hypervisor(),
        "windows_hcs": runner_sandbox::microvm::probe_windows_hcs(),
    })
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

/// Additive fleet fields for the authenticated metrics stream
/// (`/health` stays at its summary scalars and never includes
/// these): every leg is null when its source is unreachable.
struct FleetAdditives {
    selection_policy: serde_json::Value,
    gpu_devices: serde_json::Value,
    wan_peers: serde_json::Value,
    drained_nodes: serde_json::Value,
    cloud: serde_json::Value,
    machines: serde_json::Value,
    tenants: serde_json::Value,
    hardware: serde_json::Value,
    ha: serde_json::Value,
}

/// Sanitized machine summary for the stream (no env, no paths).
fn machine_stream_summary(record: &runner_core::fs::machine::MachineRecord) -> serde_json::Value {
    serde_json::json!({
        "name": record.name,
        "backend": format!("{:?}", record.backend).to_ascii_lowercase(),
        "profile": serde_json::to_value(record.profile).unwrap_or(serde_json::Value::Null),
        "state": format!("{:?}", record.state).to_ascii_lowercase(),
        "tenant_id": record.tenant_id,
    })
}

/// Project fleet fields out of one `snapshot` result plus
/// `cloud_list`, machine-store, and tenant-store fetches.
/// Callers pass the snapshot they already hold so no path pays
/// for it twice.
async fn fleet_additives(snapshot: &Option<serde_json::Value>, state: &AppState) -> FleetAdditives {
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
    // Machine + tenant legs: sanitized summaries (records
    // carry no secrets, but the stream still projects to
    // display keys). Each leg is null when its own store is
    // unreachable; tenant counts degrade to zero when the
    // machine store (but not the tenant file) is unreadable.
    let machine_records = control_machine_store(state)
        .and_then(|store| {
            reconcile_machine_liveness(&store);
            store.list_machines()
        })
        .ok();
    let machines = machine_records
        .as_ref()
        .map(|records| {
            let summaries: Vec<serde_json::Value> =
                records.iter().map(machine_stream_summary).collect();
            serde_json::to_value(&summaries).unwrap_or(serde_json::Value::Null)
        })
        .unwrap_or(serde_json::Value::Null);
    let mut counts: HashMap<String, usize> = HashMap::new();
    if let Some(records) = &machine_records {
        for record in records {
            if let Some(tenant) = &record.tenant_id {
                *counts.entry(tenant.clone()).or_insert(0) += 1;
            }
        }
    }
    let tenants = control_tenant_store(state)
        .map(|tenant_store| tenant_store.list_summaries(&counts))
        .ok()
        .and_then(|list| serde_json::to_value(&list).ok())
        .unwrap_or(serde_json::Value::Null);
    FleetAdditives {
        selection_policy: leg("selection_policy"),
        gpu_devices: leg("gpu_devices"),
        wan_peers,
        drained_nodes: leg("drained_nodes"),
        cloud,
        machines,
        tenants,
        hardware: hardware_summary(),
        ha: state.ha.status(),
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
                state,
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
                state,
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
                state,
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
    let fleet = fleet_additives(&snapshot, state).await;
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
        "machines": fleet.machines,
        "tenants": fleet.tenants,
        "hardware": fleet.hardware,
        "ha": fleet.ha,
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
                &state,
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
                &state,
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
                    &state,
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
                &state,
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
                &state,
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
                    &state,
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
                &state,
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
                &state,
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
            &state,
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
            &state,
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
        &state,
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
        expected_holder: Option<&str>,
    ) -> Result<HaLeasePair, crate::ha::HaReject> {
        let now_ms = crate::ha::unix_ms();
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
            // An empty incoming holder clears a live lease only when
            // expected_holder names the active holder. A different
            // non-empty holder against a live lease is split-brain.
            if live && next.holder_id.is_empty() {
                let presented = expected_holder.unwrap_or("").trim();
                if presented.is_empty() || presented != guard.lease.holder_id {
                    return Err(crate::ha::HaReject::NotHolder);
                }
            }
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
    // Shed load retries (503); conflicts stay 409; anything else is 500.
    let status = match &reject {
        crate::ha::HaReject::Busy => StatusCode::SERVICE_UNAVAILABLE,
        _ if reject.is_conflict() => StatusCode::CONFLICT,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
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
    if let Err(response) = require_entitlement("ha status", state.entitlements.ha) {
        return *response;
    }
    (StatusCode::OK, Json(state.ha.status())).into_response()
}

async fn ha_replicate(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(snapshot): Json<crate::ha::CoordinatorSnapshot>,
) -> axum::response::Response {
    let grant = match authorize_ha_route(&headers, &state, Role::Operator).await {
        Ok(grant) => grant,
        Err(response) => return *response,
    };
    if let Err(response) = require_entitlement("ha replicate", state.entitlements.ha) {
        return *response;
    }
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
                &state,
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
        &state,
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
    if let Err(response) = require_entitlement("ha promote", state.entitlements.ha) {
        return *response;
    }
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
                &state,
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
        &state,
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
    if let Err(response) = require_entitlement("ha step-down", state.entitlements.ha) {
        return *response;
    }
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
                &state,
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
                &state,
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
        &state,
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
    if let Err(response) = authorize_ha_route(&headers, &state, Role::Operator).await {
        return *response;
    }
    if let Err(response) = require_entitlement("ha lease", state.entitlements.ha) {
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
    /// Required when clearing a live lease: must match the active holder.
    #[serde(default)]
    expected_holder: Option<String>,
}

async fn ha_lease_post(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(request): Json<HaLeaseCommit>,
) -> axum::response::Response {
    let grant = match authorize_ha_route(&headers, &state, Role::Admin).await {
        Ok(grant) => grant,
        Err(response) => return *response,
    };
    if let Err(response) = require_entitlement("ha lease", state.entitlements.ha) {
        return *response;
    }
    let who = actor_display(&grant);
    let _ = request.now_ms;
    match state.ha_leases.commit(
        request.expected_term,
        request.lease,
        request.snapshot,
        request.expected_holder.as_deref(),
    ) {
        Ok(pair) => {
            audit_mutation(
                &state,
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
                &state,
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

/// `{"error": message}` with a status code.
fn api_error(status: StatusCode, message: impl Into<String>) -> axum::response::Response {
    (status, Json(serde_json::json!({ "error": message.into() }))).into_response()
}

/// Open the tenant store for this server (override or default).
fn control_tenant_store(state: &AppState) -> Result<super::tenants::TenantStore, String> {
    let path = state
        .tenant_file
        .clone()
        .unwrap_or_else(super::tenants::resolve_tenant_file);
    super::tenants::TenantStore::open(path)
}

/// Machine settings for this server: the operator's
/// `machines_config` when present (with `machines_dir` overriding
/// `.dir` when set), else default caps with the optional dir
/// override (explicit dir wins, else `RUNNER_MACHINE_DIR`/XDG).
fn control_machines_config(state: &AppState) -> runner_core::config::SandboxMachinesConfig {
    let mut cfg = state.machines_config.clone().unwrap_or_default();
    if state.machines_dir.is_some() {
        cfg.dir = state.machines_dir.clone();
    }
    cfg
}

/// Open the machine store for this server.
fn control_machine_store(
    state: &AppState,
) -> Result<runner_core::fs::machine::MachineStore, String> {
    let machines = control_machines_config(state);
    machines.validate()?;
    let root = runner_core::fs::machine::resolve_machine_dir(machines.dir.as_deref());
    runner_core::fs::machine::MachineStore::open(
        root,
        machines.max_machines,
        machines.max_fork_depth,
    )
}

/// Open the full machine runtime (forks need the sandbox crate).
fn control_machine_runtime(
    state: &AppState,
) -> Result<runner_sandbox::machine_runtime::MachineRuntime, String> {
    runner_sandbox::machine_runtime::MachineRuntime::open(&control_machines_config(state))
}

/// Best-effort PID-liveness sweep over every machine slot: dead
/// supervisor PIDs stop reading `Running` and stop holding tenant
/// quota. Never fails the caller (read paths stay total).
fn reconcile_machine_liveness(store: &runner_core::fs::machine::MachineStore) {
    let Ok(records) = store.list_machines() else {
        return;
    };
    for record in records {
        let _ = store.reconcile_pid_liveness(&record.name);
    }
}

/// Machine-route caller: a session grant (global roles) or a
/// tenant API key (scoped operator inside its own tenant).
enum MachineCaller {
    Session(Grant),
    Tenant(String),
}

impl MachineCaller {
    fn actor(&self) -> String {
        match self {
            MachineCaller::Session(grant) => grant.actor.clone().unwrap_or("unknown".to_string()),
            MachineCaller::Tenant(tenant) => format!("tenant {tenant} [api-key]"),
        }
    }

    fn tenant_scope(&self) -> Option<&str> {
        match self {
            MachineCaller::Session(_) => None,
            MachineCaller::Tenant(tenant) => Some(tenant),
        }
    }
}

/// Authorize a machine route: session roles first, then a tenant
/// API key fallback (tenant-scoped). A valid-but-weak session
/// keeps its 403; only 401s fall through to key verification.
async fn machine_caller(
    headers: &axum::http::HeaderMap,
    state: &AppState,
    min: Role,
) -> Result<MachineCaller, Box<axum::response::Response>> {
    match authorize(headers, state, min).await {
        Ok(grant) => Ok(MachineCaller::Session(grant)),
        Err(denied) => {
            if denied.status() != StatusCode::UNAUTHORIZED {
                return Err(denied);
            }
            let token = headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.strip_prefix("Bearer "))
                .unwrap_or("");
            let store = control_tenant_store(state)
                .map_err(|e| Box::new(api_error(StatusCode::INTERNAL_SERVER_ERROR, e)))?;
            match store.verify_api_key(token) {
                Some(tenant) => Ok(MachineCaller::Tenant(tenant)),
                None => Err(denied),
            }
        }
    }
}

/// Snake-case profile name for tenant allowlist checks
/// (`WorkloadProfile` serializes `snake_case`; unknown shapes
/// fail closed downstream since they never match).
fn profile_snake(profile: runner_core::fs::machine::WorkloadProfile) -> String {
    serde_json::to_value(profile)
        .and_then(|v| {
            v.as_str()
                .map(str::to_string)
                .ok_or_else(|| serde::de::Error::custom("profile not a string"))
        })
        .unwrap_or_default()
}

/// Refuse tenant-scoped callers touching another tenant's (or an
/// unscoped) machine. Session callers pass through. Returns the
/// denial response when refused, `None` when allowed.
fn check_tenant_ownership(
    caller: &MachineCaller,
    record: &runner_core::fs::machine::MachineRecord,
) -> Option<axum::response::Response> {
    if let Some(tenant) = caller.tenant_scope() {
        if record.tenant_id.as_deref() != Some(tenant) {
            return Some(api_error(
                StatusCode::FORBIDDEN,
                format!("machine '{}' belongs to another tenant", record.name),
            ));
        }
    }
    None
}

#[derive(Debug, Deserialize)]
struct CreateTenantBody {
    tenant_id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    max_machines: Option<u32>,
    #[serde(default)]
    allowed_profiles: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct EnrollmentTokenBody {
    #[serde(default)]
    ttl_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct EnrollBody {
    token: String,
}

#[derive(Debug, Deserialize)]
struct CreateMachineBody {
    name: String,
    #[serde(default)]
    backend: Option<String>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    agent: Option<String>,
    #[serde(default)]
    root: Option<String>,
    #[serde(default)]
    gpu_count: Option<u32>,
    #[serde(default)]
    gpu_sku: Option<String>,
    #[serde(default)]
    vcpus: Option<u32>,
    #[serde(default)]
    mem_mib: Option<u64>,
    #[serde(default)]
    services: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct ForkMachineBody {
    fork_name: String,
}

#[derive(Debug, Deserialize)]
struct ControlMachineBody {
    action: String,
}

#[derive(Debug, Deserialize)]
struct ExecMachineBody {
    command: Vec<String>,
    #[serde(default)]
    timeout_secs: Option<u64>,
    #[serde(default)]
    cwd: Option<String>,
}

/// `GET /api/v1/tenants` (Viewer): sanitized tenant summaries
/// with live machine counts. Never exposes key/token material.
async fn list_tenants(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    if let Err(response) = authorize(&headers, &state, Role::Viewer).await {
        return *response;
    }
    let store = match control_tenant_store(&state) {
        Ok(store) => store,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    // Counts are best-effort: a broken machine store must not
    // hide tenant administration.
    let mut counts: HashMap<String, usize> = HashMap::new();
    if let Ok(machines) = control_machine_store(&state).and_then(|s| s.list_machines()) {
        for record in &machines {
            if let Some(tenant) = &record.tenant_id {
                *counts.entry(tenant.clone()).or_insert(0) += 1;
            }
        }
    }
    Json(store.list_summaries(&counts)).into_response()
}

/// `POST /api/v1/tenants` (Admin): create a tenant and mint its
/// first API key. The raw key is returned once and never stored.
async fn create_tenant(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(body): Json<CreateTenantBody>,
) -> axum::response::Response {
    let grant = match authorize(&headers, &state, Role::Admin).await {
        Ok(grant) => grant,
        Err(response) => return *response,
    };
    if let Err(response) = require_ha_active(&state) {
        return *response;
    }
    let who = grant.actor.clone().unwrap_or("unknown".to_string());
    let mut store = match control_tenant_store(&state) {
        Ok(store) => store,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let name = body.name.unwrap_or_else(|| body.tenant_id.clone());
    match store.create_tenant(
        &body.tenant_id,
        &name,
        body.max_machines.unwrap_or(4),
        body.allowed_profiles.unwrap_or_default(),
    ) {
        Ok((tenant, api_key)) => {
            audit_mutation(
                &state,
                crate::audit::LogLevel::Info,
                format!("{} created tenant '{}'", who, tenant.tenant_id),
            )
            .await;
            (
                StatusCode::CREATED,
                Json(serde_json::json!({ "tenant": tenant, "api_key": api_key })),
            )
                .into_response()
        }
        Err(e) => {
            audit_mutation(
                &state,
                crate::audit::LogLevel::Warn,
                format!("{} create tenant '{}' refused: {e}", who, body.tenant_id),
            )
            .await;
            api_error(StatusCode::BAD_REQUEST, e)
        }
    }
}

/// `POST /api/v1/tenants/:id/enrollment-tokens` (Admin): mint a
/// single-use enrollment token. Raw token returned once.
async fn create_enrollment_token(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(tenant_id): axum::extract::Path<String>,
    Json(body): Json<EnrollmentTokenBody>,
) -> axum::response::Response {
    let grant = match authorize(&headers, &state, Role::Admin).await {
        Ok(grant) => grant,
        Err(response) => return *response,
    };
    if let Err(response) = require_ha_active(&state) {
        return *response;
    }
    let who = grant.actor.clone().unwrap_or("unknown".to_string());
    let mut store = match control_tenant_store(&state) {
        Ok(store) => store,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    match store.create_enrollment_token(&tenant_id, body.ttl_secs.unwrap_or(0)) {
        Ok((token, expires_secs)) => {
            audit_mutation(
                &state,
                crate::audit::LogLevel::Info,
                format!("{who} minted enrollment token for tenant '{tenant_id}'"),
            )
            .await;
            (
                StatusCode::CREATED,
                Json(serde_json::json!({ "token": token, "expires_secs": expires_secs })),
            )
                .into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e),
    }
}

/// `POST /api/v1/tenants/enroll`: exchange an unexpired
/// single-use enrollment token for a tenant API key. The token
/// itself is the credential (no session); the exchange is
/// HA-gated and audited without ever logging token material.
async fn enroll_tenant(
    State(state): State<AppState>,
    Json(body): Json<EnrollBody>,
) -> axum::response::Response {
    if let Err(response) = require_ha_active(&state) {
        return *response;
    }
    let mut store = match control_tenant_store(&state) {
        Ok(store) => store,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    match store.enroll_with_token(body.token.trim()) {
        Ok((tenant_id, api_key)) => {
            audit_mutation(
                &state,
                crate::audit::LogLevel::Info,
                format!("tenant '{tenant_id}' enrolled via single-use token"),
            )
            .await;
            (
                StatusCode::CREATED,
                Json(serde_json::json!({ "tenant_id": tenant_id, "api_key": api_key })),
            )
                .into_response()
        }
        Err(e) => {
            audit_mutation(
                &state,
                crate::audit::LogLevel::Warn,
                format!("tenant enrollment refused: {e}"),
            )
            .await;
            api_error(StatusCode::UNAUTHORIZED, e)
        }
    }
}

/// `GET /api/v1/machines` (Viewer, or tenant key scoped to its
/// own machines): full records (the store holds no secrets).
async fn list_machines(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    let caller = match machine_caller(&headers, &state, Role::Viewer).await {
        Ok(caller) => caller,
        Err(response) => return *response,
    };
    let store = match control_machine_store(&state) {
        Ok(store) => store,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    reconcile_machine_liveness(&store);
    match store.list_machines() {
        Ok(records) => {
            let scoped: Vec<_> = match caller.tenant_scope() {
                Some(tenant) => records
                    .into_iter()
                    .filter(|record| record.tenant_id.as_deref() == Some(tenant))
                    .collect(),
                None => records,
            };
            Json(scoped).into_response()
        }
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// `POST /api/v1/machines` (Operator, or tenant key): create a
/// machine, stamping the caller's tenant and enforcing its quota
/// and profile allowlist.
async fn create_machine_route(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(body): Json<CreateMachineBody>,
) -> axum::response::Response {
    use runner_core::fs::machine::validate_machine_name;
    use runner_sandbox::machine_runtime::{build_create_spec, MachineCreateOptions};

    let caller = match machine_caller(&headers, &state, Role::Operator).await {
        Ok(caller) => caller,
        Err(response) => return *response,
    };
    if let Err(response) = require_ha_active(&state) {
        return *response;
    }
    if let Err(e) = validate_machine_name(&body.name) {
        return api_error(StatusCode::BAD_REQUEST, e);
    }
    let machines = control_machines_config(&state);
    let mut spec = match build_create_spec(
        &body.name,
        &MachineCreateOptions {
            backend: body.backend.as_deref().unwrap_or("auto"),
            profile: body.profile.as_deref().unwrap_or("agent-workspace"),
            agent: body.agent.as_deref(),
            root: body.root.as_deref().unwrap_or("unprivileged"),
            gpu_count: body.gpu_count.unwrap_or(0),
            gpu_sku: body.gpu_sku.as_deref(),
            vcpus: body.vcpus.unwrap_or(2),
            mem_mib: body.mem_mib.unwrap_or(2048),
            services: body.services.unwrap_or(false),
        },
        &machines,
    ) {
        Ok(spec) => spec,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, e),
    };
    let runtime = match runner_sandbox::machine_runtime::MachineRuntime::open(&machines) {
        Ok(runtime) => runtime,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    // Fail-fast pre-checks; the store commit re-enforces the cap
    // atomically, so concurrent creates can never slip past.
    let tenant_quota: Option<usize> = if let Some(tenant) = caller.tenant_scope() {
        let store = match control_tenant_store(&state) {
            Ok(store) => store,
            Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e),
        };
        if let Err(e) = store.check_profile(tenant, &profile_snake(spec.profile)) {
            return api_error(StatusCode::FORBIDDEN, e);
        }
        let tenant_record = match store.load_tenant(tenant) {
            Ok(record) => record,
            Err(e) => return api_error(StatusCode::FORBIDDEN, e),
        };
        // Dead PIDs release their quota before the count.
        reconcile_machine_liveness(runtime.store());
        let current = runtime
            .store()
            .count_for_tenant(tenant)
            .unwrap_or(usize::MAX);
        if let Err(e) = store.check_quota(tenant, current) {
            return api_error(StatusCode::FORBIDDEN, e);
        }
        spec.tenant_id = Some(tenant.to_string());
        Some(tenant_record.max_machines as usize)
    } else {
        None
    };
    match runtime.create_machine_with_quota(&spec, tenant_quota) {
        Ok(record) => {
            audit_mutation(
                &state,
                crate::audit::LogLevel::Info,
                format!("{} created machine '{}'", caller.actor(), record.name),
            )
            .await;
            (
                StatusCode::CREATED,
                Json(serde_json::json!({ "machine": record })),
            )
                .into_response()
        }
        Err(e) if e.contains("machine quota reached") => api_error(StatusCode::FORBIDDEN, e),
        Err(e) => api_error(StatusCode::BAD_REQUEST, e),
    }
}

/// `POST /api/v1/machines/:name/fork` (Operator, or tenant key
/// owning the parent): fork into an independent child slot.
async fn fork_machine_route(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(name): axum::extract::Path<String>,
    Json(body): Json<ForkMachineBody>,
) -> axum::response::Response {
    use runner_core::fs::machine::validate_machine_name;

    let caller = match machine_caller(&headers, &state, Role::Operator).await {
        Ok(caller) => caller,
        Err(response) => return *response,
    };
    if let Err(response) = require_ha_active(&state) {
        return *response;
    }
    if let Err(e) =
        validate_machine_name(&name).and_then(|()| validate_machine_name(&body.fork_name))
    {
        return api_error(StatusCode::BAD_REQUEST, e);
    }
    let runtime = match control_machine_runtime(&state) {
        Ok(runtime) => runtime,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let parent = match runtime.store().load_machine(&name) {
        Ok(record) => record,
        Err(_) => {
            return api_error(StatusCode::NOT_FOUND, format!("unknown machine {name:?}"));
        }
    };
    if let Some(response) = check_tenant_ownership(&caller, &parent) {
        return response;
    }
    // Fail-fast pre-checks; the store commit re-enforces the cap
    // atomically. The fork inherits the parent's profile, so a
    // profile revoked after the parent was created still refuses.
    let tenant_quota: Option<usize> = if let Some(tenant) = caller.tenant_scope() {
        let store = match control_tenant_store(&state) {
            Ok(store) => store,
            Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e),
        };
        if let Err(e) = store.check_profile(tenant, &profile_snake(parent.profile)) {
            return api_error(StatusCode::FORBIDDEN, e);
        }
        let tenant_record = match store.load_tenant(tenant) {
            Ok(record) => record,
            Err(e) => return api_error(StatusCode::FORBIDDEN, e),
        };
        // Dead PIDs release their quota before the count.
        reconcile_machine_liveness(runtime.store());
        let current = runtime
            .store()
            .count_for_tenant(tenant)
            .unwrap_or(usize::MAX);
        if let Err(e) = store.check_quota(tenant, current) {
            return api_error(StatusCode::FORBIDDEN, e);
        }
        Some(tenant_record.max_machines as usize)
    } else {
        None
    };
    match runtime
        .fork_machine_with_quota(&name, &body.fork_name, tenant_quota)
        .await
    {
        Ok(record) => {
            audit_mutation(
                &state,
                crate::audit::LogLevel::Info,
                format!(
                    "{} forked machine '{name}' -> '{}'",
                    caller.actor(),
                    record.name
                ),
            )
            .await;
            (
                StatusCode::CREATED,
                Json(serde_json::json!({ "machine": record })),
            )
                .into_response()
        }
        Err(e) if e.contains("machine quota reached") => api_error(StatusCode::FORBIDDEN, e),
        Err(e) => api_error(StatusCode::BAD_REQUEST, e),
    }
}

/// `POST /api/v1/machines/:name/control` (Operator, or tenant
/// key owning the machine): lifecycle transitions and removal.
async fn control_machine_route(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(name): axum::extract::Path<String>,
    Json(body): Json<ControlMachineBody>,
) -> axum::response::Response {
    use runner_core::fs::machine::{
        check_control_transition, parse_control_action, validate_machine_name, MachineControlAction,
    };

    let caller = match machine_caller(&headers, &state, Role::Operator).await {
        Ok(caller) => caller,
        Err(response) => return *response,
    };
    if let Err(response) = require_ha_active(&state) {
        return *response;
    }
    if let Err(e) = validate_machine_name(&name) {
        return api_error(StatusCode::BAD_REQUEST, e);
    }
    let action = match parse_control_action(&body.action) {
        Ok(action) => action,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, e),
    };
    let runtime = match control_machine_runtime(&state) {
        Ok(runtime) => runtime,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let record = match runtime.store().load_machine(&name) {
        Ok(record) => record,
        Err(_) => {
            return api_error(StatusCode::NOT_FOUND, format!("unknown machine {name:?}"));
        }
    };
    if let Some(response) = check_tenant_ownership(&caller, &record) {
        return response;
    }
    // Pre-check keeps illegal transitions on 409; the runtime
    // re-validates before driving the real effect.
    if action != MachineControlAction::Remove {
        if let Err(e) = check_control_transition(record.state, action) {
            return api_error(StatusCode::CONFLICT, e);
        }
    }
    match runtime.control_persistent_machine(&name, action).await {
        Ok(updated) => {
            if action == MachineControlAction::Remove {
                audit_mutation(
                    &state,
                    crate::audit::LogLevel::Info,
                    format!("{} removed machine '{name}'", caller.actor()),
                )
                .await;
                Json(serde_json::json!({ "removed": name })).into_response()
            } else {
                audit_mutation(
                    &state,
                    crate::audit::LogLevel::Info,
                    format!(
                        "{} machine '{name}' control '{}'",
                        caller.actor(),
                        body.action.trim().to_ascii_lowercase(),
                    ),
                )
                .await;
                Json(serde_json::json!({ "machine": updated })).into_response()
            }
        }
        Err(e) if e.contains("cannot ") && e.contains(" from state ") => {
            api_error(StatusCode::CONFLICT, e)
        }
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// `POST /api/v1/machines/:name/exec` (Operator, or tenant key
/// owning the machine): run one command and capture the result.
/// Timeouts return as data (`timeout: true`, code 124), never as
/// transport errors.
async fn exec_machine_route(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(name): axum::extract::Path<String>,
    Json(body): Json<ExecMachineBody>,
) -> axum::response::Response {
    use runner_core::fs::machine::{validate_machine_exec, validate_machine_name};

    let caller = match machine_caller(&headers, &state, Role::Operator).await {
        Ok(caller) => caller,
        Err(response) => return *response,
    };
    if let Err(response) = require_ha_active(&state) {
        return *response;
    }
    if let Err(e) = validate_machine_name(&name) {
        return api_error(StatusCode::BAD_REQUEST, e);
    }
    let requested_timeout = body.timeout_secs.unwrap_or(300);
    if let Err(e) = validate_machine_exec(requested_timeout, &body.command) {
        return api_error(StatusCode::BAD_REQUEST, e);
    }
    // Validated timeouts still cap at one hour per call.
    let timeout = std::time::Duration::from_secs(requested_timeout.min(3600));
    let runtime = match control_machine_runtime(&state) {
        Ok(runtime) => runtime,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let record = match runtime.store().load_machine(&name) {
        Ok(record) => record,
        Err(_) => {
            return api_error(StatusCode::NOT_FOUND, format!("unknown machine {name:?}"));
        }
    };
    if let Some(response) = check_tenant_ownership(&caller, &record) {
        return response;
    }
    let start = std::time::Instant::now();
    match runtime
        .exec_in_machine(
            &name,
            &runner_sandbox::machine_runtime::MachineExecOptions {
                argv: body.command.clone(),
                cwd: body.cwd.clone(),
                env: Vec::new(),
                timeout,
                pty: None,
            },
        )
        .await
    {
        Ok(out) => {
            audit_mutation(
                &state,
                crate::audit::LogLevel::Info,
                format!(
                    "{} executed on machine '{name}' (code {}, timeout {})",
                    caller.actor(),
                    out.code,
                    out.timed_out,
                ),
            )
            .await;
            Json(serde_json::json!({
                "code": out.code,
                "stdout": String::from_utf8_lossy(&out.stdout),
                "stderr": String::from_utf8_lossy(&out.stderr),
                "elapsed_secs": start.elapsed().as_secs_f64(),
                "timeout": out.timed_out,
            }))
            .into_response()
        }
        Err(e) => {
            let status = if e.contains("need running") {
                StatusCode::CONFLICT
            } else if e.contains("offline") {
                StatusCode::BAD_GATEWAY
            } else if e.contains("cwd")
                || e.contains("workspace-relative")
                || e.contains("must not be blank")
                || e.contains("timeout_secs")
                || e.contains("needs a command")
                || e.contains("pty")
            {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            audit_mutation(
                &state,
                crate::audit::LogLevel::Warn,
                format!("{} exec on machine '{name}' refused: {e}", caller.actor()),
            )
            .await;
            api_error(status, e)
        }
    }
}

fn pty_attach_status(error: &str) -> StatusCode {
    if error.contains("read machine") || error.contains("unknown machine") {
        StatusCode::NOT_FOUND
    } else if error.contains("need running") {
        StatusCode::CONFLICT
    } else if error.contains("offline") {
        StatusCode::BAD_GATEWAY
    } else if error.contains("cap") {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::BAD_REQUEST
    }
}

fn pty_command_status(err: super::pty::PtyCommandError) -> StatusCode {
    match err {
        super::pty::PtyCommandError::NotFound => StatusCode::NOT_FOUND,
        super::pty::PtyCommandError::Forbidden => StatusCode::FORBIDDEN,
        super::pty::PtyCommandError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
    }
}

#[derive(Debug, Deserialize)]
struct PtyStreamQuery {
    client_id: String,
    cols: u16,
    rows: u16,
    #[serde(default)]
    pane: Option<u16>,
    #[serde(default)]
    read_only: bool,
}

#[derive(Debug, Deserialize)]
struct PtyInputBody {
    session_id: String,
    #[serde(default)]
    data_b64: Option<String>,
    #[serde(default)]
    data: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PtyResizeBody {
    session_id: String,
    cols: u16,
    rows: u16,
}

#[derive(Debug, Deserialize)]
struct PtySessionBody {
    session_id: String,
}

fn decode_pty_input(body: &PtyInputBody) -> Result<Vec<u8>, String> {
    let bytes = if let Some(encoded) = &body.data_b64 {
        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|err| format!("pty input: {err}"))?
    } else if let Some(text) = &body.data {
        text.as_bytes().to_vec()
    } else {
        return Err("pty input needs data_b64 or data".to_string());
    };
    if bytes.len() > super::pty::MAX_PTY_INPUT_BYTES {
        return Err(format!(
            "pty input exceeds {} bytes",
            super::pty::MAX_PTY_INPUT_BYTES
        ));
    }
    Ok(bytes)
}

/// Drop-time detach audit. Attach is logged before the stream
/// starts; this records the end without any keystroke bytes.
struct PtyDetachAudit {
    state: AppState,
    message: String,
}

impl Drop for PtyDetachAudit {
    fn drop(&mut self) {
        let state = self.state.clone();
        let message = std::mem::take(&mut self.message);
        tokio::spawn(async move {
            audit_mutation(&state, crate::audit::LogLevel::Info, message).await;
        });
    }
}

fn pty_sse(
    session_id: &str,
    event: runner_sandbox::vsock::MuxWebEvent,
) -> axum::response::sse::Event {
    use runner_sandbox::vsock::MuxWebEvent;
    let (name, body) = match event {
        MuxWebEvent::Ready { pane, panes } => (
            "ready",
            serde_json::json!({
                "session_id": session_id,
                "pane": pane,
                "panes": panes,
            }),
        ),
        MuxWebEvent::Data {
            pane,
            seq,
            data_b64,
        } => (
            "data",
            serde_json::json!({ "pane": pane, "seq": seq, "data_b64": data_b64 }),
        ),
        MuxWebEvent::Resync {
            pane,
            seq,
            text_b64,
        } => (
            "resync",
            serde_json::json!({ "pane": pane, "seq": seq, "text_b64": text_b64 }),
        ),
        MuxWebEvent::Activity {
            pane,
            state,
            detail,
        } => (
            "activity",
            serde_json::json!({ "pane": pane, "state": state, "detail": detail }),
        ),
        MuxWebEvent::Exited { pane, code } => {
            ("exited", serde_json::json!({ "pane": pane, "code": code }))
        }
        MuxWebEvent::PaneGone { pane } => ("gone", serde_json::json!({ "pane": pane })),
        MuxWebEvent::Error { message } => ("error", serde_json::json!({ "message": message })),
    };
    axum::response::sse::Event::default()
        .event(name)
        .json_data(body)
        .unwrap_or_else(|_| axum::response::sse::Event::default().event("error"))
}

async fn pty_prepare(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    name: &str,
) -> Result<(MachineCaller, runner_core::fs::machine::MachineRecord), Box<axum::response::Response>>
{
    use runner_core::fs::machine::validate_machine_name;
    let caller = machine_caller(headers, state, Role::Operator).await?;
    require_ha_active(state)?;
    if let Err(error) = validate_machine_name(name) {
        return Err(Box::new(api_error(StatusCode::BAD_REQUEST, error)));
    }
    let runtime = match control_machine_runtime(state) {
        Ok(runtime) => runtime,
        Err(error) => {
            return Err(Box::new(api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                error,
            )))
        }
    };
    let record = match runtime.store().load_machine(name) {
        Ok(record) => record,
        Err(_) => {
            return Err(Box::new(api_error(
                StatusCode::NOT_FOUND,
                format!("unknown machine {name:?}"),
            )))
        }
    };
    if let Some(response) = check_tenant_ownership(&caller, &record) {
        return Err(Box::new(response));
    }
    Ok((caller, record))
}

async fn pty_stream(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(name): axum::extract::Path<String>,
    Query(query): Query<PtyStreamQuery>,
) -> axum::response::Response {
    let early = match machine_caller(&headers, &state, Role::Operator).await {
        Ok(caller) => caller,
        Err(response) => return *response,
    };
    if let Err(response) = require_ha_active(&state) {
        return *response;
    }
    if query.client_id.is_empty() || query.client_id.len() > 128 {
        return api_error(StatusCode::BAD_REQUEST, "client_id must be 1..=128 bytes");
    }
    if let Err(error) = runner_sandbox::vsock::validate_pty_dims(query.cols, query.rows) {
        return api_error(StatusCode::BAD_REQUEST, error);
    }
    let _ = early;
    let (caller, _record) = match pty_prepare(&state, &headers, &name).await {
        Ok(pair) => pair,
        Err(response) => return *response,
    };
    let runtime = match control_machine_runtime(&state) {
        Ok(runtime) => runtime,
        Err(error) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, error),
    };
    let uds =
        match runner_sandbox::vsock::resolve_mux_web_uds(&runtime, &name, query.cols, query.rows) {
            Ok(path) => path,
            Err(error) => return api_error(pty_attach_status(&error), error),
        };
    let (session_id, cmd_rx, guard) = match state
        .web_pty
        .reserve(name.clone(), caller.tenant_scope().map(str::to_string))
    {
        Ok(reserved) => reserved,
        Err(error) => return api_error(StatusCode::SERVICE_UNAVAILABLE, error),
    };
    let hello = runner_sandbox::vsock::MuxHelloParams {
        client_id: query.client_id,
        read_only: query.read_only,
        cols: query.cols,
        rows: query.rows,
        pane: query.pane,
        last_gen: 0,
        last_seq: 0,
    };
    let (event_tx, event_rx) = tokio::sync::mpsc::channel(64);
    let drive_tx = event_tx.clone();
    tokio::spawn(async move {
        if let Err(message) =
            runner_sandbox::vsock::drive_mux_web(uds, hello, cmd_rx, event_tx).await
        {
            let _ = drive_tx
                .send(runner_sandbox::vsock::MuxWebEvent::Error { message })
                .await;
        }
    });
    let actor = caller.actor();
    audit_mutation(
        &state,
        crate::audit::LogLevel::Info,
        format!("{actor} attached pty on machine '{name}'"),
    )
    .await;
    let detach_audit = PtyDetachAudit {
        state: state.clone(),
        message: format!("{actor} detached pty on machine '{name}'"),
    };
    let expires_at = match &caller {
        MachineCaller::Session(grant) => grant.expires_at,
        MachineCaller::Tenant(_) => None,
    };
    let session_for_stream = session_id;
    let events = futures_util::stream::unfold(
        (event_rx, guard, detach_audit, expires_at),
        move |(mut event_rx, guard, detach_audit, expires_at)| {
            let session_id = session_for_stream.clone();
            async move {
                if grant_expired(expires_at, Instant::now()) {
                    return None;
                }
                let event = event_rx.recv().await?;
                if grant_expired(expires_at, Instant::now()) {
                    return None;
                }
                let frame = Ok::<_, axum::Error>(pty_sse(&session_id, event));
                Some((frame, (event_rx, guard, detach_audit, expires_at)))
            }
        },
    );
    axum::response::Sse::new(events).into_response()
}

async fn pty_dispatch(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    name: &str,
    session_id: &str,
    cmd: runner_sandbox::vsock::MuxWebCommand,
    verb: Option<&str>,
) -> axum::response::Response {
    let (caller, _record) = match pty_prepare(state, headers, name).await {
        Ok(pair) => pair,
        Err(response) => return *response,
    };
    if let Err(error) = state
        .web_pty
        .send(session_id, name, caller.tenant_scope(), cmd)
    {
        return api_error(pty_command_status(error), "pty session refused");
    }
    if let Some(verb) = verb {
        audit_mutation(
            state,
            crate::audit::LogLevel::Info,
            format!("{} {verb} pty on machine '{name}'", caller.actor()),
        )
        .await;
    }
    (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response()
}

async fn pty_input(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(name): axum::extract::Path<String>,
    Json(body): Json<PtyInputBody>,
) -> axum::response::Response {
    let bytes = match decode_pty_input(&body) {
        Ok(bytes) => bytes,
        Err(error) => return api_error(StatusCode::BAD_REQUEST, error),
    };
    pty_dispatch(
        &state,
        &headers,
        &name,
        &body.session_id,
        runner_sandbox::vsock::MuxWebCommand::Input(bytes),
        None,
    )
    .await
}

async fn pty_resize(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(name): axum::extract::Path<String>,
    Json(body): Json<PtyResizeBody>,
) -> axum::response::Response {
    if let Err(error) = runner_sandbox::vsock::validate_pty_dims(body.cols, body.rows) {
        return api_error(StatusCode::BAD_REQUEST, error);
    }
    pty_dispatch(
        &state,
        &headers,
        &name,
        &body.session_id,
        runner_sandbox::vsock::MuxWebCommand::Resize(body.cols, body.rows),
        None,
    )
    .await
}

async fn pty_takeover(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(name): axum::extract::Path<String>,
    Json(body): Json<PtySessionBody>,
) -> axum::response::Response {
    pty_dispatch(
        &state,
        &headers,
        &name,
        &body.session_id,
        runner_sandbox::vsock::MuxWebCommand::Takeover,
        Some("takeover"),
    )
    .await
}

async fn pty_handoff(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(name): axum::extract::Path<String>,
    Json(body): Json<PtySessionBody>,
) -> axum::response::Response {
    pty_dispatch(
        &state,
        &headers,
        &name,
        &body.session_id,
        runner_sandbox::vsock::MuxWebCommand::Handoff,
        Some("handoff"),
    )
    .await
}

fn owner_name(owner: super::computer_use::ArbitrationOwner) -> &'static str {
    match owner {
        super::computer_use::ArbitrationOwner::Idle => "idle",
        super::computer_use::ArbitrationOwner::HumanTakeover => "human",
        super::computer_use::ArbitrationOwner::AgentActive => "agent",
    }
}

fn parse_owner(kind: &str) -> Result<super::computer_use::ArbitrationOwner, String> {
    match kind {
        "human" => Ok(super::computer_use::ArbitrationOwner::HumanTakeover),
        "agent" => Ok(super::computer_use::ArbitrationOwner::AgentActive),
        _ => Err(format!("actor_kind {kind:?} must be human or agent")),
    }
}

fn arbitration_json(snap: &super::computer_use::ArbitrationSnapshot) -> serde_json::Value {
    serde_json::json!({
        "generation": snap.generation,
        "owner": owner_name(snap.owner),
        "owner_actor": snap.owner_actor,
        "ro_viewers": snap.ro_viewers,
    })
}

fn action_kind(action: &runner_sandbox::a11y::ComputerInputAction) -> &'static str {
    use runner_sandbox::a11y::ComputerInputAction;
    match action {
        ComputerInputAction::Click { .. } => "click",
        ComputerInputAction::DoubleClick { .. } => "double_click",
        ComputerInputAction::Move { .. } => "move",
        ComputerInputAction::Drag { .. } => "drag",
        ComputerInputAction::TypeText { .. } => "type_text",
        ComputerInputAction::PressKey { .. } => "press_key",
        ComputerInputAction::Scroll { .. } => "scroll",
    }
}

fn tile_json(tile: &runner_sandbox::display::DirtyTile) -> serde_json::Value {
    serde_json::json!({
        "x": tile.x,
        "y": tile.y,
        "w": tile.w,
        "h": tile.h,
        "png_b64": base64::engine::general_purpose::STANDARD.encode(&tile.png),
    })
}

fn frame_sse(frame: &super::computer_use::FrameEvent) -> axum::response::sse::Event {
    let tiles: Vec<_> = frame.tiles.iter().map(tile_json).collect();
    axum::response::sse::Event::default()
        .event("frame")
        .json_data(serde_json::json!({
            "seq": frame.seq,
            "width": frame.width,
            "height": frame.height,
            "tiles": tiles,
        }))
        .unwrap_or_else(|_| axum::response::sse::Event::default().event("error"))
}

async fn screen_stream(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> axum::response::Response {
    let caller = match pty_prepare(&state, &headers, &name).await {
        Ok((caller, _)) => caller,
        Err(response) => return *response,
    };
    let sub = match state.computer_use.displays.subscribe(&name) {
        Ok(sub) => sub,
        Err(error) => return api_error(StatusCode::BAD_REQUEST, error),
    };
    let expires_at = match &caller {
        MachineCaller::Session(grant) => grant.expires_at,
        MachineCaller::Tenant(_) => None,
    };
    let events = futures_util::stream::unfold(sub, move |mut sub| async move {
        if grant_expired(expires_at, Instant::now()) {
            return None;
        }
        let frame = sub.recv().await?;
        if grant_expired(expires_at, Instant::now()) {
            return None;
        }
        let event = Ok::<_, axum::Error>(frame_sse(&frame));
        Some((event, sub))
    });
    axum::response::Sse::new(events).into_response()
}

async fn a11y_probe(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> axum::response::Response {
    if let Err(response) = pty_prepare(&state, &headers, &name).await {
        return *response;
    }
    let probe = state.computer_use.a11y_probe();
    Json(serde_json::json!({
        "backend": probe.backend,
        "available": probe.available,
        "detail": probe.detail,
    }))
    .into_response()
}

async fn arbitration_get(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> axum::response::Response {
    if let Err(response) = pty_prepare(&state, &headers, &name).await {
        return *response;
    }
    let snap = state.computer_use.locks.snapshot(&name, Instant::now());
    Json(arbitration_json(&snap)).into_response()
}

#[derive(Debug, Deserialize)]
struct ArbitrationBody {
    action: String,
    #[serde(default)]
    actor_kind: Option<String>,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

async fn arbitration_post(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(name): axum::extract::Path<String>,
    Json(body): Json<ArbitrationBody>,
) -> axum::response::Response {
    let (caller, _) = match pty_prepare(&state, &headers, &name).await {
        Ok(pair) => pair,
        Err(response) => return *response,
    };
    let now = Instant::now();
    let result = match body.action.as_str() {
        "snapshot" => Ok(state.computer_use.locks.snapshot(&name, now).generation),
        "acquire" => {
            let kind = match body.actor_kind.as_deref().map(parse_owner) {
                Some(Ok(kind)) => kind,
                Some(Err(error)) => return api_error(StatusCode::BAD_REQUEST, error),
                None => return api_error(StatusCode::BAD_REQUEST, "acquire needs actor_kind"),
            };
            let ttl = std::time::Duration::from_secs(body.ttl_secs.unwrap_or(60).clamp(1, 3600));
            state
                .computer_use
                .locks
                .acquire(&name, kind, &caller.actor(), ttl, now)
        }
        "hand_back" => state
            .computer_use
            .locks
            .hand_back(&name, &caller.actor(), now),
        _ => return api_error(StatusCode::BAD_REQUEST, "unknown arbitration action"),
    };
    match result {
        Ok(generation) => {
            audit_mutation(
                &state,
                crate::audit::LogLevel::Info,
                format!(
                    "{} arbitration {} gen {generation} on machine '{name}'",
                    caller.actor(),
                    body.action
                ),
            )
            .await;
            let snap = state.computer_use.locks.snapshot(&name, now);
            Json(arbitration_json(&snap)).into_response()
        }
        Err(error) => api_error(StatusCode::CONFLICT, error),
    }
}

#[derive(Debug, Deserialize)]
struct ComputerInputBody {
    generation: u64,
    actor_kind: String,
    action: runner_sandbox::a11y::ComputerInputAction,
}

async fn computer_input(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(name): axum::extract::Path<String>,
    Json(body): Json<ComputerInputBody>,
) -> axum::response::Response {
    let (caller, _) = match pty_prepare(&state, &headers, &name).await {
        Ok(pair) => pair,
        Err(response) => return *response,
    };
    let kind = match parse_owner(&body.actor_kind) {
        Ok(kind) => kind,
        Err(error) => return api_error(StatusCode::BAD_REQUEST, error),
    };
    let now = Instant::now();
    let generation = match state
        .computer_use
        .locks
        .fence_action(&name, body.generation, kind, now)
    {
        Ok(generation) => generation,
        Err(reason) => {
            let snap = state.computer_use.locks.snapshot(&name, now);
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "applied": false,
                    "generation": snap.generation,
                    "fenced_reason": reason,
                })),
            )
                .into_response();
        }
    };
    if let Err(error) = runner_sandbox::a11y::validate_computer_input(&body.action) {
        return api_error(StatusCode::BAD_REQUEST, error);
    }
    audit_mutation(
        &state,
        crate::audit::LogLevel::Info,
        format!(
            "{} input {} gen {generation} on machine '{name}'",
            caller.actor(),
            action_kind(&body.action)
        ),
    )
    .await;
    Json(serde_json::json!({
        "applied": true,
        "generation": generation,
    }))
    .into_response()
}

/// Build the router (pure constructor; integration-tested over TCP).
pub fn router(state: AppState) -> axum::Router {
    axum::Router::new()
        .route("/", get(dashboard))
        .route("/dashboard", get(dashboard))
        .route("/health", get(health))
        .route("/api/v1/health", get(health_summary))
        .route("/api/v1/stream", get(metrics_stream))
        .route("/api/v1/whoami", get(whoami))
        .route("/api/v1/hardware", get(hardware))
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
        .route("/api/v1/tenants", get(list_tenants).post(create_tenant))
        .route(
            "/api/v1/tenants/:id/enrollment-tokens",
            post(create_enrollment_token),
        )
        .route("/api/v1/tenants/enroll", post(enroll_tenant))
        .route(
            "/api/v1/machines",
            get(list_machines).post(create_machine_route),
        )
        .route("/api/v1/machines/:name/fork", post(fork_machine_route))
        .route(
            "/api/v1/machines/:name/control",
            post(control_machine_route),
        )
        .route("/api/v1/machines/:name/exec", post(exec_machine_route))
        .route("/api/v1/machines/:name/pty/stream", get(pty_stream))
        .route("/api/v1/machines/:name/pty/input", post(pty_input))
        .route("/api/v1/machines/:name/pty/resize", post(pty_resize))
        .route("/api/v1/machines/:name/pty/takeover", post(pty_takeover))
        .route("/api/v1/machines/:name/pty/handoff", post(pty_handoff))
        .route("/api/v1/machines/:name/screen/stream", get(screen_stream))
        .route("/api/v1/machines/:name/a11y", get(a11y_probe))
        .route(
            "/api/v1/machines/:name/arbitration",
            get(arbitration_get).post(arbitration_post),
        )
        .route("/api/v1/machines/:name/input", post(computer_input))
        .layer(axum::middleware::from_fn(security_headers_layer))
        .with_state(state)
}

/// Serve on a bound listener until error.
pub async fn serve_on(listener: tokio::net::TcpListener, state: AppState) -> anyhow::Result<()> {
    axum::serve(listener, router(state)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::auth::SessionStore;
    use super::super::fleet::FleetRegistry;
    use super::chargeback_body;
    use super::fleet_additives;
    use super::AppState;
    use axum::response::IntoResponse;

    fn test_state(dir: &std::path::Path, ha: crate::ha::HaCoordinator) -> AppState {
        AppState::new(
            FleetRegistry::new(),
            SessionStore::new(std::time::Duration::from_secs(3600)),
            None,
            None,
            None,
            Some(dir.join("audit.log")),
        )
        .with_tenant_file(dir.join("tenants.json"))
        .with_machines_dir(dir.join("machines"))
        .with_ha(ha)
    }

    async fn session_token(state: &AppState, groups: &[&str]) -> String {
        state
            .sessions
            .create(
                Some("tester@example.com".to_string()),
                groups.iter().map(|group| group.to_string()).collect(),
            )
            .await
            .token
    }

    fn bearer(token: &str) -> axum::http::HeaderMap {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        headers
    }

    async fn response_json(
        response: axum::response::Response,
    ) -> (axum::http::StatusCode, serde_json::Value) {
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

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
        let dir = runner_core::test_support::TempDir::new("sse-peers").unwrap();
        let state = test_state(dir.path(), crate::ha::HaCoordinator::disabled());
        let fleet = fleet_additives(&Some(snapshot), &state).await;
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
        let fleet = fleet_additives(&None, &state).await;
        assert!(fleet.wan_peers.is_null());
        assert!(fleet.selection_policy.is_null());
    }

    #[tokio::test]
    async fn tenant_routes_enforce_rbac_and_single_use_enroll() {
        use super::CreateTenantBody;
        use super::EnrollBody;
        use super::EnrollmentTokenBody;

        let dir = runner_core::test_support::TempDir::new("srv-tenants").unwrap();
        let state = test_state(dir.path(), crate::ha::HaCoordinator::disabled());
        let admin = session_token(&state, &["admin"]).await;
        let viewer = session_token(&state, &[]).await;

        // Admin creates; viewer is refused.
        let (status, body) = response_json(
            super::create_tenant(
                axum::extract::State(state.clone()),
                bearer(&admin),
                axum::Json(CreateTenantBody {
                    tenant_id: "acme".to_string(),
                    name: Some("Acme".to_string()),
                    max_machines: Some(1),
                    allowed_profiles: Some(vec!["agent_workspace".to_string()]),
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::CREATED, "{body}");
        assert_eq!(body["tenant"]["tenant_id"], "acme");
        let api_key = body["api_key"].as_str().unwrap().to_string();
        assert!(api_key.starts_with("ak_"), "{api_key}");

        let (status, _) = response_json(
            super::create_tenant(
                axum::extract::State(state.clone()),
                bearer(&viewer),
                axum::Json(CreateTenantBody {
                    tenant_id: "evil".to_string(),
                    name: None,
                    max_machines: None,
                    allowed_profiles: None,
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::FORBIDDEN);

        // Bad slugs and duplicates fail closed.
        for bad in ["Bad", "", "a/b"] {
            let (status, _) = response_json(
                super::create_tenant(
                    axum::extract::State(state.clone()),
                    bearer(&admin),
                    axum::Json(CreateTenantBody {
                        tenant_id: bad.to_string(),
                        name: None,
                        max_machines: None,
                        allowed_profiles: None,
                    }),
                )
                .await,
            )
            .await;
            assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{bad}");
        }
        let (status, _) = response_json(
            super::create_tenant(
                axum::extract::State(state.clone()),
                bearer(&admin),
                axum::Json(CreateTenantBody {
                    tenant_id: "acme".to_string(),
                    name: None,
                    max_machines: None,
                    allowed_profiles: None,
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);

        // Viewer lists sanitized summaries (no key/token material).
        let (status, body) = response_json(
            super::list_tenants(axum::extract::State(state.clone()), bearer(&viewer)).await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        assert_eq!(body.as_array().unwrap().len(), 1);
        assert_eq!(body[0]["tenant_id"], "acme");
        assert_eq!(body[0]["machine_count"], 0);
        let wire = body.to_string();
        assert!(!wire.contains("sha256"), "{wire}");
        assert!(!wire.contains(&api_key), "{wire}");

        // Enrollment token: mint, exchange, replay refused.
        let (status, body) = response_json(
            super::create_enrollment_token(
                axum::extract::State(state.clone()),
                bearer(&admin),
                axum::extract::Path("acme".to_string()),
                axum::Json(EnrollmentTokenBody { ttl_secs: Some(60) }),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::CREATED, "{body}");
        let token = body["token"].as_str().unwrap().to_string();
        let (status, body) = response_json(
            super::enroll_tenant(
                axum::extract::State(state.clone()),
                axum::Json(EnrollBody {
                    token: token.clone(),
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::CREATED, "{body}");
        assert_eq!(body["tenant_id"], "acme");
        let (status, _) = response_json(
            super::enroll_tenant(
                axum::extract::State(state.clone()),
                axum::Json(EnrollBody {
                    token: token.clone(),
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
        // Unknown token refused without oracle detail.
        let (status, body) = response_json(
            super::enroll_tenant(
                axum::extract::State(state.clone()),
                axum::Json(EnrollBody {
                    token: "enr_dead".to_string(),
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
        assert!(body["error"]
            .as_str()
            .unwrap()
            .contains("unknown or expired"));

        // Audit trail carries decisions, never secrets.
        let audit = std::fs::read_to_string(dir.path().join("audit.log")).unwrap();
        assert!(audit.contains("created tenant 'acme'"), "{audit}");
        assert!(!audit.contains(&api_key), "{audit}");
        assert!(!audit.contains(&token), "{audit}");
    }

    #[tokio::test]
    async fn machine_routes_scope_tenants_gate_quota_and_ha() {
        use super::ControlMachineBody;
        use super::CreateMachineBody;
        use super::ForkMachineBody;

        let dir = runner_core::test_support::TempDir::new("srv-machines").unwrap();
        let state = test_state(dir.path(), crate::ha::HaCoordinator::disabled());
        let operator = session_token(&state, &["ops"]).await;
        let viewer = session_token(&state, &[]).await;
        // Seed a quota-1 tenant + key directly through the store.
        let mut tenants =
            super::super::tenants::TenantStore::open(dir.path().join("tenants.json")).unwrap();
        let (_, tenant_key) = tenants
            .create_tenant("acme", "Acme", 1, vec!["agent_workspace".to_string()])
            .unwrap();

        let create_body = |name: &str| CreateMachineBody {
            name: name.to_string(),
            backend: Some("process".to_string()),
            profile: None,
            agent: None,
            root: None,
            gpu_count: None,
            gpu_sku: None,
            vcpus: None,
            mem_mib: None,
            services: None,
        };
        // Operator creates unscoped.
        let (status, body) = response_json(
            super::create_machine_route(
                axum::extract::State(state.clone()),
                bearer(&operator),
                axum::Json(create_body("ops-box")),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::CREATED, "{body}");
        assert!(body["machine"]["tenant_id"].is_null(), "{body}");
        // Viewer cannot create (403 stands, no tenant fallback).
        let (status, _) = response_json(
            super::create_machine_route(
                axum::extract::State(state.clone()),
                bearer(&viewer),
                axum::Json(create_body("nope")),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::FORBIDDEN);
        // Tenant key creates scoped; quota-1 blocks the second.
        let (status, body) = response_json(
            super::create_machine_route(
                axum::extract::State(state.clone()),
                bearer(&tenant_key),
                axum::Json(create_body("t1")),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::CREATED, "{body}");
        assert_eq!(body["machine"]["tenant_id"], "acme");
        let (status, body) = response_json(
            super::create_machine_route(
                axum::extract::State(state.clone()),
                bearer(&tenant_key),
                axum::Json(create_body("t2")),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{body}");
        assert!(body["error"].as_str().unwrap().contains("quota"), "{body}");
        // Fork own machine: quota still applies (create path).
        let (status, _) = response_json(
            super::fork_machine_route(
                axum::extract::State(state.clone()),
                bearer(&tenant_key),
                axum::extract::Path("t1".to_string()),
                axum::Json(ForkMachineBody {
                    fork_name: "t1-fork".to_string(),
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::FORBIDDEN);
        // Tenant cannot fork the operator's unscoped box.
        let (status, _) = response_json(
            super::fork_machine_route(
                axum::extract::State(state.clone()),
                bearer(&tenant_key),
                axum::extract::Path("ops-box".to_string()),
                axum::Json(ForkMachineBody {
                    fork_name: "steal".to_string(),
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::FORBIDDEN);
        // Tenant list sees only its own slot.
        let (status, body) = response_json(
            super::list_machines(axum::extract::State(state.clone()), bearer(&tenant_key)).await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        assert_eq!(body.as_array().unwrap().len(), 1);
        assert_eq!(body[0]["name"], "t1");
        // Control: start own, illegal pause conflicts, foreign refused.
        let (status, body) = response_json(
            super::control_machine_route(
                axum::extract::State(state.clone()),
                bearer(&tenant_key),
                axum::extract::Path("t1".to_string()),
                axum::Json(ControlMachineBody {
                    action: "start".to_string(),
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        assert_eq!(body["machine"]["state"], "running");
        let (status, _) = response_json(
            super::control_machine_route(
                axum::extract::State(state.clone()),
                bearer(&operator),
                axum::extract::Path("ops-box".to_string()),
                axum::Json(ControlMachineBody {
                    action: "pause".to_string(),
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::CONFLICT);
        let (status, _) = response_json(
            super::control_machine_route(
                axum::extract::State(state.clone()),
                bearer(&tenant_key),
                axum::extract::Path("ops-box".to_string()),
                axum::Json(ControlMachineBody {
                    action: "stop".to_string(),
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::FORBIDDEN);

        // Standby coordinators reject mutations with 409.
        let standby = test_state(
            dir.path(),
            crate::ha::HaCoordinator::memory("standby-1", 30_000),
        );
        let standby_admin = session_token(&standby, &["admin"]).await;
        let (status, _) = response_json(
            super::create_machine_route(
                axum::extract::State(standby.clone()),
                bearer(&standby_admin),
                axum::Json(create_body("ha-box")),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn control_machine_route_delegates_removal_and_container_start() {
        use super::ControlMachineBody;
        use super::CreateMachineBody;

        let dir = runner_core::test_support::TempDir::new("srv-mach-control").unwrap();
        let state = test_state(dir.path(), crate::ha::HaCoordinator::disabled());
        let operator = session_token(&state, &["ops"]).await;
        let create_body = |name: &str, backend: &str| CreateMachineBody {
            name: name.to_string(),
            backend: Some(backend.to_string()),
            profile: None,
            agent: None,
            root: None,
            gpu_count: None,
            gpu_sku: None,
            vcpus: None,
            mem_mib: None,
            services: None,
        };
        let control = |name: &str, action: &str| {
            (
                axum::extract::State(state.clone()),
                bearer(&operator),
                axum::extract::Path(name.to_string()),
                axum::Json(ControlMachineBody {
                    action: action.to_string(),
                }),
            )
        };
        let (status, _) = response_json(
            super::create_machine_route(
                axum::extract::State(state.clone()),
                bearer(&operator),
                axum::Json(create_body("ctr", "container")),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::CREATED);
        // No slot rootfs in the test env: Start stays metadata-only
        // through the runtime instead of faking a container.
        let (state_, headers, path, body) = control("ctr", "start");
        let (status, body) =
            response_json(super::control_machine_route(state_, headers, path, body).await).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        assert_eq!(body["machine"]["state"], "running");
        // Removal through the runtime keeps the `{removed}` shape.
        let (state_, headers, path, body) = control("ctr", "rm");
        let (status, body) =
            response_json(super::control_machine_route(state_, headers, path, body).await).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        assert_eq!(body["removed"], "ctr");
        let (status, body) = response_json(
            super::list_machines(axum::extract::State(state.clone()), bearer(&operator)).await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        assert!(body.as_array().unwrap().is_empty(), "{body}");
    }

    // Linux-only: the process tier executes real host commands
    // (`echo`/`sleep` resolve via PATH on Unix).
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exec_machine_route_captures_output_and_maps_errors() {
        use super::ControlMachineBody;
        use super::CreateMachineBody;
        use super::ExecMachineBody;

        let dir = runner_core::test_support::TempDir::new("srv-mach-exec").unwrap();
        let state = test_state(dir.path(), crate::ha::HaCoordinator::disabled());
        let operator = session_token(&state, &["ops"]).await;
        let mut tenants =
            super::super::tenants::TenantStore::open(dir.path().join("tenants.json")).unwrap();
        let (_, tenant_key) = tenants
            .create_tenant("acme", "Acme", 8, vec!["agent_workspace".to_string()])
            .unwrap();
        let create_body = |name: &str, backend: &str| CreateMachineBody {
            name: name.to_string(),
            backend: Some(backend.to_string()),
            profile: None,
            agent: None,
            root: None,
            gpu_count: None,
            gpu_sku: None,
            vcpus: None,
            mem_mib: None,
            services: None,
        };
        let exec_body =
            |command: Vec<&str>, timeout_secs: Option<u64>, cwd: Option<&str>| ExecMachineBody {
                command: command.into_iter().map(str::to_string).collect(),
                timeout_secs,
                cwd: cwd.map(str::to_string),
            };
        for (name, backend) in [
            ("box", "process"),
            ("ctrbox", "container"),
            ("vmbox", "microvm"),
        ] {
            let (status, body) = response_json(
                super::create_machine_route(
                    axum::extract::State(state.clone()),
                    bearer(&tenant_key),
                    axum::Json(create_body(name, backend)),
                )
                .await,
            )
            .await;
            assert_eq!(status, axum::http::StatusCode::CREATED, "{body}");
        }
        let (status, _) = response_json(
            super::create_machine_route(
                axum::extract::State(state.clone()),
                bearer(&operator),
                axum::Json(create_body("opsbox", "process")),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::CREATED);
        let exec = |headers: axum::http::HeaderMap, name: &str, body: ExecMachineBody| {
            super::exec_machine_route(
                axum::extract::State(state.clone()),
                headers,
                axum::extract::Path(name.to_string()),
                axum::Json(body),
            )
        };
        // Happy path: captured output with the full shape.
        let (status, body) = response_json(
            exec(
                bearer(&tenant_key),
                "box",
                exec_body(vec!["echo", "hi"], None, None),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        assert_eq!(body["code"], 0);
        assert_eq!(body["stdout"], "hi\n");
        assert_eq!(body["timeout"], false);
        assert!(body["elapsed_secs"].as_f64().unwrap() >= 0.0);
        // Timeout returns as data, not a transport error.
        let (status, body) = response_json(
            exec(
                bearer(&tenant_key),
                "box",
                exec_body(vec!["sleep", "30"], Some(1), None),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        assert_eq!(body["code"], 124);
        assert_eq!(body["timeout"], true);
        // Invalid timeout, empty command, and cwd escape: 400.
        for body in [
            exec_body(vec!["echo"], Some(0), None),
            exec_body(Vec::new(), None, None),
            exec_body(vec!["echo"], None, Some("../../..")),
        ] {
            let (status, _) = response_json(exec(bearer(&tenant_key), "box", body).await).await;
            assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
        }
        // Unknown machine: 404. Foreign machine: 403.
        let (status, _) = response_json(
            exec(
                bearer(&tenant_key),
                "ghost",
                exec_body(vec!["echo"], None, None),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND);
        let (status, _) = response_json(
            exec(
                bearer(&tenant_key),
                "opsbox",
                exec_body(vec!["echo"], None, None),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::FORBIDDEN);
        // Unrunning container: 409. Offline microvm: 502.
        let (status, _) = response_json(
            exec(
                bearer(&tenant_key),
                "ctrbox",
                exec_body(vec!["echo"], None, None),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::CONFLICT);
        let (status, _) = response_json(
            super::control_machine_route(
                axum::extract::State(state.clone()),
                bearer(&tenant_key),
                axum::extract::Path("vmbox".to_string()),
                axum::Json(ControlMachineBody {
                    action: "start".to_string(),
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let (status, body) = response_json(
            exec(
                bearer(&tenant_key),
                "vmbox",
                exec_body(vec!["echo"], None, None),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::BAD_GATEWAY, "{body}");
        // Standby coordinators reject exec with 409.
        let standby = test_state(
            dir.path(),
            crate::ha::HaCoordinator::memory("standby-1", 30_000),
        );
        let standby_admin = session_token(&standby, &["admin"]).await;
        let (status, _) = response_json(
            super::exec_machine_route(
                axum::extract::State(standby.clone()),
                bearer(&standby_admin),
                axum::extract::Path("box".to_string()),
                axum::Json(exec_body(vec!["echo"], None, None)),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::CONFLICT);
        // Audit trail records the exec.
        let audit = std::fs::read_to_string(dir.path().join("audit.log")).unwrap();
        assert!(audit.contains("executed on machine 'box'"), "{audit}");
    }

    #[tokio::test]
    async fn machines_config_propagates_allowlists_and_caps() {
        use super::CreateMachineBody;

        let dir = runner_core::test_support::TempDir::new("srv-machines-cfg").unwrap();
        let plain = test_state(dir.path(), crate::ha::HaCoordinator::disabled());
        let plain_operator = session_token(&plain, &["ops"]).await;
        let nested_body = |name: &str| CreateMachineBody {
            name: name.to_string(),
            backend: Some("microvm".to_string()),
            profile: Some("nested-docker".to_string()),
            agent: None,
            root: None,
            gpu_count: None,
            gpu_sku: None,
            vcpus: None,
            mem_mib: None,
            services: None,
        };
        // Default config: nested-docker is not allowlisted.
        let (status, body) = response_json(
            super::create_machine_route(
                axum::extract::State(plain.clone()),
                bearer(&plain_operator),
                axum::Json(nested_body("nope")),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{body}");
        // Operator config propagates: the same create succeeds, and
        // the custom max_machines cap binds the second create.
        let cfg = runner_core::config::SandboxMachinesConfig {
            allow_services: true,
            allow_nested_docker: true,
            max_machines: 1,
            ..runner_core::config::SandboxMachinesConfig::default()
        };
        let state =
            test_state(dir.path(), crate::ha::HaCoordinator::disabled()).with_machines_config(cfg);
        let operator = session_token(&state, &["ops"]).await;
        let (status, body) = response_json(
            super::create_machine_route(
                axum::extract::State(state.clone()),
                bearer(&operator),
                axum::Json(nested_body("dock")),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::CREATED, "{body}");
        // `machines_dir` still overrides `.dir`: the slot landed in
        // the test store, not the operator config's unset dir.
        assert!(dir.path().join("machines").join("dock").is_dir());
        let plain_body = |name: &str| CreateMachineBody {
            name: name.to_string(),
            backend: Some("process".to_string()),
            profile: None,
            agent: None,
            root: None,
            gpu_count: None,
            gpu_sku: None,
            vcpus: None,
            mem_mib: None,
            services: None,
        };
        let (status, body) = response_json(
            super::create_machine_route(
                axum::extract::State(state.clone()),
                bearer(&operator),
                axum::Json(plain_body("second")),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body["error"].as_str().unwrap().contains("capacity"),
            "{body}"
        );
    }

    #[tokio::test]
    async fn tenant_machine_quota_is_atomic_and_fork_checks_profile() {
        use super::CreateMachineBody;
        use super::ForkMachineBody;

        let dir = runner_core::test_support::TempDir::new("srv-quota-race").unwrap();
        let state = test_state(dir.path(), crate::ha::HaCoordinator::disabled());
        let mut tenants =
            super::super::tenants::TenantStore::open(dir.path().join("tenants.json")).unwrap();
        let (_, tenant_key) = tenants
            .create_tenant("acme", "Acme", 2, vec!["agent_workspace".to_string()])
            .unwrap();

        let create_body = |name: &str| CreateMachineBody {
            name: name.to_string(),
            backend: Some("process".to_string()),
            profile: None,
            agent: None,
            root: None,
            gpu_count: None,
            gpu_sku: None,
            vcpus: None,
            mem_mib: None,
            services: None,
        };
        // Seed one slot; one quota unit remains.
        let (status, body) = response_json(
            super::create_machine_route(
                axum::extract::State(state.clone()),
                bearer(&tenant_key),
                axum::Json(create_body("q1")),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::CREATED, "{body}");

        // Concurrent creates race the last unit: exactly one wins
        // and the loser gets 403 (the atomic commit closes the
        // check-then-act race the pre-check cannot see).
        let (first, second) = tokio::join!(
            super::create_machine_route(
                axum::extract::State(state.clone()),
                bearer(&tenant_key),
                axum::Json(create_body("q2")),
            ),
            super::create_machine_route(
                axum::extract::State(state.clone()),
                bearer(&tenant_key),
                axum::Json(create_body("q3")),
            ),
        );
        let (status_a, body_a) = response_json(first).await;
        let (status_b, body_b) = response_json(second).await;
        let mut statuses = [status_a, status_b];
        statuses.sort();
        assert_eq!(
            statuses,
            [
                axum::http::StatusCode::CREATED,
                axum::http::StatusCode::FORBIDDEN
            ],
            "{body_a} {body_b}"
        );
        let denied = if status_a == axum::http::StatusCode::FORBIDDEN {
            &body_a
        } else {
            &body_b
        };
        assert!(
            denied["error"].as_str().unwrap().contains("quota"),
            "{denied}"
        );
        // Zero leaked slots: the loser left nothing behind.
        let (status, body) = response_json(
            super::list_machines(axum::extract::State(state.clone()), bearer(&tenant_key)).await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        assert_eq!(body.as_array().unwrap().len(), 2);

        // Forks count too: at-cap tenants cannot fork either.
        let (status, body) = response_json(
            super::fork_machine_route(
                axum::extract::State(state.clone()),
                bearer(&tenant_key),
                axum::extract::Path("q1".to_string()),
                axum::Json(ForkMachineBody {
                    fork_name: "q1-fork".to_string(),
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{body}");
        assert!(body["error"].as_str().unwrap().contains("quota"), "{body}");

        // A profile revoked after the parent was created still
        // refuses the fork (routes re-open the store per call).
        let tenant_file = dir.path().join("tenants.json");
        let raw = std::fs::read_to_string(&tenant_file).unwrap();
        let mut json: serde_json::Value = serde_json::from_str(&raw).unwrap();
        json["tenants"]["acme"]["allowed_profiles"] = serde_json::json!(["gpu_build"]);
        std::fs::write(&tenant_file, serde_json::to_string_pretty(&json).unwrap()).unwrap();
        let (status, body) = response_json(
            super::fork_machine_route(
                axum::extract::State(state.clone()),
                bearer(&tenant_key),
                axum::extract::Path("q1".to_string()),
                axum::Json(ForkMachineBody {
                    fork_name: "q1-fork2".to_string(),
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{body}");
        assert!(
            body["error"].as_str().unwrap().contains("profile"),
            "{body}"
        );
    }

    #[tokio::test]
    async fn health_hides_fleet_tenant_and_machine_detail() {
        let dir = runner_core::test_support::TempDir::new("srv-health").unwrap();
        let state = test_state(dir.path(), crate::ha::HaCoordinator::disabled());
        let _ = state;
        let (status, body) = response_json(super::health().await.into_response()).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let keys: Vec<&str> = body
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys.len(), 2, "{keys:?}");
        assert_eq!(body["status"], "healthy");
        assert!(body.get("version").is_some(), "{body}");
        assert!(body.get("psi").is_none(), "{body}");
        let wire = body.to_string().to_ascii_lowercase();
        assert!(!wire.contains("tenant"), "{wire}");
        assert!(!wire.contains("machine"), "{wire}");
        assert!(!wire.contains("fleet"), "{wire}");
    }

    #[tokio::test]
    async fn sse_projects_machine_and_tenant_summaries() {
        let dir = runner_core::test_support::TempDir::new("srv-sse").unwrap();
        let state = test_state(dir.path(), crate::ha::HaCoordinator::disabled());
        let mut tenants =
            super::super::tenants::TenantStore::open(dir.path().join("tenants.json")).unwrap();
        tenants.create_tenant("acme", "Acme", 4, vec![]).unwrap();
        let runtime = runner_sandbox::machine_runtime::MachineRuntime::open(
            &runner_core::config::SandboxMachinesConfig {
                dir: Some(dir.path().join("machines")),
                ..runner_core::config::SandboxMachinesConfig::default()
            },
        )
        .unwrap();
        let mut spec = runner_core::fs::machine::NewMachineSpec::named(
            "web",
            runner_core::fs::machine::MachineBackend::Process,
            runner_core::fs::machine::WorkloadProfile::AgentWorkspace,
        );
        spec.tenant_id = Some("acme".to_string());
        spec.env
            .insert("HOME".to_string(), "/workspace/.agent-home".to_string());
        runtime.create_machine(&spec).unwrap();

        let fleet = fleet_additives(&None, &state).await;
        let machines = fleet.machines.as_array().unwrap();
        assert_eq!(machines.len(), 1);
        assert_eq!(machines[0]["name"], "web");
        assert_eq!(machines[0]["tenant_id"], "acme");
        let tenants = fleet.tenants.as_array().unwrap();
        assert_eq!(tenants.len(), 1);
        assert_eq!(tenants[0]["tenant_id"], "acme");
        assert_eq!(tenants[0]["machine_count"], 1);
        let wire = serde_json::to_string(&fleet.machines).unwrap()
            + &serde_json::to_string(&fleet.tenants).unwrap();
        assert!(!wire.contains("agent-home"), "{wire}");
        assert!(!wire.contains("sha256"), "{wire}");
    }

    #[test]
    fn dashboard_csp_hashes_match_inline_blocks() {
        let blocks = super::extract_asset_blocks(super::DASHBOARD_HTML).expect("blocks");
        assert_eq!(blocks.scripts.len(), 2, "script blocks");
        assert_eq!(blocks.styles.len(), 1, "style blocks");
        let html = super::dashboard_html_csp();
        for body in blocks.scripts.iter().chain(blocks.styles.iter()) {
            let token = super::csp_sha256_token(body);
            assert!(html.contains(&token), "{token} missing from {html}");
        }
        assert!(html.starts_with("default-src 'none'; script-src 'self' "));
        assert!(html.contains("style-src 'self' "));
        assert!(html.contains("frame-ancestors 'none'"));
        assert_eq!(html, super::content_security_policy("/"));
        assert_eq!(html, super::content_security_policy("/dashboard"));
        let api = super::API_CONTENT_SECURITY_POLICY;
        assert_eq!(api, "default-src 'none'; frame-ancestors 'none'");
        for path in [
            "/api/v1/fleet",
            "/api/v1/stream",
            "/api/v1/machines/box/pty/stream",
            "/metrics",
            "/auth/login",
            "/health",
            "/api/v1/health",
            "/nope",
        ] {
            assert_eq!(super::content_security_policy(path), api, "{path}");
        }
        assert_ne!(html, api);
        for banned in ["'unsafe-inline'", "'unsafe-eval'", "'unsafe-hashes'"] {
            assert!(!html.contains(banned), "{html}");
            assert!(!api.contains(banned), "{api}");
        }
    }

    #[test]
    fn asset_blocks_reject_missing_and_unclosed_tags() {
        let missing = super::extract_asset_blocks("<script>only</script>").unwrap_err();
        assert!(missing.contains("missing <style>"), "{missing}");
        let unclosed = super::extract_asset_blocks("<style>a</style><script>nope").unwrap_err();
        assert!(unclosed.contains("unclosed <script>"), "{unclosed}");
    }

    #[test]
    fn dashboard_renders_machine_and_tenant_sections() {
        let html = super::DASHBOARD_HTML;
        // Sections, tables, and live renderers exist.
        for needle in [
            "<h2>Machines",
            "<h2>Tenants",
            "id=\"machines\"",
            "id=\"tenants\"",
            "id=\"machine-status\"",
            "id=\"machine-exec-out\"",
            "renderMachines(evt.machines)",
            "renderTenants(evt.tenants)",
            "doMachineControl",
            "doMachineExec",
            "/api/v1/machines/\" + encodeURIComponent(id) + \"/control",
            "/api/v1/machines/\" + encodeURIComponent(id) + \"/exec",
        ] {
            assert!(html.contains(needle), "dashboard missing {needle}");
        }
        // Text nodes, not markup interpolation, plus role gating.
        for needle in [
            "textContent",
            "m.tenant_id",
            "t.tenant_id",
            "m.profile",
            "canUse(\"operator\")",
            "Requires operator role",
        ] {
            assert!(html.contains(needle), "dashboard missing {needle}");
        }
        // No tenant-secret-bearing field is ever rendered
        // (the console session token is a separate surface).
        for banned in ["api_key", "secret_sha256", "enr_", "enrollment"] {
            assert!(!html.contains(banned), "dashboard leaks {banned}");
        }
    }

    #[test]
    fn hardware_summary_reports_expected_keys_without_secrets() {
        let summary = super::hardware_summary();
        for key in [
            "compute_units",
            "logical_cpus",
            "physical_cpus",
            "core_classes",
            "numa_nodes",
            "processor_groups",
            "cache_qos",
            "dmem_available",
            "driver_model",
            "uma_wired_mib",
            "slices",
        ] {
            assert!(summary.get(key).is_some(), "{summary}");
        }
        assert!(summary["cache_qos"].get("intel_rdt").is_some(), "{summary}");
        assert!(summary["slices"].get("mig").is_some(), "{summary}");
        assert!(
            summary["slices"].get("amd_partition").is_some(),
            "{summary}"
        );
        assert!(summary["slices"].get("xe_vf").is_some(), "{summary}");
        for key in ["memory", "storage", "vm_caps"] {
            assert!(summary.get(key).is_some(), "{summary}");
        }
        for key in ["total_mb", "swap_total_mb", "numa_nodes", "tier"] {
            assert!(summary["memory"].get(key).is_some(), "{summary}");
        }
        assert!(summary["storage"].get("filesystem").is_some(), "{summary}");
        assert!(summary["storage"].get("cow_native").is_some(), "{summary}");
        for key in [
            "kvm",
            "userfaultfd",
            "ebpf",
            "seatbelt",
            "wfp",
            "cloud_hypervisor",
            "windows_hcs",
        ] {
            assert!(summary["vm_caps"].get(key).is_some(), "{summary}");
        }
        let raw = serde_json::to_string(&summary).unwrap();
        for banned in [
            "api_key",
            "secret_sha256",
            "enr_",
            "enrollment",
            "/sys",
            "/proc",
        ] {
            assert!(!raw.contains(banned), "hardware leaks {banned}: {raw}");
        }
    }

    #[tokio::test]
    async fn hardware_route_requires_viewer_and_serves_summary() {
        let dir = runner_core::test_support::TempDir::new("srv-hardware").unwrap();
        let state = test_state(dir.path(), crate::ha::HaCoordinator::disabled());
        let viewer = session_token(&state, &[]).await;
        let (status, _) = response_json(
            super::hardware(
                axum::extract::State(state.clone()),
                axum::http::HeaderMap::new(),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
        let (status, body) = response_json(
            super::hardware(axum::extract::State(state.clone()), bearer(&viewer)).await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        assert!(body.get("compute_units").is_some(), "{body}");
        assert!(body["slices"].get("xe_vf").is_some(), "{body}");
        assert!(body["memory"].get("tier").is_some(), "{body}");
        assert!(body["storage"].get("filesystem").is_some(), "{body}");
        assert!(body["vm_caps"].get("kvm").is_some(), "{body}");
    }

    #[tokio::test]
    async fn stream_hardware_leg_rides_fleet_additives() {
        let dir = runner_core::test_support::TempDir::new("srv-hw-stream").unwrap();
        let state = test_state(dir.path(), crate::ha::HaCoordinator::disabled());
        let fleet = fleet_additives(&None, &state).await;
        assert!(
            fleet.hardware.get("compute_units").is_some(),
            "{}",
            fleet.hardware
        );
        assert!(
            fleet.hardware["cache_qos"].is_object(),
            "{}",
            fleet.hardware
        );
        assert!(
            fleet.hardware["memory"].get("tier").is_some(),
            "{}",
            fleet.hardware
        );
        // The HA leg rides alongside with its status keys.
        for key in [
            "term",
            "fence_term",
            "local_deadline_active",
            "backend_kind",
        ] {
            assert!(fleet.ha.get(key).is_some(), "{}", fleet.ha);
        }
    }

    #[test]
    fn dashboard_renders_hardware_panel() {
        let html = super::DASHBOARD_HTML;
        for needle in [
            "Host Hardware",
            "id=\"hardware\"",
            "renderHardware(evt.hardware)",
            "Memory (total / tier / commit / platform)",
            "Storage (fs / cow)",
            "VM caps",
        ] {
            assert!(html.contains(needle), "dashboard missing {needle}");
        }
    }

    #[test]
    fn dashboard_renders_ha_panel() {
        let html = super::DASHBOARD_HTML;
        for needle in [
            "HA Lease",
            "id=\"ha\"",
            "renderHa(evt.ha)",
            "Fence term",
            "Deadline active",
            "backend_kind",
        ] {
            assert!(html.contains(needle), "dashboard missing {needle}");
        }
    }

    #[test]
    fn entitlement_gate_403s_with_upgrade_hint() {
        assert!(super::require_entitlement("ha status", true).is_ok());
        let denied = super::require_entitlement("ha status", false).unwrap_err();
        assert_eq!(denied.status(), axum::http::StatusCode::FORBIDDEN);
        // Builder snapshot round-trips; the default is fail-closed.
        let open = super::ControlPlaneEntitlements {
            ha: true,
            sso: true,
        };
        assert!(open.ha && open.sso);
        let closed = super::ControlPlaneEntitlements::default();
        assert!(!closed.ha && !closed.sso);
    }

    #[test]
    fn ha_gate_admits_live_holders_and_maps_busy_to_503() {
        use crate::ha::HaReject;
        // Solo mode passes without touching any lease.
        let dir = runner_core::test_support::TempDir::new("srv-gate").unwrap();
        let solo = test_state(dir.path(), crate::ha::HaCoordinator::disabled());
        assert!(super::require_ha_active(&solo).is_ok());
        // An enabled node without the lease sheds with 409.
        let standby = test_state(
            dir.path(),
            crate::ha::HaCoordinator::memory("standby-1", 30_000),
        );
        let response = super::require_ha_active(&standby).expect_err("standby sheds");
        assert_eq!(response.status(), axum::http::StatusCode::CONFLICT);
        // The live holder passes through the non-blocking token path.
        let holder = crate::ha::HaCoordinator::memory("n1", 60_000);
        holder
            .acquire_or_renew("n1", crate::ha::unix_ms(), 60_000)
            .unwrap();
        let active = test_state(dir.path(), holder);
        assert!(super::require_ha_active(&active).is_ok());
        // Reject mapping: shed load retries, conflicts stay 409.
        let busy = super::ha_conflict(HaReject::Busy);
        assert_eq!(busy.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        let stale = super::ha_conflict(HaReject::StaleTerm { have: 2, got: 1 });
        assert_eq!(stale.status(), axum::http::StatusCode::CONFLICT);
        let backend = super::ha_conflict(HaReject::Backend("disk gone".to_string()));
        assert_eq!(
            backend.status(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[tokio::test]
    async fn audit_mutation_records_fence_term_when_enabled() {
        let dir = runner_core::test_support::TempDir::new("srv-audit").unwrap();
        let holder = crate::ha::HaCoordinator::memory("n1", 60_000);
        let lease = holder
            .acquire_or_renew("n1", crate::ha::unix_ms(), 60_000)
            .unwrap();
        let active = test_state(dir.path(), holder);
        super::audit_mutation(
            &active,
            crate::audit::LogLevel::Info,
            "fenced op".to_string(),
        )
        .await;
        let text = std::fs::read_to_string(dir.path().join("audit.log")).unwrap();
        let entry: crate::audit::AuditEntry = serde_json::from_str(text.trim()).unwrap();
        assert_eq!(entry.fence_term, Some(lease.term));
        // Solo mode records no term and no key.
        let solo_dir = runner_core::test_support::TempDir::new("srv-audit-solo").unwrap();
        let solo = test_state(solo_dir.path(), crate::ha::HaCoordinator::disabled());
        super::audit_mutation(&solo, crate::audit::LogLevel::Info, "solo op".to_string()).await;
        let text = std::fs::read_to_string(solo_dir.path().join("audit.log")).unwrap();
        assert!(!text.contains("fence_term"), "{text}");
    }

    #[tokio::test]
    async fn register_refusal_under_ha_audits_the_fence_term() {
        use super::super::fleet::RunnerRegistration;
        let dir = runner_core::test_support::TempDir::new("srv-reg-ha").unwrap();
        let holder = crate::ha::HaCoordinator::memory("n1", 60_000);
        let lease = holder
            .acquire_or_renew("n1", crate::ha::unix_ms(), 60_000)
            .unwrap();
        // Capped fleet: the registration refuses and audits the refusal.
        let state = AppState::new(
            FleetRegistry::new().with_max_nodes(Some(0)),
            super::super::auth::SessionStore::new(std::time::Duration::from_secs(3600)),
            None,
            Some("ha-register-token".to_string()),
            None,
            Some(dir.path().join("audit.log")),
        )
        .with_ha(holder);
        let (status, _) = response_json(
            super::register_runner(
                axum::extract::State(state),
                bearer("ha-register-token"),
                axum::Json(RunnerRegistration {
                    runner_id: "r1".to_string(),
                    hostname: "h".to_string(),
                    capacity: 4,
                    supported_providers: vec!["github".to_string()],
                    compute_units: None,
                    gpu_slice_count: None,
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::FORBIDDEN);
        let text = std::fs::read_to_string(dir.path().join("audit.log")).unwrap();
        let entry: crate::audit::AuditEntry = serde_json::from_str(text.trim()).unwrap();
        assert!(
            entry.event.message.contains("refused"),
            "{}",
            entry.event.message
        );
        assert_eq!(entry.fence_term, Some(lease.term));
    }

    #[tokio::test]
    async fn live_runner_cannot_be_hijacked_by_an_operator() {
        use super::super::fleet::RunnerRegistration;
        let dir = runner_core::test_support::TempDir::new("srv-reg-live").unwrap();
        let state = AppState::new(
            FleetRegistry::with_ttl(std::time::Duration::from_millis(80)),
            SessionStore::new(std::time::Duration::from_secs(3600)),
            None,
            Some("fleet-operator".to_string()),
            None,
            Some(dir.path().join("audit.log")),
        );
        let registration = |host: &str| RunnerRegistration {
            runner_id: "r-live".to_string(),
            hostname: host.to_string(),
            capacity: 4,
            supported_providers: vec!["github".to_string()],
            compute_units: None,
            gpu_slice_count: None,
        };
        let (status, body) = response_json(
            super::register_runner(
                axum::extract::State(state.clone()),
                bearer("fleet-operator"),
                axum::Json(registration("owner")),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let token = body["token"].as_str().unwrap().to_string();

        let (status, _) = response_json(
            super::register_runner(
                axum::extract::State(state.clone()),
                bearer("fleet-operator"),
                axum::Json(registration("hijack")),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
        let live = state.fleet.active_runners().await;
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].registration.hostname, "owner");
        assert!(state.fleet.authenticate("r-live", &token).await);

        let (status, body) = response_json(
            super::register_runner(
                axum::extract::State(state.clone()),
                bearer(&token),
                axum::Json(registration("owner")),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let refreshed = body["token"].as_str().unwrap().to_string();
        assert!(state.fleet.authenticate("r-live", &refreshed).await);

        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        assert!(!state.fleet.is_live("r-live").await);
        let (status, body) = response_json(
            super::register_runner(
                axum::extract::State(state.clone()),
                bearer("fleet-operator"),
                axum::Json(registration("rejoined")),
            )
            .await,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let rejoined = body["token"].as_str().unwrap().to_string();
        assert!(state.fleet.authenticate("r-live", &rejoined).await);
        let live = state.fleet.active_runners().await;
        assert_eq!(live[0].registration.hostname, "rejoined");
    }

    #[test]
    fn ha_gate_sheds_503_while_renewal_holds_the_lock() {
        // The gate reads enabled()/node_id() lock-free, then hits
        // try_lock: with a renewal holding the mutex it must shed
        // immediately instead of deadlocking a worker thread.
        let dir = runner_core::test_support::TempDir::new("srv-gate-busy").unwrap();
        let holder = crate::ha::HaCoordinator::memory("n1", 60_000);
        holder
            .acquire_or_renew("n1", crate::ha::unix_ms(), 60_000)
            .unwrap();
        let active = test_state(dir.path(), holder.clone());
        assert!(super::require_ha_active(&active).is_ok());
        holder.with_lock_held_for_test(|| {
            let response = super::require_ha_active(&active).expect_err("contended gate sheds");
            assert_eq!(
                response.status(),
                axum::http::StatusCode::SERVICE_UNAVAILABLE
            );
        });
    }

    // --- OIDC PKCE loopback tests (throwaway 2048-bit RSA key; test-only) ---

    const TEST_OIDC_KID: &str = "test-kid-1";
    const TEST_OIDC_JWK_N: &str = "htzZbm0skrsGuTSe8Wo0gyldBpSftd3vqa0kbMBg_J9L4bLd5zMu_ulJM_E81dNNFak8x2-1ONQdDkpTvL_lgQvG39lfyZTReLF-x56mFDxN6rHUKBZno0G2KU7bX2mvMdoH3QytJb0KDolowZEWFtqgoLJ3eay_mPueRjImFfEn20B83HXzSJorKDr0ie-5LpUtrGq0Ek1eFFxacMeSCTuD6o93vfGTjcZFvFzWD1u6HkhBCoApZZqtNcOna60twPOGLAciUxUYQbJwAyUzFEXCn1mCzLCMkUg5ZcgwGO7XvVLUyG0bW08z5PipFZ9YgFpjfKrMKkoaqw-eu3SQaw";
    const TEST_OIDC_JWK_E: &str = "AQAB";
    const TEST_OIDC_PRIVATE_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCG3NlubSySuwa5
NJ7xajSDKV0GlJ+13e+prSRswGD8n0vhst3nMy7+6Ukz8TzV000VqTzHb7U41B0O
SlO8v+WBC8bf2V/JlNF4sX7HnqYUPE3qsdQoFmejQbYpTttfaa8x2gfdDK0lvQoO
iWjBkRYW2qCgsnd5rL+Y+55GMiYV8SfbQHzcdfNImisoOvSJ77kulS2sarQSTV4U
XFpwx5IJO4Pqj3e98ZONxkW8XNYPW7oeSEEKgCllmq01w6drrS3A84YsByJTFRhB
snADJTMURcKfWYLMsIyRSDllyDAY7te9UtTIbRtbTzPk+KkVn1iAWmN8qswqShqr
D567dJBrAgMBAAECggEAK3INJ6pLAC/5AAQIKhx9Mz3JhputgcCv+vjYsaId/HPy
1ZAyNU+DVcJgfze5UecCv7Yn6tW9S0Pl4lsmc7lcHYDmPenAlmd3PcrsXTFqLj2p
GjDUeF+TXoAGR3Nsb2XT9xrWiqsRQoWOLlWs5iKvu4gN1Ab6Pzvb81QnzlRMeaeh
Zu8uzo8WUURdCulG58wEQe0U379Ik20aQmQv9TPDh0J5EDYVkzrwlRdzWhVgZgn/
a0PVCQSPqwUFueU0knMgeTyG/HpVHvhIWVmtqY7WgWxPsstFI0f7/KZO14cF75O2
o5EgrOE+OvRzD59h+pl453bc+Wp5sCrDf2XVKyn17QKBgQC7lbvge2ygVaoyfOeG
Pk4wRRUSk7h1JcRu3e7XyoyGmQWYV/b1lROYqlGJuuMWQjzPtyNDcCRMttmpKvqR
ZjJTn/fh2DUp+vAPzP10TkznjrJlL5FJ0y1B2XsN5+QIVrdPS62DZzCovb3aUhU+
fxBzHAh4U7FbFXgu3kzLwV3TPwKBgQC4DJf/I3I2FHM7fuZy66DOfr5FDYbZyFBW
GQMM1UTW3J5p/Cig/bM4vxdWmYI0/UW/hJBjhpx7lJvqL3pnZ+/KnzjDkZoWpG77
kidIxfpvAo/Hyc1mpp8P5spSC/3nf44Zun4ehO23I/VyI6MslBRAoZAQB8Z7pBPY
dSsYwmHz1QKBgDiixb3KJgrmsmNZ+OE8MIk8YldgiGG+TGeY1EMM4Y7F5r2PWX3e
S7NdQQ8PgP64cvnX9mqnEh6jWmZMFqkNrQY4lzP1/l81Z4OtxZx3A5sqJ0yLpxce
Dl0CV7fkGqI15FSpqbKx1iwsVYT0IXvkC0hl31zNEBBLFCU6cv9V24krAoGAZryo
8APyUhvSQyjQLOA48GuxfExTtSfrKFRn7nbyKVoXl6PpbgyQSaHpvi6Mj1W95G10
SAoxOY64Bd6g3i4XnayJfCm/sNnzFbz87tOMuwDcD7MnVCC4c6Dp2SjWf64lPVlr
409ifrO05BTelhjGwVkuWLRuaEArz81/1B9VnE0CgYAxaR4Z17vN+R+Y1TzyWfow
KZk5nvdDb8bqKOq9vKoD8JASFbtpt1/rn8A+NS7dA3R7tnhfK16C/qhVPhDEA1xF
fXL9DeXj9ZE8sN5/6a1wehDrEoTabC8wEg7kYi+91O/DH4BTGY3mHPjfG6Yp2w8M
9EgDHTTG9BJxkxESp8C6sg==
-----END PRIVATE KEY-----";

    /// Controllable stub IdP: discovery + JWKS + token endpoints over
    /// loopback. The token endpoint mints a real RS256 JWT whose nonce
    /// claim the test sets per attempt (`None` omits the claim).
    struct StubIdp {
        issuer: String,
        mint_nonce: std::sync::Mutex<Option<String>>,
        seen_verifier: std::sync::Mutex<Option<String>>,
    }

    fn mint_id_token(issuer: &str, nonce: Option<&str>) -> String {
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some(TEST_OIDC_KID.to_string());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut claims = serde_json::json!({
            "sub": "user-1",
            "email": "user@example.com",
            "groups": ["ops"],
            "exp": now + 3600,
            "aud": "test-client",
            "iss": issuer,
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = serde_json::Value::String(nonce.to_string());
        }
        let key =
            jsonwebtoken::EncodingKey::from_rsa_pem(TEST_OIDC_PRIVATE_PEM.as_bytes()).unwrap();
        jsonwebtoken::encode(&header, &claims, &key).unwrap()
    }

    async fn stub_discovery(
        axum::extract::State(stub): axum::extract::State<std::sync::Arc<StubIdp>>,
    ) -> axum::Json<serde_json::Value> {
        axum::Json(serde_json::json!({ "jwks_uri": format!("{}/jwks", stub.issuer) }))
    }

    async fn stub_jwks() -> axum::Json<serde_json::Value> {
        axum::Json(serde_json::json!({
            "keys": [{
                "kid": TEST_OIDC_KID,
                "kty": "RSA",
                "n": TEST_OIDC_JWK_N,
                "e": TEST_OIDC_JWK_E,
            }]
        }))
    }

    async fn stub_token(
        axum::extract::State(stub): axum::extract::State<std::sync::Arc<StubIdp>>,
        body: String,
    ) -> axum::Json<serde_json::Value> {
        let verifier = body.split('&').find_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            (key == "code_verifier").then(|| value.to_string())
        });
        *stub.seen_verifier.lock().unwrap() = verifier;
        let nonce = stub.mint_nonce.lock().unwrap().clone();
        axum::Json(serde_json::json!({
            "id_token": mint_id_token(&stub.issuer, nonce.as_deref()),
            "access_token": "stub-access",
        }))
    }

    async fn spawn_stub_idp() -> (String, std::sync::Arc<StubIdp>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let stub = std::sync::Arc::new(StubIdp {
            issuer: issuer.clone(),
            mint_nonce: std::sync::Mutex::new(None),
            seen_verifier: std::sync::Mutex::new(None),
        });
        let app = axum::Router::new()
            .route(
                "/.well-known/openid-configuration",
                axum::routing::get(stub_discovery),
            )
            .route("/jwks", axum::routing::get(stub_jwks))
            .route("/oauth/token", axum::routing::post(stub_token))
            .with_state(stub.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (issuer, stub)
    }

    async fn spawn_oidc_plane(issuer: &str) -> (String, AppState) {
        use super::super::auth::{OidcConfig, OidcManager};
        let oidc = OidcManager::new(OidcConfig {
            issuer_url: issuer.to_string(),
            client_id: "test-client".to_string(),
            client_secret: String::new(),
            redirect_uri: "http://127.0.0.1:9/auth/callback".to_string(),
        });
        let state = AppState::new(
            FleetRegistry::new(),
            SessionStore::new(std::time::Duration::from_secs(3600)),
            Some(oidc),
            None,
            None,
            None,
        )
        .with_entitlements(super::ControlPlaneEntitlements {
            ha: false,
            sso: true,
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let serving = state.clone();
        tokio::spawn(async move {
            let _ = super::serve_on(listener, serving).await;
        });
        (base, state)
    }

    fn query_param(url: &str, key: &str) -> String {
        url.split('?')
            .nth(1)
            .unwrap()
            .split('&')
            .find_map(|pair| pair.split_once('=').filter(|(name, _)| *name == key))
            .map(|(_, value)| value.to_string())
            .unwrap()
    }

    #[tokio::test]
    async fn oidc_pkce_login_callback_round_trip_rejects_replay() {
        let (issuer, stub) = spawn_stub_idp().await;
        let (base, _state) = spawn_oidc_plane(&issuer).await;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let login = http.get(format!("{base}/auth/login")).send().await.unwrap();
        assert_eq!(login.status(), reqwest::StatusCode::FOUND);
        assert_eq!(
            login
                .headers()
                .get("content-security-policy")
                .and_then(|value| value.to_str().ok()),
            Some(super::API_CONTENT_SECURITY_POLICY)
        );
        assert!(login.headers().get("location").is_some());
        let location = login.headers()["location"].to_str().unwrap().to_string();
        assert!(
            location.contains("code_challenge_method=S256"),
            "{location}"
        );
        assert!(location.contains("code_challenge="), "{location}");
        let oauth_state = query_param(&location, "state");
        let nonce = query_param(&location, "nonce");
        *stub.mint_nonce.lock().unwrap() = Some(nonce);
        let callback = http
            .get(format!(
                "{base}/auth/callback?code=auth-code-1&state={oauth_state}"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(callback.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = callback.json().await.unwrap();
        assert!(body["token"]
            .as_str()
            .is_some_and(|token| !token.is_empty()));
        assert_eq!(body["email"], "user@example.com");
        assert_eq!(body["role"], "operator");
        assert!(stub
            .seen_verifier
            .lock()
            .unwrap()
            .as_deref()
            .is_some_and(|verifier| !verifier.is_empty()));
        // The consumed state is single-use: replaying the callback fails.
        let replay = http
            .get(format!(
                "{base}/auth/callback?code=auth-code-1&state={oauth_state}"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(replay.status(), reqwest::StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn oidc_callback_rejects_wrong_or_missing_nonce() {
        let (issuer, stub) = spawn_stub_idp().await;
        let (base, state) = spawn_oidc_plane(&issuer).await;
        let http = reqwest::Client::new();
        // Wrong nonce: the stub signs a token echoing another attempt.
        state
            .sessions
            .remember_oauth_challenge(
                "st-wrong".to_string(),
                "right-nonce".to_string(),
                "verifier-x".to_string(),
            )
            .await;
        *stub.mint_nonce.lock().unwrap() = Some("wrong-nonce".to_string());
        let denied = http
            .get(format!("{base}/auth/callback?code=c1&state=st-wrong"))
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), reqwest::StatusCode::UNAUTHORIZED);
        let body: serde_json::Value = denied.json().await.unwrap();
        assert!(
            body["error"]
                .as_str()
                .is_some_and(|error| error.contains("nonce")),
            "{body}"
        );
        assert_eq!(
            stub.seen_verifier.lock().unwrap().as_deref(),
            Some("verifier-x")
        );
        // Missing nonce claim: fail closed as well.
        state
            .sessions
            .remember_oauth_challenge("st-missing".to_string(), "n".to_string(), "v".to_string())
            .await;
        *stub.mint_nonce.lock().unwrap() = None;
        let missing = http
            .get(format!("{base}/auth/callback?code=c2&state=st-missing"))
            .send()
            .await
            .unwrap();
        assert_eq!(missing.status(), reqwest::StatusCode::UNAUTHORIZED);
        // Unknown states never reach the IdP.
        let unknown = http
            .get(format!("{base}/auth/callback?code=c3&state=bogus"))
            .send()
            .await
            .unwrap();
        assert_eq!(unknown.status(), reqwest::StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn authorize_matches_local_token_exactly() {
        use super::super::auth::Role;
        let state = AppState::new(
            FleetRegistry::new(),
            SessionStore::new(std::time::Duration::from_secs(60)),
            None,
            Some("local-secret-1".to_string()),
            None,
            None,
        );
        let grant = super::authorize(&bearer("local-secret-1"), &state, Role::Viewer)
            .await
            .unwrap();
        assert_eq!(grant.role, Role::Admin);
        assert!(
            super::authorize(&bearer("local-secret-2"), &state, Role::Viewer)
                .await
                .is_err()
        );
        assert!(super::authorize(&bearer(""), &state, Role::Viewer)
            .await
            .is_err());
        // An empty configured secret never matches, not even an empty bearer.
        let empty = AppState::new(
            FleetRegistry::new(),
            SessionStore::new(std::time::Duration::from_secs(60)),
            None,
            Some(String::new()),
            None,
            None,
        );
        assert!(super::authorize(&bearer(""), &empty, Role::Viewer)
            .await
            .is_err());
    }
}

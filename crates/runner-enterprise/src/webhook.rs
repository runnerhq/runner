//! Instant webhook listener: HMAC-verified CI events wake the
//! coordinator without waiting for the next poll cycle.
//!
//! Pure axum + tokio: takes only a port, a secret, and a shared
//! [`Notify`], so community and enterprise editions reuse it without
//! new crate dependencies. Refuses to bind without a secret.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use tokio::sync::Notify;

/// Max webhook payload: oversized requests fail 413 before buffering.
pub const MAX_WEBHOOK_BODY_BYTES: usize = 1024 * 1024;
/// Cap on remembered delivery ids (bounded memory under replay floods).
const MAX_REPLAY_ENTRIES: usize = 4096;
/// Window in which a repeated delivery id is a duplicate.
const REPLAY_TTL_SECS: u64 = 600;

#[derive(Clone)]
struct WebhookState {
    secret: Vec<u8>,
    notify: Arc<Notify>,
    replay: Arc<Mutex<WebhookReplayCache>>,
}

/// Bounded duplicate-delivery cache: delivery ids with a TTL
/// window. Pruning is lazy (on insert) so reads never mutate.
#[derive(Debug, Default)]
struct WebhookReplayCache {
    seen: HashMap<String, Instant>,
}

impl WebhookReplayCache {
    /// True when `id` was recorded inside the TTL window.
    fn contains(&self, id: &str, now: Instant) -> bool {
        self.seen
            .get(id)
            .is_some_and(|at| now.duration_since(*at) < Duration::from_secs(REPLAY_TTL_SECS))
    }

    /// Record `id`, returning true when it was already present
    /// (duplicate). Expired rows drop first; at capacity one
    /// arbitrary row is evicted to bound memory.
    fn insert(&mut self, id: &str, now: Instant) -> bool {
        let ttl = Duration::from_secs(REPLAY_TTL_SECS);
        self.seen.retain(|_, at| now.duration_since(*at) < ttl);
        if self.seen.contains_key(id) {
            return true;
        }
        if self.seen.len() >= MAX_REPLAY_ENTRIES {
            if let Some(victim) = self.seen.keys().next().cloned() {
                self.seen.remove(&victim);
            }
        }
        self.seen.insert(id.to_string(), now);
        false
    }
}

/// Lock, check, drop: the guard never crosses an `.await`.
/// A poisoned lock recovers its inner map instead of failing.
fn replay_seen(replay: &Arc<Mutex<WebhookReplayCache>>, id: &str) -> bool {
    replay
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .contains(id, Instant::now())
}

/// Lock, insert, drop (see [`replay_seen`]): true on duplicate.
fn replay_insert(replay: &Arc<Mutex<WebhookReplayCache>>, id: &str) -> bool {
    replay
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(id, Instant::now())
}

/// First non-empty delivery id across the known headers; `None`
/// keeps the request accepted (headerless callers predate dedup).
fn delivery_id(headers: &HeaderMap) -> Option<String> {
    ["x-github-delivery", "x-request-uuid", "x-gitlab-event-uuid"]
        .into_iter()
        .filter_map(|name| headers.get(name)?.to_str().ok())
        .map(str::trim)
        .find(|value| !value.is_empty())
        .map(str::to_string)
}

/// Decode lowercase/uppercase hex into bytes.
fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push(hi << 4 | lo);
        i += 2;
    }
    Some(out)
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Verify the request signature. GitHub sends
/// `X-Hub-Signature-256: sha256=<hex>` (HMAC-SHA256, constant-time),
/// with the legacy `X-Hub-Signature` name accepted for the same
/// scheme; GitLab sends the raw secret in `X-Gitlab-Token`
/// (constant-time compare). Missing/unparseable auth is rejected,
/// and an empty server secret refuses every request.
pub fn verify_signature(secret: &[u8], headers: &HeaderMap, body: &[u8]) -> Result<(), StatusCode> {
    if secret.is_empty() {
        return Err(StatusCode::FORBIDDEN);
    }
    if let Some(value) = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok())
    {
        return verify_hmac_sha256(secret, value, body);
    }
    if let Some(value) = headers.get("x-hub-signature").and_then(|v| v.to_str().ok()) {
        return verify_hmac_sha256(secret, value, body);
    }
    if let Some(token) = headers.get("x-gitlab-token").map(|v| v.as_bytes()) {
        if constant_time_eq(token, secret) {
            return Ok(());
        }
        return Err(StatusCode::FORBIDDEN);
    }
    Err(StatusCode::UNAUTHORIZED)
}

/// HMAC-SHA256 check for `sha256=<hex>` header values (shared by
/// the current and legacy header names).
fn verify_hmac_sha256(secret: &[u8], value: &str, body: &[u8]) -> Result<(), StatusCode> {
    let hex = value.strip_prefix("sha256=").unwrap_or("");
    let Some(expected) = hex_decode(hex) else {
        return Err(StatusCode::FORBIDDEN);
    };
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    mac.update(body);
    mac.verify_slice(&expected)
        .map_err(|_| StatusCode::FORBIDDEN)
        .map(|_| ())
}

/// True for queue-worthy events: GitHub `workflow_job` + `queued` action,
/// or a GitLab build hook (`object_kind == "build"`) still early enough
/// to dispatch (`created` / `pending`). Everything else is ignored.
pub fn is_dispatch_event(headers: &HeaderMap, payload: &serde_json::Value) -> bool {
    let github_event = headers
        .get("x-github-event")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if github_event == "workflow_job" {
        return payload.get("action").and_then(|a| a.as_str()) == Some("queued");
    }
    if payload.get("object_kind").and_then(|k| k.as_str()) == Some("build") {
        let status = payload
            .get("build_status")
            .and_then(|s| s.as_str())
            .unwrap_or("");
        return matches!(status, "created" | "pending");
    }
    false
}

/// Webhook event classes: work to start, work that ended, or noise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebhookEventKind {
    /// Queue-worthy (exactly the events [`is_dispatch_event`] accepts).
    Dispatch,
    /// A job finished or was cancelled: capacity freed.
    Cancel,
    /// Everything else.
    Ignore,
}

/// Classify a verified webhook payload. Dispatch agrees with
/// [`is_dispatch_event`] by construction; Cancel covers
/// `workflow_job` completions/cancellations and build
/// cancellations.
pub fn classify_webhook_event(
    headers: &HeaderMap,
    payload: &serde_json::Value,
) -> WebhookEventKind {
    if is_dispatch_event(headers, payload) {
        return WebhookEventKind::Dispatch;
    }
    let github_event = headers
        .get("x-github-event")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if github_event == "workflow_job" {
        let action = payload
            .get("action")
            .and_then(|action| action.as_str())
            .unwrap_or("");
        if matches!(action, "completed" | "cancelled") {
            return WebhookEventKind::Cancel;
        }
    }
    if payload
        .get("object_kind")
        .and_then(|kind| kind.as_str())
        .is_some_and(|kind| kind == "build")
        && payload
            .get("build_status")
            .and_then(|status| status.as_str())
            .is_some_and(|status| status == "canceled")
    {
        return WebhookEventKind::Cancel;
    }
    WebhookEventKind::Ignore
}

async fn health() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

async fn webhook(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if let Err(status) = verify_signature(&state.secret, &headers, &body) {
        return (status, "bad signature").into_response();
    }
    let delivery = delivery_id(&headers);
    // Fast-path duplicate rejection before parsing: redeliveries
    // always 409, even with an unreadable body — and never wake
    // the coordinator.
    if let Some(id) = delivery.as_deref() {
        if replay_seen(&state.replay, id) {
            return (StatusCode::CONFLICT, "duplicate delivery").into_response();
        }
    }
    let payload: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(payload) => payload,
        Err(_) => return (StatusCode::BAD_REQUEST, "bad json").into_response(),
    };
    // Authoritative insert: a lost race still 409s instead of
    // double-processing, while bad JSON never poisons the cache.
    if let Some(id) = delivery.as_deref() {
        if replay_insert(&state.replay, id) {
            return (StatusCode::CONFLICT, "duplicate delivery").into_response();
        }
    }
    match classify_webhook_event(&headers, &payload) {
        WebhookEventKind::Dispatch => {
            eprintln!("runner: webhook dispatch event: waking coordinator");
            state.notify.notify_waiters();
            (StatusCode::ACCEPTED, "dispatch woken").into_response()
        }
        WebhookEventKind::Cancel => {
            eprintln!("runner: webhook cancel event: waking coordinator");
            state.notify.notify_waiters();
            (StatusCode::OK, "cancel noted").into_response()
        }
        WebhookEventKind::Ignore => (StatusCode::OK, "ignored").into_response(),
    }
}

fn router(secret: Vec<u8>, notify: Arc<Notify>) -> axum::Router {
    axum::Router::new()
        .route("/health", get(health))
        .route("/webhook", post(webhook))
        .layer(DefaultBodyLimit::max(MAX_WEBHOOK_BODY_BYTES))
        .with_state(WebhookState {
            secret,
            notify,
            replay: Arc::new(Mutex::new(WebhookReplayCache::default())),
        })
}

/// Serve the listener on 127.0.0.1:`port` until the future is dropped.
/// Fails closed: empty secrets refuse to bind.
pub async fn serve(port: u16, secret: String, notify: Arc<Notify>) -> anyhow::Result<()> {
    if secret.trim().is_empty() {
        anyhow::bail!("refusing to listen without a webhook secret");
    }
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    eprintln!("runner: webhook listener on 127.0.0.1:{port}");
    axum::serve(listener, router(secret.as_bytes().to_vec(), notify)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "topsecret";

    fn github_headers(body: &[u8]) -> HeaderMap {
        use hmac::{Hmac, Mac};
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(SECRET.as_bytes()).unwrap();
        mac.update(body);
        let sig: Vec<u8> = mac.finalize().into_bytes().to_vec();
        let hex: String = sig.iter().map(|b| format!("{b:02x}")).collect();
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-hub-signature-256",
            format!("sha256={hex}").parse().unwrap(),
        );
        headers.insert("x-github-event", "workflow_job".parse().unwrap());
        headers
    }

    #[test]
    fn github_signature_round_trip() {
        let body = br#"{"action":"queued"}"#;
        let headers = github_headers(body);
        assert!(verify_signature(SECRET.as_bytes(), &headers, body).is_ok());
        // Tampered body fails.
        assert!(verify_signature(SECRET.as_bytes(), &headers, b"{}").is_err());
        // Wrong secret fails.
        assert!(verify_signature(b"nope", &headers, body).is_err());
        // Missing auth is 401.
        assert_eq!(
            verify_signature(SECRET.as_bytes(), &HeaderMap::new(), body),
            Err(StatusCode::UNAUTHORIZED)
        );
        // Malformed signature is 403.
        let mut bad = HeaderMap::new();
        bad.insert("x-hub-signature-256", "sha256=zz".parse().unwrap());
        assert_eq!(
            verify_signature(SECRET.as_bytes(), &bad, body),
            Err(StatusCode::FORBIDDEN)
        );
    }

    #[test]
    fn gitlab_token_compare() {
        let mut headers = HeaderMap::new();
        headers.insert("x-gitlab-token", SECRET.parse().unwrap());
        assert!(verify_signature(SECRET.as_bytes(), &headers, b"{}").is_ok());
        let mut wrong = HeaderMap::new();
        wrong.insert("x-gitlab-token", "wrong".parse().unwrap());
        assert!(verify_signature(SECRET.as_bytes(), &wrong, b"{}").is_err());
    }

    #[test]
    fn dispatch_events_filtered() {
        let headers = github_headers(br#"{"action":"queued"}"#);
        assert!(is_dispatch_event(
            &headers,
            &serde_json::json!({"action": "queued"})
        ));
        assert!(!is_dispatch_event(
            &headers,
            &serde_json::json!({"action": "completed"})
        ));
        let empty = HeaderMap::new();
        assert!(is_dispatch_event(
            &empty,
            &serde_json::json!({"object_kind": "build", "build_status": "pending"})
        ));
        assert!(!is_dispatch_event(
            &empty,
            &serde_json::json!({"object_kind": "build", "build_status": "success"})
        ));
        assert!(!is_dispatch_event(
            &empty,
            &serde_json::json!({"object_kind": "push"})
        ));
    }

    #[tokio::test]
    async fn live_loopback_accepts_signed_queued_event() {
        let notify = Arc::new(Notify::new());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            axum::serve(listener, router(SECRET.as_bytes().to_vec(), notify))
                .await
                .ok();
        });
        let body = serde_json::json!({"action": "queued"});
        let raw = serde_json::to_vec(&body).unwrap();
        let headers = github_headers(&raw);
        let client = reqwest::Client::new();
        let res = client
            .post(format!("http://127.0.0.1:{port}/webhook"))
            .header(
                "x-hub-signature-256",
                headers["x-hub-signature-256"].clone(),
            )
            .header("x-github-event", "workflow_job")
            .body(raw)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::ACCEPTED);
        let res = client
            .post(format!("http://127.0.0.1:{port}/webhook"))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::UNAUTHORIZED);
        server.abort();
    }

    #[tokio::test]
    async fn empty_secret_refuses_to_bind() {
        assert!(serve(0, String::new(), Arc::new(Notify::new()))
            .await
            .is_err());
        assert!(serve(0, "   ".to_string(), Arc::new(Notify::new()))
            .await
            .is_err());
    }

    #[test]
    fn replay_cache_dedups_expires_and_caps() {
        assert_eq!(MAX_REPLAY_ENTRIES, 4096);
        assert_eq!(REPLAY_TTL_SECS, 600);
        let start = Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        let mut cache = WebhookReplayCache::default();
        assert!(!cache.insert("a", at(0)));
        assert!(cache.insert("a", at(1)));
        assert!(cache.contains("a", at(REPLAY_TTL_SECS - 1)));
        // Past the window the id is new again.
        assert!(!cache.contains("a", at(REPLAY_TTL_SECS)));
        assert!(!cache.insert("a", at(REPLAY_TTL_SECS)));
        // Capacity pruning bounds memory under floods.
        for n in 0..MAX_REPLAY_ENTRIES + 64 {
            cache.insert(&format!("flood-{n}"), at(REPLAY_TTL_SECS));
        }
        assert!(cache.seen.len() <= MAX_REPLAY_ENTRIES);
    }

    #[test]
    fn delivery_id_prefers_first_non_empty_header() {
        let mut headers = HeaderMap::new();
        assert_eq!(delivery_id(&headers), None);
        headers.insert("x-github-event", "workflow_job".parse().unwrap());
        assert_eq!(delivery_id(&headers), None);
        headers.insert("x-request-uuid", "   ".parse().unwrap());
        assert_eq!(delivery_id(&headers), None);
        headers.insert("x-gitlab-event-uuid", "g-1".parse().unwrap());
        assert_eq!(delivery_id(&headers).as_deref(), Some("g-1"));
        headers.insert("x-github-delivery", "d-1".parse().unwrap());
        assert_eq!(delivery_id(&headers).as_deref(), Some("d-1"));
    }

    #[tokio::test]
    async fn live_loopback_rejects_duplicate_delivery_without_second_wake() {
        let notify = Arc::new(Notify::new());
        let served = notify.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            axum::serve(listener, router(SECRET.as_bytes().to_vec(), served))
                .await
                .ok();
        });
        let body = serde_json::to_vec(&serde_json::json!({"action": "queued"})).unwrap();
        let headers = github_headers(&body);
        let client = reqwest::Client::new();
        let post_once = || {
            client
                .post(format!("http://127.0.0.1:{port}/webhook"))
                .header(
                    "x-hub-signature-256",
                    headers["x-hub-signature-256"].clone(),
                )
                .header("x-github-event", "workflow_job")
                .header("x-github-delivery", "delivery-1")
                .body(body.clone())
                .send()
        };
        // First delivery wakes the coordinator.
        let wake = notify.notified();
        let res = post_once().await.unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::ACCEPTED);
        tokio::time::timeout(Duration::from_secs(5), wake)
            .await
            .expect("first delivery wakes");
        // Redelivery 409s and stays silent.
        let wake = notify.notified();
        let res = post_once().await.unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::CONFLICT);
        assert_eq!(res.text().await.unwrap(), "duplicate delivery");
        assert!(
            tokio::time::timeout(Duration::from_millis(100), wake)
                .await
                .is_err(),
            "duplicate delivery must not wake"
        );
        server.abort();
    }

    #[tokio::test]
    async fn live_loopback_accepts_headerless_deliveries_repeatedly() {
        let notify = Arc::new(Notify::new());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            axum::serve(listener, router(SECRET.as_bytes().to_vec(), notify))
                .await
                .ok();
        });
        // No delivery header: every post is accepted (pre-dedup
        // callers keep working).
        let body = serde_json::to_vec(&serde_json::json!({"action": "queued"})).unwrap();
        let headers = github_headers(&body);
        let client = reqwest::Client::new();
        for _ in 0..2 {
            let res = client
                .post(format!("http://127.0.0.1:{port}/webhook"))
                .header(
                    "x-hub-signature-256",
                    headers["x-hub-signature-256"].clone(),
                )
                .header("x-github-event", "workflow_job")
                .body(body.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(res.status(), reqwest::StatusCode::ACCEPTED);
        }
        server.abort();
    }

    #[tokio::test]
    async fn live_loopback_notes_cancellations() {
        let notify = Arc::new(Notify::new());
        let served = notify.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            axum::serve(listener, router(SECRET.as_bytes().to_vec(), served))
                .await
                .ok();
        });
        let wake = notify.notified();
        let body = serde_json::to_vec(&serde_json::json!({"action": "completed"})).unwrap();
        let headers = github_headers(&body);
        let client = reqwest::Client::new();
        let res = client
            .post(format!("http://127.0.0.1:{port}/webhook"))
            .header(
                "x-hub-signature-256",
                headers["x-hub-signature-256"].clone(),
            )
            .header("x-github-event", "workflow_job")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::OK);
        assert_eq!(res.text().await.unwrap(), "cancel noted");
        tokio::time::timeout(Duration::from_secs(5), wake)
            .await
            .expect("cancel wakes");
        server.abort();
    }

    #[tokio::test]
    async fn live_loopback_rejects_oversized_bodies() {
        assert_eq!(MAX_WEBHOOK_BODY_BYTES, 1024 * 1024);
        let notify = Arc::new(Notify::new());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            axum::serve(listener, router(SECRET.as_bytes().to_vec(), notify))
                .await
                .ok();
        });
        let huge = vec![b'x'; MAX_WEBHOOK_BODY_BYTES + 1];
        let headers = github_headers(&huge);
        let client = reqwest::Client::new();
        let res = client
            .post(format!("http://127.0.0.1:{port}/webhook"))
            .header(
                "x-hub-signature-256",
                headers["x-hub-signature-256"].clone(),
            )
            .header("x-github-event", "workflow_job")
            .body(huge)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);
        server.abort();
    }

    #[test]
    fn cancel_events_classified_without_changing_dispatch() {
        let mut headers = HeaderMap::new();
        headers.insert("x-github-event", "workflow_job".parse().unwrap());
        assert_eq!(
            classify_webhook_event(&headers, &serde_json::json!({"action": "queued"})),
            WebhookEventKind::Dispatch
        );
        for action in ["completed", "cancelled"] {
            assert_eq!(
                classify_webhook_event(&headers, &serde_json::json!({"action": action})),
                WebhookEventKind::Cancel
            );
            // Dispatch filtering itself is unchanged.
            assert!(!is_dispatch_event(
                &headers,
                &serde_json::json!({"action": action})
            ));
        }
        assert_eq!(
            classify_webhook_event(&headers, &serde_json::json!({"action": "in_progress"})),
            WebhookEventKind::Ignore
        );
        let empty = HeaderMap::new();
        assert_eq!(
            classify_webhook_event(
                &empty,
                &serde_json::json!({"object_kind": "build", "build_status": "canceled"})
            ),
            WebhookEventKind::Cancel
        );
        assert_eq!(
            classify_webhook_event(
                &empty,
                &serde_json::json!({"object_kind": "build", "build_status": "success"})
            ),
            WebhookEventKind::Ignore
        );
        assert_eq!(
            classify_webhook_event(&empty, &serde_json::json!({"object_kind": "push"})),
            WebhookEventKind::Ignore
        );
    }

    #[test]
    fn legacy_hub_signature_verifies() {
        use hmac::{Hmac, Mac};
        let body = br#"{"action":"queued"}"#;
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(SECRET.as_bytes()).unwrap();
        mac.update(body);
        let sig: Vec<u8> = mac.finalize().into_bytes().to_vec();
        let hex: String = sig.iter().map(|b| format!("{b:02x}")).collect();
        let mut headers = HeaderMap::new();
        headers.insert("x-hub-signature", format!("sha256={hex}").parse().unwrap());
        assert!(verify_signature(SECRET.as_bytes(), &headers, body).is_ok());
        let mut bad = HeaderMap::new();
        bad.insert("x-hub-signature", "sha256=00".parse().unwrap());
        assert_eq!(
            verify_signature(SECRET.as_bytes(), &bad, body),
            Err(StatusCode::FORBIDDEN)
        );
    }

    #[test]
    fn empty_secret_refuses_verify() {
        use hmac::{Hmac, Mac};
        let body = br#"{"action":"queued"}"#;
        // Even a signature computed under the empty key is refused.
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(b"").unwrap();
        mac.update(body);
        let sig: Vec<u8> = mac.finalize().into_bytes().to_vec();
        let hex: String = sig.iter().map(|b| format!("{b:02x}")).collect();
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-hub-signature-256",
            format!("sha256={hex}").parse().unwrap(),
        );
        assert_eq!(
            verify_signature(b"", &headers, body),
            Err(StatusCode::FORBIDDEN)
        );
        let mut gitlab = HeaderMap::new();
        gitlab.insert("x-gitlab-token", "".parse().unwrap());
        assert_eq!(
            verify_signature(b"", &gitlab, body),
            Err(StatusCode::FORBIDDEN)
        );
    }
}

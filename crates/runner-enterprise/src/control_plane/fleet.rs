//! Fleet inventory: runner registration, heartbeats, stale eviction.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Bearer-token lifetime for HMAC fleet tokens: 24h exceeds any HA
/// lease window by orders of magnitude (failovers never strand a
/// token) while still bounding a leaked token's useful life.
pub const FLEET_TOKEN_TTL_MS: u64 = 24 * 60 * 60 * 1000;

fn fleet_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

/// Mint a stateless fleet bearer: `fl1.<id>.<expiry_ms>.<sig>`, where
/// the id and signature ride base64url-nopad and the signature is
/// HMAC-SHA256 over the domain, id, and expiry. Any node holding the
/// cluster secret verifies the token without shared state, so a
/// promoted standby accepts pre-failover bearers (zero 401s) instead
/// of minting fresh random tokens the runners never saw.
pub fn mint_fleet_token(secret: &str, runner_id: &str, now_ms: u64, ttl_ms: u64) -> String {
    use base64::Engine as _;
    let expiry_ms = now_ms.saturating_add(ttl_ms.max(1));
    let id = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(runner_id.as_bytes());
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes())
        .expect("hmac accepts any key size");
    use hmac::Mac as _;
    mac.update(b"fleet-token-v1\n");
    mac.update(runner_id.as_bytes());
    mac.update(b"\n");
    mac.update(expiry_ms.to_string().as_bytes());
    let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("fl1.{id}.{expiry_ms}.{sig}")
}

/// Verify a fleet bearer against the cluster secret and the
/// presenting id. The id must match the token's embedded id, the
/// expiry must be in the future, and the signature must compare
/// with a constant-time fold (no early exit on mismatch).
pub fn verify_fleet_token(secret: &str, token: &str, runner_id: &str, now_ms: u64) -> bool {
    use base64::Engine as _;
    let mut parts = token.split('.');
    let (Some(prefix), Some(id_b64), Some(expiry), Some(sig_b64), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    if prefix != "fl1" {
        return false;
    }
    let Ok(id_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(id_b64) else {
        return false;
    };
    if id_bytes.as_slice() != runner_id.as_bytes() {
        return false;
    }
    let Ok(expiry_ms) = expiry.parse::<u64>() else {
        return false;
    };
    if now_ms >= expiry_ms {
        return false;
    }
    let Ok(presented) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(sig_b64) else {
        return false;
    };
    let mut mac = match hmac::Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()) {
        Ok(mac) => mac,
        Err(_) => return false,
    };
    use hmac::Mac as _;
    mac.update(b"fleet-token-v1\n");
    mac.update(runner_id.as_bytes());
    mac.update(b"\n");
    mac.update(expiry_ms.to_string().as_bytes());
    let expected = mac.finalize().into_bytes();
    if presented.len() != expected.len() {
        return false;
    }
    presented
        .iter()
        .zip(expected.iter())
        .fold(0u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

/// Node enrollment record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunnerRegistration {
    pub runner_id: String,
    pub hostname: String,
    pub capacity: u32,
    #[serde(default)]
    pub supported_providers: Vec<String>,
    /// Enrollment-time compute units (`None` = unreported).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compute_units: Option<f64>,
    /// Enrollment-time hardware slice count (`None` = unreported).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_slice_count: Option<u32>,
}

/// Periodic node telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeartbeatPayload {
    pub runner_id: String,
    pub cpu_usage: f64,
    pub psi_pressure: f64,
    pub active_jobs: u32,
    /// Latest compute units (`None` = unchanged since enrollment).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compute_units: Option<f64>,
    /// Latest hardware slice count (`None` = unchanged).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_slice_count: Option<u32>,
}

/// Serializable runner row for an HA checkpoint. The bearer token is
/// omitted so a copied snapshot cannot authenticate as the node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FleetCheckpoint {
    pub registration: RunnerRegistration,
    pub cpu_usage: f64,
    pub psi_pressure: f64,
    pub active_jobs: u32,
    /// Age at export. Restore rebases this onto `Instant::now()` and
    /// clamps it inside the registry TTL so the node stays live.
    pub last_heartbeat_age_ms: u64,
}

/// Live view of one fleet member.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RunnerSnapshot {
    #[serde(flatten)]
    pub registration: RunnerRegistration,
    pub cpu_usage: f64,
    pub psi_pressure: f64,
    pub active_jobs: u32,
    pub last_heartbeat_secs_ago: u64,
    /// Latest compute units (heartbeat-refreshed; `None` =
    /// never reported). Serialized here — the flattened
    /// registration's copy is nulled at snapshot time so the
    /// key appears exactly once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compute_units: Option<f64>,
    /// Latest hardware slice count, as above.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_slice_count: Option<u32>,
}

#[derive(Debug)]
struct RunnerRecord {
    registration: RunnerRegistration,
    token: String,
    last_heartbeat: Instant,
    cpu_usage: f64,
    psi_pressure: f64,
    active_jobs: u32,
    compute_units: Option<f64>,
    gpu_slice_count: Option<u32>,
}

/// Outcome of a live-id refresh attempted under the registry write lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveRefresh {
    /// The id was live and the node bearer matched; carries the new token.
    Refreshed(String),
    /// The id was live and the presented bearer was missing or wrong.
    Unauthorized,
    /// The id was live and the bearer matched, but `runner_id` is empty.
    EmptyId,
    /// No unexpired row exists for this id.
    Absent,
}

/// Refusal from [`FleetRegistry::register_absent_or_refresh_live`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegisterRefusal {
    /// The id became live and the presented bearer is not the node token.
    Unauthorized,
    /// A new id would exceed `max_nodes`.
    CapExceeded(String),
}

/// Thread-safe fleet registry with heartbeat TTL eviction.
pub struct FleetRegistry {
    ttl: Duration,
    max_nodes: Option<usize>,
    runners: tokio::sync::RwLock<HashMap<String, RunnerRecord>>,
    /// Cluster secret for stateless HMAC bearer tokens (`None` =
    /// legacy random tokens minted and matched per registry).
    token_secret: Option<String>,
}

impl std::fmt::Debug for FleetRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FleetRegistry")
            .field("ttl", &self.ttl)
            .field("max_nodes", &self.max_nodes)
            .field(
                "token_secret",
                &self.token_secret.as_ref().map(|_| "[redacted]"),
            )
            .field(
                "runners_len",
                &self.runners.try_read().ok().map(|guard| guard.len()),
            )
            .finish()
    }
}

impl FleetRegistry {
    pub fn new() -> Self {
        Self::with_ttl(Duration::from_secs(60))
    }

    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            ttl,
            max_nodes: None,
            runners: tokio::sync::RwLock::new(HashMap::new()),
            token_secret: None,
        }
    }

    pub fn with_max_nodes(mut self, limit: Option<usize>) -> Self {
        self.max_nodes = limit;
        self
    }

    /// Cluster secret for HMAC fleet tokens (config
    /// `fleet_token_secret` or `RUNNER_HA_FLEET_SECRET`). Empty
    /// secrets stay on the legacy random-token path.
    pub fn with_token_secret(mut self, secret: Option<String>) -> Self {
        self.token_secret = secret.filter(|value| !value.is_empty());
        self
    }

    /// Associated, not a method: callers mint while holding the
    /// registry write guard, which already borrows `self`.
    fn mint_token(secret: Option<&str>, runner_id: &str) -> String {
        match secret {
            Some(secret) => {
                mint_fleet_token(secret, runner_id, fleet_unix_ms(), FLEET_TOKEN_TTL_MS)
            }
            None => crate::control_plane::auth::random_hex(32),
        }
    }

    /// Register (or re-register) a node; returns its bearer token.
    /// Unlimited registries never fail. A capped registry uses [`Self::try_register`].
    pub async fn register(&self, registration: RunnerRegistration) -> String {
        match self.try_register(registration).await {
            Ok(token) => token,
            Err(err) => {
                eprintln!("runner: fleet register failed: {err}");
                String::new()
            }
        }
    }

    /// True when `runner_id` still has an unexpired heartbeat.
    pub async fn is_live(&self, runner_id: &str) -> bool {
        let guard = self.runners.read().await;
        let Some(record) = guard.get(runner_id) else {
            return false;
        };
        Instant::now().duration_since(record.last_heartbeat) < self.ttl
    }

    /// Compare a presented bearer with the stored node token in
    /// constant time, then accept a live cluster HMAC when configured.
    fn bearer_matches(&self, record: &RunnerRecord, runner_id: &str, token: &str) -> bool {
        if super::tenants::constant_time_token_eq(token, &record.token) {
            return true;
        }
        match self.token_secret.as_deref() {
            Some(secret) => verify_fleet_token(secret, token, runner_id, fleet_unix_ms()),
            None => false,
        }
    }

    fn store_registration(
        guard: &mut HashMap<String, RunnerRecord>,
        registration: RunnerRegistration,
        token_secret: Option<&str>,
    ) -> String {
        let token = Self::mint_token(token_secret, &registration.runner_id);
        let compute_units = registration.compute_units;
        let gpu_slice_count = registration.gpu_slice_count;
        guard.insert(
            registration.runner_id.clone(),
            RunnerRecord {
                registration,
                token: token.clone(),
                last_heartbeat: Instant::now(),
                cpu_usage: 0.0,
                psi_pressure: 0.0,
                active_jobs: 0,
                compute_units,
                gpu_slice_count,
            },
        );
        token
    }

    fn drop_expired(guard: &mut HashMap<String, RunnerRecord>, ttl: Duration) {
        let now = Instant::now();
        guard.retain(|_, record| now.duration_since(record.last_heartbeat) < ttl);
    }

    /// Register under the optional `max_nodes` cap.
    ///
    /// Expired rows are dropped first. Re-registering a live id is allowed
    /// only after the HTTP layer has checked the current node bearer.
    /// A new id at the cap returns an error (the HTTP layer maps it to 403).
    pub async fn try_register(&self, registration: RunnerRegistration) -> Result<String, String> {
        let mut guard = self.runners.write().await;
        Self::drop_expired(&mut guard, self.ttl);
        let known = guard.contains_key(&registration.runner_id);
        if !known {
            if let Some(limit) = self.max_nodes {
                if guard.len() >= limit {
                    return Err(format!("fleet max_nodes {limit} reached"));
                }
            }
        }
        Ok(Self::store_registration(
            &mut guard,
            registration,
            self.token_secret.as_deref(),
        ))
    }

    /// Refresh a live runner under one write lock.
    ///
    /// Liveness, the constant-time node-bearer check, and the
    /// registration update happen together so a concurrent insert
    /// cannot slip between `is_live` and `try_register`. A missing
    /// or expired id returns [`LiveRefresh::Absent`] without mutating.
    pub async fn refresh_live_registration(
        &self,
        registration: &RunnerRegistration,
        presented: &str,
    ) -> LiveRefresh {
        let mut guard = self.runners.write().await;
        let now = Instant::now();
        let Some(record) = guard.get(&registration.runner_id) else {
            return LiveRefresh::Absent;
        };
        if now.duration_since(record.last_heartbeat) >= self.ttl {
            return LiveRefresh::Absent;
        }
        if !self.bearer_matches(record, &registration.runner_id, presented) {
            return LiveRefresh::Unauthorized;
        }
        if registration.runner_id.trim().is_empty() {
            return LiveRefresh::EmptyId;
        }
        LiveRefresh::Refreshed(Self::store_registration(
            &mut guard,
            registration.clone(),
            self.token_secret.as_deref(),
        ))
    }

    /// Insert a new or expired id, or refresh it when it became live.
    ///
    /// The caller has already authorized an Operator for an absent id.
    /// The write lock re-checks liveness: a node that registered in
    /// the meantime still needs its current bearer, so an Operator
    /// token cannot take the live id over.
    pub async fn register_absent_or_refresh_live(
        &self,
        registration: RunnerRegistration,
        presented: &str,
    ) -> Result<String, RegisterRefusal> {
        let mut guard = self.runners.write().await;
        Self::drop_expired(&mut guard, self.ttl);
        if let Some(record) = guard.get(&registration.runner_id) {
            if !self.bearer_matches(record, &registration.runner_id, presented) {
                return Err(RegisterRefusal::Unauthorized);
            }
        } else if let Some(limit) = self.max_nodes {
            if guard.len() >= limit {
                return Err(RegisterRefusal::CapExceeded(format!(
                    "fleet max_nodes {limit} reached"
                )));
            }
        }
        Ok(Self::store_registration(
            &mut guard,
            registration,
            self.token_secret.as_deref(),
        ))
    }

    /// True when the bearer token matches the registered node.
    /// With a cluster secret, a live HMAC signature also admits:
    /// restored registries mint tokens the runners never saw, so
    /// the stateless signature is what survives a failover (zero
    /// 401s). Unknown ids never authenticate, signature or not.
    pub async fn authenticate(&self, runner_id: &str, token: &str) -> bool {
        let guard = self.runners.read().await;
        let Some(record) = guard.get(runner_id) else {
            return false;
        };
        if Instant::now().duration_since(record.last_heartbeat) >= self.ttl {
            return false;
        }
        self.bearer_matches(record, runner_id, token)
    }

    /// Record a heartbeat; unknown ids are rejected. `Some`
    /// hardware values refresh the live view; `None` keeps the
    /// enrollment (or earlier heartbeat) values.
    pub async fn heartbeat(&self, payload: &HeartbeatPayload) -> Result<(), String> {
        let mut guard = self.runners.write().await;
        match guard.get_mut(&payload.runner_id) {
            Some(record) if Instant::now().duration_since(record.last_heartbeat) >= self.ttl => {
                Err(format!("expired runner_id: {}", payload.runner_id))
            }
            Some(record) => {
                record.last_heartbeat = Instant::now();
                record.cpu_usage = payload.cpu_usage;
                record.psi_pressure = payload.psi_pressure;
                record.active_jobs = payload.active_jobs;
                if payload.compute_units.is_some() {
                    record.compute_units = payload.compute_units;
                }
                if payload.gpu_slice_count.is_some() {
                    record.gpu_slice_count = payload.gpu_slice_count;
                }
                Ok(())
            }
            None => Err(format!("unknown runner_id: {}", payload.runner_id)),
        }
    }

    /// Snapshot of non-stale runners.
    pub async fn active_runners(&self) -> Vec<RunnerSnapshot> {
        let now = Instant::now();
        self.runners
            .read()
            .await
            .values()
            .filter(|record| now.duration_since(record.last_heartbeat) < self.ttl)
            .map(|record| {
                // The flattened registration's hardware copy is
                // nulled so `compute_units`/`gpu_slice_count`
                // serialize exactly once (the live values below).
                let mut registration = record.registration.clone();
                registration.compute_units = None;
                registration.gpu_slice_count = None;
                RunnerSnapshot {
                    registration,
                    cpu_usage: record.cpu_usage,
                    psi_pressure: record.psi_pressure,
                    active_jobs: record.active_jobs,
                    last_heartbeat_secs_ago: now.duration_since(record.last_heartbeat).as_secs(),
                    compute_units: record.compute_units,
                    gpu_slice_count: record.gpu_slice_count,
                }
            })
            .collect()
    }

    /// Checkpoint rows for every registered runner, including ones
    /// already past the TTL. Tokens are not included.
    pub async fn export_snapshot(&self) -> Vec<FleetCheckpoint> {
        let now = Instant::now();
        self.runners
            .read()
            .await
            .values()
            .map(|record| {
                let age = now
                    .checked_duration_since(record.last_heartbeat)
                    .unwrap_or(Duration::ZERO);
                let age_ms = u64::try_from(age.as_millis()).unwrap_or(u64::MAX);
                // Checkpoint the LIVE hardware view, not the
                // enrollment copy: heartbeat refreshes must
                // survive export -> restore failover. The wire
                // shape is unchanged (same `FleetCheckpoint`
                // keys, fresher values).
                let mut registration = record.registration.clone();
                registration.compute_units = record.compute_units;
                registration.gpu_slice_count = record.gpu_slice_count;
                FleetCheckpoint {
                    registration,
                    cpu_usage: record.cpu_usage,
                    psi_pressure: record.psi_pressure,
                    active_jobs: record.active_jobs,
                    last_heartbeat_age_ms: age_ms,
                }
            })
            .collect()
    }

    /// Insert or replace each row. Same ids are idempotent. Each row
    /// receives a fresh bearer token. Returns the registry size.
    pub async fn restore_snapshot(&self, rows: &[FleetCheckpoint]) -> usize {
        let mut guard = self.runners.write().await;
        let now = Instant::now();
        let max_age = self.ttl.saturating_sub(Duration::from_millis(1));
        for row in rows {
            let mut age = Duration::from_millis(row.last_heartbeat_age_ms);
            if age > max_age {
                age = max_age;
            }
            let last_heartbeat = now.checked_sub(age).unwrap_or(now);
            let token = Self::mint_token(self.token_secret.as_deref(), &row.registration.runner_id);
            let compute_units = row.registration.compute_units;
            let gpu_slice_count = row.registration.gpu_slice_count;
            guard.insert(
                row.registration.runner_id.clone(),
                RunnerRecord {
                    registration: row.registration.clone(),
                    token,
                    last_heartbeat,
                    cpu_usage: row.cpu_usage,
                    psi_pressure: row.psi_pressure,
                    active_jobs: row.active_jobs,
                    compute_units,
                    gpu_slice_count,
                },
            );
        }
        guard.len()
    }

    /// Drop stale nodes; returns the evicted count.
    pub async fn evict_stale(&self) -> usize {
        let now = Instant::now();
        let mut guard = self.runners.write().await;
        let before = guard.len();
        guard.retain(|_, record| now.duration_since(record.last_heartbeat) < self.ttl);
        before - guard.len()
    }
}

impl Default for FleetRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registration(id: &str) -> RunnerRegistration {
        RunnerRegistration {
            runner_id: id.to_string(),
            hostname: "host".to_string(),
            capacity: 4,
            supported_providers: vec!["github".to_string()],
            compute_units: None,
            gpu_slice_count: None,
        }
    }

    #[tokio::test]
    async fn register_heartbeat_and_evict() {
        let fleet = FleetRegistry::with_ttl(Duration::from_millis(60));
        let token = fleet.register(registration("r1")).await;
        assert!(!token.is_empty());
        fleet
            .heartbeat(&HeartbeatPayload {
                runner_id: "r1".to_string(),
                cpu_usage: 0.5,
                psi_pressure: 12.0,
                active_jobs: 2,
                compute_units: None,
                gpu_slice_count: None,
            })
            .await
            .unwrap();
        assert!(fleet
            .heartbeat(&HeartbeatPayload {
                runner_id: "ghost".to_string(),
                cpu_usage: 0.0,
                psi_pressure: 0.0,
                active_jobs: 0,
                compute_units: None,
                gpu_slice_count: None,
            })
            .await
            .is_err());
        assert_eq!(fleet.active_runners().await.len(), 1);
        tokio::time::sleep(Duration::from_millis(90)).await;
        assert!(!fleet.authenticate("r1", &token).await);
        let expired = fleet
            .heartbeat(&HeartbeatPayload {
                runner_id: "r1".to_string(),
                cpu_usage: 0.9,
                psi_pressure: 1.0,
                active_jobs: 0,
                compute_units: None,
                gpu_slice_count: None,
            })
            .await;
        assert!(expired.is_err(), "{expired:?}");
        assert!(!fleet.authenticate("r1", &token).await);
        assert_eq!(fleet.evict_stale().await, 1);
        assert!(fleet.active_runners().await.is_empty());
    }

    #[tokio::test]
    async fn max_nodes_rejects_the_next_id_and_allows_reregister() {
        let fleet = FleetRegistry::with_ttl(Duration::from_secs(60)).with_max_nodes(Some(1));
        assert!(fleet.try_register(registration("r1")).await.is_ok());
        let err = fleet.try_register(registration("r2")).await.unwrap_err();
        assert!(err.contains("max_nodes"), "{err}");
        assert!(fleet.try_register(registration("r1")).await.is_ok());
    }

    #[test]
    fn legacy_payloads_without_hardware_still_parse() {
        let reg: RunnerRegistration = serde_json::from_str(
            r#"{"runner_id":"r1","hostname":"h","capacity":4,"supported_providers":["github"]}"#,
        )
        .unwrap();
        assert_eq!(reg.compute_units, None);
        assert_eq!(reg.gpu_slice_count, None);
        let beat: HeartbeatPayload = serde_json::from_str(
            r#"{"runner_id":"r1","cpu_usage":0.5,"psi_pressure":1.0,"active_jobs":2}"#,
        )
        .unwrap();
        assert_eq!(beat.compute_units, None);
        // Unset hardware omits the keys (legacy wire shape).
        let json = serde_json::to_string(&reg).unwrap();
        assert!(!json.contains("compute_units"), "{json}");
        assert!(!json.contains("gpu_slice_count"), "{json}");
    }

    #[test]
    fn fleet_token_round_trip_and_rejections_are_deterministic() {
        let now_ms = 1_700_000_000_000;
        let token = mint_fleet_token("cluster-secret", "r1", now_ms, 60_000);
        assert!(token.starts_with("fl1."));
        assert!(!token.contains("cluster-secret"));
        assert!(verify_fleet_token("cluster-secret", &token, "r1", now_ms));
        assert!(verify_fleet_token(
            "cluster-secret",
            &token,
            "r1",
            now_ms + 59_999
        ));
        // Expiry, wrong secret, wrong id, and tampering all refuse.
        assert!(!verify_fleet_token(
            "cluster-secret",
            &token,
            "r1",
            now_ms + 60_000
        ));
        assert!(!verify_fleet_token("wrong-secret", &token, "r1", now_ms));
        assert!(!verify_fleet_token("cluster-secret", &token, "r2", now_ms));
        assert!(!verify_fleet_token(
            "cluster-secret",
            &format!("{token}x"),
            "r1",
            now_ms
        ));
        assert!(!verify_fleet_token(
            "cluster-secret",
            "fl1.broken",
            "r1",
            now_ms
        ));
        assert!(!verify_fleet_token(
            "cluster-secret",
            "random-legacy-token",
            "r1",
            now_ms
        ));
        // Dotted ids survive the dot-split encoding.
        let dotted = mint_fleet_token("cluster-secret", "r.1.zone", now_ms, 60_000);
        assert!(verify_fleet_token(
            "cluster-secret",
            &dotted,
            "r.1.zone",
            now_ms
        ));
        assert!(!verify_fleet_token("cluster-secret", &dotted, "r", now_ms));
    }

    #[tokio::test]
    async fn hmac_tokens_survive_failover_while_legacy_ones_do_not() {
        let secret = Some("cluster-secret".to_string());
        let primary = FleetRegistry::with_ttl(Duration::from_secs(60)).with_token_secret(secret);
        let token = primary.try_register(registration("r1")).await.unwrap();
        assert!(token.starts_with("fl1."));
        assert!(primary.authenticate("r1", &token).await);
        // Unknown ids never authenticate, even with a live signature.
        assert!(!primary.authenticate("ghost", &token).await);
        // Promoted standby, same secret, restored rows: the
        // pre-failover bearer still admits (zero 401s).
        let rows = primary.export_snapshot().await;
        let standby = FleetRegistry::with_ttl(Duration::from_secs(60))
            .with_token_secret(Some("cluster-secret".to_string()));
        standby.restore_snapshot(&rows).await;
        assert!(standby.authenticate("r1", &token).await);
        // A standby with the wrong secret refuses the same bearer.
        let impostor = FleetRegistry::with_ttl(Duration::from_secs(60))
            .with_token_secret(Some("wrong-secret".to_string()));
        impostor.restore_snapshot(&rows).await;
        assert!(!impostor.authenticate("r1", &token).await);
        // Legacy path (no secret): restored tokens invalidate, as before.
        let legacy = FleetRegistry::with_ttl(Duration::from_secs(60));
        let legacy_token = legacy.try_register(registration("r1")).await.unwrap();
        assert!(!legacy_token.starts_with("fl1."));
        let legacy_rows = legacy.export_snapshot().await;
        let legacy_standby = FleetRegistry::with_ttl(Duration::from_secs(60));
        legacy_standby.restore_snapshot(&legacy_rows).await;
        assert!(!legacy_standby.authenticate("r1", &legacy_token).await);
    }

    #[test]
    fn registry_debug_redacts_the_cluster_secret() {
        let fleet = FleetRegistry::new().with_token_secret(Some("cluster-secret".to_string()));
        let debug = format!("{fleet:?}");
        assert!(!debug.contains("cluster-secret"), "{debug}");
        assert!(debug.contains("[redacted]"), "{debug}");
    }

    #[tokio::test]
    async fn hardware_flows_from_enrollment_through_heartbeats() {
        let fleet = FleetRegistry::with_ttl(Duration::from_secs(60));
        let mut reg = registration("r1");
        reg.compute_units = Some(8.0);
        reg.gpu_slice_count = Some(2);
        fleet.register(reg).await;
        let snapshot = &fleet.active_runners().await.pop().unwrap();
        assert_eq!(snapshot.compute_units, Some(8.0));
        assert_eq!(snapshot.gpu_slice_count, Some(2));
        // `Some` refreshes; `None` keeps the earlier values.
        fleet
            .heartbeat(&HeartbeatPayload {
                runner_id: "r1".to_string(),
                cpu_usage: 0.5,
                psi_pressure: 1.0,
                active_jobs: 1,
                compute_units: Some(7.5),
                gpu_slice_count: None,
            })
            .await
            .unwrap();
        let snapshot = &fleet.active_runners().await.pop().unwrap();
        assert_eq!(snapshot.compute_units, Some(7.5));
        assert_eq!(snapshot.gpu_slice_count, Some(2));
        // Each hardware key serializes exactly once (no
        // flattened-registration duplicate).
        let json = serde_json::to_string(&snapshot).unwrap();
        assert_eq!(json.matches("compute_units").count(), 1, "{json}");
        assert_eq!(json.matches("gpu_slice_count").count(), 1, "{json}");
        // Heartbeat-refreshed hardware survives an export ->
        // restore failover (not just the enrollment values).
        let rows = fleet.export_snapshot().await;
        let standby = FleetRegistry::with_ttl(Duration::from_secs(60));
        assert_eq!(standby.restore_snapshot(&rows).await, 1);
        let recovered = &standby.active_runners().await.pop().unwrap();
        assert_eq!(recovered.compute_units, Some(7.5));
        assert_eq!(recovered.gpu_slice_count, Some(2));
    }
}

//! Fleet inventory: runner registration, heartbeats, stale eviction.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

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

/// Thread-safe fleet registry with heartbeat TTL eviction.
#[derive(Debug)]
pub struct FleetRegistry {
    ttl: Duration,
    max_nodes: Option<usize>,
    runners: tokio::sync::RwLock<HashMap<String, RunnerRecord>>,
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
        }
    }

    pub fn with_max_nodes(mut self, limit: Option<usize>) -> Self {
        self.max_nodes = limit;
        self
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

    /// Register under the optional `max_nodes` cap.
    ///
    /// Expired rows are dropped first. Re-registering a live id is allowed.
    /// A new id at the cap returns an error (the HTTP layer maps it to 403).
    pub async fn try_register(&self, registration: RunnerRegistration) -> Result<String, String> {
        let mut guard = self.runners.write().await;
        let now = Instant::now();
        guard.retain(|_, record| now.duration_since(record.last_heartbeat) < self.ttl);
        let known = guard.contains_key(&registration.runner_id);
        if !known {
            if let Some(limit) = self.max_nodes {
                if guard.len() >= limit {
                    return Err(format!("fleet max_nodes {limit} reached"));
                }
            }
        }
        let token = crate::control_plane::auth::random_hex(32);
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
        Ok(token)
    }

    /// True when the bearer token matches the registered node.
    pub async fn authenticate(&self, runner_id: &str, token: &str) -> bool {
        self.runners
            .read()
            .await
            .get(runner_id)
            .is_some_and(|record| record.token == token)
    }

    /// Record a heartbeat; unknown ids are rejected. `Some`
    /// hardware values refresh the live view; `None` keeps the
    /// enrollment (or earlier heartbeat) values.
    pub async fn heartbeat(&self, payload: &HeartbeatPayload) -> Result<(), String> {
        let mut guard = self.runners.write().await;
        match guard.get_mut(&payload.runner_id) {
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
            let token = crate::control_plane::auth::random_hex(32);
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

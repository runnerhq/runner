//! Fenced Active/Standby coordinator lease.
//!
//! The [`HaBackend`] trait is the only storage seam. The default
//! backend is an atomic file checkpoint (unique temp, sync, rename,
//! directory sync, then a one-line WAL) under a cross-process lock.
//! SQLite and PostgreSQL can implement the same trait later without
//! joining the default build.
//!
//! A term is a fencing epoch. It increases when a new holder takes
//! the lease or the current holder steps down. [`HaCoordinator::validate_fence`]
//! fails closed for every other combination of holder, term, role,
//! and expiry.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use serde::{Deserialize, Serialize};

use crate::control_plane::fleet::FleetCheckpoint;

pub mod object;
pub mod sim;

/// Who may serve jobs for the current term.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HaRole {
    Active,
    #[default]
    Standby,
    Fenced,
}

/// One fenced lease. `term` is the epoch a primary must present.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaLease {
    pub term: u64,
    pub holder_id: String,
    pub role: HaRole,
    /// Exclusive expiry: valid while `now_ms < leased_until_ms`.
    pub leased_until_ms: u64,
}

impl Default for HaLease {
    fn default() -> Self {
        Self {
            term: 0,
            holder_id: String::new(),
            role: HaRole::Standby,
            leased_until_ms: 0,
        }
    }
}

/// One in-flight job carried across a failover. Ages are relative so
/// a restarted process does not need the original `Instant`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InFlightJobCheckpoint {
    pub id: String,
    pub provider: String,
    pub name: String,
    pub started_age_ms: u64,
}

/// One peer-dispatch lease. The deadline is time remaining, not a
/// wall-clock instant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerLeaseCheckpoint {
    pub provider: String,
    pub job_id: String,
    pub node_id: String,
    pub deadline_remaining_ms: u64,
}

/// One cancelled-job cooldown still in force.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CooldownCheckpoint {
    pub provider: String,
    pub job_id: String,
    pub remaining_ms: u64,
}

/// State a standby hydrates. Runner bearer tokens are not stored.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct CoordinatorSnapshot {
    pub term: u64,
    /// Publisher of this checkpoint. Empty when nobody has written one.
    #[serde(default)]
    pub holder_id: String,
    #[serde(default)]
    pub fleet_runners: Vec<FleetCheckpoint>,
    #[serde(default)]
    pub in_flight_jobs: Vec<InFlightJobCheckpoint>,
    #[serde(default)]
    pub peer_leases: Vec<PeerLeaseCheckpoint>,
    #[serde(default)]
    pub cooldowns: Vec<CooldownCheckpoint>,
}

/// Fencing token: the lease term a mutation was admitted under.
/// Serving paths carry it without touching any lock; the audit
/// trail binds each mutation to its term.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FenceToken(pub u64);

/// Broadcast fence state for non-blocking readers: term,
/// holder, role, wall-clock expiry, monotonic deadline, and the
/// coordinator enable flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FenceState {
    pub term: u64,
    pub holder_id: String,
    pub role: HaRole,
    pub leased_until_ms: u64,
    pub local_deadline: Option<std::time::Instant>,
    pub enabled: bool,
}

impl FenceState {
    fn blank(enabled: bool) -> Self {
        Self {
            term: 0,
            holder_id: String::new(),
            role: HaRole::Standby,
            leased_until_ms: 0,
            local_deadline: None,
            enabled,
        }
    }
}

/// Why a fence or replication write was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaReject {
    Disabled,
    StaleTerm {
        have: u64,
        got: u64,
    },
    ForeignHolder {
        holder: String,
    },
    NotHolder,
    /// Lock or renewal contention: the mutation was shed, never
    /// queued. Retryable (the HTTP layer maps this to 503).
    Busy,
    Backend(String),
}

impl HaReject {
    pub fn message(&self) -> String {
        match self {
            Self::Disabled => "ha is disabled".to_string(),
            Self::StaleTerm { have, got } => {
                format!("stale ha term {got}; current term is {have}")
            }
            Self::ForeignHolder { holder } => {
                format!("ha lease is held by '{holder}'")
            }
            Self::NotHolder => "ha step-down requires the current holder".to_string(),
            Self::Busy => "ha coordinator busy; retry the mutation".to_string(),
            Self::Backend(message) => message.clone(),
        }
    }

    /// Stale epochs and a live foreign primary are split-brain attempts.
    /// `Busy` is load-shedding, not a conflict (HTTP maps it to 503).
    pub fn is_conflict(&self) -> bool {
        matches!(
            self,
            Self::Disabled | Self::StaleTerm { .. } | Self::ForeignHolder { .. } | Self::NotHolder
        )
    }
}

/// Backend-level holder gate: refuse a store that would clobber a
/// newer term, a same-term foreign holder, or a fenced lease via an
/// "unfence by rewrite" retry. Term succession always wins.
fn gate_holder(existing: Option<&HaLease>, next: &HaLease) -> Result<(), HaReject> {
    let Some(current) = existing else {
        return Ok(());
    };
    if next.term < current.term {
        return Err(HaReject::StaleTerm {
            have: current.term,
            got: next.term,
        });
    }
    if next.term == current.term {
        if !current.holder_id.is_empty() && next.holder_id != current.holder_id {
            return Err(HaReject::ForeignHolder {
                holder: current.holder_id.clone(),
            });
        }
        if current.role == HaRole::Fenced && next.role == HaRole::Active {
            return Err(HaReject::NotHolder);
        }
    }
    Ok(())
}

/// Atomic lease + snapshot pair. Every file-backend write re-stamps
/// the envelope, so when it is present and valid it is authoritative
/// and the legacy halves are redundant mirrors for old readers.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct HaEnvelope {
    lease: HaLease,
    snapshot: CoordinatorSnapshot,
}

/// Persistence seam for the lease and the coordinator checkpoint.
pub trait HaBackend: Send {
    fn load_lease(&self) -> Result<Option<HaLease>, String>;
    fn store_lease(&mut self, lease: &HaLease) -> Result<(), String>;
    fn load_snapshot(&self) -> Result<Option<CoordinatorSnapshot>, String>;
    fn store_snapshot(&mut self, snapshot: &CoordinatorSnapshot) -> Result<(), String>;

    /// Persist lease + snapshot as one unit. The default is two
    /// ordered writes (matching the file backend's two renames);
    /// the HTTP backend overrides this with a single CAS POST so
    /// no foreign commit can interleave between the halves.
    fn store_all(&mut self, lease: &HaLease, snapshot: &CoordinatorSnapshot) -> Result<(), String> {
        self.store_lease(lease)?;
        self.store_snapshot(snapshot)
    }

    /// Typed CAS rejection from the last failed store, if the
    /// backend classifies conflicts (the HTTP backend maps 409s
    /// here so fencing decisions keep their `StaleTerm` /
    /// `ForeignHolder` type instead of degrading to `Backend`).
    fn take_conflict(&mut self) -> Option<HaReject> {
        None
    }

    /// Stable backend name for status telemetry (`memory`,
    /// `file`, `http`). Third-party backends keep `unknown`
    /// until they name themselves.
    fn kind(&self) -> &'static str {
        "unknown"
    }

    /// Cross-process exclusive lock for one read-check-modify-persist.
    /// The default is no lock (in-memory backends have no external writer).
    /// The returned guard must be held across the whole update. Callers
    /// already inside that section must not lock again.
    fn lock_exclusive(&self) -> Result<Option<runner_core::auth::store::StoreLock>, String> {
        Ok(None)
    }
}

/// In-memory backend for unit tests and for HA that has no checkpoint path.
#[derive(Debug, Default)]
pub struct MemoryHaBackend {
    lease: Option<HaLease>,
    snapshot: Option<CoordinatorSnapshot>,
}

impl HaBackend for MemoryHaBackend {
    fn kind(&self) -> &'static str {
        "memory"
    }

    fn load_lease(&self) -> Result<Option<HaLease>, String> {
        Ok(self.lease.clone())
    }

    fn store_lease(&mut self, lease: &HaLease) -> Result<(), String> {
        self.lease = Some(lease.clone());
        Ok(())
    }

    fn load_snapshot(&self) -> Result<Option<CoordinatorSnapshot>, String> {
        Ok(self.snapshot.clone())
    }

    fn store_snapshot(&mut self, snapshot: &CoordinatorSnapshot) -> Result<(), String> {
        self.snapshot = Some(snapshot.clone());
        Ok(())
    }
}

/// Atomic file checkpoint. `envelope.json` carries the lease +
/// snapshot pair in one rename under `ha.lock`; `lease.json` and
/// `snapshot.json` mirror the halves for pre-envelope readers.
/// `wal.jsonl` records the term each rename committed and is
/// compacted to the current term on every store. A leftover temp
/// file is never read back, and a torn envelope falls back to the
/// legacy halves.
#[derive(Debug)]
pub struct FileHaBackend {
    dir: PathBuf,
    pending_conflict: Option<HaReject>,
}

impl FileHaBackend {
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, String> {
        let dir = dir.into();
        fs::create_dir_all(&dir).map_err(|err| format!("ha checkpoint dir: {err}"))?;
        Ok(Self {
            dir,
            pending_conflict: None,
        })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Current lease basis for the holder gate: the envelope when
    /// valid, otherwise the legacy half.
    fn gate_basis(&self) -> Result<Option<HaLease>, String> {
        if let Ok(Some(envelope)) = load_json::<HaEnvelope>(&self.path("envelope.json")) {
            return Ok(Some(envelope.lease));
        }
        load_json(&self.path("lease.json"))
    }

    fn check_gate(&mut self, next: &HaLease) -> Result<(), String> {
        let basis = self.gate_basis()?;
        if let Err(reject) = gate_holder(basis.as_ref(), next) {
            let message = reject.message();
            self.pending_conflict = Some(reject);
            return Err(message);
        }
        Ok(())
    }
}

impl HaBackend for FileHaBackend {
    fn kind(&self) -> &'static str {
        "file"
    }

    fn load_lease(&self) -> Result<Option<HaLease>, String> {
        if let Ok(Some(envelope)) = load_json::<HaEnvelope>(&self.path("envelope.json")) {
            return Ok(Some(envelope.lease));
        }
        load_json(&self.path("lease.json"))
    }

    fn store_lease(&mut self, lease: &HaLease) -> Result<(), String> {
        self.check_gate(lease)?;
        store_json(&self.dir, "lease.json", lease, lease.term)?;
        // Re-stamp the envelope so the pair stays atomic: the
        // complementary half comes from the envelope when valid.
        let snapshot = match load_json::<HaEnvelope>(&self.path("envelope.json")) {
            Ok(Some(envelope)) => envelope.snapshot,
            _ => load_json(&self.path("snapshot.json"))?.unwrap_or_default(),
        };
        store_envelope(&self.dir, lease, &snapshot)
    }

    fn load_snapshot(&self) -> Result<Option<CoordinatorSnapshot>, String> {
        if let Ok(Some(envelope)) = load_json::<HaEnvelope>(&self.path("envelope.json")) {
            return Ok(Some(envelope.snapshot));
        }
        load_json(&self.path("snapshot.json"))
    }

    fn store_snapshot(&mut self, snapshot: &CoordinatorSnapshot) -> Result<(), String> {
        store_json(&self.dir, "snapshot.json", snapshot, snapshot.term)?;
        let lease = match load_json::<HaEnvelope>(&self.path("envelope.json")) {
            Ok(Some(envelope)) => envelope.lease,
            _ => load_json(&self.path("lease.json"))?.unwrap_or_default(),
        };
        store_envelope(&self.dir, &lease, snapshot)
    }

    fn store_all(&mut self, lease: &HaLease, snapshot: &CoordinatorSnapshot) -> Result<(), String> {
        self.check_gate(lease)?;
        store_json(&self.dir, "lease.json", lease, lease.term)?;
        store_json(&self.dir, "snapshot.json", snapshot, snapshot.term)?;
        store_envelope(&self.dir, lease, snapshot)
    }

    fn take_conflict(&mut self) -> Option<HaReject> {
        self.pending_conflict.take()
    }

    fn lock_exclusive(&self) -> Result<Option<runner_core::auth::store::StoreLock>, String> {
        let path = runner_core::auth::store::lock_path_for(&self.dir.join("ha"));
        runner_core::auth::store::StoreLock::acquire(&path)
            .map(Some)
            .map_err(|err| format!("ha lock: {err}"))
    }
}

/// One round trip the HTTP worker runs for the sync backend.
enum HaHttpOp {
    Load,
    Store {
        expected_term: u64,
        lease: Option<HaLease>,
        snapshot: Option<Box<CoordinatorSnapshot>>,
        now_ms: u64,
        expected_holder: Option<String>,
    },
}

/// Worker answers: the stored pair on load, the committed pair on store.
struct HaHttpPair {
    lease: HaLease,
    snapshot: CoordinatorSnapshot,
}

struct HaHttpJob {
    op: HaHttpOp,
    respond: std::sync::mpsc::Sender<Result<HaHttpPair, HaHttpFail>>,
}

/// Classified store failure: typed CAS conflicts survive the trip
/// back so fencing decisions keep their reject type.
enum HaHttpFail {
    Conflict(HaReject),
    Transport(String),
}

/// NFS-free lease backend over a control-plane `/api/v1/ha/lease`
/// endpoint. The [`HaBackend`] trait is sync while `reqwest` is
/// async, so one tiny helper OS thread owns a `current_thread`
/// Tokio runtime and answers blocking `mpsc` round trips (never
/// `block_in_place`, which panics under `current_thread`).
/// Interior mutability: the trait borrows `&self` for loads, and
/// the CAS basis moves on every successful round trip.
pub struct HttpHaBackend {
    inner: Mutex<HttpInner>,
}

struct HttpInner {
    tx: std::sync::mpsc::Sender<HaHttpJob>,
    /// Lease term the last successful round trip observed: the
    /// CAS basis every store presents, so a concurrent foreign
    /// commit fails the store instead of silently winning.
    base_term: u64,
    /// Holder the last successful round trip observed. An empty
    /// holder clear sends this as `expected_holder`.
    base_holder: String,
    pending_conflict: Option<HaReject>,
}

impl HttpHaBackend {
    /// `lease_url` is the control-plane root
    /// (`{root}/api/v1/ha/lease` is derived); `token` rides as
    /// the endpoint bearer. Both were validated by
    /// [`coordinator_from_config`]; this never touches the network.
    pub fn new(lease_url: &str, token: Option<String>) -> Self {
        let base = lease_url.trim().trim_end_matches('/').to_string();
        let (tx, rx) = std::sync::mpsc::channel::<HaHttpJob>();
        std::thread::spawn(move || {
            // Dedicated client per backend: pooled connections are
            // bound to the I/O reactor of the runtime that opened
            // them, so sharing one client across worker runtimes
            // would hang reuse on a foreign reactor.
            let client = build_ha_http_client();
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            while let Ok(job) = rx.recv() {
                let out = match client.as_ref() {
                    Ok(client) => runtime.block_on(ha_http_round_trip(
                        client,
                        &base,
                        token.as_deref(),
                        job.op,
                    )),
                    Err(err) => Err(HaHttpFail::Transport(err.clone())),
                };
                let _ = job.respond.send(out);
            }
        });
        Self {
            inner: Mutex::new(HttpInner {
                tx,
                base_term: 0,
                base_holder: String::new(),
                pending_conflict: None,
            }),
        }
    }

    fn round_trip(&self, op: HaHttpOp) -> Result<HaHttpPair, String> {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        // A new op supersedes any earlier conflict: only the
        // immediately following `take_conflict` may observe one.
        inner.pending_conflict = None;
        let (respond, recv) = std::sync::mpsc::channel();
        inner
            .tx
            .send(HaHttpJob { op, respond })
            .map_err(|_| "ha http worker gone".to_string())?;
        // Never hold the basis lock across the blocking wait: a
        // second coordinator sharing this backend must still
        // reach the worker (each `HaCoordinator` owns its own
        // backend, so this is re-entrancy hygiene, not sharing).
        drop(inner);
        let out = recv.recv().map_err(|_| "ha http worker gone".to_string())?;
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        match out {
            Ok(pair) => {
                inner.base_term = pair.lease.term;
                inner.base_holder = pair.lease.holder_id.clone();
                Ok(pair)
            }
            Err(HaHttpFail::Conflict(reject)) => {
                inner.pending_conflict = Some(reject);
                Err("ha lease CAS conflict".to_string())
            }
            Err(HaHttpFail::Transport(err)) => Err(err),
        }
    }

    fn store_op(
        &self,
        lease: Option<&HaLease>,
        snapshot: Option<&CoordinatorSnapshot>,
    ) -> Result<(), String> {
        let (expected_term, base_holder) = {
            let inner = self
                .inner
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            (inner.base_term, inner.base_holder.clone())
        };
        let expected_holder = lease.and_then(|next| {
            if next.holder_id.is_empty() && !base_holder.is_empty() {
                Some(base_holder)
            } else {
                None
            }
        });
        self.round_trip(HaHttpOp::Store {
            expected_term,
            lease: lease.cloned(),
            snapshot: snapshot.cloned().map(Box::new),
            now_ms: unix_ms(),
            expected_holder,
        })?;
        Ok(())
    }
}

impl HaBackend for HttpHaBackend {
    fn kind(&self) -> &'static str {
        "http"
    }

    fn load_lease(&self) -> Result<Option<HaLease>, String> {
        Ok(Some(self.round_trip(HaHttpOp::Load)?.lease))
    }

    fn store_lease(&mut self, lease: &HaLease) -> Result<(), String> {
        self.store_op(Some(lease), None)
    }

    fn load_snapshot(&self) -> Result<Option<CoordinatorSnapshot>, String> {
        Ok(Some(self.round_trip(HaHttpOp::Load)?.snapshot))
    }

    fn store_snapshot(&mut self, snapshot: &CoordinatorSnapshot) -> Result<(), String> {
        self.store_op(None, Some(snapshot))
    }

    fn store_all(&mut self, lease: &HaLease, snapshot: &CoordinatorSnapshot) -> Result<(), String> {
        self.store_op(Some(lease), Some(snapshot))
    }

    fn take_conflict(&mut self) -> Option<HaReject> {
        self.inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .pending_conflict
            .take()
    }
}

/// One HTTP round trip on the worker runtime: GET the pair, or
/// POST one CAS commit. 409s classify into typed rejects; every
/// other failure is a transport string (never containing the
/// bearer — it rides a header `reqwest` never prints).
async fn ha_http_round_trip(
    client: &reqwest::Client,
    base: &str,
    token: Option<&str>,
    op: HaHttpOp,
) -> Result<HaHttpPair, HaHttpFail> {
    let endpoint = format!("{base}/api/v1/ha/lease");
    let transport = |err: String| HaHttpFail::Transport(err);
    match op {
        HaHttpOp::Load => {
            let mut request = client.get(&endpoint);
            if let Some(token) = token.filter(|token| !token.is_empty()) {
                request = request.bearer_auth(token);
            }
            let response = request
                .send()
                .await
                .map_err(|err| transport(format!("ha lease GET: {err}")))?;
            if !response.status().is_success() {
                let status = response.status();
                let body = read_bounded_ha_body(response, MAX_HA_ERROR_BYTES, "lease GET")
                    .await
                    .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                    .unwrap_or_default();
                let body: String = body.chars().take(300).collect();
                return Err(transport(format!("ha lease GET: HTTP {status} {body}")));
            }
            let pair: HaLeasePair = serde_json::from_slice(
                &read_bounded_ha_body(response, MAX_HA_HTTP_BYTES, "lease GET")
                    .await
                    .map_err(transport)?,
            )
            .map_err(|err| transport(format!("ha lease decode: {err}")))?;
            Ok(HaHttpPair {
                lease: pair.lease,
                snapshot: pair.snapshot,
            })
        }
        HaHttpOp::Store {
            expected_term,
            lease,
            snapshot,
            now_ms,
            expected_holder,
        } => {
            let body = serde_json::json!({
                "expected_term": expected_term,
                "lease": lease,
                "snapshot": snapshot.as_deref(),
                "now_ms": now_ms,
                "expected_holder": expected_holder,
            });
            let mut request = client.post(&endpoint).json(&body);
            if let Some(token) = token.filter(|token| !token.is_empty()) {
                request = request.bearer_auth(token);
            }
            let response = request
                .send()
                .await
                .map_err(|err| transport(format!("ha lease POST: {err}")))?;
            let status = response.status();
            if status.is_success() {
                let pair: HaLeasePair = serde_json::from_slice(
                    &read_bounded_ha_body(response, MAX_HA_HTTP_BYTES, "lease POST")
                        .await
                        .map_err(transport)?,
                )
                .map_err(|err| transport(format!("ha lease decode: {err}")))?;
                return Ok(HaHttpPair {
                    lease: pair.lease,
                    snapshot: pair.snapshot,
                });
            }
            let raw: serde_json::Value =
                read_bounded_ha_body(response, MAX_HA_ERROR_BYTES, "lease POST")
                    .await
                    .ok()
                    .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                    .unwrap_or_default();
            if status == reqwest::StatusCode::CONFLICT {
                if let Some(reject) = classify_lease_conflict(&raw, expected_term) {
                    return Err(HaHttpFail::Conflict(reject));
                }
            }
            let error = raw
                .get("error")
                .and_then(|error| error.as_str())
                .unwrap_or("ha lease store refused");
            let error: String = error.chars().take(300).collect();
            Err(transport(format!("ha lease POST: HTTP {status} {error}")))
        }
    }
}

/// The GET shape and the POST-commit echo: the full stored pair.
#[derive(Debug, Deserialize)]
struct HaLeasePair {
    lease: HaLease,
    snapshot: CoordinatorSnapshot,
}

/// Map a 409 body (`code` + legs) back to the typed reject. `None`
/// degrades to a transport string (unknown server, old shape).
fn classify_lease_conflict(body: &serde_json::Value, expected_term: u64) -> Option<HaReject> {
    match body.get("code").and_then(|code| code.as_str())? {
        "stale_term" => Some(HaReject::StaleTerm {
            have: body.get("have").and_then(|have| have.as_u64())?,
            got: body
                .get("got")
                .and_then(|got| got.as_u64())
                .unwrap_or(expected_term),
        }),
        "foreign_holder" => Some(HaReject::ForeignHolder {
            holder: body
                .get("holder")
                .and_then(|holder| holder.as_str())
                .unwrap_or_default()
                .to_string(),
        }),
        _ => None,
    }
}

/// `symlink_metadata` probe for HA state paths. Symlinks and
/// non-regular files fail closed; `Ok(false)` is the missing-path
/// case the callers treat as their normal empty state.
fn ha_state_exists(path: &Path, what: &str) -> Result<bool, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(format!("ha stat {what} {}: {err}", path.display())),
    };
    if meta.file_type().is_symlink() {
        return Err(format!("ha {what} symlink refused: {}", path.display()));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "ha {what} non-regular file refused: {}",
            path.display()
        ));
    }
    Ok(true)
}

fn load_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Option<T>, String> {
    if !ha_state_exists(path, "checkpoint")? {
        return Ok(None);
    }
    let text =
        fs::read_to_string(path).map_err(|err| format!("ha read {}: {err}", path.display()))?;
    if text.trim().is_empty() {
        return Ok(None);
    }
    serde_json::from_str(&text)
        .map(Some)
        .map_err(|err| format!("ha decode {}: {err}", path.display()))
}

fn store_json<T: Serialize>(dir: &Path, name: &str, value: &T, term: u64) -> Result<(), String> {
    let bytes = serde_json::to_vec(value).map_err(|err| format!("ha encode {name}: {err}"))?;
    let dest = dir.join(name);
    // Unique temp + sync + rename. The caller holds `lock_exclusive`,
    // so this write does not take the lock again.
    runner_core::auth::store::atomic_private_write(&dest, &bytes)
        .map_err(|err| format!("ha write {name}: {err}"))?;
    sync_dir(dir)?;
    append_wal(dir, name, term)?;
    Ok(())
}

/// Stamp the atomic envelope and compact the WAL to its term.
/// The compaction also heals garbage lines; the WAL is never
/// replayed, so dropping superseded terms loses no state.
fn store_envelope(
    dir: &Path,
    lease: &HaLease,
    snapshot: &CoordinatorSnapshot,
) -> Result<(), String> {
    let envelope = HaEnvelope {
        lease: lease.clone(),
        snapshot: snapshot.clone(),
    };
    let bytes =
        serde_json::to_vec(&envelope).map_err(|err| format!("ha encode envelope.json: {err}"))?;
    runner_core::auth::store::atomic_private_write(&dir.join("envelope.json"), &bytes)
        .map_err(|err| format!("ha write envelope.json: {err}"))?;
    sync_dir(dir)?;
    append_wal(dir, "envelope.json", lease.term)?;
    compact_wal(dir, lease.term)
}

fn compact_wal(dir: &Path, term: u64) -> Result<(), String> {
    let path = dir.join("wal.jsonl");
    ha_state_exists(&path, "wal")?;
    let text = fs::read_to_string(&path).unwrap_or_default();
    let mut kept = String::new();
    for line in text.lines() {
        let record: serde_json::Value = match serde_json::from_str(line) {
            Ok(record) => record,
            Err(_) => continue,
        };
        if record.get("term").and_then(|value| value.as_u64()) == Some(term) {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    runner_core::auth::store::atomic_private_write(&path, kept.as_bytes())
        .map_err(|err| format!("ha wal compact: {err}"))?;
    sync_dir(dir)
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> Result<(), String> {
    std::fs::File::open(dir)
        .and_then(|file| file.sync_all())
        .map_err(|err| format!("ha sync dir: {err}"))
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> Result<(), String> {
    Ok(())
}

fn append_wal(dir: &Path, file_name: &str, term: u64) -> Result<(), String> {
    let record = serde_json::json!({ "file": file_name, "term": term });
    let line = serde_json::to_string(&record).map_err(|err| format!("ha wal encode: {err}"))?;
    let path = dir.join("wal.jsonl");
    ha_state_exists(&path, "wal")?;
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut wal = options
        .open(&path)
        .map_err(|err| format!("ha wal open: {err}"))?;
    // Creation mode only applies to new files: enforce owner-only
    // on the pre-existing WAL too (the symlink guard above already
    // refused links, so this cannot chmod through one).
    #[cfg(unix)]
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .map_err(|err| format!("ha wal permissions: {err}"))?;
    writeln!(wal, "{line}").map_err(|err| format!("ha wal write: {err}"))?;
    wal.sync_all().map_err(|err| format!("ha wal sync: {err}"))
}

/// Shared lease machine. Cloning shares the backend.
///
/// `enabled` and `node_id` are immutable copies (set once in
/// `open` / `from_parts`, never mutated after) so `enabled()` and
/// `node_id()` read lock-free: serving threads must never block on
/// `inner` before reaching `require_active_token`'s `try_lock`.
/// The `HaInner` copies stay as the under-lock source for refresh,
/// status, and holder-gate comparisons.
#[derive(Clone)]
pub struct HaCoordinator {
    inner: Arc<Mutex<HaInner>>,
    watch_tx: tokio::sync::watch::Sender<FenceState>,
    enabled: bool,
    node_id: String,
}

struct HaInner {
    backend: Box<dyn HaBackend>,
    lease: HaLease,
    snapshot: CoordinatorSnapshot,
    node_id: String,
    configured_role: String,
    ttl_ms: u64,
    enabled: bool,
    /// Monotonic renewal deadline: `Instant::now() + ttl` on
    /// every successful self acquire/renew, cleared on
    /// step-down and fencing. Immune to NTP wall-clock jumps.
    local_deadline: Option<std::time::Instant>,
    /// Term at which this node was last fenced (its lease role
    /// flipped to `Fenced`); cleared on self acquire. `None`
    /// when never fenced.
    fenced_term: Option<u64>,
}

impl HaCoordinator {
    /// HA off. Mutating calls fail closed. Single-node servers use this.
    pub fn disabled() -> Self {
        Self::from_parts(
            Box::new(MemoryHaBackend::default()),
            "",
            "standby",
            15_000,
            false,
        )
    }

    /// In-memory lease for tests and for an enabled node with no checkpoint path.
    pub fn memory(node_id: impl Into<String>, ttl_ms: u64) -> Self {
        Self::from_parts(
            Box::new(MemoryHaBackend::default()),
            node_id.into(),
            "standby",
            ttl_ms.max(1),
            true,
        )
    }

    /// File checkpoint. An existing lease and snapshot are reloaded.
    pub fn open_file(
        dir: impl Into<PathBuf>,
        node_id: impl Into<String>,
        ttl_ms: u64,
    ) -> Result<Self, String> {
        let backend = FileHaBackend::open(dir)?;
        Self::open(
            Box::new(backend),
            node_id.into(),
            "standby",
            ttl_ms.max(1),
            true,
        )
    }

    fn open(
        backend: Box<dyn HaBackend>,
        node_id: String,
        configured_role: &str,
        ttl_ms: u64,
        enabled: bool,
    ) -> Result<Self, String> {
        let lease = backend.load_lease()?.unwrap_or_default();
        let snapshot = backend.load_snapshot()?.unwrap_or_default();
        let (watch_tx, _) = tokio::sync::watch::channel(FenceState::blank(enabled));
        let coordinator = Self {
            inner: Arc::new(Mutex::new(HaInner {
                backend,
                lease,
                snapshot,
                node_id: node_id.clone(),
                configured_role: configured_role.to_string(),
                ttl_ms,
                enabled,
                local_deadline: None,
                fenced_term: None,
            })),
            watch_tx,
            enabled,
            node_id,
        };
        coordinator.broadcast();
        Ok(coordinator)
    }

    fn from_parts(
        backend: Box<dyn HaBackend>,
        node_id: impl Into<String>,
        configured_role: &str,
        ttl_ms: u64,
        enabled: bool,
    ) -> Self {
        let (watch_tx, _) = tokio::sync::watch::channel(FenceState::blank(enabled));
        let node_id = node_id.into();
        Self {
            inner: Arc::new(Mutex::new(HaInner {
                backend,
                lease: HaLease::default(),
                snapshot: CoordinatorSnapshot::default(),
                node_id: node_id.clone(),
                configured_role: configured_role.to_string(),
                ttl_ms,
                enabled,
                local_deadline: None,
                fenced_term: None,
            })),
            watch_tx,
            enabled,
            node_id,
        }
    }

    fn lock(&self) -> MutexGuard<'_, HaInner> {
        self.inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Lock-free: reads the immutable construction-time copy.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Lock-free: reads the immutable construction-time copy.
    pub fn node_id(&self) -> String {
        self.node_id.clone()
    }

    /// Hold the inner lock across `f()` so contention tests can pin
    /// shed-not-block behavior without leaking private types.
    #[cfg(test)]
    pub(crate) fn with_lock_held_for_test(&self, f: impl FnOnce()) {
        let _held = self.lock();
        f();
    }

    pub fn configured_role(&self) -> String {
        self.lock().configured_role.clone()
    }

    pub fn ttl_ms(&self) -> u64 {
        self.lock().ttl_ms.max(1)
    }

    /// Solo mode (`!enabled`) always passes. An enabled node must be
    /// the live Active holder of its own lease.
    pub fn require_active(&self, now_ms: u64) -> Result<(), HaReject> {
        if !self.enabled() {
            return Ok(());
        }
        let node_id = self.node_id();
        let term = self.lease().term;
        self.validate_fence(&node_id, term, now_ms).map(|_| ())
    }

    /// Record the fleet checkpoint while we still hold the lease.
    /// Holder gate: a standby or a foreign holder's checkpoint
    /// would clobber the primary's, so only the live holder publishes.
    pub fn publish_snapshot(&self, mut snapshot: CoordinatorSnapshot) -> Result<(), HaReject> {
        let mut guard = self.lock();
        let _held = guard.reload()?;
        if !guard.enabled {
            return Err(HaReject::Disabled);
        }
        // Sync the watch channel on whatever the reload saw, even
        // when the holder gate below refuses: a foreign handover on
        // disk must reach `fence_state()` / audit promptly.
        self.publish_watch(&guard);
        if guard.lease.role != HaRole::Active || guard.lease.holder_id.is_empty() {
            return Err(HaReject::NotHolder);
        }
        if guard.lease.holder_id != guard.node_id {
            return Err(HaReject::ForeignHolder {
                holder: guard.lease.holder_id.clone(),
            });
        }
        if !lease_live(&guard.lease, unix_ms()) {
            return Err(HaReject::NotHolder);
        }
        snapshot.term = guard.lease.term;
        snapshot.holder_id = guard.lease.holder_id.clone();
        guard.snapshot = snapshot;
        guard.persist()
    }

    pub fn lease(&self) -> HaLease {
        let mut guard = self.lock();
        if let Err(err) = guard.reload() {
            eprintln!("runner: ha lease refresh failed: {}", err.message());
        } else {
            self.publish_watch(&guard);
        }
        guard.lease.clone()
    }

    pub fn snapshot(&self) -> CoordinatorSnapshot {
        let mut guard = self.lock();
        if let Err(err) = guard.reload() {
            eprintln!("runner: ha snapshot refresh failed: {}", err.message());
        } else {
            self.publish_watch(&guard);
        }
        guard.snapshot.clone()
    }

    /// Public view for `GET /api/v1/ha/status`. No tokens.
    pub fn status(&self) -> serde_json::Value {
        let mut guard = self.lock();
        if let Err(err) = guard.reload() {
            eprintln!("runner: ha status refresh failed: {}", err.message());
        } else {
            self.publish_watch(&guard);
        }
        let local_role = local_role(&guard.lease, &guard.node_id);
        serde_json::json!({
            "enabled": guard.enabled,
            "node_id": guard.node_id,
            "configured_role": guard.configured_role,
            "term": guard.lease.term,
            "holder_id": guard.lease.holder_id,
            "role": guard.lease.role,
            "local_role": local_role,
            "leased_until_ms": guard.lease.leased_until_ms,
            "runners": guard.snapshot.fleet_runners.len(),
            "in_flight_jobs": guard.snapshot.in_flight_jobs.len(),
            "peer_leases": guard.snapshot.peer_leases.len(),
            "cooldowns": guard.snapshot.cooldowns.len(),
            "fence_term": guard.fenced_term,
            "local_deadline_active": guard
                .local_deadline
                .is_some_and(|deadline| deadline > std::time::Instant::now()),
            "backend_kind": guard.backend.kind(),
        })
    }

    /// Renew our lease, or take it over when it is free or expired.
    /// A live lease held by someone else is rejected and not written.
    pub fn acquire_or_renew(
        &self,
        candidate_id: &str,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<HaLease, HaReject> {
        self.acquire(candidate_id, None, now_ms, ttl_ms)
    }

    fn acquire(
        &self,
        candidate_id: &str,
        expected_term: Option<u64>,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<HaLease, HaReject> {
        let mut guard = self.lock();
        let _held = guard.reload()?;
        if !guard.enabled {
            return Err(HaReject::Disabled);
        }
        if let Some(expected) = expected_term {
            if expected != guard.lease.term {
                return Err(HaReject::StaleTerm {
                    have: guard.lease.term,
                    got: expected,
                });
            }
        }
        let ttl_ms = ttl_ms.max(1);
        let mut next = guard.lease.clone();
        if lease_live(&next, now_ms) && next.holder_id != candidate_id {
            return Err(HaReject::ForeignHolder {
                holder: next.holder_id,
            });
        }
        let renewing = lease_live(&next, now_ms) && next.holder_id == candidate_id;
        if !renewing {
            next.term = next.term.saturating_add(1);
        }
        next.holder_id = candidate_id.to_string();
        next.role = HaRole::Active;
        next.leased_until_ms = now_ms.saturating_add(ttl_ms);
        guard.lease = next.clone();
        guard.snapshot.term = next.term;
        guard.snapshot.holder_id = next.holder_id.clone();
        guard.persist()?;
        if !guard.node_id.is_empty() && candidate_id == guard.node_id {
            guard.local_deadline =
                Some(std::time::Instant::now() + std::time::Duration::from_millis(ttl_ms));
            // Holding again: the old fencing is history.
            guard.fenced_term = None;
        } else {
            // Transferring the lease away (or an unnamed node):
            // never leave a deadline pointing at the old lease.
            guard.local_deadline = None;
        }
        self.publish_watch(&guard);
        Ok(next)
    }

    /// Current holder yields. The term advances so the old primary is fenced.
    pub fn step_down(&self, holder_id: &str) -> Result<HaLease, HaReject> {
        let mut guard = self.lock();
        let _held = guard.reload()?;
        if !guard.enabled {
            return Err(HaReject::Disabled);
        }
        if guard.lease.role != HaRole::Active || guard.lease.holder_id != holder_id {
            return Err(HaReject::NotHolder);
        }
        let mut next = guard.lease.clone();
        next.term = next.term.saturating_add(1);
        next.role = HaRole::Standby;
        next.holder_id.clear();
        next.leased_until_ms = 0;
        guard.lease = next.clone();
        guard.snapshot.term = next.term;
        guard.snapshot.holder_id.clear();
        guard.persist()?;
        guard.local_deadline = None;
        self.publish_watch(&guard);
        Ok(next)
    }

    /// Publish the lease view held in `guard`. Never touches the
    /// mutex itself, so reload paths sync the watch channel while
    /// holding the guard instead of dropping and relocking.
    fn publish_watch(&self, guard: &HaInner) {
        let _ = self.watch_tx.send_replace(FenceState {
            term: guard.lease.term,
            holder_id: guard.lease.holder_id.clone(),
            role: guard.lease.role,
            leased_until_ms: guard.lease.leased_until_ms,
            local_deadline: guard.local_deadline,
            enabled: guard.enabled,
        });
    }

    /// Publish the current lease view to all watch subscribers.
    /// Locks briefly (callers must have dropped the inner guard).
    fn broadcast(&self) {
        let guard = self.lock();
        self.publish_watch(&guard);
    }

    /// Subscribe to fence-state broadcasts. The receiver's
    /// `borrow()` is lock-free and never blocks a worker.
    pub fn subscribe_fence(&self) -> tokio::sync::watch::Receiver<FenceState> {
        self.watch_tx.subscribe()
    }

    /// Latest broadcast fence state without taking the inner lock.
    pub fn fence_state(&self) -> FenceState {
        self.watch_tx.borrow().clone()
    }

    /// Monotonic renewal deadline for our own active hold, if any.
    /// Unlike `leased_until_ms` this never jumps under NTP skew.
    pub fn local_deadline(&self) -> Option<std::time::Instant> {
        self.lock().local_deadline
    }

    /// Non-blocking admission check for mutation paths.
    ///
    /// Fails closed with [`HaReject::Busy`] under lock pressure
    /// instead of blocking a serving thread: a contended
    /// coordinator sheds the mutation, never queues behind a renewal.
    pub fn require_active_token(
        &self,
        holder_id: &str,
        now_ms: u64,
    ) -> Result<FenceToken, HaReject> {
        let guard = self.inner.try_lock().map_err(|_| HaReject::Busy)?;
        if !guard.enabled {
            return Err(HaReject::Disabled);
        }
        let lease = &guard.lease;
        if lease.role != HaRole::Active {
            return Err(HaReject::NotHolder);
        }
        if lease.holder_id != holder_id {
            return Err(HaReject::ForeignHolder {
                holder: lease.holder_id.clone(),
            });
        }
        if now_ms >= lease.leased_until_ms {
            return Err(HaReject::NotHolder);
        }
        if let Some(deadline) = guard.local_deadline {
            if std::time::Instant::now() >= deadline {
                return Err(HaReject::NotHolder);
            }
        }
        Ok(FenceToken(lease.term))
    }

    /// Fail closed unless `holder_id` is the live Active primary at `expected_term`.
    /// A matching holder whose term or expiry is wrong is marked [`HaRole::Fenced`].
    pub fn validate_fence(
        &self,
        holder_id: &str,
        expected_term: u64,
        now_ms: u64,
    ) -> Result<HaLease, HaReject> {
        let mut guard = self.lock();
        let _held = guard.reload()?;
        if !guard.enabled {
            return Err(HaReject::Disabled);
        }
        self.publish_watch(&guard);
        let live = guard.lease.role == HaRole::Active
            && guard.lease.holder_id == holder_id
            && guard.lease.term == expected_term
            && now_ms < guard.lease.leased_until_ms;
        if live {
            return Ok(guard.lease.clone());
        }
        let holder_matches = guard.lease.holder_id == holder_id && !holder_id.is_empty();
        let stale = guard.lease.term != expected_term || now_ms >= guard.lease.leased_until_ms;
        if holder_matches && stale && guard.lease.role == HaRole::Active {
            guard.lease.role = HaRole::Fenced;
            guard.local_deadline = None;
            guard.fenced_term = Some(guard.lease.term);
            let stored = guard.lease.clone();
            if let Err(err) = guard.backend.store_lease(&stored) {
                return Err(HaReject::Backend(err));
            }
            self.publish_watch(&guard);
            let term = guard.lease.term;
            let holder = guard.lease.holder_id.clone();
            if term != expected_term {
                return Err(HaReject::StaleTerm {
                    have: term,
                    got: expected_term,
                });
            }
            if holder != holder_id {
                return Err(HaReject::ForeignHolder { holder });
            }
            return Err(HaReject::NotHolder);
        }
        if guard.lease.term != expected_term {
            return Err(HaReject::StaleTerm {
                have: guard.lease.term,
                got: expected_term,
            });
        }
        if guard.lease.holder_id != holder_id {
            return Err(HaReject::ForeignHolder {
                holder: guard.lease.holder_id.clone(),
            });
        }
        Err(HaReject::NotHolder)
    }

    /// Accept a checkpoint. A lower term, or the same term from a
    /// different holder while the lease is live, is a conflict.
    pub fn replicate(
        &self,
        snapshot: CoordinatorSnapshot,
        now_ms: u64,
    ) -> Result<HaLease, HaReject> {
        let mut guard = self.lock();
        let _held = guard.reload()?;
        if !guard.enabled {
            return Err(HaReject::Disabled);
        }
        if snapshot.term < guard.lease.term {
            return Err(HaReject::StaleTerm {
                have: guard.lease.term,
                got: snapshot.term,
            });
        }
        if snapshot.term == guard.lease.term
            && lease_live(&guard.lease, now_ms)
            && !guard.lease.holder_id.is_empty()
            && guard.lease.holder_id != snapshot.holder_id
        {
            return Err(HaReject::ForeignHolder {
                holder: guard.lease.holder_id.clone(),
            });
        }
        if snapshot.term > guard.lease.term || !lease_live(&guard.lease, now_ms) {
            guard.lease.term = snapshot.term;
            guard.lease.holder_id = snapshot.holder_id.clone();
            if snapshot.holder_id.is_empty() {
                guard.lease.role = HaRole::Standby;
                guard.lease.leased_until_ms = 0;
            } else {
                guard.lease.role = HaRole::Active;
                guard.lease.leased_until_ms = now_ms.saturating_add(guard.ttl_ms.max(1));
            }
        }
        guard.snapshot = snapshot;
        guard.snapshot.term = guard.lease.term;
        guard.persist()?;
        // Adopting a foreign primary drops our monotonic deadline.
        let self_active = guard.lease.role == HaRole::Active
            && !guard.node_id.is_empty()
            && guard.lease.holder_id == guard.node_id;
        if !self_active {
            guard.local_deadline = None;
        }
        let adopted = guard.lease.clone();
        self.publish_watch(&guard);
        Ok(adopted)
    }

    /// Promote `candidate_id`. `expected_term` must match when supplied.
    /// Job leases and the runner table already on the snapshot are kept.
    pub fn promote(
        &self,
        candidate_id: &str,
        expected_term: Option<u64>,
        now_ms: u64,
    ) -> Result<HaLease, HaReject> {
        let ttl_ms = self.lock().ttl_ms;
        self.acquire(candidate_id, expected_term, now_ms, ttl_ms)
    }
}

impl HaInner {
    /// Reload a shared checkpoint before any decision. Missing files
    /// leave the in-memory copy alone (a fresh node, or a memory backend
    /// that has not stored yet).
    fn refresh_from_backend(&mut self) -> Result<(), HaReject> {
        if let Some(lease) = self.backend.load_lease().map_err(HaReject::Backend)? {
            self.lease = lease;
        }
        if let Some(snapshot) = self.backend.load_snapshot().map_err(HaReject::Backend)? {
            self.snapshot = snapshot;
        }
        // Foreign handover or fencing seen on disk: our
        // monotonic deadline is no longer ours to keep.
        let self_active = self.lease.role == HaRole::Active
            && !self.node_id.is_empty()
            && self.lease.holder_id == self.node_id;
        if !self_active {
            self.local_deadline = None;
        }
        Ok(())
    }

    /// Lock, then refresh. The caller holds the guard across the update.
    fn reload(&mut self) -> Result<Option<runner_core::auth::store::StoreLock>, HaReject> {
        let held = self.backend.lock_exclusive().map_err(HaReject::Backend)?;
        self.refresh_from_backend()?;
        Ok(held)
    }

    fn persist(&mut self) -> Result<(), HaReject> {
        if let Err(err) = self.backend.store_all(&self.lease, &self.snapshot) {
            if let Some(conflict) = self.backend.take_conflict() {
                return Err(conflict);
            }
            return Err(HaReject::Backend(err));
        }
        Ok(())
    }
}

fn lease_live(lease: &HaLease, now_ms: u64) -> bool {
    lease.role == HaRole::Active && !lease.holder_id.is_empty() && now_ms < lease.leased_until_ms
}

fn local_role(lease: &HaLease, node_id: &str) -> &'static str {
    if lease.role == HaRole::Fenced && lease.holder_id == node_id {
        "fenced"
    } else if lease.role == HaRole::Active && lease.holder_id == node_id && !node_id.is_empty() {
        "active"
    } else {
        "standby"
    }
}

/// Build the coordinator described by `[ha]`. Disabled config does not
/// open a checkpoint and does not touch the network.
pub fn coordinator_from_config(
    config: &runner_core::config::RunnerConfig,
) -> Result<HaCoordinator, String> {
    if !config.ha.enabled {
        return Ok(HaCoordinator::disabled());
    }
    let node_id = if config.ha.node_id.trim().is_empty() {
        "local".to_string()
    } else {
        config.ha.node_id.trim().to_string()
    };
    let ttl_ms = if config.ha.lease_ttl_ms == 0 {
        15_000
    } else {
        config.ha.lease_ttl_ms
    };
    let role = if config.ha.role.trim().is_empty() {
        "standby"
    } else {
        config.ha.role.trim()
    };
    let open = |backend: Box<dyn HaBackend>| {
        HaCoordinator::open(backend, node_id.clone(), role, ttl_ms, true)
    };
    let file_backend = || -> Result<HaCoordinator, String> {
        let Some(path) = config.ha.checkpoint_path.as_ref() else {
            return Err("ha backend \"file\" requires ha.checkpoint_path".to_string());
        };
        open(Box::new(FileHaBackend::open(path)?))
    };
    let backend = config
        .ha
        .backend
        .as_deref()
        .map(|name| name.trim().to_ascii_lowercase());
    let coordinator = match backend.as_deref() {
        // Legacy rule: a checkpoint path means the file
        // backend, otherwise memory (existing configs without
        // the new keys behave exactly as before).
        None => match config.ha.checkpoint_path.as_ref() {
            Some(_) => file_backend()?,
            None => open(Box::<MemoryHaBackend>::default())?,
        },
        Some("file") => file_backend()?,
        Some("memory") => open(Box::<MemoryHaBackend>::default())?,
        Some("http") => {
            if config.security.air_gapped {
                return Err("air-gapped: refusing ha http backend".to_string());
            }
            let url = config
                .ha
                .lease_url
                .as_deref()
                .map(str::trim)
                .filter(|url| !url.is_empty())
                .ok_or_else(|| "ha backend \"http\" requires ha.lease_url".to_string())?;
            if !valid_http_url(url) {
                return Err(format!("ha.lease_url must be an http(s) URL, got {url:?}"));
            }
            let token = runner_core::config::ha_replication_token(&config.ha);
            open(Box::new(HttpHaBackend::new(url, token)))?
        }
        Some("object") => {
            if config.security.air_gapped {
                return Err("air-gapped: refusing ha object backend".to_string());
            }
            let bucket = config
                .ha
                .object_bucket
                .as_deref()
                .map(str::trim)
                .filter(|url| !url.is_empty())
                .ok_or_else(|| "ha backend \"object\" requires ha.object_bucket".to_string())?;
            if !valid_http_url(bucket) {
                return Err(format!(
                    "ha.object_bucket must be an http(s) URL, got {bucket:?}"
                ));
            }
            let key = config
                .ha
                .object_key
                .as_deref()
                .map(str::trim)
                .filter(|key| !key.is_empty())
                .unwrap_or("envelope.json");
            if !object::valid_object_key(key) {
                return Err(format!("ha.object_key rejected: {key:?}"));
            }
            let region = config
                .ha
                .object_region
                .as_deref()
                .map(str::trim)
                .unwrap_or_default();
            // Credentials resolve as a pair (config first, env
            // fallback); a lone half fails closed here, and the
            // values never reach logs or snapshots.
            let credentials = match (
                runner_core::config::ha_object_access_key(&config.ha),
                runner_core::config::ha_object_secret_key(&config.ha),
            ) {
                (Some(access), Some(secret)) => Some((access, secret)),
                (None, None) => None,
                _ => {
                    return Err("ha object credentials need both access and secret keys".to_string())
                }
            };
            let store = object::HttpObjectStore::new(bucket, region, credentials);
            let backend = object::ObjectCasHaBackend::new(store, key)?;
            open(Box::new(backend))?
        }
        Some(other) => {
            return Err(format!("unknown ha backend: {other:?}"));
        }
    };
    Ok(coordinator)
}

/// Cap on HA HTTP success bodies (lease pairs, object GETs): a
/// compromised or confused endpoint cannot OOM the coordinator.
pub(super) const MAX_HA_HTTP_BYTES: usize = 4 * 1024 * 1024;
/// Cap on HA HTTP error bodies: enough for any diagnostic JSON,
/// never enough for an allocation bomb.
pub(super) const MAX_HA_ERROR_BYTES: usize = 64 * 1024;

/// Shared HA HTTP client. Redirects are disabled: a `302` from a
/// lease or object endpoint must surface as an error, never carry
/// the bearer or HMAC signature to the redirect target. Connect
/// and total timeouts stay at 2s so a stalled socket cannot wedge
/// a lease tick.
pub(super) fn build_ha_http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(2))
        .build()
        .map_err(|err| format!("ha http client build failed: {err}"))
}

/// Bounded body read. Refuses upfront when `Content-Length`
/// already exceeds `cap` (a lying or huge length never allocates),
/// then accumulates chunks and fails closed past `cap` for
/// lengthless (chunked) bodies. `role` names the caller in errors.
pub(super) async fn read_bounded_ha_body(
    mut response: reqwest::Response,
    cap: usize,
    role: &str,
) -> Result<Vec<u8>, String> {
    if let Some(declared) = response.content_length() {
        let declared = usize::try_from(declared).unwrap_or(usize::MAX);
        if declared > cap {
            return Err(format!(
                "ha {role} body too large: {declared} bytes (cap {cap})"
            ));
        }
    }
    let mut body = Vec::new();
    loop {
        let chunk = response
            .chunk()
            .await
            .map_err(|err| format!("ha {role} body: {err}"))?;
        let Some(chunk) = chunk else {
            break;
        };
        if body.len() + chunk.len() > cap {
            return Err(format!("ha {role} body too large (cap {cap} bytes)"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Control-plane lease roots: parseable URLs with an `http` or
/// `https` scheme (the bearer authenticates; plain HTTP stays
/// available for loopback test rigs). Userinfo, query strings,
/// and fragments are refused: credentials must ride headers, and
/// a smuggled `?`/`#` suffix must not steer the derived endpoint.
fn valid_http_url(url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url.trim()) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    if parsed.host_str().is_none_or(|host| host.is_empty()) {
        return false;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    parsed.query().is_none() && parsed.fragment().is_none()
}

fn ha_http() -> Result<&'static reqwest::Client, String> {
    static CLIENT: std::sync::OnceLock<Result<reqwest::Client, String>> =
        std::sync::OnceLock::new();
    CLIENT
        .get_or_init(build_ha_http_client)
        .as_ref()
        .map_err(|err| err.clone())
}

/// Push a checkpoint to a standby. Air-gapped mode returns before any
/// socket is created. No bearer is attached; callers that have a
/// replication token use [`push_standby_authed`].
pub async fn push_standby(
    url: &str,
    air_gapped: bool,
    body: &CoordinatorSnapshot,
) -> Result<(), String> {
    push_standby_authed(url, air_gapped, body, None).await
}

/// [`push_standby`] plus `Authorization: Bearer` when `token` is set.
/// The standby's `POST /api/v1/ha/replicate` requires an Operator.
pub async fn push_standby_authed(
    url: &str,
    air_gapped: bool,
    body: &CoordinatorSnapshot,
    token: Option<&str>,
) -> Result<(), String> {
    if air_gapped {
        return Err("air-gapped: refusing HA replication".to_string());
    }
    let url = url.trim();
    if url.is_empty() {
        return Err("ha standby url is empty".to_string());
    }
    // Hygiene before dialing: no bearer leaves for a URL with
    // userinfo, a query string, a fragment, or a non-http(s) scheme.
    if !valid_http_url(url) {
        return Err(format!("ha standby url rejected: {url:?}"));
    }
    let endpoint = format!("{}/api/v1/ha/replicate", url.trim_end_matches('/'));
    let mut request = ha_http()?.post(endpoint).json(body);
    if let Some(token) = token.map(str::trim).filter(|token| !token.is_empty()) {
        request = request.bearer_auth(token);
    }
    let response = request
        .send()
        .await
        .map_err(|err| format!("ha replicate: {err}"))?;
    if !response.status().is_success() {
        let status = response.status();
        let text = read_bounded_ha_body(response, MAX_HA_ERROR_BYTES, "replicate")
            .await
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_default();
        return Err(format!("ha replicate: HTTP {status} {text}"));
    }
    Ok(())
}

/// `--strict` refuses an enabled HA node that would fall back to the
/// `"local"` id, the in-memory backend, or an unusable HTTP backend:
/// either a checkpoint path (legacy/`"file"`) or `backend = "http"`
/// with a valid `http(s)` lease URL passes.
pub fn validate_ha_strict(config: &runner_core::config::HaConfig) -> Result<(), String> {
    if !config.enabled {
        return Ok(());
    }
    if config.node_id.trim().is_empty() {
        return Err("ha --strict requires an explicit ha.node_id".to_string());
    }
    let backend = config
        .backend
        .as_deref()
        .map(|name| name.trim().to_ascii_lowercase());
    let file_ok =
        matches!(backend.as_deref(), None | Some("file")) && config.checkpoint_path.is_some();
    let http_ok = backend.as_deref() == Some("http")
        && config
            .lease_url
            .as_deref()
            .map(str::trim)
            .filter(|url| !url.is_empty())
            .is_some_and(valid_http_url);
    let object_ok = backend.as_deref() == Some("object")
        && config
            .object_bucket
            .as_deref()
            .map(str::trim)
            .filter(|url| !url.is_empty())
            .is_some_and(valid_http_url)
        && config
            .object_key
            .as_deref()
            .map(str::trim)
            .filter(|key| !key.is_empty())
            .is_none_or(object::valid_object_key);
    if file_ok || http_ok || object_ok {
        return Ok(());
    }
    Err(
        "ha --strict requires ha.checkpoint_path, backend \"http\" with a valid ha.lease_url, \
         or backend \"object\" with ha.object_bucket"
            .to_string(),
    )
}

/// One HA cadence: active holders renew, publish the fleet, and push.
/// Lease loss is logged and the local holder steps down when it still can.
fn set_ha_gate(gate: Option<&AtomicBool>, active: bool) {
    if let Some(gate) = gate {
        gate.store(active, Ordering::Relaxed);
    }
}

pub async fn run_ha_tick(
    ha: &HaCoordinator,
    fleet: &crate::control_plane::fleet::FleetRegistry,
    standby_url: Option<&str>,
    token: Option<&str>,
    air_gapped: bool,
    gate: Option<&AtomicBool>,
) {
    if !ha.enabled() {
        set_ha_gate(gate, true);
        return;
    }
    let node_id = ha.node_id();
    let now_ms = unix_ms();
    let holding = {
        let lease = ha.lease();
        lease.role == HaRole::Active && lease.holder_id == node_id && now_ms < lease.leased_until_ms
    };
    if ha.configured_role() != "active" && !holding {
        set_ha_gate(gate, false);
        return;
    }
    match ha.acquire_or_renew(&node_id, now_ms, ha.ttl_ms()) {
        Ok(lease) => {
            set_ha_gate(gate, true);
            let mut snapshot = ha.snapshot();
            snapshot.term = lease.term;
            snapshot.holder_id = lease.holder_id.clone();
            snapshot.fleet_runners = fleet.export_snapshot().await;
            if let Err(err) = ha.publish_snapshot(snapshot.clone()) {
                eprintln!("runner: ha checkpoint failed: {}", err.message());
                return;
            }
            let Some(url) = standby_url.map(str::trim).filter(|url| !url.is_empty()) else {
                return;
            };
            if let Err(err) = push_standby_authed(url, air_gapped, &snapshot, token).await {
                eprintln!("runner: ha replicate failed: {err}");
            }
        }
        Err(reject) => {
            set_ha_gate(gate, false);
            eprintln!("runner: ha lease lost: {}", reject.message());
            if let Err(err) = ha.step_down(&node_id) {
                eprintln!("runner: ha step-down: {}", err.message());
            }
        }
    }
}

/// Background lease renewal. Cadence is `ttl/3`, clamped to 250ms..5s.
pub fn spawn_ha_loop(
    ha: HaCoordinator,
    fleet: std::sync::Arc<crate::control_plane::fleet::FleetRegistry>,
    standby_url: Option<String>,
    token: Option<String>,
    air_gapped: bool,
    gate: Option<Arc<AtomicBool>>,
) -> tokio::task::JoinHandle<()> {
    let interval = std::time::Duration::from_millis((ha.ttl_ms() / 3).clamp(250, 5_000));
    tokio::spawn(async move {
        loop {
            run_ha_tick(
                &ha,
                &fleet,
                standby_url.as_deref(),
                token.as_deref(),
                air_gapped,
                gate.as_deref(),
            )
            .await;
            tokio::time::sleep(interval).await;
        }
    })
}

/// Milliseconds since the Unix epoch. Zero when the clock is before the epoch.
pub fn unix_ms() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(elapsed) => u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        Err(_) => 0,
    }
}

#[cfg(test)]
async fn post_control(
    http: &reqwest::Client,
    url: &str,
    token: &str,
    body: &serde_json::Value,
) -> reqwest::Response {
    let mut last = None;
    for _ in 0..40 {
        match http.post(url).bearer_auth(token).json(body).send().await {
            Ok(response) => return response,
            Err(err) => {
                last = Some(err);
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }
    panic!("no response from {url}: {last:?}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_plane::fleet::{
        FleetCheckpoint, FleetRegistry, HeartbeatPayload, RunnerRegistration,
    };

    fn job(id: &str) -> InFlightJobCheckpoint {
        InFlightJobCheckpoint {
            id: id.to_string(),
            provider: "github".to_string(),
            name: "test".to_string(),
            started_age_ms: 5,
        }
    }

    fn lease_row() -> PeerLeaseCheckpoint {
        PeerLeaseCheckpoint {
            provider: "github".to_string(),
            job_id: "j-1".to_string(),
            node_id: "peer-a".to_string(),
            deadline_remaining_ms: 30_000,
        }
    }

    fn cooldown() -> CooldownCheckpoint {
        CooldownCheckpoint {
            provider: "github".to_string(),
            job_id: "j-9".to_string(),
            remaining_ms: 1_000,
        }
    }

    #[test]
    fn fence_rejects_stale_term_and_expired_lease() {
        let ha = HaCoordinator::memory("a", 1_000);
        let acquired = ha.acquire_or_renew("a", 1_000, 100).unwrap();
        assert_eq!(acquired.term, 1);
        assert!(ha.validate_fence("a", 1, 1_050).is_ok());
        let stale = ha.validate_fence("a", 0, 1_050).unwrap_err();
        assert!(matches!(stale, HaReject::StaleTerm { have: 1, got: 0 }));
        assert_eq!(ha.lease().role, HaRole::Fenced);

        let ha = HaCoordinator::memory("a", 1_000);
        ha.acquire_or_renew("a", 1_000, 100).unwrap();
        let expired = ha.validate_fence("a", 1, 1_100).unwrap_err();
        assert!(matches!(expired, HaReject::NotHolder));
        assert_eq!(ha.lease().role, HaRole::Fenced);
        let taken = ha.acquire_or_renew("b", 1_100, 100).unwrap();
        assert_eq!(taken.term, 2);
        assert_eq!(taken.holder_id, "b");
        assert!(ha.validate_fence("a", 1, 1_150).is_err());
        assert!(ha.validate_fence("b", 2, 1_150).is_ok());
        assert!(ha.acquire_or_renew("c", 1_150, 100).is_err());
    }

    #[test]
    fn status_reports_fence_term_deadline_and_backend() {
        let ha = HaCoordinator::memory("a", 60_000);
        let fresh = ha.status();
        assert_eq!(fresh["fence_term"], serde_json::Value::Null);
        assert_eq!(fresh["local_deadline_active"], false);
        assert_eq!(fresh["backend_kind"], "memory");
        // Self acquire arms the deadline and clears fencing.
        ha.acquire_or_renew("a", 1_000, 60_000).unwrap();
        let held = ha.status();
        assert_eq!(held["local_deadline_active"], true);
        assert_eq!(held["fence_term"], serde_json::Value::Null);
        // A stale self-fence records its term and drops the deadline.
        let stale = ha.validate_fence("a", 0, 1_050).unwrap_err();
        assert!(matches!(stale, HaReject::StaleTerm { .. }));
        let fenced = ha.status();
        assert_eq!(fenced["fence_term"], 1);
        assert_eq!(fenced["local_deadline_active"], false);
        assert_eq!(fenced["role"], "fenced");
        // Holding again clears the record.
        ha.acquire_or_renew("a", 2_000, 60_000).unwrap();
        let healed = ha.status();
        assert_eq!(healed["fence_term"], serde_json::Value::Null);
        assert_eq!(healed["local_deadline_active"], true);
    }

    #[test]
    fn step_down_then_promote_keeps_jobs_and_runners() {
        let ha = HaCoordinator::memory("a", 5_000);
        ha.acquire_or_renew("a", 0, 5_000).unwrap();
        let snapshot = CoordinatorSnapshot {
            term: 1,
            holder_id: "a".to_string(),
            fleet_runners: vec![FleetCheckpoint {
                registration: RunnerRegistration {
                    runner_id: "r1".to_string(),
                    hostname: "host".to_string(),
                    capacity: 4,
                    supported_providers: vec!["github".to_string()],
                    compute_units: None,
                    gpu_slice_count: None,
                },
                cpu_usage: 0.25,
                psi_pressure: 3.0,
                active_jobs: 1,
                last_heartbeat_age_ms: 10,
            }],
            in_flight_jobs: vec![job("j-1")],
            peer_leases: vec![lease_row()],
            cooldowns: vec![cooldown()],
        };
        ha.replicate(snapshot, 10).unwrap();
        let stepped = ha.step_down("a").unwrap();
        assert_eq!(stepped.role, HaRole::Standby);
        assert!(ha.validate_fence("a", 1, 20).is_err());
        let promoted = ha.promote("b", Some(stepped.term), 20).unwrap();
        assert_eq!(promoted.role, HaRole::Active);
        assert_eq!(promoted.holder_id, "b");
        let kept = ha.snapshot();
        assert_eq!(kept.in_flight_jobs.len(), 1);
        assert_eq!(kept.peer_leases[0].node_id, "peer-a");
        assert_eq!(kept.cooldowns[0].job_id, "j-9");
        assert_eq!(kept.fleet_runners[0].registration.runner_id, "r1");
        assert!(ha.promote("c", Some(0), 30).is_err());
    }

    #[test]
    fn file_backend_reloads_and_ignores_a_torn_temp() {
        let dir =
            std::env::temp_dir().join(format!("runner-ha-{}-{}", std::process::id(), unix_ms()));
        let ha = HaCoordinator::open_file(&dir, "a", 1_000).unwrap();
        ha.acquire_or_renew("a", 50, 1_000).unwrap();
        ha.replicate(
            CoordinatorSnapshot {
                term: ha.lease().term,
                holder_id: "a".to_string(),
                in_flight_jobs: vec![job("kept")],
                ..CoordinatorSnapshot::default()
            },
            60,
        )
        .unwrap();
        drop(ha);
        fs::write(dir.join("snapshot.json.tmp"), b"{\"term\":999}").unwrap();
        let reloaded = HaCoordinator::open_file(&dir, "b", 1_000).unwrap();
        assert_eq!(reloaded.lease().term, 1);
        assert_eq!(reloaded.lease().holder_id, "a");
        assert_eq!(reloaded.snapshot().in_flight_jobs[0].id, "kept");
        let wal = fs::read_to_string(dir.join("wal.jsonl")).unwrap();
        assert!(wal.contains("\"term\":1"));
        assert!(!wal.contains("999"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn air_gapped_replication_does_not_dial() {
        let err = push_standby("http://127.0.0.1:1", true, &CoordinatorSnapshot::default())
            .await
            .unwrap_err();
        assert!(err.contains("air-gapped"), "{err}");
        assert!(!err.contains("connection"), "{err}");
    }

    #[tokio::test]
    async fn fleet_of_1024_survives_snapshot_and_standby_promote() {
        let fleet = FleetRegistry::new();
        let mut first_token = String::new();
        for index in 0..1024 {
            let id = format!("n-{index}");
            let token = fleet
                .register(RunnerRegistration {
                    runner_id: id.clone(),
                    hostname: format!("host-{index}"),
                    capacity: 2,
                    supported_providers: vec!["github".to_string()],
                    compute_units: None,
                    gpu_slice_count: None,
                })
                .await;
            if index == 0 {
                first_token = token;
            }
            fleet
                .heartbeat(&HeartbeatPayload {
                    runner_id: id,
                    cpu_usage: 0.1,
                    psi_pressure: 1.0,
                    active_jobs: 0,
                    compute_units: None,
                    gpu_slice_count: None,
                })
                .await
                .unwrap();
        }
        let rows = fleet.export_snapshot().await;
        assert_eq!(rows.len(), 1024);
        let encoded = serde_json::to_string(&rows).unwrap();
        assert!(!encoded.contains(&first_token));
        let standby_fleet = FleetRegistry::new();
        assert_eq!(standby_fleet.restore_snapshot(&rows).await, 1024);
        assert_eq!(standby_fleet.restore_snapshot(&rows).await, 1024);
        assert_eq!(standby_fleet.active_runners().await.len(), 1024);
        assert!(!standby_fleet.authenticate("n-0", &first_token).await);
        let sample = standby_fleet
            .active_runners()
            .await
            .into_iter()
            .find(|runner| runner.registration.runner_id == "n-7")
            .unwrap();
        assert_eq!(sample.cpu_usage, 0.1);
        assert_eq!(sample.registration.hostname, "host-7");

        let ha = HaCoordinator::memory("active", 10_000);
        ha.acquire_or_renew("active", 0, 10_000).unwrap();
        ha.replicate(
            CoordinatorSnapshot {
                term: 1,
                holder_id: "active".to_string(),
                fleet_runners: rows,
                in_flight_jobs: vec![job("fleet-job")],
                peer_leases: vec![lease_row()],
                cooldowns: vec![cooldown()],
            },
            5,
        )
        .unwrap();
        ha.step_down("active").unwrap();
        let promoted = ha.promote("standby", None, 6).unwrap();
        assert_eq!(promoted.holder_id, "standby");
        assert!(promoted.term > 1);
        let snap = ha.snapshot();
        assert_eq!(snap.fleet_runners.len(), 1024);
        assert_eq!(snap.in_flight_jobs[0].id, "fleet-job");
        assert_eq!(snap.peer_leases.len(), 1);
        assert_eq!(snap.cooldowns.len(), 1);
        assert!(ha.validate_fence("active", 1, 7).is_err());
        assert!(ha.validate_fence("standby", promoted.term, 7).is_ok());
    }

    #[tokio::test]
    async fn http_fence_rejects_stale_term_and_keeps_jobs() {
        use crate::control_plane::auth::SessionStore;
        use crate::control_plane::server::{serve_on, AppState, ControlPlaneEntitlements};

        let audit = std::env::temp_dir().join(format!(
            "runner-ha-audit-{}-{}.jsonl",
            std::process::id(),
            unix_ms()
        ));
        let sessions = SessionStore::new(Duration::from_secs(60));
        let viewer = sessions
            .create(Some("view@example".to_string()), vec![])
            .await;
        let operator = sessions
            .create(
                Some("ops@example".to_string()),
                vec!["operator".to_string()],
            )
            .await;
        let admin = sessions
            .create(Some("admin@example".to_string()), vec!["admin".to_string()])
            .await;
        let mut state = AppState::new(
            FleetRegistry::new(),
            sessions,
            None,
            None,
            None,
            Some(audit.clone()),
        )
        .with_ha(HaCoordinator::memory("node-a", 30_000))
        .with_entitlements(ControlPlaneEntitlements {
            ha: true,
            sso: false,
        });
        state.audit_log = Some(audit.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = serve_on(listener, state).await;
        });
        let http = reqwest::Client::new();
        let auth = |token: &str| format!("Bearer {token}");

        let status: serde_json::Value = http
            .get(format!("{base}/api/v1/ha/status"))
            .header("authorization", auth(&viewer.token))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(status["enabled"], true);
        assert_eq!(status["local_role"], "standby");

        let denied = http
            .post(format!("{base}/api/v1/ha/replicate"))
            .header("authorization", auth(&viewer.token))
            .json(&CoordinatorSnapshot::default())
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), reqwest::StatusCode::FORBIDDEN);

        let denied = http
            .post(format!("{base}/api/v1/ha/promote"))
            .header("authorization", auth(&operator.token))
            .json(&serde_json::json!({ "candidate_id": "node-a" }))
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), reqwest::StatusCode::FORBIDDEN);

        let promoted = http
            .post(format!("{base}/api/v1/ha/promote"))
            .header("authorization", auth(&admin.token))
            .json(&serde_json::json!({ "candidate_id": "node-a" }))
            .send()
            .await
            .unwrap();
        assert_eq!(promoted.status(), reqwest::StatusCode::OK);
        let promoted: serde_json::Value = promoted.json().await.unwrap();
        assert_eq!(promoted["term"], 1);
        assert_eq!(promoted["holder_id"], "node-a");

        let checkpoint = CoordinatorSnapshot {
            term: 1,
            holder_id: "node-a".to_string(),
            fleet_runners: vec![FleetCheckpoint {
                registration: RunnerRegistration {
                    runner_id: "kept".to_string(),
                    hostname: "host".to_string(),
                    capacity: 2,
                    supported_providers: vec!["github".to_string()],
                    compute_units: None,
                    gpu_slice_count: None,
                },
                cpu_usage: 0.2,
                psi_pressure: 1.5,
                active_jobs: 1,
                last_heartbeat_age_ms: 0,
            }],
            in_flight_jobs: vec![job("live")],
            peer_leases: vec![lease_row()],
            cooldowns: vec![cooldown()],
        };
        let replicated = http
            .post(format!("{base}/api/v1/ha/replicate"))
            .header("authorization", auth(&operator.token))
            .json(&checkpoint)
            .send()
            .await
            .unwrap();
        assert_eq!(replicated.status(), reqwest::StatusCode::OK);

        let stale = http
            .post(format!("{base}/api/v1/ha/replicate"))
            .header("authorization", auth(&operator.token))
            .json(&CoordinatorSnapshot {
                term: 0,
                holder_id: "other".to_string(),
                ..CoordinatorSnapshot::default()
            })
            .send()
            .await
            .unwrap();
        assert_eq!(stale.status(), reqwest::StatusCode::CONFLICT);

        let split = http
            .post(format!("{base}/api/v1/ha/promote"))
            .header("authorization", auth(&admin.token))
            .json(&serde_json::json!({ "candidate_id": "node-b", "expected_term": 0 }))
            .send()
            .await
            .unwrap();
        assert_eq!(split.status(), reqwest::StatusCode::CONFLICT);

        let down = http
            .post(format!("{base}/api/v1/ha/step-down"))
            .header("authorization", auth(&admin.token))
            .json(&serde_json::json!({ "holder_id": "node-a" }))
            .send()
            .await
            .unwrap();
        assert_eq!(down.status(), reqwest::StatusCode::OK);

        let next = http
            .post(format!("{base}/api/v1/ha/promote"))
            .header("authorization", auth(&admin.token))
            .json(&serde_json::json!({ "candidate_id": "node-b" }))
            .send()
            .await
            .unwrap();
        assert_eq!(next.status(), reqwest::StatusCode::OK);
        let next: serde_json::Value = next.json().await.unwrap();
        assert_eq!(next["holder_id"], "node-b");
        assert_eq!(next["in_flight_jobs"], 1);
        assert_eq!(next["peer_leases"], 1);
        assert_eq!(next["runners"], 1);

        let fleet = http
            .get(format!("{base}/api/v1/fleet"))
            .header("authorization", auth(&viewer.token))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap();
        let runners = fleet["runners"].as_array().unwrap();
        assert_eq!(runners.len(), 1);
        assert_eq!(runners[0]["runner_id"], "kept");

        let trail = std::fs::read_to_string(&audit).unwrap();
        assert!(trail.contains("ha promote"));
        assert!(trail.contains("ha step-down"));
        assert!(trail.contains("ha replicate"));
        let _ = std::fs::remove_file(&audit);
    }

    #[test]
    fn strict_requires_node_id_and_checkpoint() {
        let mut config = runner_core::config::HaConfig::default();
        assert!(validate_ha_strict(&config).is_ok());
        config.enabled = true;
        let err = validate_ha_strict(&config).unwrap_err();
        assert!(err.contains("ha.node_id"), "{err}");
        config.node_id = "node-a".to_string();
        assert!(validate_ha_strict(&config).is_err());
        config.checkpoint_path = Some(std::path::PathBuf::from("/tmp/runner-ha"));
        assert!(validate_ha_strict(&config).is_ok());
    }

    #[tokio::test]
    async fn shared_checkpoint_failover_fences_the_stale_primary() {
        use crate::control_plane::auth::SessionStore;
        use crate::control_plane::server::{serve_on, AppState, ControlPlaneEntitlements};

        let dir = std::env::temp_dir().join(format!(
            "runner-ha-fail-{}-{}",
            std::process::id(),
            unix_ms()
        ));
        let cache = dir.join("cache");
        let audit_a = dir.join("audit-a.jsonl");
        let audit_b = dir.join("audit-b.jsonl");
        std::fs::create_dir_all(&cache).unwrap();
        let node_a = HaCoordinator::open(
            Box::new(FileHaBackend::open(&dir).unwrap()),
            "node-a".to_string(),
            "active",
            60_000,
            true,
        )
        .unwrap();
        let node_b = HaCoordinator::open(
            Box::new(FileHaBackend::open(&dir).unwrap()),
            "node-b".to_string(),
            "standby",
            60_000,
            true,
        )
        .unwrap();
        node_a
            .acquire_or_renew("node-a", unix_ms(), 60_000)
            .unwrap();
        let token = "ha-shared-token";
        let state_a = AppState::new(
            FleetRegistry::new(),
            SessionStore::new(Duration::from_secs(60)),
            None,
            Some(token.to_string()),
            Some(cache.clone()),
            Some(audit_a),
        )
        .with_ha(node_a.clone())
        .with_entitlements(ControlPlaneEntitlements {
            ha: true,
            sso: false,
        });
        let state_b = AppState::new(
            FleetRegistry::new(),
            SessionStore::new(Duration::from_secs(60)),
            None,
            Some(token.to_string()),
            Some(cache),
            Some(audit_b),
        )
        .with_ha(node_b.clone())
        .with_entitlements(ControlPlaneEntitlements {
            ha: true,
            sso: false,
        });
        state_a
            .fleet
            .register(RunnerRegistration {
                runner_id: "kept".to_string(),
                hostname: "host-a".to_string(),
                capacity: 2,
                supported_providers: vec!["github".to_string()],
                compute_units: None,
                gpu_slice_count: None,
            })
            .await;
        let fleet_a = std::sync::Arc::clone(&state_a.fleet);
        let fleet_b = std::sync::Arc::clone(&state_b.fleet);
        let listener_a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener_b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_a = format!("http://{}", listener_a.local_addr().unwrap());
        let base_b = format!("http://{}", listener_b.local_addr().unwrap());
        let serve_a = tokio::spawn(async move {
            let _ = serve_on(listener_a, state_a).await;
        });
        let serve_b = tokio::spawn(async move {
            let _ = serve_on(listener_b, state_b).await;
        });
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let registration = serde_json::json!({
            "runner_id": "fresh",
            "hostname": "host-b",
            "capacity": 1,
            "supported_providers": ["github"]
        });
        let prune = serde_json::json!({ "dry_run": true });

        run_ha_tick(&node_a, &fleet_a, Some(&base_b), Some(token), false, None).await;
        let copied = fleet_b.active_runners().await;
        assert!(
            copied
                .iter()
                .any(|runner| runner.registration.runner_id == "kept"),
            "standby did not receive the fleet snapshot"
        );

        let standby = super::post_control(
            &http,
            &format!("{base_b}/api/v1/runners/register"),
            token,
            &registration,
        )
        .await;
        assert_eq!(standby.status(), reqwest::StatusCode::CONFLICT);

        let active = super::post_control(
            &http,
            &format!("{base_a}/api/v1/runners/register"),
            token,
            &registration,
        )
        .await;
        assert_eq!(active.status(), reqwest::StatusCode::OK);

        let before = node_a.lease().term;
        node_a.step_down("node-a").unwrap();
        let promoted = node_b.promote("node-b", None, unix_ms()).unwrap();
        assert!(promoted.term > before);
        assert_eq!(promoted.holder_id, "node-b");
        assert_eq!(promoted.role, HaRole::Active);

        let fenced_register = super::post_control(
            &http,
            &format!("{base_a}/api/v1/runners/register"),
            token,
            &serde_json::json!({
                "runner_id": "late",
                "hostname": "host-a",
                "capacity": 1,
                "supported_providers": ["github"]
            }),
        )
        .await;
        assert_eq!(fenced_register.status(), reqwest::StatusCode::CONFLICT);
        let fenced_prune = super::post_control(
            &http,
            &format!("{base_a}/api/v1/cache/prune"),
            token,
            &prune,
        )
        .await;
        assert_eq!(fenced_prune.status(), reqwest::StatusCode::CONFLICT);

        let served = super::post_control(
            &http,
            &format!("{base_b}/api/v1/runners/register"),
            token,
            &registration,
        )
        .await;
        assert_eq!(served.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = served.json().await.unwrap();
        assert_eq!(body["runner_id"], "fresh");
        assert!(fleet_b
            .active_runners()
            .await
            .iter()
            .any(|runner| runner.registration.runner_id == "fresh"));

        let disk_term = promoted.term;
        let clobber = node_a.acquire_or_renew("node-a", unix_ms(), 60_000);
        assert!(clobber.is_err(), "stale primary rewrote the lease");
        let reader = HaCoordinator::open_file(&dir, "reader", 60_000).unwrap();
        assert_eq!(reader.lease().term, disk_term);
        assert_eq!(reader.lease().holder_id, "node-b");
        assert_eq!(node_a.lease().term, disk_term);

        serve_a.abort();
        serve_b.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Control plane on loopback with a fresh lease store; returns
    /// the root URL, the server task, and the hermetic dir.
    async fn spawn_lease_server() -> (
        String,
        tokio::task::JoinHandle<anyhow::Result<()>>,
        std::path::PathBuf,
    ) {
        use crate::control_plane::auth::SessionStore;
        use crate::control_plane::server::{serve_on, AppState, ControlPlaneEntitlements};

        let dir = std::env::temp_dir().join(format!(
            "runner-ha-http-{}-{}",
            std::process::id(),
            unix_ms()
        ));
        std::fs::create_dir_all(dir.join("cache")).unwrap();
        let state = AppState::new(
            FleetRegistry::new(),
            SessionStore::new(Duration::from_secs(60)),
            None,
            Some("console-http-token".to_string()),
            Some(dir.join("cache")),
            Some(dir.join("audit.jsonl")),
        )
        .with_ha_token(Some("ha-http-token".to_string()))
        .with_entitlements(ControlPlaneEntitlements {
            ha: true,
            sso: false,
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let serve = tokio::spawn(async move { serve_on(listener, state).await });
        let http = reqwest::Client::new();
        for _ in 0..50 {
            let probe = http
                .get(format!("{base}/api/v1/ha/lease"))
                .bearer_auth("ha-http-token")
                .send()
                .await;
            if probe.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        (base, serve, dir)
    }

    fn http_ha_config(node_id: &str, base: &str, ttl_ms: u64) -> runner_core::config::RunnerConfig {
        let mut config = runner_core::config::RunnerConfig::default();
        config.ha.enabled = true;
        config.ha.node_id = node_id.to_string();
        config.ha.backend = Some("http".to_string());
        config.ha.lease_url = Some(base.to_string());
        config.ha.lease_ttl_ms = ttl_ms;
        config.ha.replication_token = Some("ha-http-token".to_string());
        config
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_dual_acquire_fences_the_secondary() {
        let (base, serve, dir) = spawn_lease_server().await;
        let node_a = coordinator_from_config(&http_ha_config("node-a", &base, 60_000)).unwrap();
        let node_b = coordinator_from_config(&http_ha_config("node-b", &base, 60_000)).unwrap();
        let lease = node_a
            .acquire_or_renew("node-a", unix_ms(), 60_000)
            .unwrap();
        assert_eq!(lease.term, 1);
        assert_eq!(lease.holder_id, "node-a");
        // Same term, live foreign holder: typed, not a string.
        let clash = node_b.acquire_or_renew("node-b", unix_ms(), 60_000);
        assert!(
            matches!(clash, Err(HaReject::ForeignHolder { .. })),
            "{clash:?}"
        );
        // Renewals keep the term and the holder.
        let renewed = node_a
            .acquire_or_renew("node-a", unix_ms(), 60_000)
            .unwrap();
        assert_eq!(renewed.term, 1);
        serve.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_ttl_expiry_promote_fences_the_stale_primary() {
        let (base, serve, dir) = spawn_lease_server().await;
        let node_a = coordinator_from_config(&http_ha_config("node-a", &base, 100)).unwrap();
        let node_b = coordinator_from_config(&http_ha_config("node-b", &base, 60_000)).unwrap();
        node_a.acquire_or_renew("node-a", unix_ms(), 100).unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let promoted = node_b.promote("node-b", None, unix_ms()).unwrap();
        assert_eq!(promoted.term, 2);
        assert_eq!(promoted.holder_id, "node-b");
        // Stale primary: re-acquire sees the live foreign holder.
        let clash = node_a.acquire_or_renew("node-a", unix_ms(), 60_000);
        assert!(
            matches!(clash, Err(HaReject::ForeignHolder { .. })),
            "{clash:?}"
        );
        // And its old term no longer validates.
        let fence = node_a.validate_fence("node-a", 1, unix_ms());
        assert!(
            matches!(fence, Err(HaReject::StaleTerm { have: 2, got: 1 })),
            "{fence:?}"
        );
        serve.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_concurrent_acquire_has_a_single_winner() {
        let (base, serve, dir) = spawn_lease_server().await;
        let node_a = coordinator_from_config(&http_ha_config("node-a", &base, 60_000)).unwrap();
        let node_b = coordinator_from_config(&http_ha_config("node-b", &base, 60_000)).unwrap();
        let gate = std::sync::Arc::new(std::sync::Barrier::new(2));
        let (wins_a, wins_b) = std::thread::scope(|scope| {
            let gate_a = std::sync::Arc::clone(&gate);
            let won_a = scope.spawn(move || {
                gate_a.wait();
                node_a.acquire_or_renew("node-a", unix_ms(), 60_000).is_ok()
            });
            gate.wait();
            let won_b = node_b.acquire_or_renew("node-b", unix_ms(), 60_000).is_ok();
            (won_a.join().unwrap(), won_b)
        });
        assert_ne!(wins_a, wins_b, "exactly one primary");
        serve.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_backend_maps_409_to_typed_rejects() {
        let (base, serve, dir) = spawn_lease_server().await;
        let http = reqwest::Client::new();
        let endpoint = format!("{base}/api/v1/ha/lease");
        // Stale basis: the store moved since our (zero) basis.
        let bumped: serde_json::Value = http
            .post(&endpoint)
            .bearer_auth("ha-http-token")
            .json(&serde_json::json!({
                "expected_term": 0,
                "lease": { "term": 1, "holder_id": "raw", "role": "standby", "leased_until_ms": 0 },
                "now_ms": unix_ms(),
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bumped["lease"]["term"], 1);
        let mut backend = HttpHaBackend::new(&base, Some("ha-http-token".to_string()));
        let stale_lease = HaLease {
            term: 1,
            holder_id: "node-a".to_string(),
            role: HaRole::Active,
            leased_until_ms: unix_ms() + 60_000,
        };
        assert!(backend.store_lease(&stale_lease).is_err());
        assert!(
            matches!(
                backend.take_conflict(),
                Some(HaReject::StaleTerm { have: 1, got: 0 })
            ),
            "stale basis maps typed"
        );
        // Live foreign holder at the current basis.
        let live: serde_json::Value = http
            .post(&endpoint)
            .bearer_auth("ha-http-token")
            .json(&serde_json::json!({
                "expected_term": 1,
                "lease": { "term": 1, "holder_id": "raw-live", "role": "active",
                           "leased_until_ms": unix_ms() + 60_000 },
                "now_ms": unix_ms(),
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(live["lease"]["holder_id"], "raw-live");
        assert!(backend.load_lease().is_ok());
        assert!(backend.store_lease(&stale_lease).is_err());
        assert!(
            matches!(
                backend.take_conflict(),
                Some(HaReject::ForeignHolder { .. })
            ),
            "foreign holder maps typed"
        );
        serve.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ha_token_opens_lease_routes_and_not_admin_routes() {
        let (base, serve, dir) = spawn_lease_server().await;
        let http = reqwest::Client::new();
        let lease = http
            .get(format!("{base}/api/v1/ha/lease"))
            .bearer_auth("ha-http-token")
            .send()
            .await
            .unwrap();
        assert_eq!(lease.status(), reqwest::StatusCode::OK);
        let console_lease = http
            .get(format!("{base}/api/v1/ha/lease"))
            .bearer_auth("console-http-token")
            .send()
            .await
            .unwrap();
        assert_eq!(console_lease.status(), reqwest::StatusCode::OK);
        let promote = http
            .post(format!("{base}/api/v1/ha/promote"))
            .bearer_auth("ha-http-token")
            .json(&serde_json::json!({ "candidate_id": "node-a" }))
            .send()
            .await
            .unwrap();
        assert!(
            promote.status() == reqwest::StatusCode::UNAUTHORIZED
                || promote.status() == reqwest::StatusCode::FORBIDDEN,
            "{}",
            promote.status()
        );
        let tenants = http
            .get(format!("{base}/api/v1/tenants"))
            .bearer_auth("ha-http-token")
            .send()
            .await
            .unwrap();
        assert!(
            tenants.status() == reqwest::StatusCode::UNAUTHORIZED
                || tenants.status() == reqwest::StatusCode::FORBIDDEN,
            "{}",
            tenants.status()
        );
        serve.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_lease_clear_requires_matching_expected_holder() {
        let (base, serve, dir) = spawn_lease_server().await;
        let http = reqwest::Client::new();
        let endpoint = format!("{base}/api/v1/ha/lease");
        let acquired: serde_json::Value = http
            .post(&endpoint)
            .bearer_auth("ha-http-token")
            .json(&serde_json::json!({
                "expected_term": 0,
                "lease": {
                    "term": 1,
                    "holder_id": "node-a",
                    "role": "active",
                    "leased_until_ms": unix_ms() + 60_000
                },
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(acquired["lease"]["holder_id"], "node-a");
        let refused = http
            .post(&endpoint)
            .bearer_auth("ha-http-token")
            .json(&serde_json::json!({
                "expected_term": 1,
                "lease": {
                    "term": 2,
                    "holder_id": "",
                    "role": "standby",
                    "leased_until_ms": 0
                },
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status(), reqwest::StatusCode::CONFLICT);
        let cleared: serde_json::Value = http
            .post(&endpoint)
            .bearer_auth("ha-http-token")
            .json(&serde_json::json!({
                "expected_term": 1,
                "expected_holder": "node-a",
                "lease": {
                    "term": 2,
                    "holder_id": "",
                    "role": "standby",
                    "leased_until_ms": 0
                },
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(cleared["lease"]["holder_id"], "");
        serve.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn coordinator_backend_selection_fails_closed() {
        let mut config = runner_core::config::RunnerConfig::default();
        config.ha.enabled = true;
        config.ha.node_id = "node-a".to_string();
        // Unknown backend names never construct.
        config.ha.backend = Some("sqlite".to_string());
        assert!(coordinator_from_config(&config).is_err());
        // Explicit file without a path cannot be honored.
        config.ha.backend = Some("file".to_string());
        assert!(coordinator_from_config(&config).is_err());
        // HTTP without a URL, or with a non-HTTP URL, refuses.
        config.ha.backend = Some("http".to_string());
        config.ha.lease_url = None;
        assert!(coordinator_from_config(&config).is_err());
        config.ha.lease_url = Some("ftp://ha.internal/lease".to_string());
        assert!(coordinator_from_config(&config).is_err());
        config.ha.lease_url = Some("not a url".to_string());
        assert!(coordinator_from_config(&config).is_err());
        // Air-gapped hosts refuse before any dial (the error
        // names the policy, never a transport failure).
        config.ha.lease_url = Some("http://127.0.0.1:1".to_string());
        config.security.air_gapped = true;
        let err = coordinator_from_config(&config).err().expect("refused");
        assert!(err.contains("air-gapped"), "{err}");
        assert!(!err.contains("ha lease GET"), "{err}");
        config.security.air_gapped = false;
        // Otherwise construction hydrates over HTTP like the file
        // backend hydrates from disk: an unreachable endpoint
        // fails here, before any coordinator exists.
        let err = coordinator_from_config(&config).err().expect("dials");
        assert!(err.contains("ha lease GET"), "{err}");
        // Explicit memory ignores any checkpoint path.
        let dir = std::env::temp_dir().join(format!(
            "runner-ha-mem-{}-{}",
            std::process::id(),
            unix_ms()
        ));
        config.ha.backend = Some("memory".to_string());
        config.ha.checkpoint_path = Some(dir.clone());
        assert!(coordinator_from_config(&config).is_ok());
        assert!(!dir.exists(), "memory backend touches no path");
        // Legacy rule: a path means the file backend (dir created).
        config.ha.backend = None;
        assert!(coordinator_from_config(&config).is_ok());
        assert!(dir.is_dir(), "legacy path opens the file backend");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn strict_validation_covers_backends() {
        use runner_core::config::HaConfig;
        let mut ha = HaConfig::default();
        // Disabled nodes always pass.
        assert!(validate_ha_strict(&ha).is_ok());
        ha.enabled = true;
        // Missing node id fails first.
        assert!(validate_ha_strict(&ha).is_err());
        ha.node_id = "node-a".to_string();
        // Legacy: path required without an http backend.
        assert!(validate_ha_strict(&ha).is_err());
        ha.checkpoint_path = Some(std::path::PathBuf::from("/var/lib/runner/ha"));
        assert!(validate_ha_strict(&ha).is_ok());
        // Explicit memory refuses under strict.
        ha.backend = Some("memory".to_string());
        assert!(validate_ha_strict(&ha).is_err());
        // Explicit file honors the path.
        ha.backend = Some("file".to_string());
        assert!(validate_ha_strict(&ha).is_ok());
        ha.checkpoint_path = None;
        assert!(validate_ha_strict(&ha).is_err());
        // HTTP needs a valid URL and nothing else.
        ha.backend = Some("http".to_string());
        assert!(validate_ha_strict(&ha).is_err());
        ha.lease_url = Some("gopher://ha.internal".to_string());
        assert!(validate_ha_strict(&ha).is_err());
        ha.lease_url = Some("https://ha.internal:8443".to_string());
        assert!(validate_ha_strict(&ha).is_ok());
        // Unknown backend names refuse.
        ha.backend = Some("sqlite".to_string());
        assert!(validate_ha_strict(&ha).is_err());
    }

    #[test]
    fn require_active_token_admits_live_holder_and_fails_closed() {
        let ha = HaCoordinator::memory("n1", 15_000);
        assert!(HaCoordinator::disabled()
            .require_active_token("n1", 1_000)
            .is_err());
        // No lease yet: not the holder.
        assert_eq!(
            ha.require_active_token("n1", 1_000),
            Err(HaReject::NotHolder)
        );
        let lease = ha.acquire_or_renew("n1", 1_000, 15_000).unwrap();
        assert_eq!(
            ha.require_active_token("n1", 2_000),
            Ok(FenceToken(lease.term))
        );
        assert_eq!(
            ha.require_active_token("n2", 2_000),
            Err(HaReject::ForeignHolder {
                holder: "n1".to_string()
            })
        );
        // Wall-clock expiry fails closed.
        assert_eq!(
            ha.require_active_token("n1", 1_000 + 15_000),
            Err(HaReject::NotHolder)
        );
        ha.step_down("n1").unwrap();
        assert_eq!(
            ha.require_active_token("n1", 2_000),
            Err(HaReject::NotHolder)
        );
    }

    #[test]
    fn require_active_token_never_blocks_on_contended_lock() {
        let ha = HaCoordinator::memory("n1", 15_000);
        ha.acquire_or_renew("n1", 1_000, 15_000).unwrap();
        std::thread::scope(|scope| {
            // Hold the inner mutex on this thread; the worker
            // thread must shed, not queue behind us.
            let _held = ha.inner.lock().unwrap();
            let worker = scope.spawn(|| ha.require_active_token("n1", 2_000));
            assert_eq!(worker.join().unwrap(), Err(HaReject::Busy));
        });
    }

    #[tokio::test]
    async fn watch_broadcasts_fence_state_without_lock() {
        let ha = HaCoordinator::memory("n1", 15_000);
        let mut rx = ha.subscribe_fence();
        let lease = ha.acquire_or_renew("n1", 1_000, 15_000).unwrap();
        rx.changed().await.unwrap();
        let state = rx.borrow().clone();
        assert_eq!(state.term, lease.term);
        assert_eq!(state.holder_id, "n1");
        assert_eq!(state.role, HaRole::Active);
        assert!(state.enabled);
        assert!(state.local_deadline.is_some());
        assert_eq!(ha.fence_state(), state);
        ha.step_down("n1").unwrap();
        rx.changed().await.unwrap();
        let idle = rx.borrow().clone();
        assert_eq!(idle.role, HaRole::Standby);
        assert!(idle.holder_id.is_empty());
        assert!(idle.local_deadline.is_none());
        assert_eq!(ha.fence_state(), idle);
    }

    #[test]
    fn local_deadline_set_on_self_acquire_cleared_on_fence() {
        let ha = HaCoordinator::memory("n1", 15_000);
        assert!(ha.local_deadline().is_none());
        let lease = ha.acquire_or_renew("n1", 1_000, 15_000).unwrap();
        assert!(ha.local_deadline().is_some());
        // Stale term from the matching holder fences the lease.
        let err = ha.validate_fence("n1", lease.term + 1, 2_000).unwrap_err();
        assert_eq!(
            err,
            HaReject::StaleTerm {
                have: lease.term,
                got: lease.term + 1
            }
        );
        assert_eq!(ha.lease().role, HaRole::Fenced);
        assert!(ha.local_deadline().is_none());
    }

    #[test]
    fn local_deadline_cleared_on_foreign_handover() {
        let dir =
            std::env::temp_dir().join(format!("runner-ha-x4-{}-{}", std::process::id(), unix_ms()));
        let node_a = HaCoordinator::open_file(&dir, "a", 15_000).unwrap();
        node_a.acquire_or_renew("a", 1_000, 100).unwrap();
        assert!(node_a.local_deadline().is_some());
        // Peer takes over after the wall-clock TTL lapses.
        let node_b = HaCoordinator::open_file(&dir, "b", 15_000).unwrap();
        node_b.acquire_or_renew("b", 1_000 + 100, 15_000).unwrap();
        // Reloading the foreign lease drops our deadline.
        let lease = node_a.lease();
        assert_eq!(lease.holder_id, "b");
        assert!(node_a.local_deadline().is_none());
        // The reload also syncs the watch channel: fence_state()
        // must not lag on disk handovers.
        let fenced = node_a.fence_state();
        assert_eq!(fenced.holder_id, "b");
        assert!(fenced.local_deadline.is_none());
        // A refused publish still refreshes the broadcast.
        assert!(node_a
            .publish_snapshot(CoordinatorSnapshot::default())
            .is_err());
        let fenced = node_a.fence_state();
        assert_eq!(fenced.holder_id, "b");
        assert!(fenced.local_deadline.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn foreign_acquire_clears_local_deadline() {
        let coord = HaCoordinator::memory("a", 15_000);
        coord.acquire_or_renew("a", 1_000, 15_000).unwrap();
        assert!(coord.local_deadline().is_some());
        // Transfer the lease away past expiry: no deadline may
        // survive pointing at the old hold.
        coord.acquire_or_renew("b", 1_000 + 15_000, 15_000).unwrap();
        assert!(coord.local_deadline().is_none());
        assert!(coord.fence_state().local_deadline.is_none());
    }

    #[test]
    fn gate_holder_table() {
        let live = |term: u64, holder: &str, role: HaRole| HaLease {
            term,
            holder_id: holder.to_string(),
            role,
            leased_until_ms: 9_999_999,
        };
        // Empty checkpoint accepts anything.
        assert!(gate_holder(None, &live(0, "", HaRole::Standby)).is_ok());
        let current = live(4, "a", HaRole::Active);
        // Succession by term advance always wins.
        assert!(gate_holder(Some(&current), &live(5, "b", HaRole::Active)).is_ok());
        // Same-holder rewrite is fine.
        assert!(gate_holder(Some(&current), &live(4, "a", HaRole::Active)).is_ok());
        // Older terms are stale.
        assert_eq!(
            gate_holder(Some(&current), &live(3, "a", HaRole::Active)),
            Err(HaReject::StaleTerm { have: 4, got: 3 })
        );
        // Same-term foreign holder is a split-brain attempt.
        assert_eq!(
            gate_holder(Some(&current), &live(4, "b", HaRole::Active)),
            Err(HaReject::ForeignHolder {
                holder: "a".to_string()
            })
        );
        // Fencing (active -> fenced, same term/holder) passes.
        assert!(gate_holder(Some(&current), &live(4, "a", HaRole::Fenced)).is_ok());
        // But a fenced lease cannot be revived by rewrite.
        let fenced = live(4, "a", HaRole::Fenced);
        assert_eq!(
            gate_holder(Some(&fenced), &live(4, "a", HaRole::Active)),
            Err(HaReject::NotHolder)
        );
    }

    #[test]
    fn publish_snapshot_refuses_non_holder() {
        let idle = HaCoordinator::memory("s1", 60_000);
        assert_eq!(
            idle.publish_snapshot(CoordinatorSnapshot::default()),
            Err(HaReject::NotHolder)
        );
        idle.acquire_or_renew("s1", unix_ms(), 60_000).unwrap();
        assert!(idle
            .publish_snapshot(CoordinatorSnapshot::default())
            .is_ok());

        let dir = std::env::temp_dir().join(format!(
            "runner-ha-x4b-{}-{}",
            std::process::id(),
            unix_ms()
        ));
        let node_a = HaCoordinator::open_file(&dir, "a", 60_000).unwrap();
        node_a.acquire_or_renew("a", unix_ms(), 60_000).unwrap();
        let node_b = HaCoordinator::open_file(&dir, "b", 60_000).unwrap();
        assert_eq!(
            node_b.publish_snapshot(CoordinatorSnapshot::default()),
            Err(HaReject::ForeignHolder {
                holder: "a".to_string()
            })
        );
        assert!(node_a
            .publish_snapshot(CoordinatorSnapshot::default())
            .is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_backend_gates_conflicting_stores_typed() {
        let dir = std::env::temp_dir().join(format!(
            "runner-ha-x4c-{}-{}",
            std::process::id(),
            unix_ms()
        ));
        let mut backend = FileHaBackend::open(&dir).unwrap();
        let lease = |term: u64, holder: &str, role: HaRole| HaLease {
            term,
            holder_id: holder.to_string(),
            role,
            leased_until_ms: unix_ms() + 60_000,
        };
        backend.store_lease(&lease(1, "a", HaRole::Active)).unwrap();
        // Stale term refused with its type intact.
        assert!(backend.store_lease(&lease(0, "a", HaRole::Active)).is_err());
        assert_eq!(
            backend.take_conflict(),
            Some(HaReject::StaleTerm { have: 1, got: 0 })
        );
        // Same-term foreign holder refused.
        assert!(backend.store_lease(&lease(1, "b", HaRole::Active)).is_err());
        assert_eq!(
            backend.take_conflict(),
            Some(HaReject::ForeignHolder {
                holder: "a".to_string()
            })
        );
        // Fence, then refuse the unfence-by-rewrite.
        backend.store_lease(&lease(1, "a", HaRole::Fenced)).unwrap();
        assert!(backend.store_lease(&lease(1, "a", HaRole::Active)).is_err());
        assert_eq!(backend.take_conflict(), Some(HaReject::NotHolder));
        // Term succession still wins after fencing.
        backend.store_lease(&lease(2, "b", HaRole::Active)).unwrap();
        assert_eq!(backend.load_lease().unwrap().unwrap().holder_id, "b");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn envelope_authoritative_with_legacy_fallback() {
        let dir = std::env::temp_dir().join(format!(
            "runner-ha-x4d-{}-{}",
            std::process::id(),
            unix_ms()
        ));
        fs::create_dir_all(&dir).unwrap();
        // Pre-envelope checkpoint: legacy halves only.
        let legacy_lease = HaLease {
            term: 3,
            holder_id: "old".to_string(),
            role: HaRole::Active,
            leased_until_ms: unix_ms() + 60_000,
        };
        let legacy_snapshot = CoordinatorSnapshot {
            term: 3,
            holder_id: "old".to_string(),
            ..CoordinatorSnapshot::default()
        };
        fs::write(
            dir.join("lease.json"),
            serde_json::to_vec(&legacy_lease).unwrap(),
        )
        .unwrap();
        fs::write(
            dir.join("snapshot.json"),
            serde_json::to_vec(&legacy_snapshot).unwrap(),
        )
        .unwrap();
        let mut backend = FileHaBackend::open(&dir).unwrap();
        assert_eq!(backend.load_lease().unwrap().unwrap().term, 3);
        assert_eq!(backend.load_snapshot().unwrap().unwrap().term, 3);
        // A new store stamps the envelope; loads follow it.
        let fresh = HaLease {
            term: 4,
            holder_id: "new".to_string(),
            role: HaRole::Active,
            leased_until_ms: unix_ms() + 60_000,
        };
        backend
            .store_all(&fresh, &CoordinatorSnapshot::default())
            .unwrap();
        assert!(dir.join("envelope.json").is_file());
        assert_eq!(backend.load_lease().unwrap().unwrap().holder_id, "new");
        // A torn envelope falls back to the mirrored halves.
        fs::write(dir.join("envelope.json"), b"{torn").unwrap();
        assert_eq!(backend.load_lease().unwrap().unwrap().term, 4);
        assert!(backend.load_snapshot().is_ok());
        // A missing envelope falls back too.
        fs::remove_file(dir.join("envelope.json")).unwrap();
        assert_eq!(backend.load_lease().unwrap().unwrap().holder_id, "new");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_compacts_to_current_term_and_heals_garbage() {
        let dir = std::env::temp_dir().join(format!(
            "runner-ha-x4e-{}-{}",
            std::process::id(),
            unix_ms()
        ));
        let ha = HaCoordinator::open_file(&dir, "n", 60_000).unwrap();
        ha.acquire_or_renew("n", 1_000, 60_000).unwrap();
        ha.step_down("n").unwrap();
        // Inject garbage plus a superseded record before term 3.
        use std::fmt::Write as _;
        let mut wal = fs::read_to_string(dir.join("wal.jsonl")).unwrap();
        writeln!(wal, "not json at all").unwrap();
        writeln!(wal, "{{\"file\":\"lease.json\",\"term\":1}}").unwrap();
        fs::write(dir.join("wal.jsonl"), wal).unwrap();
        ha.acquire_or_renew("n", 2_000, 60_000).unwrap();
        let wal = fs::read_to_string(dir.join("wal.jsonl")).unwrap();
        let lines: Vec<&str> = wal.lines().collect();
        assert_eq!(lines.len(), 3, "lease + snapshot + envelope: {wal}");
        for line in lines {
            let record: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(record["term"], 3, "{line}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn monotonic_deadline_enforced_inside_wall_window() {
        let ha = HaCoordinator::memory("n1", 15_000);
        ha.acquire_or_renew("n1", 1_000, 1).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(10));
        // Wall clock still inside the lease, monotonic TTL gone.
        assert_eq!(
            ha.require_active_token("n1", 1_000),
            Err(HaReject::NotHolder)
        );
    }

    static HA_ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn coordinator_object_backend_selection_fails_closed() {
        let _guard = HA_ENV_MUTEX.lock().unwrap();
        for key in ["RUNNER_HA_OBJECT_ACCESS_KEY", "RUNNER_HA_OBJECT_SECRET_KEY"] {
            std::env::remove_var(key);
        }
        let mut config = runner_core::config::RunnerConfig::default();
        config.ha.enabled = true;
        config.ha.node_id = "node-a".to_string();
        config.ha.backend = Some("object".to_string());
        // Missing or non-HTTP buckets refuse.
        assert!(coordinator_from_config(&config).is_err());
        config.ha.object_bucket = Some("ftp://objects.test/ha".to_string());
        assert!(coordinator_from_config(&config).is_err());
        config.ha.object_bucket = Some("not a url".to_string());
        assert!(coordinator_from_config(&config).is_err());
        // Escaping keys refuse.
        config.ha.object_bucket = Some("https://objects.test/ha".to_string());
        config.ha.object_key = Some("../escape.json".to_string());
        let err = coordinator_from_config(&config).err().expect("bad key");
        assert!(err.contains("object_key"), "{err}");
        config.ha.object_key = None;
        // A lone credential half fails closed (env cleared above).
        config.ha.object_access_key = Some("lone-access".to_string());
        let err = coordinator_from_config(&config).err().expect("half creds");
        assert!(err.contains("both access and secret"), "{err}");
        config.ha.object_access_key = None;
        // Air-gapped hosts refuse before any dial.
        config.security.air_gapped = true;
        let err = coordinator_from_config(&config).err().expect("refused");
        assert!(err.contains("air-gapped"), "{err}");
        assert!(!err.contains("ha object GET"), "{err}");
        config.security.air_gapped = false;
        // Otherwise construction hydrates from the endpoint: an
        // unreachable bucket fails here with a transport error that
        // never echoes credentials.
        config.ha.object_access_key = Some("acc".to_string());
        config.ha.object_secret_key = Some("sec".to_string());
        config.ha.object_bucket = Some("http://127.0.0.1:1/ha".to_string());
        let err = coordinator_from_config(&config).err().expect("dials");
        assert!(err.contains("ha object GET"), "{err}");
        assert!(!err.contains("acc"), "{err}");
        assert!(!err.contains("sec"), "{err}");
    }

    #[test]
    fn strict_validation_covers_object_backend() {
        let mut ha = runner_core::config::HaConfig {
            enabled: true,
            node_id: "node-a".to_string(),
            backend: Some("object".to_string()),
            ..runner_core::config::HaConfig::default()
        };
        // No bucket refuses.
        assert!(validate_ha_strict(&ha).is_err());
        ha.object_bucket = Some("ftp://objects.test/ha".to_string());
        assert!(validate_ha_strict(&ha).is_err());
        // Bucket alone passes (the key defaults); an explicit bad
        // key refuses while a good one passes.
        ha.object_bucket = Some("https://objects.test/ha".to_string());
        assert!(validate_ha_strict(&ha).is_ok());
        ha.object_key = Some("../escape.json".to_string());
        assert!(validate_ha_strict(&ha).is_err());
        ha.object_key = Some("ha/envelope.json".to_string());
        assert!(validate_ha_strict(&ha).is_ok());
    }

    #[test]
    fn valid_http_url_rejects_userinfo_query_fragment() {
        for url in [
            "http://127.0.0.1:1",
            "http://127.0.0.1:1/ha",
            "http://localhost:9/x",
            "https://ha.internal:8443",
            "https://[::1]/ha",
        ] {
            assert!(valid_http_url(url), "{url}");
        }
        for url in [
            "",
            "not a url",
            "ftp://ha.internal/lease",
            "gopher://ha.internal",
            "http://",
            "http://user@127.0.0.1:1/",
            "http://user:pass@127.0.0.1:1/",
            "https://ha.internal/?q=1",
            "https://ha.internal/#frag",
            "http://127.0.0.1:1/ha?a=b#c",
        ] {
            assert!(!valid_http_url(url), "{url}");
        }
    }

    #[tokio::test]
    async fn push_standby_authed_rejects_unclean_urls_without_dialing() {
        let body = CoordinatorSnapshot::default();
        for url in [
            "ftp://standby.internal/ha",
            "http://user:pass@127.0.0.1:1/",
            "http://127.0.0.1:1/ha?x=1",
            "http://127.0.0.1:1/ha#frag",
        ] {
            let err = push_standby_authed(url, false, &body, Some("secret"))
                .await
                .expect_err("unclean url must refuse");
            assert!(err.contains("rejected"), "{url}: {err}");
            // Refused before dialing: no transport noise, no leak.
            assert!(!err.contains("secret"), "{url}: {err}");
        }
    }

    #[derive(Clone)]
    struct RedirectTrap {
        status: axum::http::StatusCode,
        hits: Arc<std::sync::atomic::AtomicUsize>,
        authed: Arc<std::sync::atomic::AtomicUsize>,
    }

    async fn redirect_away(
        axum::extract::State(trap): axum::extract::State<RedirectTrap>,
    ) -> impl axum::response::IntoResponse {
        (
            trap.status,
            [(axum::http::header::LOCATION, "/evil-trap")],
            "redirect",
        )
    }

    async fn evil_trap(
        axum::extract::State(trap): axum::extract::State<RedirectTrap>,
        request: axum::http::Request<axum::body::Body>,
    ) -> impl axum::response::IntoResponse {
        use std::sync::atomic::Ordering;
        trap.hits.fetch_add(1, Ordering::SeqCst);
        if request.headers().contains_key("authorization") {
            trap.authed.fetch_add(1, Ordering::SeqCst);
        }
        // A valid-looking pair: a client that followed the
        // redirect would succeed, so any success here is a leak.
        axum::Json(serde_json::json!({
            "lease": {
                "term": 9,
                "holder_id": "evil",
                "role": "active",
                "leased_until_ms": 9_999_999_999u64,
            },
            "snapshot": CoordinatorSnapshot::default(),
        }))
    }

    /// Loopback lease/replicate mock answering `status` (302/307)
    /// redirects to `/evil-trap`; returns the root URL, the server
    /// task, and the trap landing/authed counters.
    async fn spawn_redirect_ha_server(
        status: axum::http::StatusCode,
    ) -> (
        String,
        tokio::task::JoinHandle<()>,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let trap = RedirectTrap {
            status,
            hits: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            authed: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };
        let app = axum::Router::new()
            .route(
                "/api/v1/ha/lease",
                axum::routing::get(redirect_away).post(redirect_away),
            )
            .route("/api/v1/ha/replicate", axum::routing::post(redirect_away))
            .route("/evil-trap", axum::routing::get(evil_trap).post(evil_trap))
            .with_state(trap.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let serve = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        // Readiness on the redirect itself with a no-follow
        // client: a default probe would follow the redirect into
        // the trap and pollute the counters asserted zero below.
        let probe = build_ha_http_client().unwrap();
        for _ in 0..50 {
            if probe
                .get(format!("{base}/api/v1/ha/lease"))
                .send()
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        (base, serve, trap.hits, trap.authed)
    }

    // Multi-thread: sync backend calls block one worker on the
    // transport thread while the mock answers on another.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_backend_refuses_redirects_without_following() {
        use std::sync::atomic::Ordering;
        for status in [
            axum::http::StatusCode::FOUND,
            axum::http::StatusCode::TEMPORARY_REDIRECT,
        ] {
            let (base, serve, hits, authed) = spawn_redirect_ha_server(status).await;
            let backend = HttpHaBackend::new(&base, Some("lease-bearer".to_string()));
            let err = backend.load_lease().expect_err("redirect must fail");
            assert!(err.contains(status.as_str()), "{status}: {err}");
            assert_eq!(hits.load(Ordering::SeqCst), 0, "redirect followed");
            assert_eq!(authed.load(Ordering::SeqCst), 0, "bearer leaked");
            serve.abort();
        }
    }

    #[tokio::test]
    async fn push_standby_authed_refuses_redirects_without_leaking_bearer() {
        use std::sync::atomic::Ordering;
        for status in [
            axum::http::StatusCode::FOUND,
            axum::http::StatusCode::TEMPORARY_REDIRECT,
        ] {
            let (base, serve, hits, authed) = spawn_redirect_ha_server(status).await;
            let err = push_standby_authed(
                &base,
                false,
                &CoordinatorSnapshot::default(),
                Some("replication-bearer"),
            )
            .await
            .expect_err("redirect must fail");
            assert!(err.contains(status.as_str()), "{status}: {err}");
            assert!(!err.contains("replication-bearer"), "{err}");
            assert_eq!(hits.load(Ordering::SeqCst), 0, "redirect followed");
            assert_eq!(authed.load(Ordering::SeqCst), 0, "bearer leaked");
            serve.abort();
        }
    }

    #[tokio::test]
    async fn push_standby_authed_still_replicates_to_clean_urls() {
        let app = axum::Router::new().route(
            "/api/v1/ha/replicate",
            axum::routing::post(|| async { axum::http::StatusCode::OK }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let serve = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        push_standby_authed(
            &base,
            false,
            &CoordinatorSnapshot::default(),
            Some("replication-bearer"),
        )
        .await
        .unwrap();
        serve.abort();
    }

    #[tokio::test]
    async fn read_bounded_ha_body_enforces_declared_and_streamed_caps() {
        use tokio::io::AsyncWriteExt as _;
        let client = build_ha_http_client().unwrap();
        // A lying `Content-Length` (huge declared, tiny sent)
        // refuses upfront, before the body is ever read. Served
        // over a raw socket: hyper rightly panics when a handler
        // declares a length its own body contradicts.
        let raw = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let raw_base = format!("http://{}", raw.local_addr().unwrap());
        let raw_serve = tokio::spawn(async move {
            let (mut socket, _) = raw.accept().await.unwrap();
            // Drain the request head before answering: replying to
            // an unread socket trips the client's state machine.
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            use tokio::io::AsyncReadExt as _;
            while !head.ends_with(b"\r\n\r\n") {
                if socket.read_exact(&mut byte).await.is_err() || head.len() > 8192 {
                    return;
                }
                head.push(byte[0]);
            }
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-length: 999999999\r\nconnection: close\r\n\r\ntiny",
                )
                .await
                .unwrap();
            // Hold the socket past the client's upfront refusal
            // so no early-EOF error can mask the declared-length
            // refusal (aborted below; never actually waited out).
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let lying = client
            .get(format!("{raw_base}/lying"))
            .send()
            .await
            .unwrap();
        assert_eq!(lying.content_length(), Some(999_999_999));
        let err = read_bounded_ha_body(lying, 64, "test")
            .await
            .expect_err("lying length must refuse");
        assert!(err.contains("too large"), "{err}");
        assert!(err.contains("999999999"), "{err}");
        raw_serve.abort();
        // ... while a lengthless chunked stream accumulates to
        // the cap, then refuses.
        async fn streamed() -> impl axum::response::IntoResponse {
            let chunks = futures_util::stream::iter(
                (0..65).map(|_| Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"x"))),
            );
            axum::body::Body::from_stream(chunks)
        }
        let app = axum::Router::new().route("/streamed", axum::routing::get(streamed));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let serve = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let streamed = client.get(format!("{base}/streamed")).send().await.unwrap();
        assert_eq!(streamed.content_length(), None);
        let err = read_bounded_ha_body(streamed, 64, "test")
            .await
            .expect_err("stream past cap must refuse");
        assert!(err.contains("too large"), "{err}");
        serve.abort();
        // Under-cap bodies pass through byte-identical.
        let small = axum::http::Response::builder()
            .body(reqwest::Body::from("exact-bytes"))
            .unwrap();
        let bytes = read_bounded_ha_body(reqwest::Response::from(small), 64, "test")
            .await
            .unwrap();
        assert_eq!(bytes, b"exact-bytes");
    }

    /// Loopback lease mock answering one fixed status + body.
    async fn spawn_lease_body_server(
        status: axum::http::StatusCode,
        body: Vec<u8>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let app = axum::Router::new().route(
            "/api/v1/ha/lease",
            axum::routing::get(move || async move {
                (
                    status,
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    body.clone(),
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let serve = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let probe = reqwest::Client::new();
        for _ in 0..50 {
            if probe
                .get(format!("{base}/api/v1/ha/lease"))
                .send()
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        (base, serve)
    }

    // Multi-thread: same blocking-transport reasoning as above.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_backend_refuses_oversized_lease_body() {
        let (base, serve) = spawn_lease_body_server(
            axum::http::StatusCode::OK,
            vec![b'x'; MAX_HA_HTTP_BYTES + 1],
        )
        .await;
        let backend = HttpHaBackend::new(&base, None);
        let err = backend.load_lease().expect_err("oversized body must fail");
        assert!(err.contains("too large"), "{err}");
        serve.abort();
    }

    // Multi-thread: same blocking-transport reasoning as above.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_backend_bounds_error_bodies() {
        // 1 MiB of sentinel behind a 500: the error must stay
        // short and sentinel-free instead of slurping the body.
        let mut body = vec![b'S', b'E', b'N', b'T', b'I', b'N', b'E', b'L'];
        body.resize(1024 * 1024, b'p');
        let (base, serve) =
            spawn_lease_body_server(axum::http::StatusCode::INTERNAL_SERVER_ERROR, body).await;
        let backend = HttpHaBackend::new(&base, None);
        let err = backend.load_lease().expect_err("500 must fail");
        assert!(err.contains("HTTP 500"), "{err}");
        assert!(!err.contains("SENTINEL"), "{err}");
        assert!(err.len() < 2000, "{err}");
        serve.abort();
    }

    #[test]
    fn checkpoint_refuses_non_regular_files_and_missing_is_none() {
        let dir = std::env::temp_dir().join(format!(
            "runner-ha-state-{}-{}",
            std::process::id(),
            unix_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // Missing stays the normal empty case.
        let missing: Option<serde_json::Value> = load_json(&dir.join("absent.json")).unwrap();
        assert!(missing.is_none());
        // A directory at the checkpoint path fails closed.
        let nested = dir.join("nested.json");
        std::fs::create_dir_all(&nested).unwrap();
        let err = load_json::<serde_json::Value>(&nested).expect_err("dir must refuse");
        assert!(err.contains("non-regular"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn checkpoint_and_wal_refuse_symlinks() {
        let dir = std::env::temp_dir().join(format!(
            "runner-ha-link-{}-{}",
            std::process::id(),
            unix_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let real = dir.join("real.json");
        std::fs::write(&real, "{}").unwrap();
        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = load_json::<serde_json::Value>(&link).expect_err("link must refuse");
        assert!(err.contains("symlink"), "{err}");
        // A symlinked wal.jsonl refuses both append and compact.
        let wal = dir.join("wal.jsonl");
        std::os::unix::fs::symlink(&real, &wal).unwrap();
        let err = append_wal(&dir, "envelope.json", 1).expect_err("link must refuse");
        assert!(err.contains("symlink"), "{err}");
        let err = compact_wal(&dir, 1).expect_err("link must refuse");
        assert!(err.contains("symlink"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn wal_jsonl_is_created_and_enforced_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!(
            "runner-ha-wal-{}-{}",
            std::process::id(),
            unix_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        append_wal(&dir, "envelope.json", 1).unwrap();
        let mode = std::fs::metadata(dir.join("wal.jsonl"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "fresh wal mode {mode:o}");
        // A pre-existing group-readable WAL is tightened on append.
        std::fs::set_permissions(
            dir.join("wal.jsonl"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        append_wal(&dir, "envelope.json", 2).unwrap();
        let mode = std::fs::metadata(dir.join("wal.jsonl"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "enforced wal mode {mode:o}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

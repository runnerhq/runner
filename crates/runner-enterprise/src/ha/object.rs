//! Compare-and-swap object backend for HA checkpoints.
//!
//! [`ObjectCasHaBackend`] stores the HA envelope (lease + snapshot
//! pair) as one versioned object and commits it
//! with etag-conditional writes, so a stale or fenced primary can
//! never silently clobber the live checkpoint. Transports:
//!
//! * [`MemoryObjectStore`] — in-process map for tests and `super::sim`,
//! * [`FileObjectStore`] — directory-backed objects with a lock-guarded
//!   read-check-write, no daemon,
//! * [`HttpObjectStore`] — generic HTTPS conditional-object endpoint
//!   (GET + `If-Match` PUT) with an HMAC request signature. This
//!   speaks no vendor protocol: any endpoint honoring ETag/`412`
//!   semantics and the `Runner-Object` signature below qualifies.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use super::{
    gate_holder, sync_dir, unix_ms, CoordinatorSnapshot, HaBackend, HaEnvelope, HaLease, HaReject,
};

/// One versioned object: raw bytes plus the opaque etag the next
/// conditional write must present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectVersion {
    pub bytes: Vec<u8>,
    pub etag: String,
}

/// Conditional-write outcome: won, lost the race, or transport failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectCasError {
    PreconditionFailed,
    Transport(String),
}

/// Minimal conditional object surface. `None` etag means
/// create-only (`If-None-Match: *`); `Some` must match the current
/// etag exactly or the write loses with [`ObjectCasError::PreconditionFailed`].
pub trait ObjectStore: Send {
    fn get(&self, key: &str) -> Result<Option<ObjectVersion>, String>;
    fn put_if_match(
        &self,
        key: &str,
        bytes: &[u8],
        etag: Option<&str>,
    ) -> Result<String, ObjectCasError>;
}

/// Object keys are relative `key` paths (`envelope.json`,
/// `ha/envelope.json`): never absolute, never parent-escaping, never
/// backslashed, never control-bearing.
pub fn valid_object_key(key: &str) -> bool {
    let key = key.trim();
    if key.is_empty() || key.len() > 256 {
        return false;
    }
    if key.starts_with('/') || key.contains('\\') || key.contains("..") {
        return false;
    }
    !key.chars().any(|c| c.is_control())
}

fn next_etag(current: Option<&str>) -> String {
    let rev = current
        .and_then(|etag| etag.strip_prefix('v'))
        .and_then(|rev| rev.parse::<u64>().ok())
        .unwrap_or(0);
    format!("v{}", rev.saturating_add(1))
}

/// In-process object map. Clones share the objects; [`MemoryObjectStore::fork`]
/// deep-copies them so `super::sim` can split-brain deterministically.
#[derive(Debug, Default)]
pub struct MemoryObjectStore {
    objects: Arc<Mutex<HashMap<String, ObjectVersion>>>,
}

impl MemoryObjectStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn fork(&self) -> Self {
        let objects = self
            .objects
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone();
        Self {
            objects: Arc::new(Mutex::new(objects)),
        }
    }
}

impl Clone for MemoryObjectStore {
    fn clone(&self) -> Self {
        Self {
            objects: Arc::clone(&self.objects),
        }
    }
}

impl ObjectStore for MemoryObjectStore {
    fn get(&self, key: &str) -> Result<Option<ObjectVersion>, String> {
        if !valid_object_key(key) {
            return Err(format!("ha object key rejected: {key:?}"));
        }
        Ok(self
            .objects
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .get(key.trim())
            .cloned())
    }

    fn put_if_match(
        &self,
        key: &str,
        bytes: &[u8],
        etag: Option<&str>,
    ) -> Result<String, ObjectCasError> {
        if !valid_object_key(key) {
            return Err(ObjectCasError::Transport(format!(
                "ha object key rejected: {key:?}"
            )));
        }
        let mut objects = self
            .objects
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let current = objects.get(key.trim());
        let basis_ok = match (current, etag) {
            (None, None) => true,
            (Some(version), Some(presented)) => version.etag == presented,
            _ => false,
        };
        if !basis_ok {
            return Err(ObjectCasError::PreconditionFailed);
        }
        let etag = next_etag(current.map(|version| version.etag.as_str()));
        objects.insert(
            key.trim().to_string(),
            ObjectVersion {
                bytes: bytes.to_vec(),
                etag: etag.clone(),
            },
        );
        Ok(etag)
    }
}

/// Directory-backed objects: `<dir>/<key>` plus a `<key>.etag`
/// sidecar, committed under an exclusive file lock with atomic
/// rename + directory fsync. Nested keys create parent dirs.
#[derive(Debug, Clone)]
pub struct FileObjectStore {
    dir: PathBuf,
}

impl FileObjectStore {
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, String> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir).map_err(|err| format!("ha object dir: {err}"))?;
        Ok(Self { dir })
    }

    fn object_path(&self, key: &str) -> Result<PathBuf, String> {
        if !valid_object_key(key) {
            return Err(format!("ha object key rejected: {key:?}"));
        }
        Ok(self.dir.join(key.trim()))
    }

    fn etag_path(&self, key: &str) -> Result<PathBuf, String> {
        let object = self.object_path(key)?;
        Ok(PathBuf::from(format!("{}.etag", object.display())))
    }

    /// Guard path for one key's read-check-write section, shared by
    /// `get` and `put_if_match` so readers and writers serialize.
    fn cas_lock_path(&self, key: &str) -> Result<PathBuf, String> {
        let object = self.object_path(key)?;
        Ok(runner_core::auth::store::lock_path_for(
            &object.with_extension("object-lock"),
        ))
    }

    /// Basis read for lock holders. `put_if_match` (which already
    /// holds the CAS lock) must use this, never the locking `get`,
    /// or it self-deadlocks re-acquiring `StoreLock`.
    fn get_unlocked(&self, key: &str) -> Result<Option<ObjectVersion>, String> {
        let object = self.object_path(key)?;
        let etag_path = self.etag_path(key)?;
        reject_object_symlink(&object, key)?;
        reject_object_symlink(&etag_path, key)?;
        if !object.is_file() {
            return Ok(None);
        }
        let bytes = std::fs::read(&object)
            .map_err(|err| format!("ha object read {}: {err}", key.trim()))?;
        // Operator-placed files carry no sidecar: derive a stable
        // etag so they stay conditionally writable.
        let etag = match std::fs::read_to_string(self.etag_path(key)?) {
            Ok(text) if !text.trim().is_empty() => text.trim().to_string(),
            _ => format!("v0-{}", bytes.len()),
        };
        Ok(Some(ObjectVersion { bytes, etag }))
    }
}

/// Refuse symlinks on object and `.etag` paths: a swapped
/// sidecar fails closed instead of steering a CAS read or write
/// off-directory. Missing paths stay the caller's normal `None`.
fn reject_object_symlink(path: &Path, key: &str) -> Result<(), String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(format!("ha object stat {}: {err}", key.trim())),
    };
    if meta.file_type().is_symlink() {
        return Err(format!("ha object symlink refused: {}", path.display()));
    }
    Ok(())
}

impl ObjectStore for FileObjectStore {
    fn get(&self, key: &str) -> Result<Option<ObjectVersion>, String> {
        // Linearizable read under the writer's lock: a concurrent
        // `put_if_match` can never interleave between the object
        // and `.etag` reads to pair new bytes with a stale etag.
        let lock_path = self.cas_lock_path(key)?;
        let _held = runner_core::auth::store::StoreLock::acquire(&lock_path)
            .map_err(|err| format!("ha object lock: {err}"))?;
        self.get_unlocked(key)
    }

    fn put_if_match(
        &self,
        key: &str,
        bytes: &[u8],
        etag: Option<&str>,
    ) -> Result<String, ObjectCasError> {
        let object = self.object_path(key).map_err(ObjectCasError::Transport)?;
        let etag_path = self.etag_path(key).map_err(ObjectCasError::Transport)?;
        if let Some(parent) = object.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| ObjectCasError::Transport(format!("ha object dir: {err}")))?;
        }
        // The CAS read-check-write is one locked section; the
        // coordinator's own `lock_exclusive` stays the default
        // no-lock because this CAS is the cross-process lock.
        let lock_path = self.cas_lock_path(key).map_err(ObjectCasError::Transport)?;
        let _held = runner_core::auth::store::StoreLock::acquire(&lock_path)
            .map_err(|err| ObjectCasError::Transport(format!("ha object lock: {err}")))?;
        // Guard the write paths explicitly (the basis read below
        // re-guards): a swapped link must fail the CAS, not steer it.
        reject_object_symlink(&object, key).map_err(ObjectCasError::Transport)?;
        reject_object_symlink(&etag_path, key).map_err(ObjectCasError::Transport)?;
        let current = self.get_unlocked(key).map_err(ObjectCasError::Transport)?;
        let basis_ok = match (current.as_ref(), etag) {
            (None, None) => true,
            (Some(version), Some(presented)) => version.etag == presented,
            _ => false,
        };
        if !basis_ok {
            return Err(ObjectCasError::PreconditionFailed);
        }
        let next = next_etag(current.as_ref().map(|version| version.etag.as_str()));
        runner_core::auth::store::atomic_private_write(&object, bytes)
            .map_err(|err| ObjectCasError::Transport(format!("ha object write: {err}")))?;
        runner_core::auth::store::atomic_private_write(&etag_path, next.as_bytes())
            .map_err(|err| ObjectCasError::Transport(format!("ha object etag write: {err}")))?;
        if let Some(parent) = object.parent() {
            sync_dir(parent).map_err(ObjectCasError::Transport)?;
        }
        sync_dir(&self.dir).map_err(ObjectCasError::Transport)?;
        Ok(next)
    }
}

/// HA checkpoint over one CAS object. Every store reads the basis,
/// runs the holder gate, and commits the whole envelope in one
/// conditional write; a lost race re-reads, classifies the conflict
/// with its [`HaReject`] type intact, and retries exactly once when
/// the winner is a same-holder write.
pub struct ObjectCasHaBackend<S: ObjectStore> {
    store: S,
    key: String,
    pending_conflict: Mutex<Option<HaReject>>,
}

impl<S: ObjectStore> ObjectCasHaBackend<S> {
    pub fn new(store: S, key: &str) -> Result<Self, String> {
        if !valid_object_key(key) {
            return Err(format!("ha object key rejected: {key:?}"));
        }
        Ok(Self {
            store,
            key: key.trim().to_string(),
            pending_conflict: Mutex::new(None),
        })
    }

    fn conflicts(&self) -> std::sync::MutexGuard<'_, Option<HaReject>> {
        self.pending_conflict
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Current envelope plus its CAS basis. A torn object fails
    /// closed here: every mutation path re-reads before writing.
    fn read_envelope(&self) -> Result<Option<(HaEnvelope, String)>, String> {
        let Some(version) = self.store.get(&self.key)? else {
            return Ok(None);
        };
        let envelope: HaEnvelope = serde_json::from_slice(&version.bytes)
            .map_err(|err| format!("ha object decode {}: {err}", self.key))?;
        Ok(Some((envelope, version.etag)))
    }

    fn fail(&self, reject: HaReject) -> String {
        let message = reject.message();
        *self.conflicts() = Some(reject);
        message
    }

    fn cas_write(&self, lease: &HaLease, snapshot: &CoordinatorSnapshot) -> Result<(), String> {
        // A new op supersedes any earlier conflict.
        *self.conflicts() = None;
        let envelope = HaEnvelope {
            lease: lease.clone(),
            snapshot: snapshot.clone(),
        };
        let bytes =
            serde_json::to_vec(&envelope).map_err(|err| format!("ha object encode: {err}"))?;
        for _ in 0..2 {
            let basis = self.read_envelope()?;
            let basis_lease = basis.as_ref().map(|(env, _)| &env.lease);
            let basis_etag = basis.as_ref().map(|(_, etag)| etag.as_str());
            if let Err(reject) = gate_holder(basis_lease, lease) {
                return Err(self.fail(reject));
            }
            match self.store.put_if_match(&self.key, &bytes, basis_etag) {
                Ok(_) => return Ok(()),
                Err(ObjectCasError::PreconditionFailed) => {
                    // Lost a race: classify against the fresh
                    // winner. A gate pass means a same-holder
                    // write won, so the loop retries once.
                    let fresh = self.read_envelope()?;
                    if let Some((fresh_env, _)) = fresh.as_ref() {
                        if let Err(reject) = gate_holder(Some(&fresh_env.lease), lease) {
                            return Err(self.fail(reject));
                        }
                    }
                }
                Err(ObjectCasError::Transport(err)) => return Err(err),
            }
        }
        Err("ha object cas lost twice".to_string())
    }
}

impl<S: ObjectStore> HaBackend for ObjectCasHaBackend<S> {
    fn load_lease(&self) -> Result<Option<HaLease>, String> {
        Ok(self.read_envelope()?.map(|(env, _)| env.lease))
    }

    fn store_lease(&mut self, lease: &HaLease) -> Result<(), String> {
        let snapshot = self
            .read_envelope()?
            .map(|(env, _)| env.snapshot)
            .unwrap_or_default();
        self.cas_write(lease, &snapshot)
    }

    fn load_snapshot(&self) -> Result<Option<CoordinatorSnapshot>, String> {
        Ok(self.read_envelope()?.map(|(env, _)| env.snapshot))
    }

    fn store_snapshot(&mut self, snapshot: &CoordinatorSnapshot) -> Result<(), String> {
        let lease = self
            .read_envelope()?
            .map(|(env, _)| env.lease)
            .unwrap_or_default();
        self.cas_write(&lease, snapshot)
    }

    /// One conditional write for the whole pair: the default two
    /// half-writes would let a foreign commit interleave and would
    /// double every renewal's round trips.
    fn store_all(&mut self, lease: &HaLease, snapshot: &CoordinatorSnapshot) -> Result<(), String> {
        self.cas_write(lease, snapshot)
    }

    fn take_conflict(&mut self) -> Option<HaReject> {
        self.conflicts().take()
    }
}

/// Canonical-request fields for the object-endpoint HMAC.
/// `host` is the URL authority (`host:port`), `path` the absolute
/// object path, `timestamp` the millisecond wall clock the client
/// also sends as `x-object-timestamp`.
pub struct ObjectAuthInput<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub region: &'a str,
    pub if_match: Option<&'a str>,
    pub body: &'a [u8],
    pub timestamp: &'a str,
}

/// Canonical-request HMAC for the object endpoint. The secret never
/// leaves this function.
pub fn object_auth_signature(secret: &str, input: &ObjectAuthInput) -> String {
    use base64::Engine as _;
    use hmac::Mac as _;
    use sha2::Digest as _;
    let body_hash =
        base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(input.body));
    let canonical = format!(
        "{}\n{}\n{}\n{}\n{}\n{body_hash}\n{}",
        input.method,
        input.host,
        input.path,
        input.region,
        input.if_match.unwrap_or(""),
        input.timestamp,
    );
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes())
        .expect("hmac accepts any key size");
    mac.update(canonical.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes())
}

/// `Authorization` header value pairing the access id with the
/// canonical-request signature.
pub fn object_auth_header(access: &str, secret: &str, input: &ObjectAuthInput) -> String {
    let signature = object_auth_signature(secret, input);
    format!("Runner-Object {access}:{signature}")
}

/// One round trip the HTTPS worker runs for the sync object store.
enum ObjectHttpOp {
    Get {
        key: String,
    },
    Put {
        key: String,
        bytes: Vec<u8>,
        etag: Option<String>,
    },
}

enum ObjectHttpOut {
    Missing,
    Version(ObjectVersion),
    Stored(String),
}

enum ObjectHttpFail {
    PreconditionFailed,
    Transport(String),
}

struct ObjectHttpJob {
    op: ObjectHttpOp,
    respond: std::sync::mpsc::Sender<Result<ObjectHttpOut, ObjectHttpFail>>,
}

/// Generic HTTPS conditional-object endpoint. The [`ObjectStore`]
/// trait is sync while `reqwest` is async, so one tiny helper OS
/// thread owns a `current_thread` Tokio runtime and answers blocking
/// `mpsc` round trips (mirroring [`super::HttpHaBackend`]; never
/// `block_in_place`, which panics under `current_thread`).
pub struct HttpObjectStore {
    tx: std::sync::mpsc::Sender<ObjectHttpJob>,
}

impl HttpObjectStore {
    /// `bucket` is the endpoint root (`{root}/{key}` is derived);
    /// `credentials` is the `(access, secret)` HMAC pair, or `None`
    /// for endpoints that terminate auth at the network layer. Both
    /// were validated by [`super::coordinator_from_config`]; this
    /// never touches the network.
    pub fn new(bucket: &str, region: &str, credentials: Option<(String, String)>) -> Self {
        let base = bucket.trim().trim_end_matches('/').to_string();
        let region = region.trim().to_string();
        let (tx, rx) = std::sync::mpsc::channel::<ObjectHttpJob>();
        std::thread::spawn(move || {
            let client = super::build_ha_http_client();
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            while let Ok(job) = rx.recv() {
                let out = match client.as_ref() {
                    Ok(client) => runtime.block_on(object_http_round_trip(
                        client,
                        &base,
                        &region,
                        credentials.as_ref(),
                        job.op,
                    )),
                    Err(err) => Err(ObjectHttpFail::Transport(format!(
                        "ha object http client build failed: {err}"
                    ))),
                };
                let _ = job.respond.send(out);
            }
        });
        Self { tx }
    }

    fn round_trip(&self, op: ObjectHttpOp) -> Result<ObjectHttpOut, ObjectHttpFail> {
        let (respond, recv) = std::sync::mpsc::channel();
        self.tx
            .send(ObjectHttpJob { op, respond })
            .map_err(|_| ObjectHttpFail::Transport("ha object worker gone".to_string()))?;
        recv.recv()
            .map_err(|_| ObjectHttpFail::Transport("ha object worker gone".to_string()))?
    }
}

impl ObjectStore for HttpObjectStore {
    fn get(&self, key: &str) -> Result<Option<ObjectVersion>, String> {
        if !valid_object_key(key) {
            return Err(format!("ha object key rejected: {key:?}"));
        }
        match self.round_trip(ObjectHttpOp::Get {
            key: key.trim().to_string(),
        }) {
            Ok(ObjectHttpOut::Version(version)) => Ok(Some(version)),
            Ok(ObjectHttpOut::Missing) => Ok(None),
            Ok(ObjectHttpOut::Stored(_)) => Err("ha object GET misrouted".to_string()),
            Err(ObjectHttpFail::PreconditionFailed) => {
                Err("ha object GET precondition failed".to_string())
            }
            Err(ObjectHttpFail::Transport(err)) => Err(err),
        }
    }

    fn put_if_match(
        &self,
        key: &str,
        bytes: &[u8],
        etag: Option<&str>,
    ) -> Result<String, ObjectCasError> {
        if !valid_object_key(key) {
            return Err(ObjectCasError::Transport(format!(
                "ha object key rejected: {key:?}"
            )));
        }
        match self.round_trip(ObjectHttpOp::Put {
            key: key.trim().to_string(),
            bytes: bytes.to_vec(),
            etag: etag.map(str::to_string),
        }) {
            Ok(ObjectHttpOut::Stored(etag)) => Ok(etag),
            Ok(_) => Err(ObjectCasError::Transport(
                "ha object PUT misrouted".to_string(),
            )),
            Err(ObjectHttpFail::PreconditionFailed) => Err(ObjectCasError::PreconditionFailed),
            Err(ObjectHttpFail::Transport(err)) => Err(ObjectCasError::Transport(err)),
        }
    }
}

fn unquote_etag(raw: &str) -> String {
    raw.trim().trim_matches('"').to_string()
}

async fn object_http_round_trip(
    client: &reqwest::Client,
    base: &str,
    region: &str,
    credentials: Option<&(String, String)>,
    op: ObjectHttpOp,
) -> Result<ObjectHttpOut, ObjectHttpFail> {
    let transport = |what: &str, err: reqwest::Error| {
        ObjectHttpFail::Transport(format!("ha object {what}: {err}"))
    };
    let key = match &op {
        ObjectHttpOp::Get { key } | ObjectHttpOp::Put { key, .. } => key.clone(),
    };
    let url = format!("{base}/{key}");
    let parsed =
        reqwest::Url::parse(&url).map_err(|err| ObjectHttpFail::Transport(err.to_string()))?;
    let host = match (parsed.host_str(), parsed.port_or_known_default()) {
        (Some(host), Some(port)) => format!("{host}:{port}"),
        (Some(host), None) => host.to_string(),
        _ => {
            return Err(ObjectHttpFail::Transport(
                "ha object URL has no host".to_string(),
            ))
        }
    };
    let path = parsed.path().to_string();
    let timestamp = unix_ms().to_string();
    let mut request = match &op {
        ObjectHttpOp::Get { .. } => client.get(&url),
        ObjectHttpOp::Put { bytes, etag, .. } => {
            let mut request = client
                .put(&url)
                .header("content-type", "application/json")
                .body(bytes.clone());
            match etag {
                Some(etag) => {
                    request = request.header("if-match", format!("\"{etag}\""));
                }
                None => {
                    request = request.header("if-none-match", "*");
                }
            }
            request
        }
    };
    if let Some((access, secret)) = credentials {
        let if_match = match &op {
            ObjectHttpOp::Put {
                etag: Some(etag), ..
            } => Some(format!("\"{etag}\"")),
            ObjectHttpOp::Put { .. } => Some("*".to_string()),
            ObjectHttpOp::Get { .. } => None,
        };
        let body = match &op {
            ObjectHttpOp::Put { bytes, .. } => bytes.as_slice(),
            ObjectHttpOp::Get { .. } => &[][..],
        };
        let method = match &op {
            ObjectHttpOp::Get { .. } => "GET",
            ObjectHttpOp::Put { .. } => "PUT",
        };
        let header = object_auth_header(
            access,
            secret,
            &ObjectAuthInput {
                method,
                host: &host,
                path: &path,
                region,
                if_match: if_match.as_deref(),
                body,
                timestamp: &timestamp,
            },
        );
        request = request
            .header("authorization", header)
            .header("x-object-timestamp", timestamp);
    }
    let response = request.send().await.map_err(|err| match &op {
        ObjectHttpOp::Get { .. } => transport("GET", err),
        ObjectHttpOp::Put { .. } => transport("PUT", err),
    })?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(ObjectHttpOut::Missing);
    }
    if status == reqwest::StatusCode::PRECONDITION_FAILED {
        return Err(ObjectHttpFail::PreconditionFailed);
    }
    if !status.is_success() {
        let what = match &op {
            ObjectHttpOp::Get { .. } => "GET",
            ObjectHttpOp::Put { .. } => "PUT",
        };
        return Err(ObjectHttpFail::Transport(format!(
            "ha object {what} {url}: HTTP {status}"
        )));
    }
    let raw_etag = response
        .headers()
        .get("etag")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    // Weak comparison is unsound for CAS: reject `W/` etags
    // fail-closed per RFC 9110 §13.1.1 instead of stripping the
    // prefix into a pseudo-strong tag.
    if raw_etag.trim().starts_with("W/") {
        return Err(ObjectHttpFail::Transport(
            "ha object response carried weak etag".to_string(),
        ));
    }
    let etag = unquote_etag(raw_etag);
    if etag.is_empty() {
        return Err(ObjectHttpFail::Transport(
            "ha object response missing etag".to_string(),
        ));
    }
    match op {
        ObjectHttpOp::Get { .. } => {
            let bytes =
                super::read_bounded_ha_body(response, super::MAX_HA_HTTP_BYTES, "object GET")
                    .await
                    .map_err(ObjectHttpFail::Transport)?;
            Ok(ObjectHttpOut::Version(ObjectVersion { bytes, etag }))
        }
        ObjectHttpOp::Put { .. } => Ok(ObjectHttpOut::Stored(etag)),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum::response::IntoResponse as _;

    use super::super::HaRole;
    use super::*;

    fn lease(term: u64, holder: &str, role: HaRole) -> HaLease {
        HaLease {
            term,
            holder_id: holder.to_string(),
            role,
            leased_until_ms: 9_999_999,
        }
    }

    #[test]
    fn valid_object_key_table() {
        assert!(valid_object_key("envelope.json"));
        assert!(valid_object_key("ha/envelope.json"));
        assert!(!valid_object_key(""));
        assert!(!valid_object_key("   "));
        assert!(!valid_object_key("/abs/path.json"));
        assert!(!valid_object_key("../escape.json"));
        assert!(!valid_object_key("ha/../../escape.json"));
        assert!(!valid_object_key("back\\slash.json"));
        assert!(!valid_object_key("ctrl\t.json"));
        assert!(!valid_object_key(&"k".repeat(257)));
    }

    #[test]
    fn memory_store_cas_round_trip_and_fork() {
        let store = MemoryObjectStore::new();
        assert!(store.get("missing.json").unwrap().is_none());
        let v1 = store.put_if_match("k.json", b"one", None).unwrap();
        assert_eq!(v1, "v1");
        // Create-only loses once the object exists.
        assert_eq!(
            store.put_if_match("k.json", b"two", None),
            Err(ObjectCasError::PreconditionFailed)
        );
        // Stale etag loses.
        assert_eq!(
            store.put_if_match("k.json", b"two", Some("v0")),
            Err(ObjectCasError::PreconditionFailed)
        );
        let v2 = store.put_if_match("k.json", b"two", Some(&v1)).unwrap();
        assert_eq!(v2, "v2");
        let version = store.get("k.json").unwrap().unwrap();
        assert_eq!(version.bytes, b"two");
        assert_eq!(version.etag, "v2");
        // A fork diverges without disturbing the original.
        let fork = store.fork();
        fork.put_if_match("k.json", b"fork", Some("v2")).unwrap();
        assert_eq!(store.get("k.json").unwrap().unwrap().bytes, b"two");
        assert_eq!(fork.get("k.json").unwrap().unwrap().bytes, b"fork");
    }

    #[test]
    fn file_store_cas_round_trip_nested_and_operator_file() {
        let dir = std::env::temp_dir().join(format!(
            "runner-ha-obj-{}-{}",
            std::process::id(),
            unix_ms()
        ));
        let store = FileObjectStore::open(&dir).unwrap();
        // Nested keys create parent dirs.
        let v1 = store
            .put_if_match("ha/envelope.json", b"one", None)
            .unwrap();
        assert_eq!(v1, "v1");
        assert!(dir.join("ha/envelope.json").is_file());
        assert!(dir.join("ha/envelope.json.etag").is_file());
        // A second handle racing on a stale etag loses.
        let rival = FileObjectStore::open(&dir).unwrap();
        rival
            .put_if_match("ha/envelope.json", b"rival", Some(&v1))
            .unwrap();
        assert_eq!(
            store.put_if_match("ha/envelope.json", b"stale", Some(&v1)),
            Err(ObjectCasError::PreconditionFailed)
        );
        // Operator-placed files without a sidecar stay writable.
        std::fs::write(dir.join("plain.json"), b"operator").unwrap();
        let plain = store.get("plain.json").unwrap().unwrap();
        assert_eq!(plain.bytes, b"operator");
        let bumped = store
            .put_if_match("plain.json", b"operator-2", Some(&plain.etag))
            .unwrap();
        assert_ne!(bumped, plain.etag);
        assert_eq!(
            store.put_if_match("plain.json", b"x", Some(&plain.etag)),
            Err(ObjectCasError::PreconditionFailed)
        );
        // Parent escape never becomes a path.
        assert!(store.get("../escape.json").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backend_over_memory_gates_conflicts_and_torn_objects() {
        let store = MemoryObjectStore::new();
        let mut backend = ObjectCasHaBackend::new(store.clone(), "envelope.json").unwrap();
        assert!(ObjectCasHaBackend::new(store.clone(), "../evil.json").is_err());
        backend.store_lease(&lease(1, "a", HaRole::Active)).unwrap();
        assert_eq!(backend.load_lease().unwrap().unwrap().holder_id, "a");
        // Stale and foreign writes keep their reject types.
        assert!(backend.store_lease(&lease(0, "a", HaRole::Active)).is_err());
        assert_eq!(
            backend.take_conflict(),
            Some(HaReject::StaleTerm { have: 1, got: 0 })
        );
        assert!(backend.store_lease(&lease(1, "b", HaRole::Active)).is_err());
        assert_eq!(
            backend.take_conflict(),
            Some(HaReject::ForeignHolder {
                holder: "a".to_string()
            })
        );
        // A torn object fails closed with a decode error, never a panic.
        let basis = store.get("envelope.json").unwrap().unwrap();
        store
            .put_if_match("envelope.json", b"{torn", Some(&basis.etag))
            .unwrap();
        let err = backend.load_lease().expect_err("torn fails");
        assert!(err.contains("decode"), "{err}");
        assert_eq!(backend.take_conflict(), None);
        // A fresh conditional write heals the object.
        let basis = store.get("envelope.json").unwrap().unwrap();
        let healed = serde_json::to_vec(&HaEnvelope {
            lease: lease(2, "b", HaRole::Active),
            snapshot: CoordinatorSnapshot::default(),
        })
        .unwrap();
        store
            .put_if_match("envelope.json", &healed, Some(&basis.etag))
            .unwrap();
        assert_eq!(backend.load_lease().unwrap().unwrap().term, 2);
    }

    #[test]
    fn object_auth_signature_is_stable_and_sensitive() {
        fn input<'a>(
            method: &'a str,
            host: &'a str,
            path: &'a str,
            region: &'a str,
            if_match: Option<&'a str>,
            body: &'a [u8],
            timestamp: &'a str,
        ) -> ObjectAuthInput<'a> {
            ObjectAuthInput {
                method,
                host,
                path,
                region,
                if_match,
                body,
                timestamp,
            }
        }
        let base_input = input(
            "PUT",
            "objects.test:443",
            "/envelope.json",
            "home",
            Some("\"v1\""),
            b"body",
            "1700000000000",
        );
        let base = object_auth_signature("secret", &base_input);
        assert_eq!(base.len(), 44);
        let same = object_auth_signature("secret", &base_input);
        assert_eq!(base, same);
        // Every canonical field avalanches the signature.
        let variants = [
            ("other", base_input.method, base_input.host, base_input.path),
            ("secret", "GET", base_input.host, base_input.path),
            (
                "secret",
                base_input.method,
                "evil.test:443",
                base_input.path,
            ),
            ("secret", base_input.method, base_input.host, "/other.json"),
        ];
        for (secret, method, host, path) in variants {
            let variant = object_auth_signature(
                secret,
                &input(
                    method,
                    host,
                    path,
                    "home",
                    Some("\"v1\""),
                    b"body",
                    "1700000000000",
                ),
            );
            assert_ne!(base, variant);
        }
        for variant in [
            object_auth_signature(
                "secret",
                &input(
                    "PUT",
                    "objects.test:443",
                    "/envelope.json",
                    "away",
                    Some("\"v1\""),
                    b"body",
                    "1700000000000",
                ),
            ),
            object_auth_signature(
                "secret",
                &input(
                    "PUT",
                    "objects.test:443",
                    "/envelope.json",
                    "home",
                    Some("\"v2\""),
                    b"body",
                    "1700000000000",
                ),
            ),
            object_auth_signature(
                "secret",
                &input(
                    "PUT",
                    "objects.test:443",
                    "/envelope.json",
                    "home",
                    Some("\"v1\""),
                    b"body!",
                    "1700000000000",
                ),
            ),
            object_auth_signature(
                "secret",
                &input(
                    "PUT",
                    "objects.test:443",
                    "/envelope.json",
                    "home",
                    Some("\"v1\""),
                    b"body",
                    "1700000000001",
                ),
            ),
        ] {
            assert_ne!(base, variant);
        }
        let header = object_auth_header("access", "secret", &base_input);
        assert!(header.starts_with("Runner-Object access:"), "{header}");
        assert!(!header.contains("secret"));
    }

    struct ObjectServer {
        objects: Mutex<HashMap<String, (Vec<u8>, u64)>>,
        /// (access, secret, region) the server verifies, if any.
        auth: Option<(String, String, String)>,
        /// Emit `W/"vN"` weak etags instead of strong ones.
        weak_etag: bool,
    }

    fn check_auth(
        state: &ObjectServer,
        headers: &axum::http::HeaderMap,
        method: &str,
        key: &str,
        if_match: Option<&str>,
        body: &[u8],
    ) -> bool {
        let Some((access, secret, region)) = state.auth.as_ref() else {
            return true;
        };
        let header = headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        let Some(presented) = header.strip_prefix("Runner-Object ") else {
            return false;
        };
        let (presented_access, presented_sig) = match presented.split_once(':') {
            Some(pair) => pair,
            None => return false,
        };
        if presented_access != access {
            return false;
        }
        let timestamp = headers
            .get("x-object-timestamp")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        if timestamp.is_empty() {
            return false;
        }
        let host = headers
            .get("host")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        let path = format!("/{key}");
        let expected = object_auth_signature(
            secret,
            &ObjectAuthInput {
                method,
                host,
                path: &path,
                region,
                if_match,
                body,
                timestamp,
            },
        );
        presented_sig == expected
    }

    async fn object_get(
        axum::extract::State(state): axum::extract::State<Arc<ObjectServer>>,
        axum::extract::Path(key): axum::extract::Path<String>,
        headers: axum::http::HeaderMap,
    ) -> impl axum::response::IntoResponse {
        if !check_auth(&state, &headers, "GET", &key, None, &[]) {
            return (axum::http::StatusCode::UNAUTHORIZED, "unauthorized").into_response();
        }
        let objects = state.objects.lock().unwrap();
        match objects.get(&key) {
            None => axum::http::StatusCode::NOT_FOUND.into_response(),
            Some((bytes, rev)) => {
                let etag = if state.weak_etag {
                    format!("W/\"v{rev}\"")
                } else {
                    format!("\"v{rev}\"")
                };
                ([(axum::http::header::ETAG, etag)], bytes.clone()).into_response()
            }
        }
    }

    async fn object_put(
        axum::extract::State(state): axum::extract::State<Arc<ObjectServer>>,
        axum::extract::Path(key): axum::extract::Path<String>,
        headers: axum::http::HeaderMap,
        body: axum::body::Bytes,
    ) -> impl axum::response::IntoResponse {
        let if_match = headers
            .get("if-match")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let if_none = headers
            .get("if-none-match")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        if !check_auth(
            &state,
            &headers,
            "PUT",
            &key,
            if_match.as_deref().or(if_none.as_deref()),
            &body,
        ) {
            return (axum::http::StatusCode::UNAUTHORIZED, "unauthorized").into_response();
        }
        let mut objects = state.objects.lock().unwrap();
        let current = objects.get(&key).map(|(_, rev)| *rev);
        let basis_ok = match (current, if_match.as_deref(), if_none.as_deref()) {
            (None, None, Some("*")) => true,
            (Some(rev), Some(presented), _) => unquote_etag(presented) == format!("v{rev}"),
            _ => false,
        };
        if !basis_ok {
            return axum::http::StatusCode::PRECONDITION_FAILED.into_response();
        }
        let rev = current.unwrap_or(0) + 1;
        objects.insert(key, (body.to_vec(), rev));
        (
            [(axum::http::header::ETAG, format!("\"v{rev}\""))],
            axum::http::StatusCode::OK,
        )
            .into_response()
    }

    async fn spawn_object_server(
        auth: Option<(String, String, String)>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let (base, serve, _) = spawn_object_server_with(auth, false).await;
        (base, serve)
    }

    async fn spawn_object_server_with(
        auth: Option<(String, String, String)>,
        weak_etag: bool,
    ) -> (String, tokio::task::JoinHandle<()>, Arc<ObjectServer>) {
        let state = Arc::new(ObjectServer {
            objects: Mutex::new(HashMap::new()),
            auth,
            weak_etag,
        });
        // Axum 0.7 path syntax (`/:key`; braces are 0.8+).
        let app = axum::Router::new()
            .route("/:key", axum::routing::get(object_get).put(object_put))
            .with_state(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let serve = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let probe = reqwest::Client::new();
        for _ in 0..50 {
            if probe
                .get(format!("{base}/envelope.json"))
                .send()
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        (base, serve, state)
    }

    // Multi-thread: the sync object calls block one worker on
    // the transport thread while the server answers on another.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_store_round_trip_against_signed_object_server() {
        let (base, serve) = spawn_object_server(Some((
            "test-access".to_string(),
            "test-secret".to_string(),
            "test-region".to_string(),
        )))
        .await;
        let store = HttpObjectStore::new(
            &base,
            "test-region",
            Some(("test-access".to_string(), "test-secret".to_string())),
        );
        assert!(store.get("envelope.json").unwrap().is_none());
        let v1 = store.put_if_match("envelope.json", b"one", None).unwrap();
        assert_eq!(v1, "v1");
        assert_eq!(
            store.put_if_match("envelope.json", b"dup", None),
            Err(ObjectCasError::PreconditionFailed)
        );
        assert_eq!(
            store.put_if_match("envelope.json", b"stale", Some("v0")),
            Err(ObjectCasError::PreconditionFailed)
        );
        let version = store.get("envelope.json").unwrap().unwrap();
        assert_eq!(version.bytes, b"one");
        assert_eq!(version.etag, "v1");
        let v2 = store
            .put_if_match("envelope.json", b"two", Some(&v1))
            .unwrap();
        assert_eq!(v2, "v2");
        // The full backend rides the signed transport.
        let mut backend = ObjectCasHaBackend::new(store, "backend.json").unwrap();
        backend.store_lease(&lease(1, "a", HaRole::Active)).unwrap();
        assert_eq!(backend.load_lease().unwrap().unwrap().holder_id, "a");
        assert!(backend.store_lease(&lease(1, "b", HaRole::Active)).is_err());
        assert_eq!(
            backend.take_conflict(),
            Some(HaReject::ForeignHolder {
                holder: "a".to_string()
            })
        );
        // Unsigned clients are refused, never silently admitted.
        let anonymous = HttpObjectStore::new(&base, "test-region", None);
        let err = anonymous.get("envelope.json").expect_err("refused");
        assert!(err.contains("401"), "{err}");
        serve.abort();
    }

    #[derive(Clone)]
    struct ObjectRedirectTrap {
        status: axum::http::StatusCode,
        hits: Arc<std::sync::atomic::AtomicUsize>,
        authed: Arc<std::sync::atomic::AtomicUsize>,
    }

    async fn object_redirect_away(
        axum::extract::State(trap): axum::extract::State<ObjectRedirectTrap>,
    ) -> impl axum::response::IntoResponse {
        (
            trap.status,
            [(axum::http::header::LOCATION, "/evil-trap")],
            "redirect",
        )
    }

    async fn object_evil_trap(
        axum::extract::State(trap): axum::extract::State<ObjectRedirectTrap>,
        request: axum::http::Request<axum::body::Body>,
    ) -> impl axum::response::IntoResponse {
        use std::sync::atomic::Ordering;
        trap.hits.fetch_add(1, Ordering::SeqCst);
        if request.headers().contains_key("authorization")
            || request.headers().contains_key("x-object-timestamp")
        {
            trap.authed.fetch_add(1, Ordering::SeqCst);
        }
        // A valid-looking version: a client that followed the
        // redirect would succeed, so any success here is a leak.
        (
            [(axum::http::header::ETAG, "\"v1\"")],
            axum::body::Body::from("evil-bytes"),
        )
    }

    /// Loopback object mock answering `status` (302/307) redirects
    /// to `/evil-trap`; returns the root URL, the server task, and
    /// the trap landing/authed counters.
    async fn spawn_redirect_object_server(
        status: axum::http::StatusCode,
    ) -> (
        String,
        tokio::task::JoinHandle<()>,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let trap = ObjectRedirectTrap {
            status,
            hits: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            authed: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };
        // Axum 0.7 path syntax (`/:key`; braces are 0.8+).
        let app = axum::Router::new()
            .route("/:key", axum::routing::get(object_redirect_away))
            .route(
                "/evil-trap",
                axum::routing::get(object_evil_trap).post(object_evil_trap),
            )
            .with_state(trap.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let serve = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        // Readiness on the redirect itself with a no-follow
        // client: a default probe would follow the redirect into
        // the trap and pollute the counters asserted zero below.
        let probe = super::super::build_ha_http_client().unwrap();
        for _ in 0..50 {
            if probe
                .get(format!("{base}/envelope.json"))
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

    // Multi-thread: same blocking-transport reasoning as above.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_store_refuses_redirect_without_leaking_hmac() {
        use std::sync::atomic::Ordering;
        for status in [
            axum::http::StatusCode::FOUND,
            axum::http::StatusCode::TEMPORARY_REDIRECT,
        ] {
            let (base, serve, hits, authed) = spawn_redirect_object_server(status).await;
            let store = HttpObjectStore::new(
                &base,
                "test-region",
                Some(("test-access".to_string(), "test-secret".to_string())),
            );
            let err = store.get("envelope.json").expect_err("redirect must fail");
            assert!(err.contains(status.as_str()), "{status}: {err}");
            assert!(!err.contains("test-access"), "{err}");
            assert!(!err.contains("test-secret"), "{err}");
            assert_eq!(hits.load(Ordering::SeqCst), 0, "redirect followed");
            assert_eq!(authed.load(Ordering::SeqCst), 0, "hmac leaked");
            serve.abort();
        }
    }

    // Multi-thread: same blocking-transport reasoning as above.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_store_refuses_oversized_get_body() {
        let big = vec![b'g'; super::super::MAX_HA_HTTP_BYTES + 1];
        let app = axum::Router::new().route(
            "/:key",
            axum::routing::get(move || async move {
                (
                    [(axum::http::header::ETAG, "\"v1\"")],
                    axum::body::Body::from(big.clone()),
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let serve = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let store = HttpObjectStore::new(&base, "test-region", None);
        let err = store.get("big.json").expect_err("oversized body must fail");
        assert!(err.contains("too large"), "{err}");
        serve.abort();
    }

    #[cfg(unix)]
    #[test]
    fn file_store_refuses_symlinked_object_and_etag() {
        let dir = std::env::temp_dir().join(format!(
            "runner-ha-objlink-{}-{}",
            std::process::id(),
            unix_ms()
        ));
        let store = FileObjectStore::open(&dir).unwrap();
        // Missing stays the normal `None`.
        assert!(store.get("absent.json").unwrap().is_none());
        store.put_if_match("linked.json", b"one", None).unwrap();
        let object = dir.join("linked.json");
        let etag_path = dir.join("linked.json.etag");
        let object_backup = std::fs::read(&object).unwrap();
        let etag_backup = std::fs::read(&etag_path).unwrap();
        std::fs::write(dir.join("target.json"), b"off-directory").unwrap();
        // A symlinked object refuses reads and writes.
        std::fs::remove_file(&object).unwrap();
        std::os::unix::fs::symlink(dir.join("target.json"), &object).unwrap();
        let err = store.get("linked.json").expect_err("link must refuse");
        assert!(err.contains("symlink"), "{err}");
        let err = store
            .put_if_match("linked.json", b"two", Some("v1"))
            .expect_err("link must refuse");
        assert!(
            matches!(err, ObjectCasError::Transport(ref msg) if msg.contains("symlink")),
            "{err:?}"
        );
        // Restored object, symlinked sidecar: refuses too.
        std::fs::remove_file(&object).unwrap();
        std::fs::write(&object, &object_backup).unwrap();
        std::fs::remove_file(&etag_path).unwrap();
        std::os::unix::fs::symlink(dir.join("target.json"), &etag_path).unwrap();
        let err = store.get("linked.json").expect_err("link must refuse");
        assert!(err.contains("symlink"), "{err}");
        let err = store
            .put_if_match("linked.json", b"two", Some("v1"))
            .expect_err("link must refuse");
        assert!(
            matches!(err, ObjectCasError::Transport(ref msg) if msg.contains("symlink")),
            "{err:?}"
        );
        // Restored pair works again: the guard refused the links,
        // not the key.
        std::fs::remove_file(&etag_path).unwrap();
        std::fs::write(&etag_path, &etag_backup).unwrap();
        let version = store.get("linked.json").unwrap().unwrap();
        assert_eq!(version.bytes, b"one");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Multi-thread: same blocking-transport reasoning as above.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_store_rejects_weak_etag_fail_closed() {
        let (base, serve, state) = spawn_object_server_with(None, true).await;
        state
            .objects
            .lock()
            .unwrap()
            .insert("weak.json".to_string(), (b"data".to_vec(), 1));
        let store = HttpObjectStore::new(&base, "test-region", None);
        // The mock answers `W/"v1"`: unsound for CAS, so the
        // client must fail closed instead of stripping `W/`.
        let err = store.get("weak.json").expect_err("weak etag fails closed");
        assert!(err.contains("weak etag"), "{err}");
        serve.abort();
    }
}

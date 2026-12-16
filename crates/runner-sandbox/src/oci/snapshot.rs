//! OCI rootfs snapshot cache: each pulled image unpacks once into
//! an immutable baseline, and every container provisions by
//! hardware-cloning that baseline (~0ms, shared blocks) instead of
//! re-unpacking layers. Snapshots are content-keyed by manifest
//! digest, published atomically behind a `.complete` sentinel, and
//! evicted under the same `[storage.gc]` pressure policy as blobs
//! (they rebuild locally, so they go first).

use super::cache::LayerCache;
use runner_core::auth::store::{lock_path_for, StoreLock};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Crash-debris grace for marker-less snapshots and foreign staging
/// names no publisher pid parses from. Well-formed staging reaps by
/// holder liveness (clock-free), so >1h unpacks and clock jumps
/// never delete live publishers; this grace only bounds debris no
/// liveness signal covers.
pub const STALE_SNAPSHOT_GRACE: Duration = Duration::from_secs(3600);

/// Sentinel marking a fully published snapshot (written last).
const COMPLETE_MARKER: &str = ".complete";

/// Holder pid from staging names (`{hex}.tmp.{pid}-{nanos}`);
/// foreign shapes yield `None`.
fn staging_pid(name: &str) -> Option<u32> {
    let (_, rest) = name.split_once(".tmp.")?;
    let pid: u32 = rest.split('-').next()?.parse().ok()?;
    if pid == 0 {
        None
    } else {
        Some(pid)
    }
}

/// Cross-process liveness probe for staging holders. Only a clean
/// ESRCH proves death (EPERM means alive but unpermitted);
/// unprobable pids are dead, never holders.
#[cfg(unix)]
fn pid_is_live(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    // SAFETY: kill(pid, 0) performs no action — it only probes
    // existence. pid > 0 is checked above (0 would address the
    // process group, never a holder).
    let probed = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if probed == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

/// Whether a staging entry proves a live publisher (stand down /
/// never reap). Unix decides by holder pid (clock-free, so >1h
/// unpacks and clock jumps never delete live staging); foreign
/// names — and every name off Unix — fall back to the age grace,
/// youth failing safe toward live.
fn staging_is_live_at(path: &Path, name: &str, grace: Duration, now: SystemTime) -> bool {
    match staging_pid(name) {
        Some(pid) => holder_is_live_at(path, pid, grace, now),
        None => !staging_is_older_than_at(path, grace, now),
    }
}

/// Pid-bearing staging is live by holder liveness on Unix
/// (clock-free); elsewhere only youth implies live.
#[cfg(unix)]
fn holder_is_live_at(_path: &Path, pid: u32, _grace: Duration, _now: SystemTime) -> bool {
    pid_is_live(pid)
}

/// Pid-bearing staging is live by holder liveness on Unix
/// (clock-free); elsewhere only youth implies live.
#[cfg(not(unix))]
fn holder_is_live_at(path: &Path, pid: u32, grace: Duration, now: SystemTime) -> bool {
    let _ = pid;
    !staging_is_older_than_at(path, grace, now)
}

fn staging_is_older_than_at(path: &Path, grace: Duration, now: SystemTime) -> bool {
    std::fs::metadata(path)
        .and_then(|meta| meta.modified())
        .ok()
        .map(|mtime| now.duration_since(mtime).unwrap_or_default() >= grace)
        .unwrap_or(false)
}

/// Digest hex addressed by a staging or bare entry name (`{hex}` or
/// `{hex}.tmp.…`); anything else addresses nothing.
fn digest_hex_of(name: &str) -> Option<&str> {
    let hex = name.split(".tmp.").next().unwrap_or(name);
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(hex)
}

/// Strict lease shape (`<64 hex>.<pid>.<rand>`), mirroring layer
/// acquisition; anything else is not a lease.
fn parse_lease_name(name: &str) -> Option<(String, u32)> {
    let mut parts = name.split('.');
    let (hex, pid, rand, extra) = (parts.next()?, parts.next()?, parts.next()?, parts.next());
    if extra.is_some() || rand.is_empty() {
        return None;
    }
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let pid: u32 = pid.parse().ok()?;
    if pid == 0 {
        return None;
    }
    Some((hex.to_string(), pid))
}

/// Lease-holder liveness: pid-probed on Unix (age-independent, so
/// long publishes stay protected past every grace and clock skew);
/// elsewhere a fresh mtime implies live, mirroring cache eviction.
#[cfg(unix)]
fn lease_holder_is_live(_path: &Path, pid: u32) -> bool {
    pid_is_live(pid)
}

/// Lease-holder liveness: pid-probed on Unix (age-independent, so
/// long publishes stay protected past every grace and clock skew);
/// elsewhere a fresh mtime implies live, mirroring cache eviction.
#[cfg(not(unix))]
fn lease_holder_is_live(path: &Path, pid: u32) -> bool {
    let _ = pid;
    !staging_is_older_than_at(path, super::cache::PIN_LEASE_GRACE, SystemTime::now())
}

/// Remove leftover `.tmp.old.*` swap dirs from crashed publishes
/// (symlinks never touched).
fn clear_old_swap_dirs(snapshot: &Path) {
    let Ok(entries) = std::fs::read_dir(snapshot) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(".tmp.old.") {
            continue;
        }
        if entry
            .file_type()
            .map(|kind| kind.is_symlink())
            .unwrap_or(true)
        {
            continue;
        }
        let _ = std::fs::remove_dir_all(entry.path());
    }
}

/// Best-effort directory fsync (platforms that refuse directory
/// handles simply skip it).
fn sync_dir(path: &Path) {
    if let Ok(file) = std::fs::File::open(path) {
        let _ = file.sync_all();
    }
}

/// Unpacked-image baseline store rooted at one directory.
#[derive(Debug, Clone)]
pub struct SnapshotCache {
    root: PathBuf,
    /// Layer-cache lease dir for publish holds (`None` for detached
    /// stores built with [`SnapshotCache::new`], which pin nothing).
    pin_dir: Option<PathBuf>,
}

/// Exclusively-claimed staging directory: unpack into
/// [`SnapshotStaging::path`], then [`SnapshotCache::commit_publish`]
/// installs it. The handle owns a [`super::cache::PinLease`] on the
/// snapshot digest from `begin_publish` until drop, so a concurrent
/// GC pass skips the in-publish digest instead of reaping around
/// a live publisher. Derefs to [`Path`] for ergonomic staging I/O.
#[derive(Debug)]
pub struct SnapshotStaging {
    path: PathBuf,
    _hold: Option<super::cache::PinLease>,
}

impl SnapshotStaging {
    /// The claimed staging directory.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl std::ops::Deref for SnapshotStaging {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.path
    }
}

impl AsRef<Path> for SnapshotStaging {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

/// Chain digest over config `diff_ids`: `sha256:<hex>` of the
/// newline-joined diff IDs (no trailing newline). Recorded in
/// `.complete` so a published baseline stays attributable to the
/// exact layer chain it was unpacked from.
pub fn diff_ids_chain_digest(diff_ids: &[String]) -> String {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(diff_ids.join("\n").as_bytes());
    format!("sha256:{:x}", hasher.finalize())
}

/// One complete snapshot as seen by GC: content key and publish
/// time (the `.complete` mtime) in epoch seconds. Deliberately
/// du-free: sizes resolve per eviction via [`SnapshotCache::disk_usage_bytes`],
/// so young snapshots never pay a tree walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotInfo {
    pub digest: String,
    pub published_secs: u64,
}

/// How one bundle rootfs was provisioned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProvisionOutcome {
    /// Hardware-cloned from a complete snapshot baseline.
    ClonedFromSnapshot(runner_core::fs::cow::CowTreeStats),
    /// Unpacked from layers (first provision, lost publish race, or
    /// clone fallback).
    FreshlyUnpacked,
}

impl SnapshotCache {
    /// Snapshot store rooted at an explicit directory. Detached:
    /// publishes hold no GC pin (see [`SnapshotCache::beside_layer_cache`]
    /// for the pinned production shape).
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            pin_dir: None,
        }
    }

    /// Default root: `$XDG_CACHE_HOME/runner/snapshots`, else
    /// `~/.cache/runner/snapshots` (mirrors [`LayerCache`], whose
    /// `%LOCALAPPDATA%`/`%APPDATA%` ladder applies on Windows).
    pub fn default_dir() -> PathBuf {
        #[cfg(unix)]
        {
            if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|dir| !dir.is_empty()) {
                return PathBuf::from(xdg).join("runner").join("snapshots");
            }
            if let Some(home) = std::env::var_os("HOME") {
                return PathBuf::from(home)
                    .join(".cache")
                    .join("runner")
                    .join("snapshots");
            }
            PathBuf::from(".runner-snapshots")
        }
        #[cfg(not(unix))]
        {
            for key in ["LOCALAPPDATA", "APPDATA"] {
                if let Some(dir) = std::env::var_os(key) {
                    return PathBuf::from(dir).join("runner").join("snapshots");
                }
            }
            PathBuf::from(".runner-snapshots")
        }
    }

    /// Snapshots nested inside the layer cache directory: same
    /// volume (no cross-device clones), same private permissions,
    /// and hermetic tests stay self-contained. Every layer-cache
    /// walker is name-pattern based, so the extra subdirectory is
    /// invisible to blob accounting. Publishes pin the snapshot
    /// digest in the layer cache's lease dir from `begin_publish`
    /// until the staging handle drops.
    pub fn beside_layer_cache(cache: &LayerCache) -> Self {
        Self {
            root: cache.dir().join("snapshots"),
            pin_dir: Some(cache.leases_dir()),
        }
    }

    /// Store root (created lazily by publishing, never here).
    pub fn dir(&self) -> &Path {
        &self.root
    }

    /// Snapshot directory for a manifest digest (hex-validated, so
    /// garbage digests fail closed before touching disk). Symlink
    /// entries are refused outright: a planted link must never
    /// redirect reads, clones, or deletions outside the store.
    fn snapshot_dir(&self, manifest_digest: &str) -> Result<PathBuf, String> {
        let dir = self.root.join(LayerCache::hex_of(manifest_digest)?);
        if let Ok(meta) = std::fs::symlink_metadata(&dir) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "snapshot path is a symlink, refusing: {}",
                    dir.display()
                ));
            }
        }
        Ok(dir)
    }

    /// Whether a live colocated publisher pins `hex`: a lease whose
    /// holder is alive protects its digest's staging from GC reap at
    /// any age or wall-clock skew, while crashed holders pin nothing.
    /// Detached stores (no lease dir) pin nothing.
    fn digest_has_live_holder(&self, hex: &str) -> bool {
        let Some(pin_dir) = self.pin_dir.as_deref() else {
            return false;
        };
        let Ok(entries) = std::fs::read_dir(pin_dir) else {
            return false;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some((lease_hex, pid)) = parse_lease_name(&name) {
                if lease_hex == hex && lease_holder_is_live(&entry.path(), pid) {
                    return true;
                }
            }
        }
        false
    }

    /// Baseline rootfs path for a manifest digest.
    pub fn rootfs_path(&self, manifest_digest: &str) -> Result<PathBuf, String> {
        Ok(self.snapshot_dir(manifest_digest)?.join("rootfs"))
    }

    fn complete_path(&self, manifest_digest: &str) -> Result<PathBuf, String> {
        Ok(self.snapshot_dir(manifest_digest)?.join(COMPLETE_MARKER))
    }

    /// A snapshot is usable only with its publish marker present (a
    /// bare directory is a crashed publish, never a baseline).
    /// Invalid digests simply miss.
    pub fn is_complete(&self, manifest_digest: &str) -> bool {
        self.complete_path(manifest_digest)
            .map(|marker| marker.is_file())
            .unwrap_or(false)
    }

    /// Exclusively claim a staging directory for a missing snapshot:
    /// `Some` staging handle wins the publish race, `None` means
    /// another publisher owns it (complete, or live work in flight)
    /// and the caller should provision directly instead of waiting.
    /// The claim scan holds the cross-process store lock, and holder
    /// pids — never wall-clock mtimes — decide liveness, so >1h
    /// unpacks and clock jumps never delete live staging. The handle
    /// pins the digest against GC until it drops (colocated stores
    /// only); a pin failure fails the claim loudly rather than
    /// publishing unprotected.
    pub fn begin_publish(&self, manifest_digest: &str) -> Result<Option<SnapshotStaging>, String> {
        // Validates the digest (garbage fails closed here).
        self.snapshot_dir(manifest_digest)?;
        if self.is_complete(manifest_digest) {
            return Ok(None);
        }
        std::fs::create_dir_all(&self.root)
            .map_err(|e| format!("cannot create snapshot cache {}: {e}", self.root.display()))?;
        super::cache::ensure_signpost(&self.root)?;
        // Serialize claims against concurrent publishers and GC: the
        // scan-and-claim below is atomic, and the lock releases
        // before the (long) unpack — holder pids prove liveness from
        // there on.
        let _store_guard = StoreLock::acquire(&lock_path_for(&self.root))
            .map_err(|e| format!("snapshot cache busy: {e}"))?;
        // A live publisher's staging means stand down; dead holders'
        // debris reaps here and the claim proceeds.
        let hex = LayerCache::hex_of(manifest_digest)?;
        for entry in std::fs::read_dir(&self.root)
            .map_err(|e| format!("cannot list snapshot cache {}: {e}", self.root.display()))?
        {
            let entry = entry.map_err(|e| format!("cannot list snapshot cache: {e}"))?;
            if entry
                .file_type()
                .map(|kind| kind.is_symlink())
                .unwrap_or(true)
            {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with(hex) || !name.contains(".tmp.") {
                continue;
            }
            if staging_is_live_at(
                &entry.path(),
                &name,
                STALE_SNAPSHOT_GRACE,
                SystemTime::now(),
            ) {
                return Ok(None);
            }
            let _ = std::fs::remove_dir_all(entry.path());
        }
        // Pin before staging: a pin failure must leave no stray
        // workdir behind for the next publisher to trip over (the
        // pin itself drops with the error return).
        let hold = self
            .pin_dir
            .as_ref()
            .map(|dir| super::cache::PinLease::acquire(dir, manifest_digest))
            .transpose()?;
        let staging = self.root.join(format!(
            "{hex}.tmp.{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&staging)
            .map_err(|e| format!("cannot stage snapshot {}: {e}", staging.display()))?;
        Ok(Some(SnapshotStaging {
            path: staging,
            _hold: hold,
        }))
    }

    /// Atomically install a staged rootfs and mark it complete (the
    /// marker lands only after the rename, so readers never see a
    /// torn baseline). The previous baseline — when a crashed publish
    /// left one — swaps aside first and is removed only after the
    /// staged tree installs, so readers never observe a missing
    /// baseline either; the marker is fsynced with its directories.
    /// Returns the baseline rootfs path. Idempotent: a concurrently
    /// completed snapshot wins, our staging drops, and the existing
    /// baseline is returned untouched. The marker records the
    /// manifest digest plus, when the verified config chain is known,
    /// the [`diff_ids_chain_digest`] second line attributing the
    /// baseline to its layer chain (absent-chain markers keep the
    /// historical bare-digest byte format).
    pub fn commit_publish(
        &self,
        manifest_digest: &str,
        staging: &Path,
        diff_ids: Option<&[String]>,
    ) -> Result<PathBuf, String> {
        let snapshot = self.snapshot_dir(manifest_digest)?;
        let _store_guard = StoreLock::acquire(&lock_path_for(&self.root))
            .map_err(|e| format!("snapshot publish busy: {e}"))?;
        if self.is_complete(manifest_digest) {
            let _ = std::fs::remove_dir_all(staging);
            return Ok(snapshot.join("rootfs"));
        }
        match std::fs::symlink_metadata(staging) {
            Ok(meta) if meta.file_type().is_dir() && !meta.file_type().is_symlink() => {}
            _ => {
                return Err(format!(
                    "snapshot staging is not a directory, refusing: {}",
                    staging.display()
                ));
            }
        }
        if std::fs::symlink_metadata(snapshot.join("rootfs"))
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(format!(
                "snapshot rootfs is a symlink, refusing: {}",
                snapshot.join("rootfs").display()
            ));
        }
        std::fs::create_dir_all(&snapshot)
            .map_err(|e| format!("cannot create snapshot {}: {e}", snapshot.display()))?;
        // Clear previous crash leftovers so they never ship inside
        // the new baseline or linger beside it.
        clear_old_swap_dirs(&snapshot);
        let rootfs = snapshot.join("rootfs");
        let previous_present = rootfs.symlink_metadata().is_ok();
        let retired = snapshot.join(format!(
            ".tmp.old.{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0)
        ));
        if previous_present {
            std::fs::rename(&rootfs, &retired)
                .map_err(|e| format!("cannot stage snapshot {}: {e}", snapshot.display()))?;
        }
        if let Err(e) = std::fs::rename(staging, &rootfs) {
            if previous_present {
                let _ = std::fs::rename(&retired, &rootfs);
            }
            return Err(format!(
                "cannot publish snapshot {}: {e}",
                snapshot.display()
            ));
        }
        let mut marker = manifest_digest.to_string();
        if let Some(diff_ids) = diff_ids {
            marker.push('\n');
            marker.push_str(&diff_ids_chain_digest(diff_ids));
            marker.push('\n');
        }
        let marker_path = snapshot.join(COMPLETE_MARKER);
        std::fs::write(&marker_path, marker)
            .map_err(|e| format!("cannot mark snapshot {} complete: {e}", snapshot.display()))?;
        if let Ok(marker_file) = std::fs::File::open(&marker_path) {
            let _ = marker_file.sync_data();
        }
        sync_dir(&snapshot);
        sync_dir(&self.root);
        if previous_present {
            let _ = std::fs::remove_dir_all(&retired);
            sync_dir(&snapshot);
        }
        Ok(rootfs)
    }

    /// Drop one snapshot wholesale (GC eviction path).
    pub fn remove(&self, manifest_digest: &str) -> std::io::Result<()> {
        let snapshot = self
            .snapshot_dir(manifest_digest)
            .map_err(std::io::Error::other)?;
        std::fs::remove_dir_all(snapshot)
    }

    /// On-disk bytes under one snapshot (links never followed, so
    /// cycles are impossible and dangling links cost nothing).
    pub fn disk_usage_bytes(&self, manifest_digest: &str) -> u64 {
        let Ok(snapshot) = self.snapshot_dir(manifest_digest) else {
            return 0;
        };
        disk_usage_tree(&snapshot)
    }

    /// Complete snapshots with publish times, for GC age
    /// filtering. Symlink entries never list; incomplete baselines
    /// and unreadable entries never list (the stale reaper owns
    /// those, not eviction).
    pub fn snapshots(&self) -> Vec<SnapshotInfo> {
        let mut infos = Vec::new();
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return infos;
        };
        for entry in entries.flatten() {
            let linked = entry
                .file_type()
                .map(|kind| kind.is_symlink())
                .unwrap_or(true);
            if linked {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.len() != 64 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let digest = format!("sha256:{name}");
            let marker = entry.path().join(COMPLETE_MARKER);
            let published = std::fs::metadata(&marker)
                .and_then(|meta| meta.modified())
                .ok()
                .and_then(|mtime| mtime.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map(|elapsed| elapsed.as_secs());
            let Some(published_secs) = published else {
                continue;
            };
            infos.push(SnapshotInfo {
                digest,
                published_secs,
            });
        }
        infos
    }

    /// Reap crash debris: staging dirs and marker-less snapshots
    /// older than `grace`. Digests pinned by a live colocated
    /// publisher are immune at any age or clock skew. Returns the
    /// count reaped; unreadable ages are preserved, never guessed.
    /// Symlink entries are never touched, whatever they are named.
    /// On store-lock contention reaps nothing (the safe direction —
    /// debris keeps until the next pass).
    pub fn reap_stale(&self, grace: Duration, now: SystemTime) -> usize {
        let mut reaped = 0;
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return reaped;
        };
        let Ok(_store_guard) = StoreLock::acquire(&lock_path_for(&self.root)) else {
            return reaped;
        };
        for entry in entries.flatten() {
            let linked = entry
                .file_type()
                .map(|kind| kind.is_symlink())
                .unwrap_or(true);
            if linked {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let staging = name.contains(".tmp.");
            let bare = name.len() == 64
                && name.bytes().all(|b| b.is_ascii_hexdigit())
                && !entry.path().join(COMPLETE_MARKER).is_file();
            if !staging && !bare {
                continue;
            }
            let pinned = digest_hex_of(&name).is_some_and(|hex| self.digest_has_live_holder(hex));
            if pinned {
                continue;
            }
            if staging_is_older_than_at(&entry.path(), grace, now)
                && std::fs::remove_dir_all(entry.path()).is_ok()
            {
                reaped += 1;
            }
        }
        reaped
    }
}

/// Drop an empty placeholder directory so a tree clone can take
/// its place (bundle scaffolding pre-creates `rootfs/`). Succeeds
/// silently when missing; non-empty directories are left for the
/// clone to reject loudly — never deleted here.
fn clear_empty_dir(path: &Path) {
    let _ = std::fs::remove_dir(path);
}

/// Directory bytes without following symlinks (iterative worklist:
/// deep trees cannot overflow the call stack).
fn disk_usage_tree(root: &Path) -> u64 {
    let mut bytes = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                stack.push(entry.path());
            } else if meta.file_type().is_file() {
                bytes += meta.len();
            }
        }
    }
    bytes
}

/// Provision one bundle rootfs: complete snapshots hardware-clone
/// straight in; otherwise unpack once into an exclusively-staged
/// snapshot and clone from there, so every path pays unpack at most
/// once. Lost publish races, clone failures, and publish failures
/// all degrade to a direct unpack with a stderr notice (snapshots
/// are an optimization — provisioning itself never depends on them).
/// The verified config `diff_ids`, when known, are recorded as the
/// published baseline's chain digest (see [`commit_publish`](SnapshotCache::commit_publish)).
pub fn provision_rootfs<T>(
    snapshots: &SnapshotCache,
    manifest_digest: &str,
    mut unpack: impl FnMut(&Path) -> Result<T, String>,
    bundle_rootfs: &Path,
    diff_ids: Option<&[String]>,
) -> Result<ProvisionOutcome, String> {
    use runner_core::fs::cow::cow_clone_tree;

    if snapshots.is_complete(manifest_digest) {
        let baseline = snapshots.rootfs_path(manifest_digest)?;
        clear_empty_dir(bundle_rootfs);
        match cow_clone_tree(&baseline, bundle_rootfs) {
            Ok(stats) => return Ok(ProvisionOutcome::ClonedFromSnapshot(stats)),
            Err(e) => eprintln!("[runner::oci] snapshot clone failed ({e}); unpacking directly"),
        }
    }
    match snapshots.begin_publish(manifest_digest) {
        Ok(Some(staging)) => {
            // Staging unpacks fail open: a cache-local problem must
            // never abort the launch when a direct unpack can serve.
            if let Err(e) = unpack(&staging) {
                eprintln!("[runner::oci] snapshot staging failed ({e}); unpacking directly");
                let _ = std::fs::remove_dir_all(&staging);
                unpack(bundle_rootfs)?;
                return Ok(ProvisionOutcome::FreshlyUnpacked);
            }
            match snapshots.commit_publish(manifest_digest, &staging, diff_ids) {
                Ok(rootfs) => {
                    clear_empty_dir(bundle_rootfs);
                    match cow_clone_tree(&rootfs, bundle_rootfs) {
                        Ok(stats) => Ok(ProvisionOutcome::ClonedFromSnapshot(stats)),
                        Err(e) => {
                            eprintln!(
                                "[runner::oci] snapshot clone failed ({e}); unpacking directly"
                            );
                            unpack(bundle_rootfs)?;
                            Ok(ProvisionOutcome::FreshlyUnpacked)
                        }
                    }
                }
                Err(e) => {
                    eprintln!("[runner::oci] snapshot publish failed ({e}); unpacking directly");
                    let _ = std::fs::remove_dir_all(&staging);
                    unpack(bundle_rootfs)?;
                    Ok(ProvisionOutcome::FreshlyUnpacked)
                }
            }
        }
        Ok(None) => {
            unpack(bundle_rootfs)?;
            Ok(ProvisionOutcome::FreshlyUnpacked)
        }
        Err(e) => {
            eprintln!("[runner::oci] snapshot staging failed ({e}); unpacking directly");
            unpack(bundle_rootfs)?;
            Ok(ProvisionOutcome::FreshlyUnpacked)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runner_core::test_support::TempDir;

    fn digest(byte: u8) -> String {
        format!(
            "sha256:{}",
            [byte; 32]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )
    }

    fn cache(dir: &Path) -> SnapshotCache {
        SnapshotCache::new(dir.join("snapshots"))
    }

    fn fake_unpack(marker: &[u8]) -> impl FnMut(&Path) -> Result<(), String> + '_ {
        move |target: &Path| {
            std::fs::create_dir_all(target.join("bin"))
                .map_err(|e| format!("fixture unpack failed: {e}"))?;
            std::fs::write(target.join("bin").join("app"), marker)
                .map_err(|e| format!("fixture unpack failed: {e}"))?;
            Ok(())
        }
    }

    #[test]
    fn snapshot_paths_derive_from_validated_hex() {
        let dir = TempDir::new("snap-paths").unwrap();
        let snapshots = cache(dir.path());
        let rootfs = snapshots.rootfs_path(&digest(1)).unwrap();
        assert!(rootfs.ends_with(Path::new("snapshots").join("01".repeat(32)).join("rootfs")));
        assert!(!snapshots.is_complete(&digest(1)));
        assert!(!snapshots.is_complete("not-a-digest"));
        assert!(snapshots.begin_publish("not-a-digest").is_err());
    }

    #[test]
    fn publish_roundtrip_marks_complete() {
        let dir = TempDir::new("snap-publish").unwrap();
        let snapshots = cache(dir.path());
        let staging = snapshots.begin_publish(&digest(2)).unwrap().unwrap();
        // A second publisher stands down while work is in flight.
        assert!(snapshots.begin_publish(&digest(2)).unwrap().is_none());
        std::fs::write(staging.join("f"), b"bytes").unwrap();
        let rootfs = snapshots
            .commit_publish(&digest(2), &staging, None)
            .unwrap();
        assert!(snapshots.is_complete(&digest(2)));
        assert_eq!(std::fs::read(rootfs.join("f")).unwrap(), b"bytes");
        assert!(!staging.exists());
    }

    #[test]
    fn stale_partials_reap_by_grace() {
        let dir = TempDir::new("snap-reap").unwrap();
        let snapshots = cache(dir.path());
        let staging = snapshots.begin_publish(&digest(3)).unwrap().unwrap();
        // Fresh debris survives a generous grace.
        assert_eq!(
            snapshots.reap_stale(Duration::from_secs(3600), SystemTime::now()),
            0
        );
        assert!(staging.exists());
        // Zero grace reaps everything incomplete.
        assert_eq!(snapshots.reap_stale(Duration::ZERO, SystemTime::now()), 1);
        assert!(!staging.exists());
    }

    #[test]
    fn provision_unpacks_once_then_clones() {
        use std::cell::Cell;

        let dir = TempDir::new("snap-provision").unwrap();
        let snapshots = cache(dir.path());
        let unpacks = Cell::new(0u32);
        let mut unpack = |target: &Path| {
            unpacks.set(unpacks.get() + 1);
            fake_unpack(b"v1")(target)
        };
        // First provision unpacks and publishes, then clones the
        // fresh baseline into the bundle.
        let first = dir.path().join("bundle-one");
        let outcome = provision_rootfs(&snapshots, &digest(4), &mut unpack, &first, None).unwrap();
        assert!(matches!(outcome, ProvisionOutcome::ClonedFromSnapshot(_)));
        assert_eq!(unpacks.get(), 1);
        assert_eq!(std::fs::read(first.join("bin").join("app")).unwrap(), b"v1");
        // Second provision clones without unpacking again.
        let second = dir.path().join("bundle-two");
        let outcome = provision_rootfs(&snapshots, &digest(4), &mut unpack, &second, None).unwrap();
        assert!(matches!(outcome, ProvisionOutcome::ClonedFromSnapshot(_)));
        assert_eq!(unpacks.get(), 1);
        assert_eq!(
            std::fs::read(second.join("bin").join("app")).unwrap(),
            b"v1"
        );
    }

    #[test]
    fn provision_bypassed_by_lost_race_unpacks_directly() {
        let dir = TempDir::new("snap-race").unwrap();
        let snapshots = cache(dir.path());
        // Simulate a live publisher: an incomplete snapshot blocks
        // our own publish, so we unpack straight into the bundle.
        let _staging = snapshots.begin_publish(&digest(5)).unwrap().unwrap();
        let bundle = dir.path().join("bundle");
        let outcome =
            provision_rootfs(&snapshots, &digest(5), fake_unpack(b"v2"), &bundle, None).unwrap();
        assert!(matches!(outcome, ProvisionOutcome::FreshlyUnpacked));
        assert_eq!(
            std::fs::read(bundle.join("bin").join("app")).unwrap(),
            b"v2"
        );
    }

    #[test]
    fn provision_recovers_when_clone_rejects_exotics() {
        let dir = TempDir::new("snap-exotic").unwrap();
        let snapshots = cache(dir.path());
        // A complete snapshot containing content the tree walker
        // refuses: provisioning falls back to a direct unpack.
        let staging = snapshots.begin_publish(&digest(6)).unwrap().unwrap();
        #[cfg(unix)]
        {
            // A fifo survives publish (raw bytes) but defeats cloning.
            let fifo = staging.join("pipe");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap();
            assert!(status.success());
        }
        #[cfg(not(unix))]
        {
            std::fs::write(staging.join("f"), b"plain").unwrap();
        }
        snapshots
            .commit_publish(&digest(6), &staging, None)
            .unwrap();
        let bundle = dir.path().join("bundle");
        let outcome =
            provision_rootfs(&snapshots, &digest(6), fake_unpack(b"v3"), &bundle, None).unwrap();
        #[cfg(unix)]
        {
            assert!(matches!(outcome, ProvisionOutcome::FreshlyUnpacked));
            assert_eq!(
                std::fs::read(bundle.join("bin").join("app")).unwrap(),
                b"v3"
            );
        }
        #[cfg(not(unix))]
        {
            assert!(matches!(outcome, ProvisionOutcome::ClonedFromSnapshot(_)));
            assert_eq!(std::fs::read(bundle.join("f")).unwrap(), b"plain");
        }
    }

    #[test]
    fn snapshot_listing_reports_times_for_gc() {
        let dir = TempDir::new("snap-list").unwrap();
        let snapshots = cache(dir.path());
        let staging = snapshots.begin_publish(&digest(7)).unwrap().unwrap();
        std::fs::write(staging.join("f"), vec![1u8; 100]).unwrap();
        snapshots
            .commit_publish(&digest(7), &staging, None)
            .unwrap();
        // Incomplete snapshots never list.
        let _other = snapshots.begin_publish(&digest(8)).unwrap().unwrap();
        let infos = snapshots.snapshots();
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].digest, digest(7));
        assert!(infos[0].published_secs > 0);
        // Sizes resolve on demand, never during listing.
        assert!(snapshots.disk_usage_bytes(&digest(7)) >= 100);
    }

    #[test]
    fn provision_clones_into_precreated_empty_rootfs() {
        let dir = TempDir::new("snap-empty-dst").unwrap();
        let snapshots = cache(dir.path());
        // Publish a baseline first (bundle dirs arrive separately).
        let staging = snapshots.begin_publish(&digest(9)).unwrap().unwrap();
        std::fs::write(staging.join("f"), b"base").unwrap();
        snapshots
            .commit_publish(&digest(9), &staging, None)
            .unwrap();
        // Bundle scaffolding pre-creates the empty rootfs dir; the
        // clone must take its place, not fall back to unpacking.
        let bundle = dir.path().join("bundle");
        std::fs::create_dir_all(&bundle).unwrap();
        let unpacks = std::cell::Cell::new(0u32);
        let mut unpack = |target: &Path| {
            unpacks.set(unpacks.get() + 1);
            fake_unpack(b"wrong")(target)
        };
        let outcome = provision_rootfs(&snapshots, &digest(9), &mut unpack, &bundle, None).unwrap();
        assert!(matches!(outcome, ProvisionOutcome::ClonedFromSnapshot(_)));
        assert_eq!(unpacks.get(), 0);
        assert_eq!(std::fs::read(bundle.join("f")).unwrap(), b"base");
    }

    #[test]
    fn provision_recovers_from_staging_unpack_failure() {
        use std::cell::Cell;

        let dir = TempDir::new("snap-stage-fail").unwrap();
        let snapshots = cache(dir.path());
        let calls = Cell::new(0u32);
        let mut unpack = |target: &Path| {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                return Err("staging boom".to_string());
            }
            fake_unpack(b"direct")(target)
        };
        // Staging fails, so the launch still provisions by unpacking
        // straight into the bundle (and publishes nothing).
        let bundle = dir.path().join("bundle");
        let outcome =
            provision_rootfs(&snapshots, &digest(10), &mut unpack, &bundle, None).unwrap();
        assert!(matches!(outcome, ProvisionOutcome::FreshlyUnpacked));
        assert_eq!(calls.get(), 2);
        assert_eq!(
            std::fs::read(bundle.join("bin").join("app")).unwrap(),
            b"direct"
        );
        assert!(!snapshots.is_complete(&digest(10)));
    }

    #[test]
    fn commit_is_idempotent_under_races() {
        let dir = TempDir::new("snap-idem").unwrap();
        let snapshots = cache(dir.path());
        // Our own staging, plus a rival that completes first.
        let ours = snapshots.begin_publish(&digest(11)).unwrap().unwrap();
        std::fs::write(ours.join("f"), b"ours").unwrap();
        let rival = snapshots.begin_publish(&digest(12)).unwrap().unwrap();
        std::fs::write(rival.join("f"), b"theirs").unwrap();
        snapshots.commit_publish(&digest(12), &rival, None).unwrap();
        // Committing our staging against their digest adopts their
        // baseline, drops our work, and changes nothing.
        let rootfs = snapshots.commit_publish(&digest(12), &ours, None).unwrap();
        assert_eq!(std::fs::read(rootfs.join("f")).unwrap(), b"theirs");
        assert!(!ours.exists());
        assert!(snapshots.is_complete(&digest(12)));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_entries_never_enter_the_store() {
        let dir = TempDir::new("snap-links").unwrap();
        let snapshots = cache(dir.path());
        std::fs::create_dir_all(dir.path().join("snapshots")).unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("secret"), b"secret").unwrap();
        // A planted link shaped like a snapshot digest.
        let planted = dir.path().join("snapshots").join("ab".repeat(32));
        std::os::unix::fs::symlink(&outside, &planted).unwrap();
        let digest = format!("sha256:{}", "ab".repeat(32));
        assert!(!snapshots.is_complete(&digest));
        assert!(snapshots.snapshots().is_empty());
        assert_eq!(snapshots.disk_usage_bytes(&digest), 0);
        assert!(snapshots.remove(&digest).is_err());
        // Reaping leaves planted links alone.
        assert_eq!(snapshots.reap_stale(Duration::ZERO, SystemTime::now()), 0);
        assert!(outside.join("secret").exists());
    }

    #[test]
    fn staging_handle_pins_digest_until_drop() {
        use super::super::cache::LayerCache;

        let dir = TempDir::new("snap-hold").unwrap();
        let layers = LayerCache::new(dir.path().join("layers"));
        let snapshots = SnapshotCache::beside_layer_cache(&layers);
        assert!(layers.live_pins().is_empty());
        // The claim pins the digest for the whole begin-to-commit
        // window (a concurrent GC pass skips it).
        let staging = snapshots.begin_publish(&digest(13)).unwrap().unwrap();
        assert!(layers.live_pins().contains(&digest(13)));
        std::fs::write(staging.join("f"), b"held").unwrap();
        snapshots
            .commit_publish(&digest(13), &staging, None)
            .unwrap();
        assert!(snapshots.is_complete(&digest(13)));
        // The pin releases only when the handle drops — commit alone
        // keeps the publisher protected through its trailing clone.
        assert!(layers.live_pins().contains(&digest(13)));
        drop(staging);
        assert!(layers.live_pins().is_empty());
    }

    #[test]
    fn detached_stores_publish_without_pins() {
        use super::super::cache::LayerCache;

        let dir = TempDir::new("snap-detached").unwrap();
        let snapshots = cache(dir.path());
        let layers = LayerCache::new(dir.path().join("layers"));
        let staging = snapshots.begin_publish(&digest(14)).unwrap().unwrap();
        std::fs::write(staging.join("f"), b"free").unwrap();
        snapshots
            .commit_publish(&digest(14), &staging, None)
            .unwrap();
        assert!(snapshots.is_complete(&digest(14)));
        // No colocated lease dir, so nothing pins (and nothing was
        // created in the unrelated layer cache).
        assert!(layers.live_pins().is_empty());
        assert!(!layers.leases_dir().exists());
    }

    #[test]
    fn complete_marker_records_optional_chain_digest() {
        let dir = TempDir::new("snap-chain").unwrap();
        let snapshots = cache(dir.path());
        let diff_ids = vec![digest(15), digest(16)];
        let staging = snapshots.begin_publish(&digest(17)).unwrap().unwrap();
        std::fs::write(staging.join("f"), b"chained").unwrap();
        snapshots
            .commit_publish(&digest(17), &staging, Some(&diff_ids))
            .unwrap();
        let marker = snapshots
            .rootfs_path(&digest(17))
            .unwrap()
            .parent()
            .unwrap()
            .join(".complete");
        let body = std::fs::read_to_string(&marker).unwrap();
        let mut lines = body.lines();
        assert_eq!(lines.next().unwrap(), digest(17));
        assert_eq!(lines.next().unwrap(), diff_ids_chain_digest(&diff_ids));
        assert!(lines.next().is_none());
        // The chain digest is order- and content-sensitive.
        assert_ne!(
            diff_ids_chain_digest(&diff_ids),
            diff_ids_chain_digest(&[digest(16), digest(15)])
        );
        assert_ne!(
            diff_ids_chain_digest(&diff_ids),
            diff_ids_chain_digest(&diff_ids[..1])
        );
        // Absent-chain markers keep the bare-digest byte format.
        let plain = snapshots.begin_publish(&digest(18)).unwrap().unwrap();
        std::fs::write(plain.join("f"), b"plain").unwrap();
        snapshots.commit_publish(&digest(18), &plain, None).unwrap();
        let marker = snapshots
            .rootfs_path(&digest(18))
            .unwrap()
            .parent()
            .unwrap()
            .join(".complete");
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), digest(18));
    }

    /// Live publishers beat the clock: a concurrent claim stands down
    /// while the holder pid is alive — even with an ancient mtime —
    /// while pid-dead debris is reaped and taken over.
    #[cfg(unix)]
    #[test]
    fn live_staging_beats_clock_in_begin_claim() {
        let dir = TempDir::new("snap-liveness").unwrap();
        let snapshots = cache(dir.path());
        let digest = digest(19);
        let staging = snapshots.begin_publish(&digest).unwrap().unwrap();
        assert!(snapshots.begin_publish(&digest).unwrap().is_none());
        // Backdate the live staging past every grace (directory
        // mtimes are not settable on Windows — skip there).
        let ancient = SystemTime::now() - Duration::from_secs(400 * 86_400);
        if std::fs::File::open(staging.path())
            .and_then(|file| file.set_modified(ancient))
            .is_err()
        {
            eprintln!("cannot backdate test staging dir; skipping clock-skew assert");
            return;
        }
        // The holder pid is alive: the claim still stands down and
        // the staging survives instead of being deleted.
        assert!(snapshots.begin_publish(&digest).unwrap().is_none());
        assert!(staging.exists());
        drop(staging);
        // Dead-holder debris (unprobable pid) is reaped and the
        // same digest claims cleanly afterwards.
        let hex = "cd".repeat(32);
        let debris = snapshots.dir().join(format!("{hex}.tmp.{}-1", u32::MAX));
        std::fs::create_dir_all(&debris).unwrap();
        let claiming = snapshots
            .begin_publish(&format!("sha256:{hex}"))
            .unwrap()
            .unwrap();
        assert!(!debris.exists());
        assert!(claiming.exists());
    }

    /// Pinned digests survive GC reap at any age or clock skew: a
    /// live colocated publisher's staging is immune even under zero
    /// grace, and reaps once the publisher drops.
    #[test]
    fn pinned_digests_survive_gc_reap_at_any_age() {
        use super::super::cache::LayerCache;

        let dir = TempDir::new("snap-pinskew").unwrap();
        let layers = LayerCache::new(dir.path().join("layers"));
        let snapshots = SnapshotCache::beside_layer_cache(&layers);
        let digest = digest(21);
        let staging = snapshots.begin_publish(&digest).unwrap().unwrap();
        assert!(layers.live_pins().contains(&digest));
        let skewed = SystemTime::now() + Duration::from_secs(10 * 86_400);
        assert_eq!(snapshots.reap_stale(Duration::ZERO, skewed), 0);
        assert!(staging.exists());
        drop(staging);
        assert!(layers.live_pins().is_empty());
        assert_eq!(snapshots.reap_stale(Duration::ZERO, skewed), 1);
    }

    /// Commits over a crashed publish swap atomically: the previous
    /// baseline moves aside and disappears only after the staged
    /// tree installs, stale swap dirs clear out, and the marker lands.
    #[test]
    fn commit_swap_replaces_baseline_without_gaps() {
        let dir = TempDir::new("snap-swap").unwrap();
        let snapshots = cache(dir.path());
        let digest = digest(22);
        let snapshot = snapshots
            .rootfs_path(&digest)
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        // Simulate a crashed publish: baseline without its marker,
        // plus a leftover swap dir from an older crash.
        std::fs::create_dir_all(snapshot.join("rootfs")).unwrap();
        std::fs::write(snapshot.join("rootfs").join("f"), b"old").unwrap();
        std::fs::create_dir_all(snapshot.join(".tmp.old.9-9")).unwrap();
        let staging = snapshots.begin_publish(&digest).unwrap().unwrap();
        std::fs::write(staging.join("f"), b"new").unwrap();
        let rootfs = snapshots.commit_publish(&digest, &staging, None).unwrap();
        assert!(snapshots.is_complete(&digest));
        assert_eq!(std::fs::read(rootfs.join("f")).unwrap(), b"new");
        let leftovers: Vec<_> = std::fs::read_dir(&snapshot)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".tmp.old."))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        assert!(!staging.exists());
    }

    /// Symlink staging and planted rootfs links never install: both
    /// refuse loudly and the link targets stay untouched.
    #[cfg(unix)]
    #[test]
    fn commit_refuses_symlink_staging_and_rootfs() {
        let dir = TempDir::new("snap-symrefuse").unwrap();
        let snapshots = cache(dir.path());
        std::fs::create_dir_all(snapshots.dir()).unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("secret"), b"secret").unwrap();
        let link = snapshots.dir().join("staging-link");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let err = snapshots
            .commit_publish(&digest(23), &link, None)
            .unwrap_err();
        assert!(err.contains("not a directory"), "{err}");
        assert!(!snapshots.is_complete(&digest(23)));
        let planted = digest(24);
        let snapshot = snapshots
            .rootfs_path(&planted)
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        std::fs::create_dir_all(&snapshot).unwrap();
        std::os::unix::fs::symlink(&outside, snapshot.join("rootfs")).unwrap();
        let real = snapshots.dir().join("real-staging");
        std::fs::create_dir(&real).unwrap();
        let err = snapshots.commit_publish(&planted, &real, None).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(std::fs::read(outside.join("secret")).unwrap(), b"secret");
    }
}

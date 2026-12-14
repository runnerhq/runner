//! Disk pressure-gated layer cache eviction: cross-platform volume
//! sensing plus a two-tier watermark LRU governor. When the cache
//! volume breaches the high watermark, the oldest cold blobs evict
//! until the low watermark clears; on plentiful disks cold layers
//! are preserved indefinitely. Broken manifest records (any layer
//! missing) are cleaned so the cache never advertises images it
//! cannot unpack.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use super::cache::{ImageStore, LayerCache};

/// Free-space trigger floor: below this, eviction starts even when
/// the percentage gauge looks comfortable (small volumes).
pub const HIGH_FREE_MIN_BYTES: u64 = 10 * 1024 * 1024 * 1024;
/// Free-space relief target: pruning stops once free space exceeds
/// this even when the percentage gauge still reads high (huge
/// volumes with ample absolute room).
pub const LOW_FREE_TARGET_BYTES: u64 = 15 * 1024 * 1024 * 1024;

/// Filesystem capacity snapshot for one volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeMetrics {
    pub total_bytes: u64,
    /// Bytes available to the caller (unprivileged free).
    pub free_bytes: u64,
}

impl VolumeMetrics {
    /// Utilization percent, 0–100 (degenerate zero-size volumes
    /// read fully pressured so GC errs toward freeing).
    pub fn used_pct(&self) -> f64 {
        if self.total_bytes == 0 {
            return 100.0;
        }
        let free = self.free_bytes.min(self.total_bytes) as f64;
        100.0 * (1.0 - free / self.total_bytes as f64)
    }
}

/// Walk up to the nearest existing ancestor (the cache dir itself
/// may not exist yet; the filesystem root always does).
fn existing_anchor(path: &Path) -> &Path {
    let mut anchor = path;
    while !anchor.exists() {
        match anchor.parent() {
            Some(parent) => anchor = parent,
            None => break,
        }
    }
    anchor
}

/// Sense the volume hosting `path` (or its nearest existing
/// ancestor): total capacity, available free bytes.
pub fn sense_volume(path: &Path) -> Result<VolumeMetrics, String> {
    sense_volume_at(existing_anchor(path))
}

#[cfg(unix)]
fn sense_volume_at(path: &Path) -> Result<VolumeMetrics, String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let raw = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("unrepresentable cache path {}", path.display()))?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: statvfs with a valid NUL-terminated path and a live
    // out-pointer; rc checked before the struct is read.
    let rc = unsafe { libc::statvfs(raw.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(format!(
            "cannot stat cache volume {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    let block = stat.f_frsize as u64;
    Ok(VolumeMetrics {
        total_bytes: (stat.f_blocks as u64).saturating_mul(block),
        free_bytes: (stat.f_bavail as u64).saturating_mul(block),
    })
}

#[cfg(windows)]
fn sense_volume_at(path: &Path) -> Result<VolumeMetrics, String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut available: u64 = 0;
    let mut total: u64 = 0;
    // SAFETY: wide path is NUL-terminated and live; out-pointers are
    // live u64s; return code checked before reading them.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut available,
            &mut total,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(format!(
            "cannot stat cache volume {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(VolumeMetrics {
        total_bytes: total,
        free_bytes: available,
    })
}

/// Two-tier watermark eviction policy (see `[storage.gc]`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GcPolicy {
    pub auto_evict: bool,
    pub high_watermark_pct: f64,
    pub low_watermark_pct: f64,
    pub min_age: Duration,
}

impl GcPolicy {
    pub fn from_config(config: &runner_core::config::StorageGcConfig) -> Self {
        Self {
            auto_evict: config.auto_evict,
            high_watermark_pct: f64::from(config.high_watermark_pct),
            low_watermark_pct: f64::from(config.low_watermark_pct),
            min_age: Duration::from_secs(config.min_age_days.saturating_mul(86_400)),
        }
    }

    /// Eviction trigger: either pressure gauge breached (percent at
    /// or above the high watermark, or free bytes below the floor).
    pub fn should_trigger(&self, metrics: VolumeMetrics) -> bool {
        metrics.used_pct() >= self.high_watermark_pct || metrics.free_bytes < HIGH_FREE_MIN_BYTES
    }

    /// Relief target: pruning stops once either gauge shows comfort
    /// (below the low percent, or above the free-space target).
    pub fn reached_target(&self, metrics: VolumeMetrics) -> bool {
        metrics.used_pct() < self.low_watermark_pct || metrics.free_bytes > LOW_FREE_TARGET_BYTES
    }
}

/// One eviction candidate: a layer blob cold enough to reclaim.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BlobCandidate {
    digest: String,
    size: u64,
    age_secs: u64,
}

/// Collect cold layer blobs (atime age at or beyond the policy
/// floor), oldest first. Blobs with unreadable access times are
/// never candidates (fail-closed: unknown age is preserved), and
/// neither are blobs holding a live pin (a concurrent pull's
/// in-flight bytes must survive pressure from another process).
fn collect_candidates(cache: &LayerCache, policy: GcPolicy, now: SystemTime) -> Vec<BlobCandidate> {
    let mut candidates = Vec::new();
    let Ok(entries) = std::fs::read_dir(cache.dir()) else {
        return candidates;
    };
    let pinned = cache.live_pins();
    for entry in entries.flatten() {
        let path = entry.path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        let is_blob = name.len() == 64
            && name.bytes().all(|b| b.is_ascii_hexdigit())
            && path.extension().is_none();
        if !is_blob {
            continue;
        }
        if pinned.contains(&format!("sha256:{name}")) {
            continue;
        }
        let (accessed, size) = match entry
            .metadata()
            .and_then(|m| m.accessed().map(|t| (t, m.len())))
        {
            Ok(pair) => pair,
            Err(_) => continue,
        };
        // Future atimes (clock skew) read as zero age: fresh.
        let age = now.duration_since(accessed).unwrap_or_default();
        if age < policy.min_age {
            continue;
        }
        candidates.push(BlobCandidate {
            digest: format!("sha256:{name}"),
            size,
            age_secs: age.as_secs(),
        });
    }
    // Oldest access first (largest age first).
    candidates.sort_by_key(|candidate| std::cmp::Reverse(candidate.age_secs));
    candidates
}

/// Outcome of one eviction pass.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GcOutcome {
    pub triggered: bool,
    pub blobs_removed: usize,
    pub bytes_freed: u64,
    pub manifests_cleaned: usize,
}

/// Run one pressure-gated eviction pass: sense, trigger-check, evict
/// oldest cold blobs until the relief target (re-sensing per
/// deletion so concurrent writers stay honest), then drop manifest
/// records with any missing layer. The metrics closure is injected
/// so simulations script pressure deterministically; production
/// passes real sensing.
pub fn evict_to_target(
    cache: &LayerCache,
    store: &ImageStore,
    policy: GcPolicy,
    metrics: &dyn Fn() -> Result<VolumeMetrics, String>,
    now: SystemTime,
) -> Result<GcOutcome, String> {
    if !policy.auto_evict {
        return Ok(GcOutcome::default());
    }
    if !policy.should_trigger(metrics()?) {
        return Ok(GcOutcome::default());
    }
    let mut outcome = GcOutcome {
        triggered: true,
        ..GcOutcome::default()
    };
    // Reap crash-orphaned pins before candidate selection so stale
    // guards never shield evictable blobs.
    cache.reap_stale_pins();
    for candidate in collect_candidates(cache, policy, now) {
        if policy.reached_target(metrics()?) {
            break;
        }
        let path: PathBuf = cache.path_for(&candidate.digest)?;
        match std::fs::remove_file(&path) {
            Ok(()) => {
                outcome.blobs_removed += 1;
                outcome.bytes_freed += candidate.size;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!("cannot evict layer {}: {e}", path.display()));
            }
        }
    }
    outcome.manifests_cleaned = clean_broken_manifests(store, cache);
    Ok(outcome)
}

/// Drop manifest records with any layer blob missing from disk
/// (evicted, crashed, or hand-deleted): a record that cannot unpack
/// is a lie the list surface must not tell. Returns the count.
fn clean_broken_manifests(store: &ImageStore, cache: &LayerCache) -> usize {
    let mut cleaned = 0;
    for (reference, manifest) in store.list_manifests() {
        let broken = manifest.layers.iter().any(|layer| {
            cache
                .path_for(&layer.digest)
                .map(|path| !path.exists())
                .unwrap_or(true)
        });
        if broken && std::fs::remove_file(store.manifest_path(&reference)).is_ok() {
            cleaned += 1;
        }
    }
    cleaned
}

/// Production entry: real volume sensing for the cache dir.
/// Strict core (sensing errors propagate) for callers that want to
/// decide themselves; the pull path uses [`evict_if_pressured`].
pub fn maybe_auto_evict(
    cache: &LayerCache,
    store: &ImageStore,
    policy: GcPolicy,
    now: SystemTime,
) -> Result<GcOutcome, String> {
    evict_to_target(cache, store, policy, &|| sense_volume(cache.dir()), now)
}

/// Non-intrusive eviction notice, rendered only when blobs were
/// actually reclaimed (`None` otherwise — quiet on no-ops). Free
/// space is pre-pass free plus reclaimed bytes (no second sense
/// call; concurrent writers make any reading approximate).
pub fn eviction_notice(
    outcome: &GcOutcome,
    free_before_bytes: u64,
    high_watermark_pct: f64,
) -> Option<String> {
    if outcome.blobs_removed == 0 {
        return None;
    }
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    Some(format!(
        "[runner::storage] Disk pressure exceeded {:.0}%; auto-evicted {} idle layer blobs \
         (reclaimed {:.1} MB, free space: {:.1} GB).",
        high_watermark_pct,
        outcome.blobs_removed,
        outcome.bytes_freed as f64 / MB,
        free_before_bytes.saturating_add(outcome.bytes_freed) as f64 / GB,
    ))
}

/// Outcome of one snapshot eviction pass.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnapshotGcOutcome {
    pub triggered: bool,
    pub snapshots_removed: usize,
    pub bytes_freed: u64,
    pub stale_reaped: usize,
}

/// Run one snapshot eviction pass: always reap crash debris, then
/// (under pressure) evict oldest complete snapshots until relief.
/// Snapshots rebuild locally from layers (no network), so callers
/// run this pass before blob eviction. The metrics closure is
/// injected like [`evict_to_target`] for deterministic tests.
/// `pinned` (usually the layer cache's live pins) protects
/// in-publish snapshots from a concurrent collector.
pub fn evict_snapshots_to_target(
    snapshots: &crate::oci::snapshot::SnapshotCache,
    policy: GcPolicy,
    metrics: &dyn Fn() -> Result<VolumeMetrics, String>,
    now: SystemTime,
    pinned: &std::collections::HashSet<String>,
) -> Result<SnapshotGcOutcome, String> {
    if !policy.auto_evict {
        return Ok(SnapshotGcOutcome::default());
    }
    let mut outcome = SnapshotGcOutcome {
        stale_reaped: snapshots.reap_stale(super::snapshot::STALE_SNAPSHOT_GRACE, now),
        ..SnapshotGcOutcome::default()
    };
    if !policy.should_trigger(metrics()?) {
        return Ok(outcome);
    }
    outcome.triggered = true;
    let mut candidates: Vec<_> = snapshots
        .snapshots()
        .into_iter()
        .filter(|info| {
            !pinned.contains(&info.digest)
                && now
                    .duration_since(
                        SystemTime::UNIX_EPOCH + Duration::from_secs(info.published_secs),
                    )
                    .unwrap_or_default()
                    >= policy.min_age
        })
        .collect();
    candidates.sort_by_key(|info| info.published_secs);
    for candidate in candidates {
        if policy.reached_target(metrics()?) {
            break;
        }
        // Size resolves per eviction (after age filtering above),
        // so young snapshots never pay a tree walk.
        let bytes = snapshots.disk_usage_bytes(&candidate.digest);
        match snapshots.remove(&candidate.digest) {
            Ok(()) => {
                outcome.snapshots_removed += 1;
                outcome.bytes_freed += bytes;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!("cannot evict snapshot {}: {e}", candidate.digest));
            }
        }
    }
    Ok(outcome)
}

/// Non-intrusive eviction notice for snapshots (mirrors
/// [`eviction_notice`]; quiet on no-ops).
pub fn snapshot_eviction_notice(
    outcome: &SnapshotGcOutcome,
    free_before_bytes: u64,
    high_watermark_pct: f64,
) -> Option<String> {
    if outcome.snapshots_removed == 0 && outcome.stale_reaped == 0 {
        return None;
    }
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    Some(format!(
        "[runner::storage] Disk pressure exceeded {:.0}%; auto-evicted {} snapshot baselines \
         (reclaimed {:.1} MB, free space: {:.1} GB; {} stale partials reaped).",
        high_watermark_pct,
        outcome.snapshots_removed,
        outcome.bytes_freed as f64 / MB,
        free_before_bytes.saturating_add(outcome.bytes_freed) as f64 / GB,
        outcome.stale_reaped,
    ))
}

/// Opportunistic snapshot hook for the pull path: same fail-open
/// contract as [`evict_if_pressured`] (callers run snapshots first,
/// since baselines rebuild cheaper than blobs re-download).
pub fn evict_snapshots_if_pressured(
    snapshots: &crate::oci::snapshot::SnapshotCache,
    policy: GcPolicy,
    now: SystemTime,
    pinned: &std::collections::HashSet<String>,
) -> SnapshotGcOutcome {
    let free_before = sense_volume(snapshots.dir()).map(|m| m.free_bytes);
    match evict_snapshots_to_target(
        snapshots,
        policy,
        &|| sense_volume(snapshots.dir()),
        now,
        pinned,
    ) {
        Ok(outcome) => {
            if let Ok(free) = free_before {
                if let Some(notice) =
                    snapshot_eviction_notice(&outcome, free, policy.high_watermark_pct)
                {
                    eprintln!("{notice}");
                }
            }
            outcome
        }
        Err(e) => {
            eprintln!("[runner::storage] disk sensing failed ({e}); continuing without eviction");
            SnapshotGcOutcome::default()
        }
    }
}

/// Opportunistic pull-path hook: run one eviction pass with live
/// sensing, notify on stderr when blobs actually go, and fail open
/// (sensing errors note themselves and let the pull proceed — a
/// blind GC must never block a download).
pub fn evict_if_pressured(
    cache: &LayerCache,
    store: &ImageStore,
    policy: GcPolicy,
    now: SystemTime,
) -> GcOutcome {
    let free_before = sense_volume(cache.dir()).map(|m| m.free_bytes);
    match evict_to_target(cache, store, policy, &|| sense_volume(cache.dir()), now) {
        Ok(outcome) => {
            if let Ok(free) = free_before {
                if let Some(notice) = eviction_notice(&outcome, free, policy.high_watermark_pct) {
                    eprintln!("{notice}");
                }
            }
            outcome
        }
        Err(e) => {
            eprintln!("[runner::storage] disk sensing failed ({e}); continuing without eviction");
            GcOutcome::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::collections::HashSet;

    const GB: u64 = 1024 * 1024 * 1024;

    fn policy() -> GcPolicy {
        GcPolicy {
            auto_evict: true,
            high_watermark_pct: 90.0,
            low_watermark_pct: 80.0,
            min_age: Duration::from_secs(30 * 86_400),
        }
    }

    fn vol(total_bytes: u64, free_bytes: u64) -> VolumeMetrics {
        VolumeMetrics {
            total_bytes,
            free_bytes,
        }
    }

    fn write_blob(cache: &LayerCache, tag: u8, size: usize) -> String {
        let hex = format!("{:02x}", tag).repeat(32);
        std::fs::create_dir_all(cache.dir()).unwrap();
        std::fs::write(cache.dir().join(&hex), vec![tag; size]).unwrap();
        format!("sha256:{hex}")
    }

    #[test]
    fn sense_volume_reports_sane_metrics() {
        let dir = runner_core::test_support::TempDir::new("gc-sense").unwrap();
        let live = sense_volume(dir.path()).unwrap();
        assert!(live.total_bytes > 0);
        assert!(live.free_bytes <= live.total_bytes);
        assert!(live.used_pct() >= 0.0 && live.used_pct() <= 100.0);
        // Nonexistent children resolve through the existing parent
        // (same volume totals, deterministically).
        let missing = sense_volume(&dir.path().join("nope/nada")).unwrap();
        assert_eq!(missing.total_bytes, live.total_bytes);
    }

    #[test]
    fn watermarks_trigger_and_relieve_per_gauge() {
        let policy = policy();
        // Either pressure gauge triggers eviction (isolated: pct
        // trigger on a huge disk with ample free; free trigger on a
        // small disk under 90%).
        assert!(policy.should_trigger(vol(1000 * GB, 50 * GB)));
        assert!(policy.should_trigger(vol(50 * GB, 9 * GB)));
        // Plentiful disk invariant: below 90% AND ample free never
        // triggers, whatever the cache holds.
        assert!(!policy.should_trigger(vol(100 * GB, 50 * GB)));
        // Relief on either gauge stops pruning (huge disks with
        // ample absolute room short-circuit immediately).
        assert!(policy.reached_target(vol(100 * GB, 21 * GB)));
        assert!(policy.reached_target(vol(1000 * GB, 16 * GB)));
        assert!(!policy.reached_target(vol(100 * GB, 12 * GB)));
    }

    #[test]
    fn high_pressure_evicts_down_to_low_watermark() {
        let dir = runner_core::test_support::TempDir::new("gc-high").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        let store = ImageStore::new(cache.dir());
        for tag in [1u8, 2, 3] {
            write_blob(&cache, tag, 1000);
        }
        // Simulated 10KB volume at 95%: the script reports
        // pressure for the trigger plus two loop checks, then relief
        // (below 80%) — exactly two deletions, then stop.
        let calls = Cell::new(0u32);
        let scripted = || {
            let call = calls.get();
            calls.set(call + 1);
            let free_bytes = if call < 3 { 500 } else { 2500 };
            Ok(VolumeMetrics {
                total_bytes: 10_000,
                free_bytes,
            })
        };
        let now = SystemTime::now() + Duration::from_secs(200 * 86_400);
        let outcome = evict_to_target(&cache, &store, policy(), &scripted, now).unwrap();
        assert!(outcome.triggered);
        assert_eq!(outcome.blobs_removed, 2);
        assert_eq!(outcome.bytes_freed, 2000);
        assert_eq!(calls.get(), 4);
    }

    #[test]
    fn plentiful_disk_preserves_ancient_layers() {
        let dir = runner_core::test_support::TempDir::new("gc-plentiful").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        let store = ImageStore::new(cache.dir());
        write_blob(&cache, 9, 100);
        // 200-day-old blob under plentiful disk: never touched.
        let now = SystemTime::now() + Duration::from_secs(200 * 86_400);
        let outcome = evict_to_target(
            &cache,
            &store,
            policy(),
            &|| Ok(vol(100 * GB, 50 * GB)),
            now,
        )
        .unwrap();
        assert!(!outcome.triggered);
        assert_eq!(outcome.blobs_removed, 0);
        assert_eq!(std::fs::read_dir(cache.dir()).unwrap().count(), 1);
    }

    #[test]
    fn auto_evict_off_never_senses() {
        let dir = runner_core::test_support::TempDir::new("gc-off").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        let store = ImageStore::new(cache.dir());
        let policy = GcPolicy {
            auto_evict: false,
            ..policy()
        };
        let outcome = evict_to_target(
            &cache,
            &store,
            policy,
            &|| panic!("sensing must not run when disabled"),
            SystemTime::now(),
        )
        .unwrap();
        assert_eq!(outcome, GcOutcome::default());
    }

    #[test]
    fn lru_evicts_oldest_first() {
        let dir = runner_core::test_support::TempDir::new("gc-lru").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        let store = ImageStore::new(cache.dir());
        let old = write_blob(&cache, 0xaa, 100);
        // 2.1s gap guarantees distinct truncated age seconds on any
        // filesystem granularity CI runs (fresh blobs are never
        // re-read, so atime stays at creation under every atime
        // mount mode).
        std::thread::sleep(Duration::from_millis(2100));
        let new = write_blob(&cache, 0xbb, 100);
        // Pressure for the trigger plus one loop check, then relief:
        // exactly one deletion — the oldest blob.
        let calls = Cell::new(0u32);
        let scripted = || {
            let call = calls.get();
            calls.set(call + 1);
            let free_bytes = if call < 2 { 500 } else { 9000 };
            Ok(VolumeMetrics {
                total_bytes: 10_000,
                free_bytes,
            })
        };
        let now = SystemTime::now() + Duration::from_secs(200 * 86_400);
        let outcome = evict_to_target(&cache, &store, policy(), &scripted, now).unwrap();
        assert_eq!(outcome.blobs_removed, 1);
        assert!(!cache.path_for(&old).unwrap().exists());
        assert!(cache.path_for(&new).unwrap().exists());
    }

    #[test]
    fn live_pins_survive_eviction() {
        let dir = runner_core::test_support::TempDir::new("gc-leased").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        let store = ImageStore::new(cache.dir());
        let pinned = write_blob(&cache, 0xaa, 100);
        let loose = write_blob(&cache, 0xbb, 100);
        let lease = cache.acquire_pin(&pinned).unwrap();
        // Relentless pressure: everything cold evicts — except the
        // pinned blob.
        let now = SystemTime::now() + Duration::from_secs(200 * 86_400);
        let outcome =
            evict_to_target(&cache, &store, policy(), &|| Ok(vol(10_000, 100)), now).unwrap();
        assert!(outcome.triggered);
        assert_eq!(outcome.blobs_removed, 1);
        assert!(cache.path_for(&pinned).unwrap().exists());
        assert!(!cache.path_for(&loose).unwrap().exists());
        // A stale pin protects nothing: with the guard dropped and
        // an expired lease planted, the blob evicts like any other.
        drop(lease);
        std::fs::create_dir_all(cache.leases_dir()).unwrap();
        let hex = &pinned["sha256:".len()..];
        let stale = cache
            .leases_dir()
            .join(format!("{hex}.{}.deadbeef", std::process::id()));
        std::fs::write(&stale, &pinned).unwrap();
        let old = SystemTime::now()
            .checked_sub(crate::oci::cache::PIN_LEASE_GRACE + Duration::from_secs(1))
            .unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&stale)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let outcome =
            evict_to_target(&cache, &store, policy(), &|| Ok(vol(10_000, 100)), now).unwrap();
        assert_eq!(outcome.blobs_removed, 1);
        assert!(!cache.path_for(&pinned).unwrap().exists());
    }

    #[test]
    fn eviction_cleans_manifests_with_missing_layers() {
        use crate::oci::cache::{StoredLayer, StoredManifest};

        let dir = runner_core::test_support::TempDir::new("gc-manifest").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        let store = ImageStore::new(cache.dir());
        let doomed = write_blob(&cache, 0xcc, 100);
        let kept = write_blob(&cache, 0xdd, 100);
        for (reference, digest) in [("doomed:1", &doomed), ("kept:1", &kept)] {
            store
                .write_manifest(
                    reference,
                    &StoredManifest {
                        reference: reference.to_string(),
                        manifest_digest: "sha256:eeee".to_string(),
                        layers: vec![StoredLayer {
                            digest: digest.clone(),
                            size: 100,
                        }],
                        pulled_at_secs: 1,
                    },
                )
                .unwrap();
        }
        // Relief after exactly one deletion: one manifest breaks.
        let calls = Cell::new(0u32);
        let scripted = || {
            let call = calls.get();
            calls.set(call + 1);
            let free_bytes = if call < 2 { 500 } else { 9000 };
            Ok(VolumeMetrics {
                total_bytes: 10_000,
                free_bytes,
            })
        };
        let now = SystemTime::now() + Duration::from_secs(200 * 86_400);
        let outcome = evict_to_target(&cache, &store, policy(), &scripted, now).unwrap();
        assert_eq!(outcome.blobs_removed, 1);
        assert_eq!(outcome.manifests_cleaned, 1);
        // Exactly one record survives, and it unpacks whole.
        let live: Vec<String> = store
            .list_manifests()
            .into_iter()
            .map(|(reference, _)| reference)
            .collect();
        assert_eq!(live.len(), 1);
        let survivor = store.read_manifest(&live[0]).unwrap();
        for layer in &survivor.layers {
            assert!(cache.path_for(&layer.digest).unwrap().exists());
        }
    }

    #[test]
    fn eviction_notice_renders_exactly_and_only_on_removal() {
        // Quiet on no-ops (untriggered or zero-blob passes).
        assert_eq!(eviction_notice(&GcOutcome::default(), 0, 90.0), None);
        assert_eq!(
            eviction_notice(
                &GcOutcome {
                    triggered: true,
                    ..GcOutcome::default()
                },
                0,
                90.0
            ),
            None
        );
        // Exact wire format (reclaimed in MB, free in GB).
        let outcome = GcOutcome {
            triggered: true,
            blobs_removed: 3,
            bytes_freed: 126_353_408,
            manifests_cleaned: 1,
        };
        assert_eq!(
            eviction_notice(&outcome, 8 * GB, 90.0).as_deref(),
            Some(
                "[runner::storage] Disk pressure exceeded 90%; auto-evicted 3 idle layer blobs \
                 (reclaimed 120.5 MB, free space: 8.1 GB)."
            )
        );
    }

    #[test]
    fn sensing_failure_fails_the_pass_closed() {
        let dir = runner_core::test_support::TempDir::new("gc-err").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        let store = ImageStore::new(cache.dir());
        let err = evict_to_target(
            &cache,
            &store,
            policy(),
            &|| Err("no disk".to_string()),
            SystemTime::now(),
        )
        .unwrap_err();
        assert_eq!(err, "no disk");
    }

    fn digest_of(tag: u8) -> String {
        format!("sha256:{}", format!("{:02x}", tag).repeat(32))
    }

    fn publish_snapshot(
        snapshots: &crate::oci::snapshot::SnapshotCache,
        tag: u8,
        size: usize,
    ) -> String {
        let digest = digest_of(tag);
        let staging = snapshots.begin_publish(&digest).unwrap().unwrap();
        std::fs::write(staging.join("f"), vec![tag; size]).unwrap();
        snapshots.commit_publish(&digest, &staging, None).unwrap();
        digest
    }

    /// Snapshots older than the policy floor evict oldest-first under
    /// pressure (mtimes backdated absolutely — no clock games).
    #[test]
    fn snapshot_pressure_evicts_oldest_first() {
        let dir = runner_core::test_support::TempDir::new("gc-snap").unwrap();
        let snapshots = crate::oci::snapshot::SnapshotCache::new(dir.path().join("snapshots"));
        let old = publish_snapshot(&snapshots, 1, 1000);
        let young = publish_snapshot(&snapshots, 2, 1000);
        let backdate = |digest: &str, days: u64| {
            let marker = snapshots
                .rootfs_path(digest)
                .unwrap()
                .parent()
                .unwrap()
                .join(".complete");
            let ancient = SystemTime::now() - Duration::from_secs(days * 86_400);
            std::fs::File::options()
                .write(true)
                .open(&marker)
                .unwrap()
                .set_modified(ancient)
                .unwrap();
        };
        backdate(&old, 200);
        backdate(&young, 100);
        // Pressure, then relief after exactly one eviction.
        let calls = Cell::new(0u32);
        let scripted = || {
            let call = calls.get();
            calls.set(call + 1);
            let free_bytes = if call < 2 { 500 } else { 2500 };
            Ok(VolumeMetrics {
                total_bytes: 10_000,
                free_bytes,
            })
        };
        let measured = snapshots.disk_usage_bytes(&old);
        let outcome = evict_snapshots_to_target(
            &snapshots,
            policy(),
            &scripted,
            SystemTime::now(),
            &HashSet::new(),
        )
        .unwrap();
        assert!(outcome.triggered);
        assert_eq!(outcome.snapshots_removed, 1);
        assert_eq!(outcome.bytes_freed, measured);
        assert!(measured >= 1000);
        assert!(!snapshots.is_complete(&old));
        assert!(snapshots.is_complete(&young));
    }

    #[test]
    fn snapshot_pass_preserves_fresh_and_reaps_stale() {
        let dir = runner_core::test_support::TempDir::new("gc-snap-keep").unwrap();
        let snapshots = crate::oci::snapshot::SnapshotCache::new(dir.path().join("snapshots"));
        let fresh = publish_snapshot(&snapshots, 3, 100);
        // Incomplete staging, backdated past any grace (directory
        // mtimes are not settable on Windows — skip there; the reap
        // logic itself is pinned portably in the snapshot suite).
        let stale = snapshots.begin_publish(&digest_of(4)).unwrap().unwrap();
        let ancient = SystemTime::now() - Duration::from_secs(400 * 86_400);
        if std::fs::File::open(&stale)
            .and_then(|file| file.set_modified(ancient))
            .is_err()
        {
            eprintln!("cannot backdate test staging dir; skipping stale-reap assert");
            return;
        }
        // Plentiful disk: nothing evicts, but debris still reaps.
        let scripted = || {
            Ok(VolumeMetrics {
                total_bytes: 10_000,
                free_bytes: 9_000,
            })
        };
        let outcome = evict_snapshots_to_target(
            &snapshots,
            policy(),
            &scripted,
            SystemTime::now(),
            &HashSet::new(),
        )
        .unwrap();
        // Fresh baselines survive even a triggered pass; only the
        // backdated staging dir reaps.
        assert_eq!(outcome.snapshots_removed, 0);
        assert_eq!(outcome.stale_reaped, 1);
        assert!(snapshots.is_complete(&fresh));
        assert!(!stale.exists());
    }

    #[test]
    fn snapshot_pass_skips_pinned_digests() {
        let dir = runner_core::test_support::TempDir::new("gc-snap-pin").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        let snapshots = crate::oci::snapshot::SnapshotCache::beside_layer_cache(&cache);
        let guarded = publish_snapshot(&snapshots, 5, 100);
        let exposed = publish_snapshot(&snapshots, 6, 100);
        // Both backdate past the policy floor, so the pin — not age
        // — decides which survives.
        for digest in [&guarded, &exposed] {
            let marker = snapshots
                .rootfs_path(digest)
                .unwrap()
                .parent()
                .unwrap()
                .join(".complete");
            let ancient = SystemTime::now() - Duration::from_secs(200 * 86_400);
            std::fs::File::options()
                .write(true)
                .open(&marker)
                .unwrap()
                .set_modified(ancient)
                .unwrap();
        }
        let _lease = cache.acquire_pin(&guarded).unwrap();
        let scripted = || {
            Ok(VolumeMetrics {
                total_bytes: 10_000,
                free_bytes: 500,
            })
        };
        let outcome = evict_snapshots_to_target(
            &snapshots,
            policy(),
            &scripted,
            SystemTime::now(),
            &cache.live_pins(),
        )
        .unwrap();
        assert!(outcome.triggered);
        assert_eq!(outcome.snapshots_removed, 1);
        assert!(snapshots.is_complete(&guarded));
        assert!(!snapshots.is_complete(&exposed));
    }
}

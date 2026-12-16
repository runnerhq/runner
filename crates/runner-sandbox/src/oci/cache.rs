//! Content-addressed OCI layer cache: verified blobs land here
//! under their hex digests, so repeat pulls never touch the network.
//! Corrupt or partial files fail the hit check and re-download.

use std::path::{Path, PathBuf};

/// Safety signpost planted at the cache root: reassures humans (and
/// disk cleaners) that the directory is disposable cache.
pub const CACHE_SIGNPOST_NAME: &str = "README_SAFE_TO_DELETE.txt";

/// Signpost body: what lives here, why deletion is safe, and how
/// runner self-heals afterwards.
pub const CACHE_SIGNPOST_BODY: &str = "\
This directory is runner's container layer cache.

It holds downloaded container image layer blobs (content-addressed
files named by their SHA-256 digests) plus small per-image manifest
records. runner reads them to launch containers without
re-downloading images it already fetched.

SAFE TO DELETE: you may delete this entire directory at any time to
reclaim disk space. Deleting it will never harm your operating
system, break runner, or delete any of your personal files or code.

runner automatically re-downloads any layer it still needs the next
time you run a container. Nothing stored here is irreplaceable.
";

/// Cap on manifest-record reads: records are small JSON, never
/// megabytes.
pub const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

/// Guard for cache paths: symlinks and non-regular files fail
/// closed. `Ok(false)` is the missing-path case the callers treat
/// as their normal empty state. Only the leaf is inspected, so
/// symlinked ancestors (macOS `/var` temp dirs) keep working.
pub(crate) fn refuse_symlink_or_non_regular(path: &Path, context: &str) -> Result<bool, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(format!("cannot stat {context} {}: {e}", path.display()));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(format!(
            "{context} is a symlink, refusing: {}",
            path.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "{context} is not a regular file: {}",
            path.display()
        ));
    }
    Ok(true)
}

/// Bounded regular read: the symlink guard, then an `O_NOFOLLOW`
/// open on Unix (a link swapped in after the guard fails the open
/// itself), an `is_file` re-verification (open and check are two
/// syscalls), then at most `cap + 1` bytes, failing closed past
/// `cap`. Missing files read `Ok(None)`.
pub(crate) fn read_bounded_regular(
    path: &Path,
    cap: usize,
    context: &str,
) -> Result<Option<Vec<u8>>, String> {
    if !refuse_symlink_or_non_regular(path, context)? {
        return Ok(None);
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| format!("cannot read {context} {}: {e}", path.display()))?
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path)
        .map_err(|e| format!("cannot read {context} {}: {e}", path.display()))?;
    if !file
        .metadata()
        .map_err(|e| format!("cannot stat {context} {}: {e}", path.display()))?
        .file_type()
        .is_file()
    {
        return Err(format!(
            "{context} is not a regular file: {}",
            path.display()
        ));
    }
    use std::io::Read as _;
    let mut bytes = Vec::new();
    file.take(cap as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {context} {}: {e}", path.display()))?;
    if bytes.len() > cap {
        return Err(format!("{context} exceeds {cap} bytes: {}", path.display()));
    }
    Ok(Some(bytes))
}

/// Plant the safety signpost when absent (never clobbers existing
/// content; fails closed so disk problems surface at bootstrap
/// instead of mid-download).
pub(crate) fn ensure_signpost(cache_root: &Path) -> Result<(), String> {
    let signpost = cache_root.join(CACHE_SIGNPOST_NAME);
    if refuse_symlink_or_non_regular(&signpost, "cache signpost")? {
        // An existing regular file (operator note included) stays
        // intact; only a missing signpost is planted.
        return Ok(());
    }
    std::fs::write(&signpost, CACHE_SIGNPOST_BODY)
        .map_err(|e| format!("cannot write cache signpost {}: {e}", signpost.display()))
}

/// Pin-lease lifetime: a lease untouched for longer than this
/// is a crashed holder's leftover, not protection. Twice the
/// snapshot grace: pins outlive any legitimate snapshot pass, so
/// only genuinely dead holders lose protection.
pub const PIN_LEASE_GRACE: std::time::Duration =
    std::time::Duration::from_secs(2 * super::snapshot::STALE_SNAPSHOT_GRACE.as_secs());

/// RAII pin: while alive, GC must not evict the pinned digest
/// (blob bytes mid-pull, or a snapshot mid-publish). The lease is
/// a file `<leases>/<hex>.<pid>.<rand>` holding the digest;
/// dropping releases it, and crashed holders leave files that
/// expire by [`PIN_LEASE_GRACE`] (plus a dead-pid check on Unix)
/// instead of pinning forever.
#[derive(Debug)]
pub struct PinLease {
    path: PathBuf,
}

impl Drop for PinLease {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

impl PinLease {
    /// Acquire a pin for one digest in `leases_dir` (created when
    /// missing): exclusive creation (`create_new`, retried with
    /// fresh randomness on the freak collision) records the
    /// holder's pid in the name for the dead-pid reaper.
    pub fn acquire(leases_dir: &std::path::Path, digest: &str) -> Result<PinLease, String> {
        let hex = LayerCache::hex_of(digest)?;
        std::fs::create_dir_all(leases_dir)
            .map_err(|e| format!("cannot create lease dir {}: {e}", leases_dir.display()))?;
        let pid = std::process::id();
        for _ in 0..3 {
            let rand: u32 = rand::random();
            let path = leases_dir.join(format!("{hex}.{pid}.{rand:08x}"));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(mut file) => {
                    use std::io::Write;
                    file.write_all(digest.as_bytes())
                        .map_err(|e| format!("cannot write lease {}: {e}", path.display()))?;
                    return Ok(PinLease { path });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(format!("cannot create lease {}: {e}", path.display()));
                }
            }
        }
        Err("cannot mint a unique lease name after 3 tries".to_string())
    }

    /// Heartbeat: bump the lease mtime so long operations (slow
    /// pulls, big publishes) keep their pin past the grace. A
    /// swapped-in link refuses instead of heartbeating a target.
    pub fn touch(&self) -> Result<(), String> {
        refuse_symlink_or_non_regular(&self.path, "pin lease")?;
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&self.path)
                .map_err(|e| format!("cannot touch lease {}: {e}", self.path.display()))?
        };
        #[cfg(not(unix))]
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&self.path)
            .map_err(|e| format!("cannot touch lease {}: {e}", self.path.display()))?;
        file.set_modified(std::time::SystemTime::now())
            .map_err(|e| format!("cannot touch lease {}: {e}", self.path.display()))
    }

    /// The owned lease file (for diagnostics and tests).
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

/// Split a lease file name into `(hex, pid)`: strict shape
/// (`<64 hex>.<pid>.<rand>`), anything else is not a lease.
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

/// A lease pins while its mtime is fresh and (on Unix) its holder
/// pid is alive. Unreadable clocks fail toward protection, never
/// eviction; only a clean ESRCH proves death (EPERM means alive
/// but unpermitted).
fn pin_is_live(path: &std::path::Path, pid: u32) -> bool {
    // Planted links never pin: only regular files count, judged
    // without following the path.
    let regular = std::fs::symlink_metadata(path)
        .map(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file())
        .unwrap_or(false);
    if !regular {
        return false;
    }
    let fresh = std::fs::metadata(path)
        .and_then(|meta| meta.modified())
        .map(|mtime| {
            std::time::SystemTime::now()
                .duration_since(mtime)
                .map(|age| age < PIN_LEASE_GRACE)
                .unwrap_or(true)
        })
        .unwrap_or(true);
    if !fresh {
        return false;
    }
    // Unprobable pids (outside pid_t range) are stale, never
    // holders — and the cast below must not wrap (pid `-1` would
    // address every permitted process).
    if pid > i32::MAX as u32 {
        return false;
    }
    #[cfg(unix)]
    {
        // SAFETY: kill(pid, 0) performs no action — it only probes
        // existence. pid > 0 is guaranteed by the parser (0 would
        // address the process group, never a holder).
        let probed = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if probed != 0 {
            return std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH);
        }
        true
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        true
    }
}

/// Content-addressed blob store rooted at one directory.
#[derive(Debug, Clone)]
pub struct LayerCache {
    dir: PathBuf,
}

impl LayerCache {
    /// Cache rooted at an explicit directory (config overrides feed
    /// this constructor; see [`default_dir`](Self::default_dir)).
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// Default root: `$XDG_CACHE_HOME/runner/layers`, else
    /// `~/.cache/runner/layers` (`%LOCALAPPDATA%/runner/layers` on
    /// Windows, `%APPDATA%` fallback).
    pub fn default_dir() -> PathBuf {
        #[cfg(unix)]
        {
            if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|dir| !dir.is_empty()) {
                return PathBuf::from(xdg).join("runner").join("layers");
            }
            if let Some(home) = std::env::var_os("HOME") {
                return PathBuf::from(home)
                    .join(".cache")
                    .join("runner")
                    .join("layers");
            }
            PathBuf::from(".runner-layers")
        }
        #[cfg(not(unix))]
        {
            for key in ["LOCALAPPDATA", "APPDATA"] {
                if let Some(dir) = std::env::var_os(key) {
                    return PathBuf::from(dir).join("runner").join("layers");
                }
            }
            PathBuf::from(".runner-layers")
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Create the cache root (idempotent; call before staging)
    /// and plant the safety signpost when absent, so a manually
    /// deleted cache self-heals on the next bootstrap.
    pub fn ensure_dir(&self) -> Result<(), String> {
        std::fs::create_dir_all(&self.dir)
            .map_err(|e| format!("cannot create layer cache {}: {e}", self.dir.display()))?;
        ensure_signpost(&self.dir)
    }

    /// Hex portion of a `sha256:<hex>` digest (shape-checked).
    /// Shared with the snapshot store so both key content identically.
    pub(crate) fn hex_of(digest: &str) -> Result<&str, String> {
        if digest.len() == 7 + 64
            && digest.starts_with("sha256:")
            && digest[7..].bytes().all(|b| b.is_ascii_hexdigit())
        {
            Ok(&digest[7..])
        } else {
            Err(format!(
                "invalid layer digest '{digest}' (want sha256:<64 hex>)"
            ))
        }
    }

    /// Final resting path for one blob: `<dir>/<hex>`.
    pub fn path_for(&self, digest: &str) -> Result<PathBuf, String> {
        Ok(self.dir.join(Self::hex_of(digest)?))
    }

    /// Ephemeral download path, removed on any failure.
    pub fn tmp_path(&self, digest: &str) -> Result<PathBuf, String> {
        Ok(self.dir.join(format!("{}.tmp", Self::hex_of(digest)?)))
    }

    /// Collision-proof staging path for parallel pulls of one
    /// digest: `<hex>.<pid>.<counter>.tmp`. Distinct workers never
    /// share a staging file, so no pull can truncate another's.
    pub fn tmp_path_unique(&self, digest: &str) -> Result<PathBuf, String> {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let lane = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(self.dir.join(format!(
            "{}.{}.{lane}.tmp",
            Self::hex_of(digest)?,
            std::process::id()
        )))
    }

    /// Resume staging file for one digest: `<hex>.part`. Survives
    /// stall timeouts (with its sidecar) and is scrubbed on any
    /// size/digest/overrun failure.
    pub fn part_path(&self, digest: &str) -> Result<PathBuf, String> {
        Ok(self.dir.join(format!("{}.part", Self::hex_of(digest)?)))
    }

    /// Resume sidecar for one digest: `<hex>.resume.json` (captured
    /// length; the blob digest validates the resumed bytes at
    /// commit). Written beside the `.part` file.
    pub fn resume_path(&self, digest: &str) -> Result<PathBuf, String> {
        Ok(self
            .dir
            .join(format!("{}.resume.json", Self::hex_of(digest)?)))
    }

    /// Pin-lease directory (`<dir>/leases`); the lease itself
    /// creates it on first acquisition.
    pub fn leases_dir(&self) -> std::path::PathBuf {
        self.dir.join("leases")
    }

    /// Pin one digest against GC eviction: the returned guard
    /// owns the lease file, and dropping it releases the pin. Pins
    /// cover the pull-to-record window and snapshot publishes;
    /// crashed holders leave files that expire by
    /// [`PIN_LEASE_GRACE`]. Acquisition also reaps stale leases,
    /// so the directory stays proportional to live pulls.
    pub fn acquire_pin(&self, digest: &str) -> Result<PinLease, String> {
        self.reap_stale_pins();
        PinLease::acquire(&self.leases_dir(), digest)
    }

    /// Digests holding at least one live pin: advisory pins GC
    /// honors. Expired, pid-dead, and misshapen lease files pin
    /// nothing.
    pub fn live_pins(&self) -> std::collections::HashSet<String> {
        let mut live = std::collections::HashSet::new();
        let Ok(entries) = std::fs::read_dir(self.leases_dir()) else {
            return live;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            if let Some((hex, pid)) = parse_lease_name(name) {
                if pin_is_live(&path, pid) {
                    live.insert(format!("sha256:{hex}"));
                }
            }
        }
        live
    }

    /// Delete stale lease files (expired or pid-dead). Returns the
    /// count reaped; failures to delete — and files that never
    /// looked like leases — are left for the next pass.
    pub fn reap_stale_pins(&self) -> usize {
        let mut reaped = 0;
        let Ok(entries) = std::fs::read_dir(self.leases_dir()) else {
            return reaped;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            if let Some((_, pid)) = parse_lease_name(name) {
                if !pin_is_live(&path, pid) && std::fs::remove_file(&path).is_ok() {
                    reaped += 1;
                }
            }
        }
        reaped
    }

    /// Hit check: the blob exists with exactly the declared size.
    /// Content hashes verify at download time, so a size match on an
    /// intact filesystem is a valid hit; anything else re-downloads.
    pub fn contains(&self, digest: &str, expected_size: u64) -> bool {
        let Ok(path) = self.path_for(digest) else {
            return false;
        };
        // Judged without following links: a planted symlink never
        // satisfies a cache hit, whatever its target holds.
        std::fs::symlink_metadata(&path)
            .map(|meta| {
                !meta.file_type().is_symlink() && meta.is_file() && meta.len() == expected_size
            })
            .unwrap_or(false)
    }

    /// Atomically install a verified staging file (same-directory
    /// rename; the caller verified bytes and digest first).
    pub fn commit_tmp(&self, tmp: &Path, digest: &str) -> Result<PathBuf, String> {
        // The staging source must exist as a regular file, and the
        // destination must be missing or regular: links on either
        // side fail closed before the rename.
        if !refuse_symlink_or_non_regular(tmp, "staging blob")? {
            return Err(format!("staging blob missing: {}", tmp.display()));
        }
        let path = self.path_for(digest)?;
        refuse_symlink_or_non_regular(&path, "layer blob")?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create layer cache {}: {e}", parent.display()))?;
        }
        std::fs::rename(tmp, &path)
            .map_err(|e| format!("cannot commit layer {}: {e}", path.display()))?;
        Ok(path)
    }

    /// Staging files older than `grace` (crashed downloads; the grace
    /// keeps a concurrent pull's live `.tmp` safe). Covers plain
    /// `.tmp` files, `.part` resume bodies, and `.resume.json`
    /// sidecars — never bare blobs or manifests.
    pub fn stale_tmps(&self, grace: std::time::Duration) -> Vec<PathBuf> {
        let mut stale = Vec::new();
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return stale;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let is_staging = path.extension().is_some_and(|ext| ext == "tmp")
                || name.ends_with(".part")
                || name.ends_with(".resume.json");
            if !is_staging {
                continue;
            }
            // The link itself ages, never its target.
            let old = std::fs::symlink_metadata(&path)
                .and_then(|meta| meta.modified())
                .map(|modified| modified.elapsed().unwrap_or_default() > grace)
                .unwrap_or(false);
            if old {
                stale.push(path);
            }
        }
        stale
    }
}

/// One cached layer entry inside a stored manifest.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StoredLayer {
    pub digest: String,
    pub size: u64,
}

/// Resolved image record: which manifest a reference pulled, and the
/// layers it needs. Written on every pull (tags are mutable, so the
/// record always reflects the last resolution).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StoredManifest {
    pub reference: String,
    pub manifest_digest: String,
    pub layers: Vec<StoredLayer>,
    pub pulled_at_secs: u64,
}

/// Aggregate OCI cache counts for dashboards and streams.
/// Best-effort: missing or unreadable stores summarize as zero,
/// never fail. Layer counts are unique digests across all
/// manifests, so shared blobs never inflate presence fractions.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct CacheSummary {
    pub images: usize,
    pub layers: usize,
    pub present_layers: usize,
    /// Bytes on disk (unique present blobs only).
    pub size_bytes: u64,
}

/// Summarize the default cache: image records plus on-disk
/// layer presence and bytes.
pub fn cache_summary() -> CacheSummary {
    cache_summary_at(&LayerCache::default_dir())
}

/// Summarize the cache rooted at `cache_dir` (same layout as
/// the default: blobs beside an `images/` record store).
pub fn cache_summary_at(cache_dir: &std::path::Path) -> CacheSummary {
    let cache = LayerCache::new(cache_dir.to_path_buf());
    let store = ImageStore::new(cache.dir());
    summarize_cache(&store, &cache)
}

/// Summarize one store (production passes explicit roots
/// through [`cache_summary_at`]).
fn summarize_cache(store: &ImageStore, cache: &LayerCache) -> CacheSummary {
    let mut summary = CacheSummary {
        images: 0,
        layers: 0,
        present_layers: 0,
        size_bytes: 0,
    };
    let mut seen = std::collections::HashSet::new();
    let mut seen_present = std::collections::HashSet::new();
    for (_, manifest) in store.list_manifests() {
        summary.images += 1;
        for layer in &manifest.layers {
            // Unique digests only: a blob shared by N images
            // counts once toward layers, and once toward
            // presence/bytes when actually on disk. Presence is
            // tested per reference (not per first sighting) so
            // inconsistent records stay order-independent.
            if seen.insert(layer.digest.clone()) {
                summary.layers += 1;
            }
            if cache.contains(&layer.digest, layer.size)
                && seen_present.insert(layer.digest.clone())
            {
                summary.present_layers += 1;
                summary.size_bytes += layer.size;
            }
        }
    }
    summary
}

/// Outcome of removing one cached image record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoveOutcome {
    pub reference: String,
    /// Exclusive blobs deleted from disk.
    pub blobs_removed: usize,
    /// Bytes freed by those deletions.
    pub bytes_reclaimed: u64,
    /// Removed-image layers still referenced by other images.
    pub shared_preserved: usize,
}

/// Per-image manifest records under `<cache>/images/`, keyed by
/// percent-escaped reference (injective: distinct refs never share
/// a file).
#[derive(Debug, Clone)]
pub struct ImageStore {
    dir: PathBuf,
}

/// Percent-escape a reference into a safe filename (unreserved bytes
/// pass through; everything else becomes `%XX`, `%` first).
fn escape_ref(reference: &str) -> String {
    let mut out = String::with_capacity(reference.len());
    for byte in reference.bytes() {
        match byte {
            b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

impl ImageStore {
    pub fn new(cache_dir: &Path) -> Self {
        Self {
            dir: cache_dir.join("images"),
        }
    }

    pub fn manifest_path(&self, reference: &str) -> PathBuf {
        self.dir.join(format!("{}.json", escape_ref(reference)))
    }

    /// Read one record (`None` when missing, corrupt, oversize,
    /// or linked — caches are disposable, so all four self-heal on
    /// the next pull).
    pub fn read_manifest(&self, reference: &str) -> Option<StoredManifest> {
        let bytes = read_bounded_regular(
            &self.manifest_path(reference),
            MAX_MANIFEST_BYTES,
            "image manifest",
        )
        .ok()
        .flatten()?;
        serde_json::from_slice(&bytes).ok()
    }

    pub fn write_manifest(&self, reference: &str, manifest: &StoredManifest) -> Result<(), String> {
        std::fs::create_dir_all(&self.dir)
            .map_err(|e| format!("cannot create image store {}: {e}", self.dir.display()))?;
        // The store bootstrap creates the cache root as a side
        // effect (parent chain), so it plants the signpost too.
        if let Some(root) = self.dir.parent() {
            ensure_signpost(root)?;
        }
        let bytes = serde_json::to_string_pretty(manifest)
            .map_err(|e| format!("cannot encode manifest: {e}"))?;
        // Escaped references are bare `[a-z0-9._%-]` names, so the
        // atomic writer accepts them; the staged temp lives beside
        // the destination and can never strand a torn manifest.
        let file_name = format!("{}.json", escape_ref(reference));
        runner_core::fs::cow::atomic_write_in_dir(&self.dir, &file_name, bytes.as_bytes())
            .map_err(|e| format!("cannot write manifest: {e}"))?;
        Ok(())
    }

    /// All readable records (corrupt, oversize, and linked files
    /// skipped).
    pub fn list_manifests(&self) -> Vec<(String, StoredManifest)> {
        let mut out = Vec::new();
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return out;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "json") {
                let bytes = read_bounded_regular(&path, MAX_MANIFEST_BYTES, "image manifest")
                    .ok()
                    .flatten();
                if let Some(bytes) = bytes {
                    if let Ok(manifest) = serde_json::from_slice::<StoredManifest>(&bytes) {
                        out.push((manifest.reference.clone(), manifest));
                    }
                }
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Remove one image record, deleting only its exclusive blobs:
    /// layers still referenced by remaining manifests are preserved
    /// (reference-counted after the unlink). Unknown references fail
    /// closed naming the list command.
    pub fn remove_image(
        &self,
        cache: &LayerCache,
        reference: &str,
    ) -> Result<RemoveOutcome, String> {
        let manifest = self
            .read_manifest(reference)
            .ok_or_else(|| format!("unknown image '{reference}' (see `runner image list`)"))?;
        // Re-verify before unlinking: a link swapped in after the
        // read must fail closed, never unlink a target.
        refuse_symlink_or_non_regular(&self.manifest_path(reference), "image manifest")?;
        std::fs::remove_file(self.manifest_path(reference))
            .map_err(|e| format!("cannot remove image '{reference}': {e}"))?;
        // Reference-count the removed layers against every REMAINING
        // manifest: only zero-count blobs are deleted.
        let mut referenced = std::collections::HashSet::new();
        for (_, live) in self.list_manifests() {
            for layer in live.layers {
                referenced.insert(layer.digest);
            }
        }
        let mut outcome = RemoveOutcome {
            reference: reference.to_string(),
            blobs_removed: 0,
            bytes_reclaimed: 0,
            shared_preserved: 0,
        };
        let mut first_error: Option<String> = None;
        for layer in manifest.layers {
            if referenced.contains(&layer.digest) {
                outcome.shared_preserved += 1;
                continue;
            }
            let path = match cache.path_for(&layer.digest) {
                Ok(path) => path,
                Err(e) => {
                    if first_error.is_none() {
                        first_error = Some(e);
                    }
                    continue;
                }
            };
            // Missing blobs (partial cache) are already gone: no
            // bytes, no error, no double count. Links and
            // non-regular files record an error instead of
            // following or unlinking unexpected targets.
            let bytes = match std::fs::symlink_metadata(&path) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                    if first_error.is_none() {
                        first_error = Some(format!(
                            "layer blob is not a regular file, refusing to unlink: {}",
                            path.display()
                        ));
                    }
                    continue;
                }
                Ok(meta) => meta.len(),
                Err(_) => continue,
            };
            match std::fs::remove_file(&path) {
                Ok(()) => {
                    outcome.blobs_removed += 1;
                    outcome.bytes_reclaimed += bytes;
                }
                Err(e) => {
                    if first_error.is_none() {
                        first_error = Some(format!("cannot remove layer {}: {e}", path.display()));
                    }
                }
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(outcome)
    }

    /// Layer blobs on disk that no manifest record references.
    pub fn unreferenced_blobs(&self, cache: &LayerCache) -> Vec<PathBuf> {
        use std::collections::HashSet;
        let mut referenced = HashSet::new();
        for (_, manifest) in self.list_manifests() {
            for layer in manifest.layers {
                referenced.insert(layer.digest);
            }
        }
        let mut orphaned = Vec::new();
        let Ok(entries) = std::fs::read_dir(cache.dir()) else {
            return orphaned;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            // 64 lowercase hex chars with no extension: a layer blob.
            let is_blob = name.len() == 64
                && name
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
                && path.extension().is_none();
            if !is_blob {
                continue;
            }
            if !referenced.contains(&format!("sha256:{name}")) {
                orphaned.push(path);
            }
        }
        orphaned.sort();
        orphaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest() -> String {
        format!("sha256:{}", "c".repeat(64))
    }

    #[test]
    fn default_dir_is_layers_suffixed() {
        // Env-dependent root, stable suffix on every platform.
        let dir = LayerCache::default_dir();
        assert!(dir.ends_with(Path::new("runner").join("layers")), "{dir:?}");
    }

    #[test]
    fn paths_derive_from_hex_and_reject_garbage() {
        let cache = LayerCache::new(PathBuf::from("/tmp/layers"));
        let path = cache.path_for(&digest()).unwrap();
        assert_eq!(path.file_name().unwrap().to_str().unwrap(), "c".repeat(64));
        let tmp = cache.tmp_path(&digest()).unwrap();
        assert!(tmp.to_string_lossy().ends_with(".tmp"));
        for bad in ["", "sha256:xyz", "md5:00", "not-a-digest"] {
            assert!(cache.path_for(bad).is_err(), "{bad}");
            assert!(cache.tmp_path(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn contains_checks_existence_and_size() {
        let dir = runner_core::test_support::TempDir::new("layer-hit").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        let digest = digest();
        // Missing: no hit.
        assert!(!cache.contains(&digest, 4));
        // Present but wrong size: no hit (truncated impostor).
        cache.ensure_dir().unwrap();
        std::fs::write(cache.path_for(&digest).unwrap(), b"xy").unwrap();
        assert!(!cache.contains(&digest, 4));
        // Exact: hit. Invalid digests never hit.
        std::fs::write(cache.path_for(&digest).unwrap(), b"wxyz").unwrap();
        assert!(cache.contains(&digest, 4));
        assert!(!cache.contains("bogus", 4));
    }

    #[test]
    fn commit_installs_and_consumes_tmp() {
        let dir = runner_core::test_support::TempDir::new("layer-commit").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        let digest = digest();
        cache.ensure_dir().unwrap();
        let tmp = cache.tmp_path(&digest).unwrap();
        std::fs::write(&tmp, b"blob").unwrap();
        let path = cache.commit_tmp(&tmp, &digest).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"blob");
        assert!(!tmp.exists());
        assert!(cache.contains(&digest, 4));
    }

    #[test]
    fn ensure_dir_plants_safety_signpost() {
        let dir = runner_core::test_support::TempDir::new("layer-signpost").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        cache.ensure_dir().unwrap();
        let body =
            std::fs::read_to_string(dir.path().join("layers").join(CACHE_SIGNPOST_NAME)).unwrap();
        // All four reassurances present verbatim.
        assert!(body.contains("container image layer blobs"), "{body}");
        assert!(body.contains("SAFE TO DELETE"), "{body}");
        assert!(body.contains("never harm your operating"), "{body}");
        assert!(body.contains("automatically re-downloads"), "{body}");
    }

    #[test]
    fn signpost_self_heals_and_never_clobbers() {
        let dir = runner_core::test_support::TempDir::new("layer-heal").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        cache.ensure_dir().unwrap();
        // Deleting just the file restores it on re-bootstrap.
        let signpost = dir.path().join("layers").join(CACHE_SIGNPOST_NAME);
        std::fs::remove_file(&signpost).unwrap();
        cache.ensure_dir().unwrap();
        assert_eq!(
            std::fs::read_to_string(&signpost).unwrap(),
            CACHE_SIGNPOST_BODY
        );
        // Deleting the whole tree restores both on re-bootstrap.
        std::fs::remove_dir_all(dir.path().join("layers")).unwrap();
        cache.ensure_dir().unwrap();
        assert_eq!(
            std::fs::read_to_string(&signpost).unwrap(),
            CACHE_SIGNPOST_BODY
        );
        // Pre-existing content (even foreign) is never overwritten.
        std::fs::write(&signpost, "operator note").unwrap();
        cache.ensure_dir().unwrap();
        assert_eq!(std::fs::read_to_string(&signpost).unwrap(), "operator note");
    }

    fn write_blob(cache: &LayerCache, hex: &str, bytes: &[u8]) -> String {
        std::fs::create_dir_all(cache.dir()).unwrap();
        std::fs::write(cache.dir().join(hex), bytes).unwrap();
        format!("sha256:{hex}")
    }

    fn write_record(store: &ImageStore, reference: &str, layers: Vec<(String, u64)>) {
        store
            .write_manifest(
                reference,
                &StoredManifest {
                    reference: reference.to_string(),
                    manifest_digest: "sha256:bbbb".to_string(),
                    layers: layers
                        .into_iter()
                        .map(|(digest, size)| StoredLayer { digest, size })
                        .collect(),
                    pulled_at_secs: 1,
                },
            )
            .unwrap();
    }

    #[test]
    fn summarize_cache_counts_images_layers_and_bytes() {
        let dir = runner_core::test_support::TempDir::new("layer-summary").unwrap();
        let root = dir.path().join("layers");
        let cache = LayerCache::new(root.clone());
        let store = ImageStore::new(cache.dir());
        // Empty store summarizes as zero, never fails.
        assert_eq!(
            cache_summary_at(&root),
            CacheSummary {
                images: 0,
                layers: 0,
                present_layers: 0,
                size_bytes: 0,
            }
        );
        let present = write_blob(&cache, &"c".repeat(64), &[3u8; 8]);
        let missing = format!("sha256:{}", "d".repeat(64));
        write_record(&store, "img:1", vec![(present.clone(), 8), (missing, 24)]);
        assert_eq!(
            cache_summary_at(&root),
            CacheSummary {
                images: 1,
                layers: 2,
                present_layers: 1,
                size_bytes: 8,
            }
        );
        // A second image sharing the blob adds no new digest
        // and no new bytes on disk.
        write_record(&store, "img:2", vec![(present, 8)]);
        assert_eq!(
            cache_summary_at(&root),
            CacheSummary {
                images: 2,
                layers: 2,
                present_layers: 1,
                size_bytes: 8,
            }
        );
    }

    #[test]
    fn remove_image_keeps_shared_blobs_deletes_exclusive() {
        let dir = runner_core::test_support::TempDir::new("layer-rm").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        let store = ImageStore::new(cache.dir());
        let shared = write_blob(&cache, &"a".repeat(64), &[1u8; 16]);
        let only_b = write_blob(&cache, &"b".repeat(64), &[2u8; 32]);
        write_record(&store, "img-a:1", vec![(shared.clone(), 16)]);
        write_record(
            &store,
            "img-b:1",
            vec![(shared.clone(), 16), (only_b.clone(), 32)],
        );
        let outcome = store.remove_image(&cache, "img-b:1").unwrap();
        assert_eq!(
            outcome,
            RemoveOutcome {
                reference: "img-b:1".to_string(),
                blobs_removed: 1,
                bytes_reclaimed: 32,
                shared_preserved: 1,
            }
        );
        // Exclusive blob gone, shared blob and survivor record stay.
        assert!(!cache.path_for(&only_b).unwrap().exists());
        assert!(cache.path_for(&shared).unwrap().exists());
        assert!(store.read_manifest("img-a:1").is_some());
        assert!(store.read_manifest("img-b:1").is_none());
    }

    #[test]
    fn remove_image_missing_reference_fails_gracefully() {
        let dir = runner_core::test_support::TempDir::new("layer-rm-missing").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        let store = ImageStore::new(cache.dir());
        let err = store.remove_image(&cache, "ghost:latest").unwrap_err();
        assert!(err.contains("unknown image 'ghost:latest'"), "{err}");
        assert!(err.contains("runner image list"), "{err}");
    }

    #[test]
    fn remove_image_tolerates_partial_cache() {
        let dir = runner_core::test_support::TempDir::new("layer-rm-partial").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        let store = ImageStore::new(cache.dir());
        // Record references a blob never downloaded: removal still
        // succeeds, reclaiming nothing.
        write_record(
            &store,
            "thin:1",
            vec![(format!("sha256:{}", "d".repeat(64)), 64)],
        );
        let outcome = store.remove_image(&cache, "thin:1").unwrap();
        assert_eq!(outcome.blobs_removed, 0);
        assert_eq!(outcome.bytes_reclaimed, 0);
    }

    #[test]
    fn pin_lifecycle_pins_until_drop() {
        let dir = runner_core::test_support::TempDir::new("layer-pin").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        let digest = digest();
        // No leases: nothing pinned (missing dir reads empty).
        assert!(cache.live_pins().is_empty());
        let lease = cache.acquire_pin(&digest).unwrap();
        assert!(lease.path().starts_with(cache.leases_dir()));
        // Filename shape: `<hex>.<pid>.<rand>`.
        let name = lease.path().file_name().unwrap().to_str().unwrap();
        let mut parts = name.split('.');
        assert_eq!(parts.next().unwrap(), &digest["sha256:".len()..]);
        assert_eq!(
            parts.next().unwrap().parse::<u32>().unwrap(),
            std::process::id()
        );
        assert!(parts.next().is_some());
        assert!(parts.next().is_none());
        assert_eq!(
            cache.live_pins(),
            std::collections::HashSet::from([digest.clone()])
        );
        // Distinct holders pin independently.
        let second = cache.acquire_pin(&digest).unwrap();
        assert_ne!(lease.path(), second.path());
        drop(lease);
        assert!(cache.live_pins().contains(&digest));
        drop(second);
        assert!(cache.live_pins().is_empty());
        // Garbage digests never pin.
        assert!(cache.acquire_pin("bogus").is_err());
    }

    #[test]
    fn touch_refreshes_heartbeat() {
        let dir = runner_core::test_support::TempDir::new("layer-pintouch").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        let digest = digest();
        let lease = cache.acquire_pin(&digest).unwrap();
        assert!(cache.live_pins().contains(&digest));
        // Age the lease past the grace: the pin lapses ...
        let old = std::time::SystemTime::now()
            .checked_sub(PIN_LEASE_GRACE + std::time::Duration::from_secs(1))
            .unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(lease.path())
            .unwrap()
            .set_modified(old)
            .unwrap();
        assert!(cache.live_pins().is_empty());
        // ... until the holder heartbeats.
        lease.touch().unwrap();
        assert!(cache.live_pins().contains(&digest));
    }

    #[test]
    fn stale_and_foreign_files_pin_nothing() {
        let dir = runner_core::test_support::TempDir::new("layer-pinrot").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        std::fs::create_dir_all(cache.leases_dir()).unwrap();
        let hex = "c".repeat(64);
        let old = std::time::SystemTime::now()
            .checked_sub(PIN_LEASE_GRACE + std::time::Duration::from_secs(1))
            .unwrap();
        // Expired holder (own pid, ancient mtime).
        let stale = cache
            .leases_dir()
            .join(format!("{hex}.{}.deadbeef", std::process::id()));
        std::fs::write(&stale, format!("sha256:{hex}")).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&stale)
            .unwrap()
            .set_modified(old)
            .unwrap();
        // Unprobable pid (fresh mtime, dead by construction).
        let nopid = cache
            .leases_dir()
            .join(format!("{hex}.{}.12345678", u32::MAX));
        std::fs::write(&nopid, format!("sha256:{hex}")).unwrap();
        // Misshapen names are not leases at all.
        for name in [
            "note.txt",
            "short.123.abcd",
            &format!("{hex}.0.abcd"),
            &format!("{hex}.123"),
            &format!("{hex}.123.abcd.extra"),
        ] {
            std::fs::write(cache.leases_dir().join(name), b"x").unwrap();
        }
        assert!(cache.live_pins().is_empty());
        // The reaper clears the two stale leases and keeps every
        // foreign file.
        assert_eq!(cache.reap_stale_pins(), 2);
        assert!(cache.leases_dir().join("note.txt").exists());
        // A fresh pin survives the reaper.
        let digest = format!("sha256:{hex}");
        let lease = cache.acquire_pin(&digest).unwrap();
        assert_eq!(cache.reap_stale_pins(), 0);
        assert!(lease.path().exists());
    }

    #[cfg(unix)]
    #[test]
    fn dead_pid_releases_pin() {
        let dir = runner_core::test_support::TempDir::new("layer-pinesrch").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        std::fs::create_dir_all(cache.leases_dir()).unwrap();
        // A pid that just exited: the kernel reports ESRCH.
        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg("exit 0")
            .spawn()
            .unwrap();
        let pid = child.id();
        child.wait().unwrap();
        let hex = "c".repeat(64);
        let lease = cache.leases_dir().join(format!("{hex}.{pid}.12345678"));
        std::fs::write(&lease, format!("sha256:{hex}")).unwrap();
        assert!(cache.live_pins().is_empty());
        assert_eq!(cache.reap_stale_pins(), 1);
    }

    #[test]
    fn parse_lease_name_accepts_and_rejects() {
        let hex = "c".repeat(64);
        assert_eq!(
            parse_lease_name(&format!("{hex}.1234.abcdef01")),
            Some((hex.clone(), 1234))
        );
        for bad in [
            "note.txt".to_string(),
            "short.123.abcd".to_string(),
            format!("{hex}.0.abcd"),
            format!("{hex}.abc.abcd"),
            format!("{hex}.123"),
            format!("{hex}.123.abcd.extra"),
            format!("{}.123.abcd", "g".repeat(64)),
        ] {
            assert!(parse_lease_name(&bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn manifest_store_bootstrap_plants_signpost() {
        let dir = runner_core::test_support::TempDir::new("layer-store-sign").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        let store = ImageStore::new(cache.dir());
        store
            .write_manifest(
                "example.com/app:1",
                &StoredManifest {
                    reference: "example.com/app:1".to_string(),
                    manifest_digest: "sha256:bbbb".to_string(),
                    layers: vec![],
                    pulled_at_secs: 1,
                },
            )
            .unwrap();
        assert!(dir.path().join("layers").join(CACHE_SIGNPOST_NAME).exists());
    }

    #[test]
    fn ensure_signpost_preserves_operator_note() {
        let dir = runner_core::test_support::TempDir::new("layer-sign").unwrap();
        let root = dir.path().join("layers");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join(CACHE_SIGNPOST_NAME), "operator note").unwrap();
        ensure_signpost(&root).unwrap();
        assert_eq!(
            std::fs::read(root.join(CACHE_SIGNPOST_NAME)).unwrap(),
            b"operator note"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cache_refuses_symlinks_without_touching_targets() {
        let dir = runner_core::test_support::TempDir::new("layer-link").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        cache.ensure_dir().unwrap();
        let digest = digest();
        // A symlinked blob never satisfies a cache hit, whatever
        // the target holds.
        let target = dir.path().join("target");
        std::fs::write(&target, b"wxyz").unwrap();
        let blob = cache.path_for(&digest).unwrap();
        std::os::unix::fs::symlink(&target, &blob).unwrap();
        assert!(!cache.contains(&digest, 4));
        // A symlinked signpost fails closed instead of counting as
        // planted.
        let signpost = cache.dir().join(CACHE_SIGNPOST_NAME);
        let note = dir.path().join("note");
        std::fs::write(&note, "operator note").unwrap();
        std::fs::remove_file(&signpost).unwrap();
        std::os::unix::fs::symlink(&note, &signpost).unwrap();
        let err = ensure_signpost(cache.dir()).expect_err("link must refuse");
        assert!(err.contains("symlink"), "{err}");
        // A symlinked staging source refuses the commit ...
        let tmp = cache.tmp_path(&digest).unwrap();
        std::os::unix::fs::symlink(&target, &tmp).unwrap();
        let err = cache
            .commit_tmp(&tmp, &digest)
            .expect_err("link must refuse");
        assert!(err.contains("symlink"), "{err}");
        std::fs::remove_file(&tmp).unwrap();
        std::fs::write(&tmp, b"blob").unwrap();
        // ... as does a symlinked destination: the rename never
        // runs, so the target keeps its bytes in every case.
        let err = cache
            .commit_tmp(&tmp, &digest)
            .expect_err("link must refuse");
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(std::fs::read(&target).unwrap(), b"wxyz");
        assert_eq!(std::fs::read(&note).unwrap(), b"operator note");
    }

    #[test]
    fn cache_refuses_non_regular_files() {
        let dir = runner_core::test_support::TempDir::new("layer-dir").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        cache.ensure_dir().unwrap();
        // A directory at the blob path is never a hit.
        let digest = digest();
        std::fs::create_dir(cache.path_for(&digest).unwrap()).unwrap();
        assert!(!cache.contains(&digest, 4));
        // A directory at the signpost path fails closed.
        let signpost = cache.dir().join(CACHE_SIGNPOST_NAME);
        std::fs::remove_file(&signpost).unwrap();
        std::fs::create_dir(&signpost).unwrap();
        let err = ensure_signpost(cache.dir()).expect_err("dir must refuse");
        assert!(err.contains("regular file"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn pin_lease_refuses_symlinks() {
        let dir = runner_core::test_support::TempDir::new("layer-pinlink").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        let lease = cache.acquire_pin(&digest()).unwrap();
        assert!(cache.live_pins().contains(&digest()));
        // Swap the lease file for a link: heartbeats refuse, and the
        // link never counts as a live pin.
        let path = lease.path().to_path_buf();
        let target = dir.path().join("target");
        std::fs::write(&target, digest()).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let probe = PinLease { path: path.clone() };
        let err = probe.touch().expect_err("link must refuse");
        assert!(err.contains("symlink"), "{err}");
        assert!(!pin_is_live(&path, std::process::id()));
        assert!(cache.live_pins().is_empty());
        std::mem::forget(probe);
        std::mem::forget(lease);
        assert_eq!(std::fs::read(&target).unwrap(), digest().as_bytes());
    }

    #[test]
    fn manifest_reads_skip_oversize_and_non_regular() {
        let dir = runner_core::test_support::TempDir::new("layer-big").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        let store = ImageStore::new(cache.dir());
        write_record(&store, "img:1", vec![]);
        // An oversize record reads as missing and lists as skipped.
        let path = store.manifest_path("img:1");
        std::fs::write(&path, vec![b'x'; MAX_MANIFEST_BYTES + 1]).unwrap();
        assert!(store.read_manifest("img:1").is_none());
        assert!(store.list_manifests().is_empty());
        // A directory at the record path behaves the same.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(store.read_manifest("img:1").is_none());
        assert!(store.list_manifests().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn manifest_reads_skip_symlinks_without_reading_targets() {
        let dir = runner_core::test_support::TempDir::new("layer-mlink").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        let store = ImageStore::new(cache.dir());
        write_record(&store, "img:1", vec![]);
        write_record(&store, "img:2", vec![]);
        // The linked record vanishes from reads and lists while its
        // sibling still resolves; the target is never read.
        let path = store.manifest_path("img:1");
        let target = dir.path().join("target.json");
        std::fs::write(&target, b"{\"reference\":\"img:1\"}").unwrap();
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(store.read_manifest("img:1").is_none());
        let listed = store.list_manifests();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].0, "img:2");
        assert_eq!(
            std::fs::read(&target).unwrap(),
            b"{\"reference\":\"img:1\"}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn remove_image_refuses_links_without_unlinking_targets() {
        let dir = runner_core::test_support::TempDir::new("layer-rmlink").unwrap();
        let cache = LayerCache::new(dir.path().join("layers"));
        let store = ImageStore::new(cache.dir());
        let blob = write_blob(&cache, &"d".repeat(64), &[7u8; 8]);
        write_record(&store, "img:1", vec![(blob.clone(), 8)]);
        // A linked record reads as unknown: nothing is unlinked.
        let manifest = store.manifest_path("img:1");
        let record = std::fs::read(&manifest).unwrap();
        let manifest_target = dir.path().join("manifest-target.json");
        std::fs::write(&manifest_target, b"{}").unwrap();
        std::fs::remove_file(&manifest).unwrap();
        std::os::unix::fs::symlink(&manifest_target, &manifest).unwrap();
        let err = store
            .remove_image(&cache, "img:1")
            .expect_err("link must refuse");
        assert!(err.contains("unknown image"), "{err}");
        std::fs::remove_file(&manifest).unwrap();
        std::fs::write(&manifest, &record).unwrap();
        // A linked blob records an error instead of unlinking the
        // target; the record itself is still removed.
        let blob_path = cache.path_for(&blob).unwrap();
        let blob_bytes = std::fs::read(&blob_path).unwrap();
        let blob_target = dir.path().join("blob-target");
        std::fs::write(&blob_target, b"victim").unwrap();
        std::fs::remove_file(&blob_path).unwrap();
        std::os::unix::fs::symlink(&blob_target, &blob_path).unwrap();
        let err = store
            .remove_image(&cache, "img:1")
            .expect_err("link must refuse");
        assert!(err.contains("refusing to unlink"), "{err}");
        assert!(store.read_manifest("img:1").is_none());
        assert_eq!(blob_bytes, vec![7u8; 8]);
        assert_eq!(std::fs::read(&blob_target).unwrap(), b"victim");
        assert_eq!(std::fs::read(&manifest_target).unwrap(), b"{}");
    }
}

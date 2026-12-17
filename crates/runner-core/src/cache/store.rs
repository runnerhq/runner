//! Transparent LAN cache: content-addressed disk store with S3-FIFO eviction.
//!
//! Backs the `ACTIONS_CACHE_URL` proxy server. Layout under the cache dir:
//!
//! * `index.json` — entries + aggregate stats (atomic temp+rename writes).
//! * `<sha256(version,key)>` — committed archives.
//! * `<id>.tmp` — in-progress chunked uploads.
//! * `chunks/<aa>/<sha256>` — shared FastCDC pieces of CAS objects.
//! * `recipes/<sha256>.json` — one recipe per chunked CAS object.
//! * `assemblies/<sha256>` — flat reassembly of a multi-chunk object.
//! * `wal/log` — CRC-32 frames replayed before the next index snapshot.
//!
//! All operations are synchronous behind one short mutex (LAN-scale
//! critical sections; no async locks across file IO). A corrupt index
//! starts fresh with a loud log: cache loss means misses, never money.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Process-wide staging counter: paired with the pid, every
/// staged temp path is unique even for concurrent same-digest
/// uploads (and across daemons sharing a directory).
static CAS_STAGE_COUNTER: AtomicU64 = AtomicU64::new(0);
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Default budget when `[cache] max_size_gb` is unset.
pub const DEFAULT_MAX_SIZE_GB: u64 = 10;
/// Namespace for legacy unscoped entries and clients (`global`).
pub const GLOBAL_SCOPE: &str = "global";
/// Index version used by content-addressed objects.
pub const CAS_VERSION: &str = "cas";
/// On-disk `index.json` schema. A different version is quarantined.
pub const INDEX_SCHEMA_VERSION: u32 = 1;

fn default_scope() -> String {
    GLOBAL_SCOPE.to_string()
}

/// One committed archive. `scope` is the `owner/repo` namespace
/// (`global` for legacy rows, which predate the field).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheEntryMeta {
    pub id: u64,
    #[serde(default = "default_scope")]
    pub scope: String,
    pub key: String,
    pub version: String,
    pub file: String,
    pub size: u64,
    pub created_unix_secs: u64,
    pub accessed_unix_secs: u64,
    pub hits: u64,
    /// Hex SHA-256 of the committed bytes, hashed at commit time.
    /// `None` for rows committed before digest recording (old
    /// indexes keep parsing; old peers simply skip verification).
    #[serde(default)]
    pub sha256: Option<String>,
    /// Relative path of the FastCDC recipe (`recipes/<sha>.json`).
    /// `None` for flat archives and legacy CAS rows.
    #[serde(default)]
    pub recipe: Option<String>,
}

/// Aggregate counters (persisted with the index). New fields must
/// stay `#[serde(default)]` so pre-existing indexes keep parsing.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CacheStatsData {
    pub hits: u64,
    pub misses: u64,
    pub bytes_served: u64,
    pub bytes_uploaded: u64,
    /// Peer hits served via federation fallback.
    #[serde(default)]
    pub remote_hits: u64,
    /// Archive bytes pulled in from LAN peers.
    #[serde(default)]
    pub remote_bytes_imported: u64,
    /// Archive bytes served to LAN peers (non-loopback downloads).
    #[serde(default)]
    pub remote_bytes_served: u64,
    /// Content-addressed objects newly stored.
    #[serde(default)]
    pub cas_puts: u64,
    /// Content-addressed objects read.
    #[serde(default)]
    pub cas_gets: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IndexFile {
    version: u32,
    next_id: u64,
    entries: Vec<CacheEntryMeta>,
    stats: CacheStatsData,
}

/// Point-in-time snapshot for IPC/MCP/CLI/dashboards.
#[derive(Debug, Clone, Serialize)]
pub struct CacheStatsSnapshot {
    pub entries: usize,
    pub size_bytes: u64,
    pub hits: u64,
    pub misses: u64,
    pub hit_ratio: f64,
    pub bytes_served: u64,
    pub bytes_uploaded: u64,
    pub remote_hits: u64,
    pub remote_bytes_imported: u64,
    pub remote_bytes_served: u64,
    pub cas_puts: u64,
    pub cas_gets: u64,
}

#[derive(Debug)]
struct StoreInner {
    entries: HashMap<u64, CacheEntryMeta>,
    /// Reserved-but-uncommitted uploads: id → (scope, key, version).
    pending: HashMap<u64, (String, String, String)>,
    next_id: u64,
    stats: CacheStatsData,
    cas_op: crate::latency::LatencyHistogram,
    /// Live references to shared chunk files, keyed by chunk digest.
    chunk_refs: HashMap<String, u32>,
    /// In-memory S3-FIFO. Rebuilt on open; not stored in `index.json`.
    fifo: S3Fifo,
}

const GHOST_CAP: usize = 1024;

/// Small admit queue, main queue, and a bounded ghost of evicted keys.
#[derive(Debug)]
struct S3Fifo {
    small: VecDeque<u64>,
    main: VecDeque<u64>,
    freq: HashMap<u64, u8>,
    ghost: VecDeque<String>,
}

impl S3Fifo {
    fn new() -> Self {
        Self {
            small: VecDeque::new(),
            main: VecDeque::new(),
            freq: HashMap::new(),
            ghost: VecDeque::new(),
        }
    }

    fn seed_main(&mut self, ids: impl IntoIterator<Item = u64>) {
        let mut ids: Vec<u64> = ids.into_iter().collect();
        ids.sort_unstable();
        for id in ids {
            self.main.push_back(id);
            self.freq.insert(id, 1);
        }
    }

    fn logical_key(scope: &str, version: &str, key: &str) -> String {
        format!("{scope}\0{version}\0{key}")
    }

    fn forget(&mut self, id: u64) {
        self.small.retain(|queued| *queued != id);
        self.main.retain(|queued| *queued != id);
        self.freq.remove(&id);
    }

    fn note_hit(&mut self, id: u64) {
        if let Some(freq) = self.freq.get_mut(&id) {
            *freq = freq.saturating_add(1).min(3);
        }
    }

    fn admit(&mut self, id: u64, logical: &str) {
        if let Some(pos) = self.ghost.iter().position(|key| key == logical) {
            self.ghost.remove(pos);
            self.main.push_back(id);
        } else {
            self.small.push_back(id);
        }
        self.freq.insert(id, 0);
    }

    fn remember_ghost(&mut self, logical: String) {
        if self.ghost.iter().any(|key| key == &logical) {
            return;
        }
        self.ghost.push_back(logical);
        while self.ghost.len() > GHOST_CAP {
            self.ghost.pop_front();
        }
    }

    /// Oldest id that is not the row currently being committed.
    fn take_unprotected(queue: &mut VecDeque<u64>, protected: u64) -> Option<u64> {
        let pos = queue.iter().position(|id| *id != protected)?;
        queue.remove(pos)
    }
}

/// Upload-stage failures (mapped to HTTP statuses by the server).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    UnknownUpload(u64),
    SizeMismatch { id: u64, staged: u64, declared: u64 },
    TooLarge { id: u64, size: u64, max: u64 },
    Io(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownUpload(id) => write!(f, "unknown upload {id}"),
            Self::SizeMismatch {
                id,
                staged,
                declared,
            } => write!(
                f,
                "size mismatch for upload {id}: staged {staged} != declared {declared}"
            ),
            Self::TooLarge { id, size, max } => write!(
                f,
                "upload {id} too large: {size} bytes exceeds {max} byte ceiling"
            ),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

/// Cloneable handle to the on-disk cache store.
#[derive(Debug, Clone)]
pub struct CacheStore {
    dir: PathBuf,
    max_bytes: u64,
    inner: std::sync::Arc<Mutex<StoreInner>>,
}

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Hex SHA-256 of a file's bytes (single streaming pass).
fn hash_file_hex(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Content stem for a (scope, version, key) triple.
fn entry_filename(scope: &str, version: &str, key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(scope.as_bytes());
    hasher.update([0]);
    hasher.update(version.as_bytes());
    hasher.update([0]);
    hasher.update(key.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// How [`CacheStore::cas_read_plan`] wants a CAS object served.
#[derive(Debug)]
pub enum CasReadPlan {
    /// Legacy flat file, or one chunk that is the whole object.
    File { path: PathBuf, size: u64 },
    /// Ordered chunk files. Each file is at most one FastCDC piece.
    Chunks { parts: Vec<CasChunkPart>, size: u64 },
}

/// One chunk file in a [`CasReadPlan::Chunks`] body.
#[derive(Debug)]
pub struct CasChunkPart {
    pub path: PathBuf,
    pub sha256: String,
}

struct CasLocated {
    size: u64,
    file: String,
    recipe: Option<String>,
}

fn chunk_disk_path(dir: &Path, sha: &str) -> Option<PathBuf> {
    let prefix = sha.get(..2)?;
    if prefix.len() != 2 {
        return None;
    }
    Some(dir.join("chunks").join(prefix).join(sha))
}

fn recipe_object_sha(rel: &str) -> Option<&str> {
    let name = rel.rsplit(['/', '\\']).next()?;
    name.strip_suffix(".json")
}

fn read_recipe(dir: &Path, rel: &str) -> Option<super::cdc::Recipe> {
    let text = std::fs::read_to_string(dir.join(rel)).ok()?;
    serde_json::from_str(&text).ok()
}

fn retain_recipe(refs: &mut HashMap<String, u32>, recipe: &super::cdc::Recipe) {
    for chunk in &recipe.chunks {
        *refs.entry(chunk.sha256.clone()).or_insert(0) += 1;
    }
}

fn chunk_refs_from<'a>(
    dir: &Path,
    entries: impl Iterator<Item = &'a CacheEntryMeta>,
) -> HashMap<String, u32> {
    let mut refs = HashMap::new();
    for entry in entries {
        let Some(rel) = entry.recipe.as_deref() else {
            continue;
        };
        let Some(recipe) = read_recipe(dir, rel) else {
            continue;
        };
        retain_recipe(&mut refs, &recipe);
    }
    refs
}

/// Drop a committed row's bytes. Shared chunks and a recipe file
/// that another live row still names stay on disk. Legacy rows
/// unlink their flat file. `entries` is the map after this row
/// was removed.
fn release_entry(
    dir: &Path,
    refs: &mut HashMap<String, u32>,
    keep_recipe: bool,
    entry: &CacheEntryMeta,
) {
    let Some(rel) = entry.recipe.as_deref() else {
        let _ = std::fs::remove_file(dir.join(&entry.file));
        return;
    };
    if let Some(recipe) = read_recipe(dir, rel) {
        for chunk in &recipe.chunks {
            let left = refs.get(&chunk.sha256).copied().unwrap_or(0);
            if left <= 1 {
                refs.remove(&chunk.sha256);
                if left == 1 {
                    if let Some(path) = chunk_disk_path(dir, &chunk.sha256) {
                        let _ = std::fs::remove_file(path);
                    }
                }
            } else {
                refs.insert(chunk.sha256.clone(), left - 1);
            }
        }
    }
    if !keep_recipe {
        let _ = std::fs::remove_file(dir.join(rel));
        if let Some(sha) = recipe_object_sha(rel) {
            let _ = std::fs::remove_file(dir.join("assemblies").join(sha));
        }
    }
}

fn write_bytes_atomic(tmp: &Path, dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = tmp.parent() {
        std::fs::create_dir_all(parent)?;
    }
    {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(tmp)?;
        file.write_all(bytes)?;
    }
    commit_new_file(tmp, dest)
}

/// Publish `tmp` as `dest` without replacing an existing chunk.
fn commit_new_file(tmp: &Path, dest: &Path) -> std::io::Result<()> {
    if dest.is_file() {
        let _ = std::fs::remove_file(tmp);
        return Ok(());
    }
    match std::fs::hard_link(tmp, dest) {
        Ok(()) => {
            let _ = std::fs::remove_file(tmp);
            Ok(())
        }
        Err(_) if dest.is_file() => {
            let _ = std::fs::remove_file(tmp);
            Ok(())
        }
        Err(_) => {
            if dest.exists() {
                let _ = std::fs::remove_file(tmp);
                return Ok(());
            }
            std::fs::rename(tmp, dest).or_else(|err| {
                if dest.is_file() {
                    let _ = std::fs::remove_file(tmp);
                    Ok(())
                } else {
                    Err(err)
                }
            })
        }
    }
}

fn write_chunk_once(dir: &Path, sha: &str, bytes: &[u8]) -> Result<(), String> {
    let dest =
        chunk_disk_path(dir, sha).ok_or_else(|| "cas commit: bad chunk digest".to_string())?;
    if dest.is_file() {
        return Ok(());
    }
    let tmp = dest.with_file_name(format!("{sha}.tmp"));
    write_bytes_atomic(&tmp, &dest, bytes).map_err(|err| format!("cas commit: {err}"))
}

fn write_recipe_file(dir: &Path, recipe: &super::cdc::Recipe) -> Result<String, String> {
    let rel = format!("recipes/{}.json", recipe.object_sha256);
    let dest = dir.join(&rel);
    let tmp = dir
        .join("recipes")
        .join(format!("{}.json.tmp", recipe.object_sha256));
    let text = serde_json::to_string(recipe).map_err(|err| format!("cas commit: {err}"))?;
    // A recipe belongs to one object. Replacing it with the same JSON
    // is safe; `commit_new_file` keeps an existing file when present.
    write_bytes_atomic(&tmp, &dest, text.as_bytes()).map_err(|err| format!("cas commit: {err}"))?;
    Ok(rel)
}

fn assemble_object(dir: &Path, recipe: &super::cdc::Recipe) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir.join("assemblies"))?;
    let dest = dir.join("assemblies").join(&recipe.object_sha256);
    if std::fs::metadata(&dest)
        .map(|meta| meta.len() == recipe.total_len)
        .unwrap_or(false)
    {
        return Ok(dest);
    }
    let tmp = dir
        .join("assemblies")
        .join(format!("{}.tmp", recipe.object_sha256));
    {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
        for chunk in &recipe.chunks {
            let path = chunk_disk_path(dir, &chunk.sha256).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "missing chunk digest")
            })?;
            let bytes = std::fs::read(&path)?;
            file.write_all(&bytes)?;
        }
    }
    std::fs::rename(&tmp, &dest)?;
    let len = std::fs::metadata(&dest)?.len();
    if len != recipe.total_len {
        let _ = std::fs::remove_file(&dest);
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "assembled length does not match the recipe",
        ));
    }
    Ok(dest)
}

fn write_empty_assembly(dir: &Path, sha: &str) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir.join("assemblies"))?;
    let dest = dir.join("assemblies").join(sha);
    if std::fs::metadata(&dest)
        .map(|meta| meta.len() == 0)
        .unwrap_or(false)
    {
        return Ok(dest);
    }
    let tmp = dir.join("assemblies").join(format!("{sha}.tmp"));
    {
        let _file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
    }
    std::fs::rename(&tmp, &dest)?;
    Ok(dest)
}

fn sweep_chunk_debris(dir: &Path, refs: &HashMap<String, u32>, live_recipes: &HashSet<&str>) {
    let chunks_root = dir.join("chunks");
    if let Ok(buckets) = std::fs::read_dir(&chunks_root) {
        for bucket in buckets.flatten() {
            let path = bucket.path();
            if path.is_file() {
                let _ = std::fs::remove_file(&path);
                continue;
            }
            if let Ok(files) = std::fs::read_dir(&path) {
                for file in files.flatten() {
                    let file_path = file.path();
                    let name = file.file_name();
                    let name = name.to_string_lossy();
                    if name.ends_with(".tmp") || !refs.contains_key(name.as_ref()) {
                        let _ = std::fs::remove_file(file_path);
                    }
                }
            }
        }
    }
    sweep_named_dir(dir, "recipes", |name| {
        if name.ends_with(".tmp") {
            return false;
        }
        live_recipes.contains(format!("recipes/{name}").as_str())
    });
    let live_objects: HashSet<&str> = live_recipes
        .iter()
        .copied()
        .filter_map(recipe_object_sha)
        .collect();
    sweep_named_dir(dir, "assemblies", |name| {
        if name.ends_with(".tmp") {
            return false;
        }
        live_objects.contains(name)
    });
}

fn sweep_named_dir(dir: &Path, child: &str, keep: impl Fn(&str) -> bool) {
    let root = dir.join(child);
    let Ok(files) = std::fs::read_dir(&root) else {
        return;
    };
    for file in files.flatten() {
        let name = file.file_name();
        let name = name.to_string_lossy();
        if !keep(&name) {
            let _ = std::fs::remove_file(file.path());
        }
    }
}

fn sync_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        let file = std::fs::File::open(dir)
            .map_err(|err| format!("cannot open cache dir {}: {err}", dir.display()))?;
        file.sync_all()
            .map_err(|err| format!("cannot sync cache dir {}: {err}", dir.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

fn wal_entry(entry: &CacheEntryMeta) -> crate::cache::wal::EntryRecord {
    crate::cache::wal::EntryRecord {
        id: entry.id,
        scope: entry.scope.clone(),
        key: entry.key.clone(),
        version: entry.version.clone(),
        file: entry.file.clone(),
        size: entry.size,
        created_unix_secs: entry.created_unix_secs,
        accessed_unix_secs: entry.accessed_unix_secs,
        hits: entry.hits,
        sha256: entry.sha256.clone(),
        recipe: entry.recipe.clone(),
    }
}

fn meta_from_wal(entry: crate::cache::wal::EntryRecord) -> CacheEntryMeta {
    CacheEntryMeta {
        id: entry.id,
        scope: entry.scope,
        key: entry.key,
        version: entry.version,
        file: entry.file,
        size: entry.size,
        created_unix_secs: entry.created_unix_secs,
        accessed_unix_secs: entry.accessed_unix_secs,
        hits: entry.hits,
        sha256: entry.sha256,
        recipe: entry.recipe,
    }
}

/// Apply the durable prefix of `wal/log` onto an index loaded from disk.
/// Missing files and ids already present are skipped. Evicting an
/// absent id is a no-op. This does not delete chunk bytes.
fn apply_wal(dir: &Path, index: &mut IndexFile) -> Result<(), String> {
    let records = crate::cache::wal::Wal::open(dir).replay()?;
    for record in records {
        match record {
            crate::cache::wal::Record::Commit(entry) | crate::cache::wal::Record::CasPut(entry) => {
                if index.entries.iter().any(|row| row.id == entry.id) {
                    continue;
                }
                if !dir.join(&entry.file).is_file() {
                    continue;
                }
                if entry.id >= index.next_id {
                    index.next_id = entry.id.saturating_add(1);
                }
                index.entries.push(meta_from_wal(entry));
            }
            crate::cache::wal::Record::Evict { id } => {
                index.entries.retain(|row| row.id != id);
            }
            crate::cache::wal::Record::Clear {
                all: true,
                accessed_before: _,
            } => {
                index.entries.clear();
                index.stats = CacheStatsData::default();
            }
            crate::cache::wal::Record::Clear {
                all: false,
                accessed_before: Some(cutoff),
            } => {
                index.entries.retain(|row| row.accessed_unix_secs >= cutoff);
            }
            crate::cache::wal::Record::Clear {
                all: false,
                accessed_before: None,
            } => {}
        }
    }
    Ok(())
}

impl CacheStore {
    /// Open (creating) a store, loading the index and sweeping orphaned
    /// `.tmp` uploads. A corrupt index starts fresh (logged loudly).
    pub fn open(dir: &Path, max_bytes: u64) -> Result<Self, String> {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create cache dir {}: {e}", dir.display()))?;
        let index_path = dir.join("index.json");
        let mut index = match std::fs::read_to_string(&index_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => IndexFile {
                version: 1,
                next_id: 1,
                entries: Vec::new(),
                stats: CacheStatsData::default(),
            },
            Err(e) => {
                return Err(format!(
                    "cannot read cache index {}: {e}",
                    index_path.display()
                ));
            }
            Ok(text) => match serde_json::from_str::<IndexFile>(&text) {
                Ok(index) if index.version != INDEX_SCHEMA_VERSION => {
                    eprintln!(
                        "runner: cache index version {} != {INDEX_SCHEMA_VERSION}; quarantining {}",
                        index.version,
                        index_path.display()
                    );
                    let backup = dir.join("index.json.corrupt");
                    let _ = std::fs::rename(&index_path, &backup);
                    IndexFile {
                        version: INDEX_SCHEMA_VERSION,
                        next_id: 1,
                        entries: Vec::new(),
                        stats: CacheStatsData::default(),
                    }
                }
                Ok(index) => index,
                Err(e) => {
                    eprintln!("runner: corrupt cache index ({e}); starting fresh");
                    let backup = dir.join("index.json.corrupt");
                    let _ = std::fs::rename(&index_path, &backup);
                    IndexFile {
                        version: 1,
                        next_id: 1,
                        entries: Vec::new(),
                        stats: CacheStatsData::default(),
                    }
                }
            },
        };
        apply_wal(dir, &mut index)?;
        // Sweep orphaned uploads only after replay, so a committed
        // file named by the log is not treated as debris.
        if let Ok(read) = std::fs::read_dir(dir) {
            for entry in read.flatten() {
                let path = entry.path();
                if path.extension().is_some_and(|ext| ext == "tmp") {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        // Drop rows whose archives vanished out-of-band.
        index.entries.retain(|e| dir.join(&e.file).is_file());
        // Sweep archives no row references: pre-v1.7.0 files (hashed
        // without scope) can never match again after the upgrade.
        {
            let live: std::collections::HashSet<&str> =
                index.entries.iter().map(|e| e.file.as_str()).collect();
            if let Ok(read) = std::fs::read_dir(dir) {
                for entry in read.flatten() {
                    let path = entry.path();
                    let name = entry.file_name();
                    let name = name.to_string_lossy();
                    if path.is_file()
                        && name != "index.json"
                        && name != "index.json.corrupt"
                        && !name.ends_with(".tmp")
                        && !live.contains(name.as_ref())
                    {
                        let _ = std::fs::remove_file(&path);
                    }
                }
            }
        }
        let entries: HashMap<u64, CacheEntryMeta> = index
            .entries
            .into_iter()
            .map(|entry| (entry.id, entry))
            .collect();
        let chunk_refs = chunk_refs_from(dir, entries.values());
        let live_recipes: HashSet<&str> = entries
            .values()
            .filter_map(|entry| entry.recipe.as_deref())
            .collect();
        sweep_chunk_debris(dir, &chunk_refs, &live_recipes);
        drop(live_recipes);
        let mut fifo = S3Fifo::new();
        fifo.seed_main(entries.keys().copied());
        let store = Self {
            dir: dir.to_path_buf(),
            max_bytes,
            inner: std::sync::Arc::new(Mutex::new(StoreInner {
                entries,
                pending: HashMap::new(),
                next_id: index.next_id.max(1),
                stats: index.stats,
                cas_op: crate::latency::LatencyHistogram::default(),
                chunk_refs,
                fifo,
            })),
        };
        store.persist()?;
        Ok(store)
    }

    fn persist(&self) -> Result<(), String> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| "cache index lock poisoned".to_string())?;
        let index = IndexFile {
            version: INDEX_SCHEMA_VERSION,
            next_id: inner.next_id,
            entries: inner.entries.values().cloned().collect(),
            stats: inner.stats.clone(),
        };
        drop(inner);
        let text =
            serde_json::to_string(&index).map_err(|e| format!("cannot encode index: {e}"))?;
        let tmp = self.dir.join("index.json.tmp");
        {
            // Explicit handle, synced and closed before the rename
            // (Windows refuses to rename open files): a crash can
            // only ever leave the previous complete index behind.
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)
                .map_err(|e| format!("cannot write index {}: {e}", tmp.display()))?;
            file.write_all(text.as_bytes())
                .map_err(|e| format!("cannot write index {}: {e}", tmp.display()))?;
            file.sync_all()
                .map_err(|e| format!("cannot sync index {}: {e}", tmp.display()))?;
        }
        std::fs::rename(&tmp, self.dir.join("index.json"))
            .map_err(|e| format!("cannot commit index: {e}"))?;
        sync_dir(&self.dir)?;
        crate::cache::wal::Wal::open(&self.dir).reset()?;
        Ok(())
    }

    /// Look up (scope, version, primary key + restore-key fallbacks).
    /// Exact match on the primary key; each fallback prefix-matches in
    /// order with the most-recently-used winner. Records hit/miss +
    /// access time. Scopes never see each other's entries.
    pub fn lookup(&self, scope: &str, version: &str, keys: &[String]) -> Option<CacheEntryMeta> {
        let _sample = self.sample_cas();
        let mut inner = self.inner.lock().ok()?;
        let mut key_iter = keys.iter();
        let primary = key_iter.next()?;
        let found = inner
            .entries
            .values()
            .find(|e| e.scope == scope && e.version == version && e.key == *primary)
            .map(|e| e.id)
            .or_else(|| {
                key_iter
                    .filter_map(|prefix| {
                        inner
                            .entries
                            .values()
                            .filter(|e| {
                                e.scope == scope
                                    && e.version == version
                                    && e.key.starts_with(prefix.as_str())
                            })
                            .max_by_key(|e| (e.accessed_unix_secs, e.id))
                            .map(|e| e.id)
                    })
                    .next()
            });
        // Read path: counters update in memory only. The index hits
        // disk on mutations (commit, clear, eviction) and clean shutdown.
        match found {
            Some(id) => {
                let entry = inner.entries.get_mut(&id)?.clone();
                inner.stats.hits += 1;
                if let Some(stored) = inner.entries.get_mut(&id) {
                    stored.accessed_unix_secs = now_unix_secs();
                    stored.hits += 1;
                }
                inner.fifo.note_hit(id);
                Some(entry)
            }
            None => {
                inner.stats.misses += 1;
                None
            }
        }
    }

    /// Flush in-memory counters/access times to `index.json`.
    /// Called on mutations (via [`CacheStore::commit`]/`clear`), and once
    /// on clean daemon shutdown so a quiet period loses nothing.
    pub fn flush(&self) -> Result<(), String> {
        self.persist()
    }

    /// Reserve an upload slot for (scope, version, key). Returns the
    /// new numeric cache id, or the existing id when already committed
    /// or in flight. Same key in another scope reserves independently.
    pub fn reserve(&self, scope: &str, key: &str, version: &str) -> Result<ReserveOutcome, String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "cache index lock poisoned".to_string())?;
        if let Some(existing) = inner
            .entries
            .values()
            .find(|e| e.scope == scope && e.version == version && e.key == key)
        {
            return Ok(ReserveOutcome::Exists(existing.id));
        }
        if let Some((id, _)) = inner
            .pending
            .iter()
            .find(|(_, (s, k, v))| s == scope && k == key && v == version)
        {
            return Ok(ReserveOutcome::Exists(*id));
        }
        let id = inner.next_id;
        inner.next_id += 1;
        inner.pending.insert(
            id,
            (scope.to_string(), key.to_string(), version.to_string()),
        );
        // No persist: uncommitted ids are safely reusable after a crash
        // (nothing references them; orphans are swept at open), and the
        // next commit persists the advanced counter anyway.
        Ok(ReserveOutcome::Created(id))
    }

    /// Write one chunk at an explicit byte offset (concurrent out-of-order
    /// chunks are safe: separate handles, no shared cursor).
    pub fn write_chunk(&self, id: u64, start: u64, bytes: &[u8]) -> Result<u64, StoreError> {
        use std::io::{Seek, SeekFrom, Write};
        if !self.has_pending(id) {
            return Err(StoreError::UnknownUpload(id));
        }
        let path = self.dir.join(format!("{id}.tmp"));
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            // Never truncate: chunks for one id arrive out of order.
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|e| StoreError::Io(format!("cannot stage upload {id}: {e}")))?;
        file.seek(SeekFrom::Start(start))
            .and_then(|_| file.write_all(bytes))
            .map_err(|e| StoreError::Io(format!("cannot write upload {id}: {e}")))?;
        file.metadata()
            .map(|m| m.len())
            .map_err(|e| StoreError::Io(format!("cannot stat upload {id}: {e}")))
    }

    fn has_pending(&self, id: u64) -> bool {
        self.inner
            .lock()
            .map(|inner| inner.pending.contains_key(&id))
            .unwrap_or(false)
    }

    /// Staging path for a pending upload (`None` unless reserved).
    /// Lets the sequential peer-stream pump write with async buffered
    /// I/O while the store mutex stays out of the hot loop; the
    /// reservation guarantees exclusive ownership of the path.
    /// (Out-of-order worker chunks keep using [`write_chunk`](Self::write_chunk).)
    pub fn stage_path(&self, id: u64) -> Option<PathBuf> {
        let inner = self.inner.lock().ok()?;
        inner
            .pending
            .contains_key(&id)
            .then(|| self.dir.join(format!("{id}.tmp")))
    }

    /// Staged byte count for a pending upload (None when not pending).
    pub fn staged_len(&self, id: u64) -> Option<u64> {
        if !self.has_pending(id) {
            return None;
        }
        std::fs::metadata(self.dir.join(format!("{id}.tmp")))
            .map(|m| m.len())
            .ok()
    }

    /// Abandon a pending upload: drop the reservation and delete staged
    /// bytes. Idempotent; unknown ids only skip the map removal (the
    /// staging file is still swept when present).
    pub fn abort_upload(&self, id: u64) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.pending.remove(&id);
        }
        let _ = std::fs::remove_file(self.dir.join(format!("{id}.tmp")));
    }

    /// Commit a staged upload: verify total size, atomically move into the
    /// store, evict LRU over budget. Returns the committed entry.
    pub fn commit(&self, id: u64, size: u64) -> Result<CacheEntryMeta, StoreError> {
        let _sample = self.sample_cas();
        let (scope, key, version) = {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| StoreError::Io("cache index lock poisoned".to_string()))?;
            inner
                .pending
                .remove(&id)
                .ok_or(StoreError::UnknownUpload(id))?
        };
        let tmp = self.dir.join(format!("{id}.tmp"));
        let staged = std::fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0);
        // Rejected commits sweep their staging files: a refused upload
        // must not linger on disk until the next restart.
        if staged != size {
            let _ = std::fs::remove_file(&tmp);
            return Err(StoreError::SizeMismatch {
                id,
                staged,
                declared: size,
            });
        }
        // Per-archive ceiling: no single archive may exceed the whole
        // store budget (a peer or worker must not evict everything).
        if size > self.max_bytes {
            let _ = std::fs::remove_file(&tmp);
            return Err(StoreError::TooLarge {
                id,
                size,
                max: self.max_bytes,
            });
        }
        // Digest what we install: unreadable staging fails closed
        // rather than committing unverifiable bytes.
        let sha256 = match hash_file_hex(&tmp) {
            Ok(digest) => digest,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(StoreError::Io(format!("cannot hash upload {id}: {e}")));
            }
        };
        let file = entry_filename(&scope, &version, &key);
        std::fs::rename(&tmp, self.dir.join(&file))
            .map_err(|e| StoreError::Io(format!("cannot commit upload {id}: {e}")))?;
        let now = now_unix_secs();
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| StoreError::Io("cache index lock poisoned".to_string()))?;
        // Defensive: same (scope, version, key) committed twice keeps
        // one row (displaced archives are deleted immediately, so a
        // re-commit never orphans bytes).
        let displaced: Vec<u64> = inner
            .entries
            .iter()
            .filter(|(_, e)| e.scope == scope && e.version == version && e.key == key)
            .map(|(id, _)| *id)
            .collect();
        let mut records = Vec::new();
        for id in displaced {
            if let Some(old) = inner.entries.remove(&id) {
                records.push(crate::cache::wal::Record::Evict { id: old.id });
                self.release_removed(&mut inner, &old);
            }
        }
        let logical = S3Fifo::logical_key(&scope, &version, &key);
        inner.entries.insert(
            id,
            CacheEntryMeta {
                id,
                scope,
                key,
                version,
                file,
                size,
                created_unix_secs: now,
                accessed_unix_secs: now,
                hits: 0,
                sha256: Some(sha256),
                recipe: None,
            },
        );
        inner.stats.bytes_uploaded += size;
        inner.fifo.admit(id, &logical);
        self.evict_to_budget(&mut inner, id, &mut records);
        let entry = inner.entries.get(&id).cloned();
        if let Some(saved) = entry.clone() {
            records.push(crate::cache::wal::Record::Commit(wal_entry(&saved)));
        }
        drop(inner);
        self.append_wal(&records).map_err(StoreError::Io)?;
        self.persist().map_err(StoreError::Io)?;
        entry.ok_or(StoreError::UnknownUpload(id))
    }

    /// Store disk budget in bytes (also the per-archive ceiling).
    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Total archive bytes for an entry without reading it (HEAD support).
    pub fn entry_size(&self, id: u64) -> Option<u64> {
        self.inner.lock().ok()?.entries.get(&id).map(|e| e.size)
    }

    /// Read archive bytes (full file or one range). Counts served bytes.
    /// Archive path for streaming serving (no bytes are read here).
    pub fn archive_path(&self, id: u64) -> Option<PathBuf> {
        self.inner
            .lock()
            .ok()
            .and_then(|inner| inner.entries.get(&id).map(|e| self.dir.join(&e.file)))
    }

    /// Record a served byte range: bumps served counters + LRU access.
    /// In-memory only (persisted on the next mutation or clean shutdown).
    pub fn record_served(&self, id: u64, bytes: u64) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        // Unknown ids are a silent no-op (the server 404'd already).
        if inner.entries.contains_key(&id) {
            inner.stats.bytes_served += bytes;
            if let Some(entry) = inner.entries.get_mut(&id) {
                entry.accessed_unix_secs = now_unix_secs();
            }
            inner.fifo.note_hit(id);
        }
    }

    /// Current counters + totals.
    pub fn stats(&self) -> CacheStatsSnapshot {
        let inner = self.inner.lock().map(|g| {
            (
                g.entries.len(),
                g.entries.values().map(|e| e.size).sum::<u64>(),
                g.stats.clone(),
            )
        });
        let (entries, size_bytes, stats) = inner.unwrap_or((0, 0, CacheStatsData::default()));
        let total = stats.hits + stats.misses;
        CacheStatsSnapshot {
            entries,
            size_bytes,
            hits: stats.hits,
            misses: stats.misses,
            hit_ratio: if total == 0 {
                0.0
            } else {
                stats.hits as f64 / total as f64
            },
            bytes_served: stats.bytes_served,
            bytes_uploaded: stats.bytes_uploaded,
            remote_hits: stats.remote_hits,
            remote_bytes_imported: stats.remote_bytes_imported,
            remote_bytes_served: stats.remote_bytes_served,
            cas_puts: stats.cas_puts,
            cas_gets: stats.cas_gets,
        }
    }

    /// Copy of the in-memory CAS and cache latency histogram.
    pub fn cas_histogram(&self) -> crate::latency::LatencyHistogram {
        self.inner
            .lock()
            .map(|inner| inner.cas_op)
            .unwrap_or_default()
    }

    fn sample_cas(&self) -> CasSample<'_> {
        CasSample {
            store: self,
            started: std::time::Instant::now(),
        }
    }

    /// SHA-256 of `path` must equal `expected_sha256`.
    pub fn verify_file_digest(path: &Path, expected_sha256: &str) -> Result<(), String> {
        let actual = hash_file_hex(path).map_err(|err| format!("cas read: {err}"))?;
        if actual.eq_ignore_ascii_case(expected_sha256.trim()) {
            Ok(())
        } else {
            Err("cas object digest mismatch".to_string())
        }
    }

    /// Remove one CAS object and its index row.
    pub fn evict_cas(&self, scope: &str, digest: &str) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let ids: Vec<u64> = inner
            .entries
            .values()
            .filter(|entry| {
                entry.scope == scope && entry.version == CAS_VERSION && entry.key == digest
            })
            .map(|entry| entry.id)
            .collect();
        let mut records = Vec::new();
        for id in ids {
            if let Some(entry) = inner.entries.remove(&id) {
                records.push(crate::cache::wal::Record::Evict { id: entry.id });
                self.release_removed(&mut inner, &entry);
            }
        }
        drop(inner);
        let _ = self.append_wal(&records);
        let _ = self.persist();
    }

    /// Fetch a unique staged path for one CAS upload: the pid plus
    /// a process-wide counter keep concurrent PUTs for the same
    /// digest from ever colliding on one temp file. The `.tmp`
    /// suffix keeps crash orphans swept by [`Self::open`].
    pub fn stage_cas_temp_path(&self, sha256: &str) -> PathBuf {
        let n = CAS_STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
        self.dir
            .join(format!("cas-{sha256}.{}.{n}.tmp", std::process::id()))
            .to_path_buf()
    }

    /// Store bytes whose SHA-256 must equal `expected`. `Ok(true)` is a
    /// new object. `Ok(false)` means that digest was already present.
    pub fn put_cas(&self, scope: &str, expected: &str, bytes: &[u8]) -> Result<bool, String> {
        let _sample = self.sample_cas();
        let size = bytes.len() as u64;
        if size > self.max_bytes {
            return Err(format!(
                "cas object too large: {size} bytes exceeds {} byte ceiling",
                self.max_bytes
            ));
        }
        let tmp = self.stage_cas_temp_path(expected);
        std::fs::write(&tmp, bytes).map_err(|err| format!("cas stage: {err}"))?;
        self.put_cas_from_staged(scope, expected, &tmp, size, None)
    }

    /// Commit a staged file as the CAS object `expected`: budget
    /// check, on-disk SHA-256 verification, FastCDC chunk store, LRU
    /// eviction. `Ok(false)` means that digest was already present
    /// (no clobber). `actual_sha256`, when given, must agree with
    /// the re-hashed bytes (streaming callers pass their pumped
    /// digest). The staged file is removed on every path.
    pub fn put_cas_from_staged(
        &self,
        scope: &str,
        expected: &str,
        staged: &Path,
        size: u64,
        actual_sha256: Option<&str>,
    ) -> Result<bool, String> {
        let _sample = self.sample_cas();
        if size > self.max_bytes {
            let _ = std::fs::remove_file(staged);
            return Err(format!(
                "cas object too large: {size} bytes exceeds {} byte ceiling",
                self.max_bytes
            ));
        }
        let actual = match hash_file_hex(staged) {
            Ok(digest) => digest,
            Err(err) => {
                let _ = std::fs::remove_file(staged);
                return Err(format!("cas hash: {err}"));
            }
        };
        if actual_sha256.is_some_and(|claimed| claimed != actual) {
            let _ = std::fs::remove_file(staged);
            return Err("cas digest mismatch".to_string());
        }
        if actual != expected {
            let _ = std::fs::remove_file(staged);
            return Err("cas digest mismatch".to_string());
        }
        let already = self.cas_key_present(scope, expected);
        if already {
            let _ = std::fs::remove_file(staged);
            return Ok(false);
        }
        let staged_file = match std::fs::File::open(staged) {
            Ok(file) => file,
            Err(err) => {
                let _ = std::fs::remove_file(staged);
                return Err(format!("cas commit: {err}"));
            }
        };
        let recipe = match super::cdc::chunk_reader(staged_file, |piece| {
            let mut hasher = sha2::Sha256::new();
            hasher.update(piece);
            let sha = format!("{:x}", hasher.finalize());
            write_chunk_once(&self.dir, &sha, piece).map_err(std::io::Error::other)
        }) {
            Ok(recipe) => recipe,
            Err(err) => {
                let _ = std::fs::remove_file(staged);
                return Err(format!("cas commit: {err}"));
            }
        };
        if recipe.object_sha256 != expected || recipe.total_len != size {
            let _ = std::fs::remove_file(staged);
            return Err("cas digest mismatch".to_string());
        }
        let rel = match write_recipe_file(&self.dir, &recipe) {
            Ok(rel) => rel,
            Err(err) => {
                let _ = std::fs::remove_file(staged);
                return Err(err);
            }
        };
        let _ = std::fs::remove_file(staged);
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "cache index lock poisoned".to_string())?;
        if inner.entries.values().any(|entry| {
            entry.scope == scope && entry.version == CAS_VERSION && entry.key == expected
        }) {
            return Ok(false);
        }
        let id = inner.next_id;
        inner.next_id = inner.next_id.saturating_add(1);
        retain_recipe(&mut inner.chunk_refs, &recipe);
        let now = now_unix_secs();
        inner.entries.insert(
            id,
            CacheEntryMeta {
                id,
                scope: scope.to_string(),
                key: expected.to_string(),
                version: CAS_VERSION.to_string(),
                file: rel,
                size,
                created_unix_secs: now,
                accessed_unix_secs: now,
                hits: 0,
                sha256: Some(expected.to_string()),
                recipe: Some(format!("recipes/{}.json", recipe.object_sha256)),
            },
        );
        inner.stats.cas_puts += 1;
        let logical = S3Fifo::logical_key(scope, CAS_VERSION, expected);
        inner.fifo.admit(id, &logical);
        let mut records = Vec::new();
        self.evict_to_budget(&mut inner, id, &mut records);
        if let Some(saved) = inner.entries.get(&id).cloned() {
            records.push(crate::cache::wal::Record::CasPut(wal_entry(&saved)));
        }
        drop(inner);
        self.append_wal(&records)?;
        self.persist()?;
        Ok(true)
    }

    fn release_removed(&self, inner: &mut StoreInner, entry: &CacheEntryMeta) {
        inner.fifo.forget(entry.id);
        let keep_recipe = entry.recipe.as_deref().is_some_and(|rel| {
            inner
                .entries
                .values()
                .any(|other| other.recipe.as_deref() == Some(rel))
        });
        release_entry(&self.dir, &mut inner.chunk_refs, keep_recipe, entry);
    }

    fn append_wal(&self, records: &[crate::cache::wal::Record]) -> Result<(), String> {
        let wal = crate::cache::wal::Wal::open(&self.dir);
        for record in records {
            wal.append(record)?;
        }
        Ok(())
    }

    /// Shrink until `max_bytes`. One-hit rows leave `small` before a
    /// multi-hit row leaves `main`. `protected` is the id just inserted.
    fn evict_to_budget(
        &self,
        inner: &mut StoreInner,
        protected: u64,
        records: &mut Vec<crate::cache::wal::Record>,
    ) {
        let limit = inner.entries.len().saturating_mul(8).saturating_add(4);
        for _ in 0..limit {
            let total: u64 = inner.entries.values().map(|entry| entry.size).sum();
            if total <= self.max_bytes {
                return;
            }
            if let Some(id) = S3Fifo::take_unprotected(&mut inner.fifo.small, protected) {
                let freq = inner.fifo.freq.get(&id).copied().unwrap_or(0);
                if freq == 0 {
                    self.evict_id(inner, id, true, records);
                } else {
                    inner.fifo.freq.insert(id, 0);
                    inner.fifo.main.push_back(id);
                }
                continue;
            }
            if let Some(id) = S3Fifo::take_unprotected(&mut inner.fifo.main, protected) {
                let freq = inner.fifo.freq.get(&id).copied().unwrap_or(0);
                if freq == 0 {
                    self.evict_id(inner, id, false, records);
                } else {
                    inner.fifo.freq.insert(id, freq - 1);
                    inner.fifo.main.push_back(id);
                }
                continue;
            }
            return;
        }
    }

    fn evict_id(
        &self,
        inner: &mut StoreInner,
        id: u64,
        ghost: bool,
        records: &mut Vec<crate::cache::wal::Record>,
    ) {
        let Some(evicted) = inner.entries.remove(&id) else {
            inner.fifo.forget(id);
            return;
        };
        if ghost {
            let logical = S3Fifo::logical_key(&evicted.scope, &evicted.version, &evicted.key);
            inner.fifo.remember_ghost(logical);
        }
        records.push(crate::cache::wal::Record::Evict { id: evicted.id });
        self.release_removed(inner, &evicted);
    }

    fn cas_key_present(&self, scope: &str, digest: &str) -> bool {
        self.inner.lock().ok().is_some_and(|inner| {
            inner.entries.values().any(|entry| {
                entry.scope == scope && entry.version == CAS_VERSION && entry.key == digest
            })
        })
    }

    /// Read a stored object. A hit increments `cas_gets`.
    ///
    /// Legacy rows and single-chunk objects return that file directly.
    /// Multi-chunk objects are streamed into `assemblies/<sha256>` so
    /// the returned path has length `size`.
    pub fn get_cas(&self, scope: &str, digest: &str) -> Option<(PathBuf, u64)> {
        let _sample = self.sample_cas();
        let located = self.locate_cas(scope, digest, true)?;
        self.readable_cas_path(&located)
    }

    /// Bytes to serve for one CAS object. Multi-chunk recipes do not
    /// assemble a flat file here; the caller streams `parts` in order.
    pub fn cas_read_plan(&self, scope: &str, digest: &str) -> Option<CasReadPlan> {
        let _sample = self.sample_cas();
        let located = self.locate_cas(scope, digest, true)?;
        let Some(rel) = located.recipe.as_deref() else {
            return Some(CasReadPlan::File {
                path: self.dir.join(&located.file),
                size: located.size,
            });
        };
        let recipe = read_recipe(&self.dir, rel)?;
        if recipe.chunks.len() <= 1 {
            let (path, size) = self.readable_cas_path(&located)?;
            return Some(CasReadPlan::File { path, size });
        }
        let mut parts = Vec::with_capacity(recipe.chunks.len());
        for chunk in &recipe.chunks {
            let path = chunk_disk_path(&self.dir, &chunk.sha256)?;
            parts.push(CasChunkPart {
                path,
                sha256: chunk.sha256.clone(),
            });
        }
        Some(CasReadPlan::Chunks {
            parts,
            size: located.size,
        })
    }

    fn locate_cas(&self, scope: &str, digest: &str, count_get: bool) -> Option<CasLocated> {
        let mut inner = self.inner.lock().ok()?;
        let id = inner
            .entries
            .values()
            .find(|entry| {
                entry.scope == scope && entry.version == CAS_VERSION && entry.key == digest
            })
            .map(|entry| entry.id)?;
        if count_get {
            inner.stats.cas_gets += 1;
            if let Some(entry) = inner.entries.get_mut(&id) {
                entry.accessed_unix_secs = now_unix_secs();
            }
            inner.fifo.note_hit(id);
        }
        let entry = inner.entries.get(&id)?;
        Some(CasLocated {
            size: entry.size,
            file: entry.file.clone(),
            recipe: entry.recipe.clone(),
        })
    }

    fn readable_cas_path(&self, located: &CasLocated) -> Option<(PathBuf, u64)> {
        let Some(rel) = located.recipe.as_deref() else {
            return Some((self.dir.join(&located.file), located.size));
        };
        let recipe = read_recipe(&self.dir, rel)?;
        match recipe.chunks.as_slice() {
            [] => {
                let path = write_empty_assembly(&self.dir, &recipe.object_sha256).ok()?;
                Some((path, located.size))
            }
            [only] => {
                let path = chunk_disk_path(&self.dir, &only.sha256)?;
                Some((path, located.size))
            }
            _ => {
                let path = assemble_object(&self.dir, &recipe).ok()?;
                Some((path, located.size))
            }
        }
    }

    /// Object length without counting a get.
    pub fn head_cas(&self, scope: &str, digest: &str) -> Option<u64> {
        let inner = self.inner.lock().ok()?;
        inner
            .entries
            .values()
            .find(|entry| {
                entry.scope == scope && entry.version == CAS_VERSION && entry.key == digest
            })
            .map(|entry| entry.size)
    }

    /// Record a federated hit: peer served us `imported` bytes.
    pub fn record_remote_hit(&self, imported_bytes: u64) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        inner.stats.remote_hits += 1;
        inner.stats.remote_bytes_imported += imported_bytes;
    }

    /// Record archive bytes served to a LAN peer download.
    pub fn record_remote_served(&self, bytes: u64) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        inner.stats.remote_bytes_served += bytes;
    }

    /// Purge archives: all, or entries unaccessed for `older_than_days`.
    /// A full clear resets counters; a partial clear keeps them.
    /// Returns (removed entries, freed bytes).
    pub fn clear(&self, older_than_days: Option<u64>) -> (usize, u64) {
        let mut inner = match self.inner.lock() {
            Ok(guard) => guard,
            Err(_) => return (0, 0),
        };
        let now = now_unix_secs();
        let cutoff = older_than_days.map(|days| now.saturating_sub(days * 86_400));
        let victims: Vec<u64> = inner
            .entries
            .values()
            .filter(|e| cutoff.is_none_or(|at| e.accessed_unix_secs < at))
            .map(|e| e.id)
            .collect();
        let mut freed = 0u64;
        for id in &victims {
            if let Some(entry) = inner.entries.remove(id) {
                freed += entry.size;
                self.release_removed(&mut inner, &entry);
            }
        }
        let record = if older_than_days.is_none() {
            inner.stats = CacheStatsData::default();
            inner.fifo.ghost.clear();
            Some(crate::cache::wal::Record::Clear {
                all: true,
                accessed_before: None,
            })
        } else if !victims.is_empty() {
            Some(crate::cache::wal::Record::Clear {
                all: false,
                accessed_before: cutoff,
            })
        } else {
            None
        };
        let removed = victims.len();
        drop(inner);
        if let Some(record) = record {
            let _ = self.append_wal(&[record]);
        }
        let _ = self.persist();
        (removed, freed)
    }

    /// Evict entries older than `ttl_secs` by *creation* age (staleness,
    /// not access idleness — contrast [`CacheStore::clear`]). Counters
    /// are kept; the index persists only when something was removed.
    /// Returns (removed entries, freed bytes).
    pub fn evict_expired(&self, ttl_secs: u64) -> (usize, u64) {
        let mut inner = match self.inner.lock() {
            Ok(guard) => guard,
            Err(_) => return (0, 0),
        };
        let now = now_unix_secs();
        let victims: Vec<u64> = inner
            .entries
            .values()
            .filter(|e| e.created_unix_secs.saturating_add(ttl_secs) < now)
            .map(|e| e.id)
            .collect();
        let mut freed = 0u64;
        let mut records = Vec::new();
        for id in &victims {
            if let Some(entry) = inner.entries.remove(id) {
                freed += entry.size;
                records.push(crate::cache::wal::Record::Evict { id: entry.id });
                self.release_removed(&mut inner, &entry);
            }
        }
        let removed = victims.len();
        drop(inner);
        if removed > 0 {
            let _ = self.append_wal(&records);
            let _ = self.persist();
        }
        (removed, freed)
    }

    /// Background TTL sweeper: evicts immediately on spawn, then every
    /// `sweep_secs` (60s floor). Returns `None` when `ttl_secs` is 0
    /// (sweep disabled); the daemon drops the handle (fire-and-forget).
    pub fn spawn_ttl_sweeper(
        &self,
        ttl_secs: u64,
        sweep_secs: u64,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if ttl_secs == 0 {
            return None;
        }
        let store = self.clone();
        let every = std::time::Duration::from_secs(sweep_secs.max(60));
        Some(tokio::spawn(async move {
            store.evict_expired(ttl_secs);
            let mut ticker = tokio::time::interval(every);
            // The spawn tick above already swept; skip the
            // interval's immediate first tick to avoid a double.
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let (removed, freed) = store.evict_expired(ttl_secs);
                if removed > 0 {
                    eprintln!("runner: cache TTL sweep evicted {removed} entries ({freed} bytes)");
                }
            }
        }))
    }
}

struct CasSample<'a> {
    store: &'a CacheStore,
    started: std::time::Instant,
}

impl Drop for CasSample<'_> {
    fn drop(&mut self) {
        let secs = self.started.elapsed().as_secs_f64();
        if let Ok(mut inner) = self.store.inner.lock() {
            inner.cas_op.observe(secs);
        }
    }
}

/// Outcome of [`CacheStore::reserve`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReserveOutcome {
    Created(u64),
    Exists(u64),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn cas_put_rejects_a_mismatch_and_counts_gets() {
        use sha2::Digest;
        let (_dir, store) = store(32);
        let bytes = b"hello";
        let mut hasher = sha2::Sha256::new();
        hasher.update(bytes);
        let digest = format!("{:x}", hasher.finalize());
        assert!(store.put_cas(GLOBAL_SCOPE, &digest, bytes).unwrap());
        assert!(!store.put_cas(GLOBAL_SCOPE, &digest, bytes).unwrap());
        assert_eq!(store.stats().cas_puts, 1);
        assert!(store.put_cas(GLOBAL_SCOPE, &digest, b"world").is_err());
        assert!(store
            .put_cas(GLOBAL_SCOPE, &"ab".repeat(32), &[0u8; 33])
            .is_err());
        let (path, size) = store.get_cas(GLOBAL_SCOPE, &digest).unwrap();
        assert_eq!(size, 5);
        assert_eq!(std::fs::read(path).unwrap(), bytes);
        assert_eq!(store.head_cas(GLOBAL_SCOPE, &digest), Some(5));
        assert_eq!(store.stats().cas_gets, 1);
        assert!(store.get_cas("other", &digest).is_none());
    }

    fn store(max_bytes: u64) -> (TempDir, CacheStore) {
        let dir = TempDir::new("cache-store").unwrap();
        let store = CacheStore::open(&dir.path().join("cache"), max_bytes).unwrap();
        (dir, store)
    }

    fn commit_bytes(
        store: &CacheStore,
        scope: &str,
        key: &str,
        version: &str,
        bytes: &[u8],
    ) -> u64 {
        let id = match store.reserve(scope, key, version).unwrap() {
            ReserveOutcome::Created(id) => id,
            ReserveOutcome::Exists(id) => panic!("unexpected exists for {key}: {id}"),
        };
        store.write_chunk(id, 0, bytes).unwrap();
        let entry = store.commit(id, bytes.len() as u64).unwrap();
        assert_eq!(entry.size, bytes.len() as u64);
        id
    }

    #[test]
    fn lookup_hits_misses_and_restore_prefixes() {
        let (_dir, store) = store(1 << 30);
        commit_bytes(&store, GLOBAL_SCOPE, "npm-abc123", "v1", b"data");
        // Exact primary hit.
        let hit = store
            .lookup(GLOBAL_SCOPE, "v1", &["npm-abc123".to_string()])
            .expect("exact hit");
        assert_eq!(hit.key, "npm-abc123");
        // Miss records + unknown version misses.
        assert!(store
            .lookup(GLOBAL_SCOPE, "v1", &["nope".to_string()])
            .is_none());
        assert!(store
            .lookup(GLOBAL_SCOPE, "v9", &["npm-abc123".to_string()])
            .is_none());
        // Restore-key prefix fallback in order.
        let hit = store
            .lookup(
                GLOBAL_SCOPE,
                "v1",
                &["npm-zzz".to_string(), "npm-".to_string()],
            )
            .expect("prefix hit");
        assert_eq!(hit.key, "npm-abc123");
        let stats = store.stats();
        assert_eq!((stats.hits, stats.misses), (2, 2));
        assert!((stats.hit_ratio - 0.5).abs() < 1e-9);
    }

    #[test]
    fn reserve_conflicts_and_commit_verifies_size() {
        let (_dir, store) = store(1 << 30);
        let id = commit_bytes(&store, GLOBAL_SCOPE, "k", "v", b"0123456789");
        assert_eq!(
            store.reserve(GLOBAL_SCOPE, "k", "v").unwrap(),
            ReserveOutcome::Exists(id)
        );
        // Out-of-order chunks assemble; size mismatch refuses commit.
        let ReserveOutcome::Created(id2) = store.reserve(GLOBAL_SCOPE, "k2", "v").unwrap() else {
            panic!("expected created");
        };
        store.write_chunk(id2, 5, b"56789").unwrap();
        store.write_chunk(id2, 0, b"01234").unwrap();
        assert_eq!(
            store.commit(id2, 999).unwrap_err(),
            StoreError::SizeMismatch {
                id: id2,
                staged: 10,
                declared: 999
            }
        );
        // Failed commit consumed the reservation; re-reserve and retry.
        let ReserveOutcome::Created(id3) = store.reserve(GLOBAL_SCOPE, "k2", "v").unwrap() else {
            panic!("expected created");
        };
        store.write_chunk(id3, 0, b"0123456789").unwrap();
        store.commit(id3, 10).unwrap();
        let path = store.archive_path(id3).expect("committed archive resolves");
        assert_eq!(std::fs::read(&path).unwrap(), b"0123456789");
        assert!(matches!(
            store.commit(424242, 1).unwrap_err(),
            StoreError::UnknownUpload(424242)
        ));
    }

    #[test]
    fn lru_evicts_least_recently_accessed_first() {
        let (_dir, store) = store(20);
        commit_bytes(&store, GLOBAL_SCOPE, "old", "v", b"0123456789"); // 10 B
        commit_bytes(&store, GLOBAL_SCOPE, "new", "v", b"0123456789"); // 10 B, total 20
                                                                       // Touch "old" in a later second so "new" is the LRU victim.
        std::thread::sleep(std::time::Duration::from_secs(1));
        store.lookup(GLOBAL_SCOPE, "v", &["old".to_string()]);
        commit_bytes(&store, GLOBAL_SCOPE, "third", "v", b"01234"); // +5 B → evict one
        assert!(store
            .lookup(GLOBAL_SCOPE, "v", &["old".to_string()])
            .is_some());
        assert!(store
            .lookup(GLOBAL_SCOPE, "v", &["new".to_string()])
            .is_none());
        assert!(store
            .lookup(GLOBAL_SCOPE, "v", &["third".to_string()])
            .is_some());
        assert!(store.stats().size_bytes <= 20);
    }

    #[test]
    fn archive_path_resolves_and_served_counts() {
        let (_dir, store) = store(1 << 30);
        let id = commit_bytes(&store, GLOBAL_SCOPE, "k", "v", b"0123456789");
        let path = store.archive_path(id).expect("known id resolves");
        assert_eq!(std::fs::read(&path).unwrap(), b"0123456789");
        assert!(store.archive_path(424242).is_none());
        store.record_served(id, 3);
        store.record_served(id, 2);
        assert_eq!(store.stats().bytes_served, 5);
        // Unknown ids are a silent no-op (server already 404'd).
        store.record_served(424242, 99);
        assert_eq!(store.stats().bytes_served, 5);
    }

    #[test]
    fn clear_all_and_older_than() {
        let (_dir, store) = store(1 << 30);
        commit_bytes(&store, GLOBAL_SCOPE, "a", "v", b"0123456789");
        commit_bytes(&store, GLOBAL_SCOPE, "b", "v", b"0123456789");
        // Nothing is older than 30 days.
        assert_eq!(store.clear(Some(30)), (0, 0));
        assert_eq!(store.stats().entries, 2);
        // Everything is older than 0 days (accessed < now).
        std::thread::sleep(std::time::Duration::from_secs(1));
        let (removed, freed) = store.clear(Some(0));
        assert_eq!((removed, freed), (2, 20));
        assert_eq!(store.stats().entries, 0);
        // Full clear resets counters.
        commit_bytes(&store, GLOBAL_SCOPE, "c", "v", b"0123456789");
        store.lookup(GLOBAL_SCOPE, "v", &["c".to_string()]);
        let (removed, _) = store.clear(None);
        assert_eq!(removed, 1);
        let stats = store.stats();
        assert_eq!((stats.hits, stats.misses, stats.entries), (0, 0, 0));
    }

    #[test]
    fn reads_do_not_rewrite_the_index() {
        let dir = TempDir::new("cache-nopersist").unwrap();
        let cache_dir = dir.path().join("cache");
        let store = CacheStore::open(&cache_dir, 1 << 30).unwrap();
        commit_bytes(&store, GLOBAL_SCOPE, "k", "v", b"0123456789");
        let before = std::fs::read(cache_dir.join("index.json")).unwrap();
        store.lookup(GLOBAL_SCOPE, "v", &["k".to_string()]);
        store.lookup(GLOBAL_SCOPE, "v", &["miss".to_string()]);
        store.record_served(1, 10);
        // Hot read path: zero disk writes.
        assert_eq!(std::fs::read(cache_dir.join("index.json")).unwrap(), before);
        // ...but in-memory counters advanced.
        assert_eq!((store.stats().hits, store.stats().misses), (1, 1));
        assert_eq!(store.stats().bytes_served, 10);
        // Explicit flush persists; reload observes the counters.
        store.flush().unwrap();
        drop(store);
        let reopened = CacheStore::open(&cache_dir, 1 << 30).unwrap();
        assert_eq!((reopened.stats().hits, reopened.stats().misses), (1, 1));
    }

    #[test]
    fn commit_rejects_archives_past_store_budget() {
        let (dir, store) = store(16);
        let ReserveOutcome::Created(id) = store.reserve(GLOBAL_SCOPE, "big", "v").unwrap() else {
            panic!("expected created");
        };
        store.write_chunk(id, 0, &[0u8; 20]).unwrap();
        assert_eq!(
            store.commit(id, 20).unwrap_err(),
            StoreError::TooLarge {
                id,
                size: 20,
                max: 16
            }
        );
        // Rejected staging is swept, reservation consumed.
        assert!(store.staged_len(id).is_none());
        assert!(!dir.path().join("cache").join(format!("{id}.tmp")).exists());
    }

    #[test]
    fn legacy_index_without_remote_counters_still_parses() {
        let dir = TempDir::new("cache-legacy").unwrap();
        let cache_dir = dir.path().join("cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::write(
            cache_dir.join("index.json"),
            r#"{"version":1,"next_id":1,"entries":[],"stats":{"hits":7,"misses":3,"bytes_served":100,"bytes_uploaded":50}}"#,
        )
        .unwrap();
        let store = CacheStore::open(&cache_dir, 1 << 30).unwrap();
        let stats = store.stats();
        assert_eq!((stats.hits, stats.misses), (7, 3));
        assert_eq!(
            (
                stats.remote_hits,
                stats.remote_bytes_imported,
                stats.remote_bytes_served
            ),
            (0, 0, 0)
        );
    }

    #[test]
    fn remote_counters_record_and_snapshot() {
        let (_dir, store) = store(1 << 30);
        store.record_remote_hit(100);
        store.record_remote_hit(50);
        store.record_remote_served(100);
        let stats = store.stats();
        assert_eq!(stats.remote_hits, 2);
        assert_eq!(stats.remote_bytes_imported, 150);
        assert_eq!(stats.remote_bytes_served, 100);
    }

    #[test]
    fn abort_upload_drops_reservation_and_staged_bytes() {
        let (dir, store) = store(1 << 30);
        let ReserveOutcome::Created(id) = store.reserve(GLOBAL_SCOPE, "k", "v").unwrap() else {
            panic!("expected created");
        };
        store.write_chunk(id, 0, b"partial").unwrap();
        let tmp = dir.path().join("cache").join(format!("{id}.tmp"));
        assert!(tmp.is_file());
        store.abort_upload(id);
        assert!(!tmp.exists());
        // Idempotent; unknown ids silent.
        store.abort_upload(id);
        store.abort_upload(424242);
        // Reservation released: re-reserve yields a fresh id.
        assert!(matches!(
            store.reserve(GLOBAL_SCOPE, "k", "v").unwrap(),
            ReserveOutcome::Created(_)
        ));
    }

    #[test]
    fn wrong_index_schema_version_is_quarantined() {
        let dir = TempDir::new("cache-version").unwrap();
        let cache_dir = dir.path().join("cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::write(
            cache_dir.join("index.json"),
            r#"{"version":99,"next_id":4,"entries":[],"stats":{"hits":1,"misses":1,"bytes_served":0,"bytes_uploaded":0}}"#,
        )
        .unwrap();
        let store = CacheStore::open(&cache_dir, 1 << 30).unwrap();
        assert_eq!(store.stats().entries, 0);
        assert_eq!(store.stats().hits, 0);
        assert!(cache_dir.join("index.json.corrupt").is_file());
        let fresh = std::fs::read_to_string(cache_dir.join("index.json")).unwrap();
        assert!(fresh.contains("\"version\":1"), "{fresh}");
        assert!(!fresh.contains("\"version\":99"), "{fresh}");
    }

    #[test]
    fn trust_scopes_do_not_share_cache_entries() {
        let (_dir, store) = store(1 << 30);
        commit_bytes(&store, "acme/app", "k", "v", b"trusted-bytes");
        commit_bytes(&store, "acme/app--untrusted", "k", "v", b"fork");
        let trusted = store.lookup("acme/app", "v", &["k".to_string()]).unwrap();
        let untrusted = store
            .lookup("acme/app--untrusted", "v", &["k".to_string()])
            .unwrap();
        assert_eq!(trusted.size, b"trusted-bytes".len() as u64);
        assert_eq!(untrusted.size, 4);
        assert_ne!(trusted.file, untrusted.file);
    }

    #[test]
    fn cas_operations_record_a_latency_sample() {
        use sha2::Digest;
        let (_dir, store) = store(1 << 20);
        let bytes = b"cas-sample";
        let mut hasher = sha2::Sha256::new();
        hasher.update(bytes);
        let digest = format!("{:x}", hasher.finalize());
        assert!(store.put_cas(GLOBAL_SCOPE, &digest, bytes).unwrap());
        assert!(store.get_cas(GLOBAL_SCOPE, &digest).is_some());
        assert!(store.cas_histogram().count >= 2);
    }

    #[test]
    fn corrupt_index_starts_fresh_and_reloads() {
        let dir = TempDir::new("cache-corrupt").unwrap();
        let cache_dir = dir.path().join("cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::write(cache_dir.join("index.json"), "{oops").unwrap();
        std::fs::write(cache_dir.join("9.tmp"), b"orphan").unwrap();
        let store = CacheStore::open(&cache_dir, 1 << 30).unwrap();
        assert_eq!(store.stats().entries, 0);
        assert!(cache_dir.join("index.json.corrupt").is_file());
        assert!(!cache_dir.join("9.tmp").exists());
        // Persisted state reloads across opens.
        commit_bytes(&store, GLOBAL_SCOPE, "k", "v", b"0123456789");
        let reopened = CacheStore::open(&cache_dir, 1 << 30).unwrap();
        assert_eq!(reopened.stats().entries, 1);
        assert!(reopened
            .lookup(GLOBAL_SCOPE, "v", &["k".to_string()])
            .is_some());
    }

    #[test]
    fn ttl_evicts_by_creation_age_not_access() {
        let (_dir, store) = store(1 << 30);
        commit_bytes(&store, GLOBAL_SCOPE, "old", "v", b"0123456789");
        // Fresh access must NOT rescue a creation-aged entry; the 2s
        // sleep plus ttl=1 keeps the fresh commit safe even if the
        // clock crosses a second boundary mid-test.
        std::thread::sleep(std::time::Duration::from_secs(2));
        assert!(store
            .lookup(GLOBAL_SCOPE, "v", &["old".to_string()])
            .is_some());
        commit_bytes(&store, GLOBAL_SCOPE, "new", "v", b"0123456789");
        let (removed, freed) = store.evict_expired(1);
        assert_eq!((removed, freed), (1, 10));
        assert_eq!(store.stats().entries, 1);
        assert!(store
            .lookup(GLOBAL_SCOPE, "v", &["new".to_string()])
            .is_some());
        // Counters survive a TTL eviction (no reset like full clear).
        assert!(store.stats().hits >= 1);
    }

    #[test]
    fn ttl_sweep_disabled_when_zero() {
        let (_dir, store) = store(1 << 30);
        assert!(store.spawn_ttl_sweeper(0, 3600).is_none());
    }

    #[tokio::test]
    async fn sweeper_evicts_on_spawn_tick() {
        let (_dir, store) = store(1 << 30);
        commit_bytes(&store, GLOBAL_SCOPE, "stale", "v", b"0123456789");
        std::thread::sleep(std::time::Duration::from_secs(2));
        let handle = store.spawn_ttl_sweeper(1, u64::MAX).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(store.stats().entries, 0);
        handle.abort();
    }

    #[test]
    fn scopes_are_isolated_by_key_and_prefix() {
        let (_dir, store) = store(1 << 30);
        commit_bytes(&store, "acme/web", "npm-abc123", "v1", b"web-bytes");
        // Same key + version in another scope: invisible, independently
        // reservable, and committed side by side.
        assert!(store
            .lookup("acme/api", "v1", &["npm-abc123".to_string()])
            .is_none());
        commit_bytes(&store, "acme/api", "npm-abc123", "v1", b"api-bytes");
        let web = store
            .lookup("acme/web", "v1", &["npm-abc123".to_string()])
            .unwrap();
        let api = store
            .lookup("acme/api", "v1", &["npm-abc123".to_string()])
            .unwrap();
        assert_ne!(web.id, api.id);
        assert_ne!(web.file, api.file);
        // Restore-key prefix fallback stays inside the scope.
        assert!(store
            .lookup(
                "acme/api",
                "v1",
                &["npm-zzz".to_string(), "npm-".to_string()]
            )
            .is_some_and(|e| e.scope == "acme/api"));
        assert!(store
            .lookup(
                "other/repo",
                "v1",
                &["npm-zzz".to_string(), "npm-".to_string()]
            )
            .is_none());
        // Duplicate reserve in the same scope still conflicts.
        assert!(matches!(
            store.reserve("acme/web", "npm-abc123", "v1").unwrap(),
            ReserveOutcome::Exists(_)
        ));
    }

    #[test]
    fn lru_eviction_is_scope_blind_and_fair() {
        let (_dir, store) = store(20);
        commit_bytes(&store, "a/r", "old", "v", b"0123456789"); // 10 B
        commit_bytes(&store, "b/r", "new", "v", b"0123456789"); // 10 B, total 20
                                                                // Touch "old" in a later second so "new" is the LRU victim even
                                                                // though the entrant belongs to a third scope.
        std::thread::sleep(std::time::Duration::from_secs(1));
        store.lookup("a/r", "v", &["old".to_string()]);
        commit_bytes(&store, "c/r", "third", "v", b"01234"); // +5 B → evict one
        assert!(store.lookup("a/r", "v", &["old".to_string()]).is_some());
        assert!(store.lookup("b/r", "v", &["new".to_string()]).is_none());
        assert!(store.lookup("c/r", "v", &["third".to_string()]).is_some());
        assert!(store.stats().size_bytes <= 20);
    }

    #[test]
    fn legacy_rows_default_to_global_and_orphans_sweep() {
        let dir = TempDir::new("cache-legacy-scope").unwrap();
        let cache_dir = dir.path().join("cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        // Pre-v1.7.0 row: no scope field, archive hashed without scope.
        let legacy_file = "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567";
        std::fs::write(cache_dir.join(legacy_file), b"0123456789").unwrap();
        std::fs::write(
            cache_dir.join("index.json"),
            format!(
                r#"{{"version":1,"next_id":2,"entries":[{{"id":1,"key":"k","version":"v","file":"{legacy_file}","size":10,"created_unix_secs":1,"accessed_unix_secs":1,"hits":0}}],"stats":{{"hits":0,"misses":0,"bytes_served":0,"bytes_uploaded":0}}}}"#
            ),
        )
        .unwrap();
        // An unreferenced archive (crash debris): swept at open.
        let orphan = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        std::fs::write(cache_dir.join(orphan), b"0123456789").unwrap();
        let store = CacheStore::open(&cache_dir, 1 << 30).unwrap();
        assert!(!cache_dir.join(orphan).exists());
        // The legacy row survives with its archive, defaulted into the
        // global scope: pre-upgrade bytes keep serving, no wipe.
        assert_eq!(store.stats().entries, 1);
        let hit = store.lookup(GLOBAL_SCOPE, "v", &["k".to_string()]).unwrap();
        assert_eq!(hit.scope, GLOBAL_SCOPE);
        assert_eq!(
            std::fs::read(cache_dir.join(legacy_file)).unwrap(),
            b"0123456789"
        );
        // Same triple re-reserves as Exists (409 upstream), and a scoped
        // twin coexists independently.
        assert!(matches!(
            store.reserve(GLOBAL_SCOPE, "k", "v").unwrap(),
            ReserveOutcome::Exists(1)
        ));
        commit_bytes(&store, "acme/web", "k", "v", b"scoped-bytes");
        assert_eq!(store.stats().entries, 2);
        // ...and scopes reload intact.
        drop(store);
        let reopened = CacheStore::open(&cache_dir, 1 << 30).unwrap();
        assert_eq!(reopened.stats().entries, 2);
        assert!(reopened
            .lookup(GLOBAL_SCOPE, "v", &["k".to_string()])
            .is_some());
        assert!(reopened
            .lookup("acme/web", "v", &["k".to_string()])
            .is_some());
    }

    fn hex_of(bytes: &[u8]) -> String {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(bytes);
        format!("{:x}", hasher.finalize())
    }

    #[test]
    fn commit_records_sha256_and_survives_reload() {
        let (dir, store) = store(1 << 30);
        commit_bytes(&store, GLOBAL_SCOPE, "k", "v", b"digest-me");
        let entry = store.lookup(GLOBAL_SCOPE, "v", &["k".to_string()]).unwrap();
        assert_eq!(entry.sha256.as_deref(), Some(hex_of(b"digest-me").as_str()));
        drop(store);
        let reopened = CacheStore::open(&dir.path().join("cache"), 1 << 30).unwrap();
        let entry = reopened
            .lookup(GLOBAL_SCOPE, "v", &["k".to_string()])
            .unwrap();
        assert_eq!(entry.sha256.as_deref(), Some(hex_of(b"digest-me").as_str()));
    }

    #[test]
    fn stage_path_tracks_reservation_lifecycle() {
        let (_dir, store) = store(1 << 30);
        // Unknown id: no path.
        assert!(store.stage_path(999).is_none());
        let id = match store.reserve(GLOBAL_SCOPE, "k", "v").unwrap() {
            ReserveOutcome::Created(id) => id,
            ReserveOutcome::Exists(id) => panic!("unexpected exists: {id}"),
        };
        let path = store.stage_path(id).expect("reserved id stages");
        assert!(path.ends_with(format!("{id}.tmp")));
        // Abort releases the path; commit consumes the reservation.
        store.abort_upload(id);
        assert!(store.stage_path(id).is_none());
        let id = match store.reserve(GLOBAL_SCOPE, "k", "v").unwrap() {
            ReserveOutcome::Created(id) => id,
            ReserveOutcome::Exists(id) => panic!("unexpected exists: {id}"),
        };
        store.write_chunk(id, 0, b"x").unwrap();
        store.commit(id, 1).unwrap();
        assert!(store.stage_path(id).is_none());
    }

    #[test]
    fn legacy_index_without_digest_loads_with_none() {
        let dir = TempDir::new("legacy-index").unwrap();
        // Hand-written pre-digest index: no sha256 key anywhere.
        std::fs::write(dir.path().join("blobfile"), b"legacy-bytes").unwrap();
        std::fs::write(
            dir.path().join("index.json"),
            serde_json::json!({
                "version": 1,
                "next_id": 2,
                "entries": [{
                    "id": 1,
                    "scope": "global",
                    "key": "k",
                    "version": "v",
                    "file": "blobfile",
                    "size": 12,
                    "created_unix_secs": 1,
                    "accessed_unix_secs": 1,
                    "hits": 0
                }],
                "stats": {
                    "hits": 0,
                    "misses": 0,
                    "bytes_served": 0,
                    "bytes_uploaded": 0
                }
            })
            .to_string(),
        )
        .unwrap();
        let store = CacheStore::open(dir.path(), 1 << 30).unwrap();
        let entry = store.lookup(GLOBAL_SCOPE, "v", &["k".to_string()]).unwrap();
        assert_eq!(entry.sha256, None);
    }

    #[test]
    fn staged_cas_commit_round_trips_and_dedups() {
        let (_dir, store) = store(1 << 20);
        let bytes = b"staged-bytes";
        let digest = hex_of(bytes);
        let staged = store.stage_cas_temp_path(&digest);
        std::fs::write(&staged, bytes).unwrap();
        assert!(store
            .put_cas_from_staged(
                GLOBAL_SCOPE,
                &digest,
                &staged,
                bytes.len() as u64,
                Some(&digest)
            )
            .unwrap());
        // Committed away: the temp path is gone, the object reads back.
        assert!(!staged.exists());
        let (path, size) = store.get_cas(GLOBAL_SCOPE, &digest).unwrap();
        assert_eq!(size, bytes.len() as u64);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        // Second commit of the same digest: already-present, no clobber.
        let staged = store.stage_cas_temp_path(&digest);
        std::fs::write(&staged, bytes).unwrap();
        assert!(!store
            .put_cas_from_staged(
                GLOBAL_SCOPE,
                &digest,
                &staged,
                bytes.len() as u64,
                Some(&digest)
            )
            .unwrap());
        assert!(!staged.exists());
    }

    #[test]
    fn staged_cas_commit_cleans_up_on_every_error() {
        let (dir, tight) = store(8);
        let bytes = b"0123456789";
        let digest = hex_of(bytes);
        let no_tmps = || {
            let leftovers: Vec<_> = std::fs::read_dir(dir.path().join("cache"))
                .unwrap()
                .filter_map(|entry| entry.ok())
                .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "tmp"))
                .collect();
            assert!(leftovers.is_empty(), "{leftovers:?}");
        };
        // Oversize.
        let staged = tight.stage_cas_temp_path(&digest);
        std::fs::write(&staged, bytes).unwrap();
        let err = tight
            .put_cas_from_staged(GLOBAL_SCOPE, &digest, &staged, bytes.len() as u64, None)
            .unwrap_err();
        assert!(err.contains("too large"), "{err}");
        no_tmps();
        // Digest mismatch against the expected name.
        let (dir2, store2) = store(1 << 20);
        let staged = store2.stage_cas_temp_path(&digest);
        std::fs::write(&staged, bytes).unwrap();
        let err = store2
            .put_cas_from_staged(
                GLOBAL_SCOPE,
                &"0".repeat(64),
                &staged,
                bytes.len() as u64,
                None,
            )
            .unwrap_err();
        assert!(err.contains("digest mismatch"), "{err}");
        // Claimed digest disagreeing with the re-hashed bytes.
        let staged = store2.stage_cas_temp_path(&digest);
        std::fs::write(&staged, bytes).unwrap();
        let err = store2
            .put_cas_from_staged(
                GLOBAL_SCOPE,
                &digest,
                &staged,
                bytes.len() as u64,
                Some(&"1".repeat(64)),
            )
            .unwrap_err();
        assert!(err.contains("digest mismatch"), "{err}");
        // Missing staged file.
        let err = store2
            .put_cas_from_staged(
                GLOBAL_SCOPE,
                &digest,
                &store2.stage_cas_temp_path("absent"),
                0,
                None,
            )
            .unwrap_err();
        assert!(err.contains("cas hash"), "{err}");
        let leftovers: Vec<_> = std::fs::read_dir(dir2.path().join("cache"))
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn staged_temp_paths_never_collide() {
        let (_dir, store) = store(1 << 20);
        let digest = "a".repeat(64);
        let first = store.stage_cas_temp_path(&digest);
        let second = store.stage_cas_temp_path(&digest);
        assert_ne!(first, second);
        for path in [&first, &second] {
            assert!(path.extension().is_some_and(|ext| ext == "tmp"));
            assert!(path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("cas-")));
        }
    }

    #[test]
    fn persist_leaves_a_valid_index_and_no_residue() {
        let (dir, store) = store(1 << 20);
        assert!(store.put_cas(GLOBAL_SCOPE, &hex_of(b"a"), b"a").unwrap());
        let cache_dir = dir.path().join("cache");
        assert!(!cache_dir.join("index.json.tmp").exists());
        let text = std::fs::read_to_string(cache_dir.join("index.json")).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["version"], serde_json::json!(INDEX_SCHEMA_VERSION));
        assert_eq!(parsed["entries"].as_array().unwrap().len(), 1);
        // Reload proves the persisted bytes are complete and current.
        drop(store);
        let reopened = CacheStore::open(&cache_dir, 1 << 20).unwrap();
        assert!(reopened.get_cas(GLOBAL_SCOPE, &hex_of(b"a")).is_some());
    }

    fn patterned(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 17) ^ (i >> 8)) as u8).collect()
    }

    #[test]
    fn multi_chunk_put_round_trips_full_bytes() {
        let (dir, store) = store(8 << 20);
        let bytes = patterned(512 * 1024);
        let digest = hex_of(&bytes);
        let staged = store.stage_cas_temp_path(&digest);
        std::fs::write(&staged, &bytes).unwrap();
        assert!(store
            .put_cas_from_staged(
                GLOBAL_SCOPE,
                &digest,
                &staged,
                bytes.len() as u64,
                Some(&digest)
            )
            .unwrap());
        let (path, size) = store.get_cas(GLOBAL_SCOPE, &digest).unwrap();
        assert_eq!(size, bytes.len() as u64);
        let got = std::fs::read(&path).unwrap();
        assert_eq!(got, bytes);
        assert_eq!(hex_of(&got), digest);
        let recipe: super::super::cdc::Recipe = serde_json::from_str(
            &std::fs::read_to_string(
                dir.path()
                    .join("cache")
                    .join("recipes")
                    .join(format!("{digest}.json")),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(recipe.chunks.len() >= 2, "{}", recipe.chunks.len());
        for chunk in &recipe.chunks[..recipe.chunks.len() - 1] {
            let len = chunk.len as usize;
            assert!((super::super::cdc::CDC_MIN..=super::super::cdc::CDC_MAX).contains(&len));
        }
    }

    #[test]
    fn evicting_one_object_keeps_a_shared_chunk_readable() {
        let (dir, store) = store(8 << 20);
        let first = patterned(512 * 1024);
        let mut second = first.clone();
        second[8] ^= 0x5A;
        let digest_a = hex_of(&first);
        let digest_b = hex_of(&second);
        assert!(store.put_cas(GLOBAL_SCOPE, &digest_a, &first).unwrap());
        assert!(store.put_cas(GLOBAL_SCOPE, &digest_b, &second).unwrap());
        let recipe_a: super::super::cdc::Recipe = serde_json::from_str(
            &std::fs::read_to_string(
                dir.path()
                    .join("cache/recipes")
                    .join(format!("{digest_a}.json")),
            )
            .unwrap(),
        )
        .unwrap();
        let recipe_b: super::super::cdc::Recipe = serde_json::from_str(
            &std::fs::read_to_string(
                dir.path()
                    .join("cache/recipes")
                    .join(format!("{digest_b}.json")),
            )
            .unwrap(),
        )
        .unwrap();
        let shared = recipe_b.chunks.iter().find(|chunk| {
            recipe_a
                .chunks
                .iter()
                .any(|other| other.sha256 == chunk.sha256)
        });
        let shared = shared.expect("suffix chunk should be shared");
        let shared_path = dir
            .path()
            .join("cache/chunks")
            .join(&shared.sha256[..2])
            .join(&shared.sha256);
        store.evict_cas(GLOBAL_SCOPE, &digest_a);
        assert!(store.get_cas(GLOBAL_SCOPE, &digest_a).is_none());
        assert!(
            shared_path.is_file(),
            "shared chunk was deleted with object A"
        );
        let (path, size) = store.get_cas(GLOBAL_SCOPE, &digest_b).unwrap();
        assert_eq!(size, second.len() as u64);
        assert_eq!(std::fs::read(&path).unwrap(), second);
    }

    #[test]
    fn legacy_flat_cas_row_still_reads() {
        let dir = TempDir::new("cache-legacy-cas").unwrap();
        let bytes = b"legacy-cas-bytes";
        let digest = hex_of(bytes);
        std::fs::write(dir.path().join("flat-cas"), bytes).unwrap();
        std::fs::write(
            dir.path().join("index.json"),
            serde_json::json!({
                "version": 1,
                "next_id": 2,
                "entries": [{
                    "id": 1,
                    "scope": "global",
                    "key": digest,
                    "version": "cas",
                    "file": "flat-cas",
                    "size": bytes.len(),
                    "created_unix_secs": 1,
                    "accessed_unix_secs": 1,
                    "hits": 0
                }],
                "stats": {
                    "hits": 0,
                    "misses": 0,
                    "bytes_served": 0,
                    "bytes_uploaded": 0
                }
            })
            .to_string(),
        )
        .unwrap();
        let store = CacheStore::open(dir.path(), 1 << 20).unwrap();
        let (path, size) = store.get_cas(GLOBAL_SCOPE, &digest).unwrap();
        assert_eq!(size, bytes.len() as u64);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        let entry = store
            .lookup(GLOBAL_SCOPE, "cas", &[digest])
            .expect("legacy row is still a lookup hit");
        assert!(entry.recipe.is_none());
        assert_eq!(std::fs::read(dir.path().join(&entry.file)).unwrap(), bytes);
    }

    #[test]
    fn s3_fifo_evicts_a_one_hit_row_before_a_hot_row() {
        let (_dir, store) = store(30);
        commit_bytes(&store, GLOBAL_SCOPE, "hot", "v", b"0123456789");
        for _ in 0..3 {
            assert!(store
                .lookup(GLOBAL_SCOPE, "v", &["hot".to_string()])
                .is_some());
        }
        commit_bytes(&store, GLOBAL_SCOPE, "cold-1", "v", b"0123456789");
        commit_bytes(&store, GLOBAL_SCOPE, "cold-2", "v", b"0123456789");
        commit_bytes(&store, GLOBAL_SCOPE, "cold-3", "v", b"0123456789");
        assert!(store
            .lookup(GLOBAL_SCOPE, "v", &["hot".to_string()])
            .is_some());
        assert!(store
            .lookup(GLOBAL_SCOPE, "v", &["cold-1".to_string()])
            .is_none());
        assert!(store.stats().size_bytes <= 30);
    }

    #[test]
    fn s3_fifo_ghost_reinsert_survives_the_next_one_hit() {
        let (_dir, store) = store(20);
        commit_bytes(&store, GLOBAL_SCOPE, "a", "v", b"0123456789");
        commit_bytes(&store, GLOBAL_SCOPE, "b", "v", b"0123456789");
        commit_bytes(&store, GLOBAL_SCOPE, "c", "v", b"0123456789");
        assert!(store
            .lookup(GLOBAL_SCOPE, "v", &["a".to_string()])
            .is_none());
        commit_bytes(&store, GLOBAL_SCOPE, "a", "v", b"0123456789");
        commit_bytes(&store, GLOBAL_SCOPE, "d", "v", b"0123456789");
        assert!(store
            .lookup(GLOBAL_SCOPE, "v", &["a".to_string()])
            .is_some());
        assert!(store.stats().size_bytes <= 20);
    }

    #[test]
    fn wal_replay_keeps_a_valid_commit_ahead_of_a_torn_tail() {
        let dir = TempDir::new("cache-wal-crash").unwrap();
        std::fs::write(dir.path().join("flat-a"), b"aaaaaaaaaa").unwrap();
        std::fs::write(dir.path().join("flat-b"), b"bbbbbbbbbb").unwrap();
        std::fs::write(
            dir.path().join("index.json"),
            serde_json::json!({
                "version": 1,
                "next_id": 2,
                "entries": [{
                    "id": 1,
                    "scope": "global",
                    "key": "a",
                    "version": "v",
                    "file": "flat-a",
                    "size": 10,
                    "created_unix_secs": 1,
                    "accessed_unix_secs": 1,
                    "hits": 0
                }],
                "stats": {
                    "hits": 0,
                    "misses": 0,
                    "bytes_served": 0,
                    "bytes_uploaded": 0
                }
            })
            .to_string(),
        )
        .unwrap();
        let wal = crate::cache::wal::Wal::open(dir.path());
        wal.append(&crate::cache::wal::Record::Commit(
            crate::cache::wal::EntryRecord {
                id: 2,
                scope: GLOBAL_SCOPE.to_string(),
                key: "b".to_string(),
                version: "v".to_string(),
                file: "flat-b".to_string(),
                size: 10,
                created_unix_secs: 2,
                accessed_unix_secs: 2,
                hits: 0,
                sha256: None,
                recipe: None,
            },
        ))
        .unwrap();
        let mut torn = std::fs::read(dir.path().join("wal").join("log")).unwrap();
        torn.extend_from_slice(&100u32.to_le_bytes());
        torn.extend_from_slice(&[1, 2, 3]);
        std::fs::write(dir.path().join("wal").join("log"), torn).unwrap();
        let store = CacheStore::open(dir.path(), 1 << 20).unwrap();
        assert!(store
            .lookup(GLOBAL_SCOPE, "v", &["a".to_string()])
            .is_some());
        let hit = store
            .lookup(GLOBAL_SCOPE, "v", &["b".to_string()])
            .expect("replayed commit");
        assert_eq!(hit.size, 10);
        assert_eq!(
            std::fs::read(dir.path().join("flat-b")).unwrap(),
            b"bbbbbbbbbb"
        );
    }
}

//! Tamper-evident audit trail: every entry embeds the SHA-256 hash of
//! its predecessor, so any insertion, deletion, or edit breaks the chain
//! and is detected by [`AuditLog::verify`]. Entries persist as JSONL.

use std::path::{Path, PathBuf};

use runner_core::auth::store::{acquire_path_lock, lock_path_for};
use runner_telemetry::LogEvent;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use runner_telemetry::LogLevel;

/// Maximum bytes per audit JSONL line; longer lines fail closed.
pub const MAX_AUDIT_LINE_BYTES: usize = 1_048_576;

/// One chained audit entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub prev_hash: String,
    pub event: LogEvent,
    pub hash: String,
    /// HA fence term the mutation ran under (`None` = solo mode or
    /// a pre-fencing entry). Part of the chained hash when present;
    /// omitted from JSON when absent so legacy trails re-export
    /// byte-identically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fence_term: Option<u64>,
}

fn entry_hash(seq: u64, prev_hash: &str, event_json: &str, fence_term: Option<u64>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(seq.to_be_bytes());
    hasher.update(prev_hash.as_bytes());
    hasher.update(event_json.as_bytes());
    if let Some(term) = fence_term {
        hasher.update(term.to_be_bytes());
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// Append-only audit log backed by a JSONL file.
#[derive(Debug)]
pub struct AuditLog {
    path: PathBuf,
    entries: Vec<AuditEntry>,
}

impl AuditLog {
    /// Open (creating parent dirs); replays and verifies any existing chain.
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| format!("audit dir: {e}"))?;
            }
        }
        refuse_symlink(path)?;
        let mut log = Self {
            path: path.to_path_buf(),
            entries: Vec::new(),
        };
        if path.exists() {
            log.entries = load_entries(path)?;
            if !log.verify() {
                return Err("audit chain verification failed on open".to_string());
            }
        }
        Ok(log)
    }

    /// Append an event, chaining it to its predecessor. Returns the
    /// owned entry: no `expect`/`Option` dereference anywhere, so this
    /// can never abort the daemon under `panic = "abort"`.
    pub fn append(&mut self, level: LogLevel, source: &str, message: &str) -> AuditEntry {
        self.append_inner(level, source, message, None)
    }

    /// Append an event fenced to an HA term: the term binds the
    /// mutation to the lease epoch that admitted it and is covered
    /// by the chain hash, so backdating a mutation to another term
    /// breaks verification.
    pub fn append_fenced(
        &mut self,
        level: LogLevel,
        source: &str,
        message: &str,
        fence_term: u64,
    ) -> AuditEntry {
        self.append_inner(level, source, message, Some(fence_term))
    }

    fn append_inner(
        &mut self,
        level: LogLevel,
        source: &str,
        message: &str,
        fence_term: Option<u64>,
    ) -> AuditEntry {
        // Cross-process lock (`<trail>.lock`): a sibling daemon may
        // have extended the trail since we opened it. The guard is
        // held across resync plus write. Lock failure degrades to
        // the legacy path (in-memory chain plus stderr), never a
        // lost entry.
        let _lock = match acquire_path_lock(&self.path) {
            Ok(guard) => {
                if !self.resync_tail() {
                    // Forked file: the in-memory entry below is still
                    // recorded, but appending it would poison a valid
                    // foreign chain, so the disk write is refused.
                    eprintln!(
                        "runner: audit fork at {}: keeping the in-memory chain",
                        self.path.display()
                    );
                    let entry = self.build_entry(level, source, message, fence_term);
                    self.entries.push(entry.clone());
                    return entry;
                }
                Some(guard)
            }
            Err(err) => {
                eprintln!(
                    "runner: audit lock failed ({}): {err}",
                    lock_path_for(&self.path).display()
                );
                None
            }
        };
        let entry = self.build_entry(level, source, message, fence_term);
        match serde_json::to_string(&entry) {
            Ok(json) => {
                if let Err(err) = append_line(&self.path, &json) {
                    eprintln!(
                        "runner: audit trail write failed ({}): {err}",
                        self.path.display()
                    );
                }
            }
            Err(err) => {
                eprintln!(
                    "runner: audit trail write failed ({}): {err}",
                    self.path.display()
                );
            }
        }
        self.entries.push(entry.clone());
        entry
    }

    /// Chain one entry onto the in-memory tip (pure construction;
    /// persistence is the caller's job).
    fn build_entry(
        &self,
        level: LogLevel,
        source: &str,
        message: &str,
        fence_term: Option<u64>,
    ) -> AuditEntry {
        let seq = self.entries.len() as u64;
        let prev_hash = self
            .entries
            .last()
            .map(|e| e.hash.clone())
            .unwrap_or_else(|| "genesis".to_string());
        let event = LogEvent::now(level, source, message);
        let hash = entry_hash(seq, &prev_hash, &event.to_json(), fence_term);
        AuditEntry {
            seq,
            prev_hash,
            event,
            hash,
            fence_term,
        }
    }

    /// Adopt entries a sibling process appended since `open`: streams
    /// the file, requires the overlapping prefix to match memory
    /// exactly, and takes the unseen tail. Returns `false` when the
    /// file is foreign (overlap mismatch): the caller then records
    /// the entry in memory only, refusing to fork the file's chain.
    /// Best-effort otherwise (callers hold the trail lock): load
    /// failures and short files keep memory untouched and the write
    /// proceeds as usual.
    fn resync_tail(&mut self) -> bool {
        let disk = match load_entries(&self.path) {
            Ok(entries) => entries,
            Err(_) => return true,
        };
        if disk.len() < self.entries.len() {
            // Truncated or rotated under us: keep memory, fail open.
            return true;
        }
        for (mem, on_disk) in self.entries.iter().zip(disk.iter()) {
            if mem.hash != on_disk.hash || mem.seq != on_disk.seq {
                return false;
            }
        }
        self.entries = disk;
        true
    }

    /// Recompute the full chain; false on any gap, reorder, or edit.
    pub fn verify(&self) -> bool {
        let mut prev = "genesis".to_string();
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.seq != index as u64 || entry.prev_hash != prev {
                return false;
            }
            let recomputed = entry_hash(
                entry.seq,
                &entry.prev_hash,
                &entry.event.to_json(),
                entry.fence_term,
            );
            if entry.hash != recomputed {
                return false;
            }
            prev = entry.hash.clone();
        }
        true
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Best-effort open of the default trail: `None` when no path
    /// resolves or the file cannot be opened (audit never blocks
    /// boot; `doctor` surfaces a missing trail instead).
    pub fn open_default() -> Option<Self> {
        let path = default_audit_path()?;
        match Self::open(&path) {
            Ok(log) => Some(log),
            Err(err) => {
                eprintln!(
                    "runner: audit trail write failed ({}): {err}",
                    path.display()
                );
                None
            }
        }
    }
}

/// Default audit trail (`~/.config/runner/audit.jsonl` on unix,
/// `%APPDATA%\runner\audit.jsonl` on Windows). `RUNNER_AUDIT_LOG`
/// overrides everything (tests pin a hermetic path so they never
/// append to the production trail).
pub fn default_audit_path() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("RUNNER_AUDIT_LOG") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    #[cfg(unix)]
    {
        std::env::var_os("HOME").map(|home| {
            PathBuf::from(home)
                .join(".config")
                .join("runner")
                .join("audit.jsonl")
        })
    }
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA").map(|dir| PathBuf::from(dir).join("runner").join("audit.jsonl"))
    }
}

/// Refuse symlinked trails (including dangling ones): following a
/// planted link would append to, or verify, an attacker file.
/// Missing paths pass (a fresh trail is not a link).
fn refuse_symlink(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "audit path is a symlink, refusing: {}",
            path.display()
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("audit path {}: {err}", path.display())),
    }
}

/// `O_NOFOLLOW` without a libc dependency (frozen manifests forbid
/// new crates): Linux `0400000`, macOS/BSD `0x200`. Closes the
/// check-then-open TOCTOU that [`refuse_symlink`] alone leaves.
#[cfg(unix)]
fn o_nofollow() -> i32 {
    #[cfg(target_os = "linux")]
    {
        0o400_000
    }
    #[cfg(not(target_os = "linux"))]
    {
        0x200
    }
}

/// Open a trail for reading with `O_NOFOLLOW` on unix (plain open on
/// Windows, where the metadata pre-check is the guard).
fn open_no_follow(path: &Path, context: &str) -> Result<std::fs::File, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(o_nofollow())
            .open(path)
            .map_err(|e| format!("{context}: {e}"))
    }
    #[cfg(not(unix))]
    {
        std::fs::File::open(path).map_err(|e| format!("{context}: {e}"))
    }
}

/// Append one JSONL line: symlink-refused, `0o600` on creation
/// (unix), `sync_data` before returning so a crash cannot lose an
/// entry the chain already counts.
fn append_line(path: &Path, json: &str) -> Result<(), String> {
    refuse_symlink(path)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("audit dir: {e}"))?;
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        options.custom_flags(o_nofollow());
    }
    let mut file = options.open(path).map_err(|e| format!("audit open: {e}"))?;
    use std::io::Write;
    writeln!(file, "{json}").map_err(|e| format!("audit write: {e}"))?;
    file.sync_data().map_err(|e| format!("audit sync: {e}"))?;
    Ok(())
}

/// Read one `\n`-terminated line into `buf` (reused across lines).
/// Returns `Ok(false)` at clean EOF. Fails closed when a line
/// exceeds [`MAX_AUDIT_LINE_BYTES`] or the stream errors mid-line,
/// so a hostile giant line cannot OOM the verifier.
fn read_bounded_line(
    reader: &mut impl std::io::BufRead,
    buf: &mut Vec<u8>,
) -> Result<bool, String> {
    buf.clear();
    let mut total = 0usize;
    loop {
        let chunk = reader.fill_buf().map_err(|e| format!("audit read: {e}"))?;
        if chunk.is_empty() {
            return Ok(total > 0);
        }
        match chunk.iter().position(|&byte| byte == b'\n') {
            Some(pos) => {
                total += pos + 1;
                if total > MAX_AUDIT_LINE_BYTES {
                    return Err(format!("audit line exceeds {MAX_AUDIT_LINE_BYTES} bytes"));
                }
                buf.extend_from_slice(&chunk[..pos + 1]);
                reader.consume(pos + 1);
                return Ok(true);
            }
            None => {
                total += chunk.len();
                if total > MAX_AUDIT_LINE_BYTES {
                    return Err(format!("audit line exceeds {MAX_AUDIT_LINE_BYTES} bytes"));
                }
                let len = chunk.len();
                buf.extend_from_slice(chunk);
                reader.consume(len);
            }
        }
    }
}

/// Strip trailing CR/LF plus surrounding ASCII whitespace.
fn trim_line(buf: &[u8]) -> &[u8] {
    let mut line = buf;
    while line
        .last()
        .is_some_and(|byte| *byte == b'\n' || *byte == b'\r')
    {
        line = &line[..line.len() - 1];
    }
    let mut start = 0;
    while start < line.len() && line[start].is_ascii_whitespace() {
        start += 1;
    }
    let mut end = line.len();
    while end > start && line[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    &line[start..end]
}

/// Blank (whitespace-only) lines are skipped, matching the historic
/// whole-file loader.
fn is_blank_line(line: &[u8]) -> bool {
    match std::str::from_utf8(line) {
        Ok(text) => text.trim().is_empty(),
        Err(_) => false,
    }
}

/// Bounded streaming load: parses entries line by line, skipping
/// blanks. Returns the entries unverified (callers verify).
fn load_entries(path: &Path) -> Result<Vec<AuditEntry>, String> {
    refuse_symlink(path)?;
    let file = open_no_follow(path, "audit read")?;
    let mut reader = std::io::BufReader::new(file);
    let mut buf = Vec::new();
    let mut entries = Vec::new();
    let mut line_no = 0u64;
    while read_bounded_line(&mut reader, &mut buf)? {
        line_no += 1;
        let line = trim_line(&buf);
        if line.is_empty() || is_blank_line(line) {
            continue;
        }
        let entry: AuditEntry =
            serde_json::from_slice(line).map_err(|e| format!("audit line {line_no}: {e}"))?;
        entries.push(entry);
    }
    Ok(entries)
}

/// Structured outcome of [`verify_file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyOutcome {
    /// No trail file exists yet — nothing to verify, not tampering.
    Absent { path: PathBuf },
    /// Chain recomputed cleanly over `entries` entries.
    Intact { path: PathBuf, entries: usize },
    /// Tamper detected: broken hash, gap, reorder, or unreadable entry.
    Tampered { path: PathBuf, reason: String },
}

impl VerifyOutcome {
    /// True unless tampering was detected (absent trails pass).
    pub fn ok(&self) -> bool {
        !matches!(self, Self::Tampered { .. })
    }

    /// Human-readable one-paragraph report for CLI output.
    pub fn report(&self) -> String {
        match self {
            Self::Absent { path } => format!(
                "no audit trail at {} yet — nothing to verify (run jobs to start the chain)",
                path.display()
            ),
            Self::Intact { path, entries } => format!(
                "audit trail intact: {entries} entries verified, SHA-256 chain clean ({})",
                path.display()
            ),
            Self::Tampered { path, reason } => {
                format!("AUDIT TAMPER DETECTED at {}: {reason}", path.display())
            }
        }
    }
}

/// Single-pass streaming chain verification over one segment file:
/// replays entries in order, recomputing every link, while counting
/// bytes and (optionally) rebuilding canonical JSONL — one read
/// serves verify, export, and checkpointing alike.
struct StreamStats {
    entries: usize,
    tip_hash: String,
    bytes: u64,
    canonical: String,
}

fn stream_chain(path: &Path, collect: bool) -> Result<StreamStats, String> {
    refuse_symlink(path)?;
    let file = open_no_follow(path, "unreadable trail file")?;
    let mut reader = std::io::BufReader::new(file);
    let mut buf = Vec::new();
    let mut stats = StreamStats {
        entries: 0,
        tip_hash: "genesis".to_string(),
        bytes: 0,
        canonical: String::new(),
    };
    let mut line_no = 0u64;
    while read_bounded_line(&mut reader, &mut buf)? {
        line_no += 1;
        stats.bytes += buf.len() as u64;
        let line = trim_line(&buf);
        if line.is_empty() || is_blank_line(line) {
            continue;
        }
        let entry: AuditEntry = serde_json::from_slice(line)
            .map_err(|e| format!("line {line_no} is not a valid entry: {e}"))?;
        if entry.seq != stats.entries as u64 || entry.prev_hash != stats.tip_hash {
            return Err("hash chain broken: gap, reorder, or edited entry".to_string());
        }
        let recomputed = entry_hash(
            entry.seq,
            &entry.prev_hash,
            &entry.event.to_json(),
            entry.fence_term,
        );
        if entry.hash != recomputed {
            return Err("hash chain broken: gap, reorder, or edited entry".to_string());
        }
        stats.tip_hash = entry.hash.clone();
        if collect {
            canonical_push(&entry, &mut stats.canonical)?;
        }
        stats.entries += 1;
    }
    Ok(stats)
}

/// Append one canonical JSONL line. Serialization failure is an I/O
/// class error (never tampering): the entry verified cleanly.
fn canonical_push(entry: &AuditEntry, canonical: &mut String) -> Result<(), String> {
    canonical.push_str(&serde_json::to_string(entry).map_err(|e| format!("serialize entry: {e}"))?);
    canonical.push('\n');
    Ok(())
}

/// Verify the JSONL trail at `path`: replays entries in order, recomputes
/// every link, and reports gaps, reorders, edits, or parse failures.
pub fn verify_file(path: &Path) -> VerifyOutcome {
    if let Err(reason) = refuse_symlink(path) {
        return VerifyOutcome::Tampered {
            path: path.to_path_buf(),
            reason,
        };
    }
    if !path.exists() {
        return VerifyOutcome::Absent {
            path: path.to_path_buf(),
        };
    }
    match stream_chain(path, false) {
        Ok(stats) => VerifyOutcome::Intact {
            path: path.to_path_buf(),
            entries: stats.entries,
        },
        Err(reason) => VerifyOutcome::Tampered {
            path: path.to_path_buf(),
            reason,
        },
    }
}

/// Export failure modes for [`export_trail`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportError {
    /// No trail file: nothing to export (not tampering).
    Absent(PathBuf),
    /// Chain failed verification: export refused (fail closed).
    Tampered(String),
    /// Trail unreadable.
    Io(String),
}

/// Export the trail as canonical JSONL (one entry per line) for SIEM /
/// compliance ingestion. Verification and canonicalization share one
/// streaming pass: any gap, reorder, edit, or malformed line refuses
/// the export with [`ExportError::Tampered`] — partial or suspicious
/// segments are never silently emitted.
pub fn export_trail(path: &Path) -> Result<String, ExportError> {
    if let Err(reason) = refuse_symlink(path) {
        return Err(ExportError::Tampered(reason));
    }
    if !path.exists() {
        return Err(ExportError::Absent(path.to_path_buf()));
    }
    match stream_chain(path, true) {
        Ok(stats) => Ok(stats.canonical),
        Err(reason) if reason.starts_with("serialize entry: ") => Err(ExportError::Io(reason)),
        Err(reason) => Err(ExportError::Tampered(reason)),
    }
}

/// Pure checkpoint over one sealed trail segment: identity, entry
/// count, tip hash, and byte size. No I/O in the type itself; use
/// [`checkpoint_for`] to scan a segment file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentCheckpoint {
    pub path: PathBuf,
    pub entries: usize,
    pub tip_hash: String,
    pub bytes: u64,
}

/// Scan one segment file into a checkpoint. The chain must verify: a
/// broken segment yields no checkpoint.
pub fn checkpoint_for(path: &Path) -> Result<SegmentCheckpoint, String> {
    let stats = stream_chain(path, false)?;
    Ok(SegmentCheckpoint {
        path: path.to_path_buf(),
        entries: stats.entries,
        tip_hash: stats.tip_hash,
        bytes: stats.bytes,
    })
}

/// Next segment name after the highest existing `<file>.<N>.seg`
/// sibling (zero-padded, starting at 1). Pure over the sibling list.
fn next_segment_name(path: &Path, siblings: &[PathBuf]) -> PathBuf {
    let base = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "audit.jsonl".to_string());
    let prefix = format!("{base}.");
    let mut max = 0u32;
    for sibling in siblings {
        if let Some(name) = sibling.file_name().and_then(|name| name.to_str()) {
            if let Some(number) = name
                .strip_prefix(&prefix)
                .and_then(|rest| rest.strip_suffix(".seg"))
            {
                if let Ok(index) = number.parse::<u32>() {
                    max = max.max(index);
                }
            }
        }
    }
    path.with_file_name(format!("{prefix}{:06}.seg", max + 1))
}

/// Highest `<file>.<N>.seg` segment sibling, if any.
fn latest_segment(path: &Path) -> Option<PathBuf> {
    let parent = path.parent().filter(|dir| !dir.as_os_str().is_empty())?;
    let base = path.file_name()?.to_str()?;
    let prefix = format!("{base}.");
    let mut latest: Option<(u32, PathBuf)> = None;
    for entry in std::fs::read_dir(parent).ok()?.flatten() {
        let candidate = entry.path();
        let Some(name) = candidate.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Some(number) = name
            .strip_prefix(&prefix)
            .and_then(|rest| rest.strip_suffix(".seg"))
        else {
            continue;
        };
        if let Ok(index) = number.parse::<u32>() {
            if latest.as_ref().is_none_or(|(best, _)| index > *best) {
                latest = Some((index, candidate));
            }
        }
    }
    latest.map(|(_, path)| path)
}

/// Rename `path` to the next `<file>.<N>.seg` sibling when it exceeds
/// `max_bytes` (size-capped rotation). Returns the segment path, or
/// `None` when no rotation was needed. Missing trails need no
/// rotation; directories and symlinks are refused.
pub fn rotate_if_over(path: &Path, max_bytes: u64) -> Result<Option<PathBuf>, String> {
    refuse_symlink(path)?;
    let size = match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => meta.len(),
        Ok(_) => return Err(format!("audit path is not a file: {}", path.display())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("audit stat {}: {err}", path.display())),
    };
    if size <= max_bytes {
        return Ok(None);
    }
    let parent = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    let siblings: Vec<PathBuf> = parent
        .and_then(|dir| std::fs::read_dir(dir).ok())
        .map(|entries| entries.flatten().map(|entry| entry.path()).collect())
        .unwrap_or_default();
    let target = next_segment_name(path, &siblings);
    std::fs::rename(path, &target).map_err(|e| format!("audit rotate: {e}"))?;
    Ok(Some(target))
}

impl AuditLog {
    /// Open the live tip: the base trail when it exists, else the
    /// latest rotated segment (so readers right after a rotation
    /// still find the trail). Append flows use [`AuditLog::open`]
    /// (a fresh chain after rotation); this is the read-side entry.
    pub fn open_tail(path: &Path) -> Result<Self, String> {
        if path.exists() {
            return Self::open(path);
        }
        match latest_segment(path) {
            Some(segment) => Self::open(&segment),
            None => Self::open(path),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serializes env mutation against env reads: parallel test
    /// threads must never observe a half-applied override.
    static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn lock_env() -> std::sync::MutexGuard<'static, ()> {
        ENV_MUTEX
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    // Path override: explicit values win, blanks fall through to
    // the platform default (previous value restored — env is
    // process-global).
    #[test]
    fn audit_path_override_respects_explicit_paths_only() {
        let _env = lock_env();
        let prior = std::env::var("RUNNER_AUDIT_LOG").ok();
        std::env::set_var("RUNNER_AUDIT_LOG", "  /tmp/hermetic-audit.jsonl  ");
        assert_eq!(
            default_audit_path(),
            Some(PathBuf::from("/tmp/hermetic-audit.jsonl"))
        );
        std::env::set_var("RUNNER_AUDIT_LOG", "   ");
        assert_ne!(
            default_audit_path(),
            Some(PathBuf::from("/tmp/hermetic-audit.jsonl"))
        );
        match prior {
            Some(value) => std::env::set_var("RUNNER_AUDIT_LOG", value),
            None => std::env::remove_var("RUNNER_AUDIT_LOG"),
        }
    }

    #[test]
    fn append_keeps_the_chain_when_the_trail_cannot_be_opened() {
        let dir = runner_core::test_support::TempDir::new("audit-unwritable").unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = AuditLog::open(&path).unwrap();
        log.append(LogLevel::Info, "audit", "creates the file");
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let entry = log.append(LogLevel::Error, "audit", "still recorded in memory");
        assert_eq!(entry.seq, 1);
        assert_eq!(log.len(), 2);
        assert!(log.verify());
        assert!(path.is_dir());
    }

    #[test]
    fn append_verify_and_replay_round_trip() {
        let dir = runner_core::test_support::TempDir::new("audit").unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = AuditLog::open(&path).unwrap();
        assert!(log.is_empty());
        log.append(LogLevel::Info, "fleet", "runner-1 registered");
        log.append(LogLevel::Warn, "governor", "throttled to 25");
        assert_eq!(log.len(), 2);
        assert!(log.verify());

        // Tampering with any entry breaks the chain.
        let mut tampered = AuditLog::open(&path).unwrap();
        tampered.entries[0].event.message = "forged".to_string();
        assert!(!tampered.verify());

        // Reloading the untouched file verifies cleanly.
        let reloaded = AuditLog::open(&path).unwrap();
        assert_eq!(reloaded.len(), 2);
        assert!(reloaded.verify());
    }

    #[test]
    fn fenced_entries_chain_and_tamper_breaks() {
        let dir = runner_core::test_support::TempDir::new("audit-fenced").unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = AuditLog::open(&path).unwrap();
        log.append(LogLevel::Info, "console", "solo mutation");
        let fenced = log.append_fenced(LogLevel::Info, "console", "fenced mutation", 7);
        assert_eq!(fenced.fence_term, Some(7));
        assert!(log.verify());
        // The term is covered by the chain hash: backdating breaks it.
        let mut backdated = AuditLog::open(&path).unwrap();
        backdated.entries[1].fence_term = Some(8);
        assert!(!backdated.verify());
        let mut stripped = AuditLog::open(&path).unwrap();
        stripped.entries[1].fence_term = None;
        assert!(!stripped.verify());
        // Untouched reload verifies, term intact.
        let reloaded = AuditLog::open(&path).unwrap();
        assert_eq!(reloaded.entries[1].fence_term, Some(7));
        assert!(reloaded.verify());
    }

    #[test]
    fn legacy_entries_without_fence_term_still_verify() {
        let dir = runner_core::test_support::TempDir::new("audit-legacy").unwrap();
        let path = dir.path().join("audit.jsonl");
        // A pre-fencing trail: entries carry no `fence_term` key.
        let mut log = AuditLog::open(&path).unwrap();
        log.append(LogLevel::Info, "console", "legacy mutation");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("fence_term"), "{text}");
        let reloaded = AuditLog::open(&path).unwrap();
        assert_eq!(reloaded.entries[0].fence_term, None);
        assert!(reloaded.verify());
        // Re-exporting the legacy trail is byte-identical.
        assert_eq!(export_trail(&path).unwrap(), text);
    }

    // Default trail follows platform convention (mirrors
    // `RunnerConfig::default_path`); an unset home resolves to None
    // instead of panicking.
    #[test]
    fn default_audit_path_follows_platform_convention() {
        let _env = lock_env();
        #[cfg(unix)]
        {
            match std::env::var_os("HOME") {
                Some(home) => assert_eq!(
                    default_audit_path(),
                    Some(
                        std::path::PathBuf::from(home)
                            .join(".config")
                            .join("runner")
                            .join("audit.jsonl")
                    )
                ),
                None => assert_eq!(default_audit_path(), None),
            }
        }
        #[cfg(windows)]
        {
            match std::env::var_os("APPDATA") {
                Some(dir) => assert_eq!(
                    default_audit_path(),
                    Some(
                        std::path::PathBuf::from(dir)
                            .join("runner")
                            .join("audit.jsonl")
                    )
                ),
                None => assert_eq!(default_audit_path(), None),
            }
        }
    }

    #[test]
    fn sibling_appends_resync_before_seq_assignment() {
        let dir = runner_core::test_support::TempDir::new("audit-resync").unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut first = AuditLog::open(&path).unwrap();
        first.append(LogLevel::Info, "a", "one");
        // A sibling handle appends while `first` is stale.
        let mut second = AuditLog::open(&path).unwrap();
        second.append(LogLevel::Info, "b", "two");
        // `first` resyncs under the lock: no seq fork, chain intact.
        let entry = first.append(LogLevel::Info, "a", "three");
        assert_eq!(entry.seq, 2);
        assert_eq!(first.len(), 3);
        assert!(first.verify());
        let reloaded = AuditLog::open(&path).unwrap();
        assert_eq!(reloaded.len(), 3);
        assert!(reloaded.verify());
        assert!(verify_file(&path).ok());
    }

    #[test]
    fn foreign_prefix_is_never_adopted() {
        let dir = runner_core::test_support::TempDir::new("audit-fork").unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = AuditLog::open(&path).unwrap();
        log.append(LogLevel::Info, "a", "one");
        // Rewrite the file with a valid-but-foreign chain.
        let elsewhere = dir.path().join("other.jsonl");
        let mut foreign = AuditLog::open(&elsewhere).unwrap();
        foreign.append(LogLevel::Info, "x", "foreign");
        foreign.append(LogLevel::Info, "x", "foreign-2");
        std::fs::copy(&elsewhere, &path).unwrap();
        // Memory keeps its own chain instead of forking onto foreign,
        // and the foreign file is left unpoisoned.
        let entry = log.append(LogLevel::Info, "a", "two");
        assert_eq!(entry.seq, 1);
        assert_eq!(log.len(), 2);
        assert!(log.verify());
        let reloaded = AuditLog::open(&path).unwrap();
        assert_eq!(reloaded.len(), 2);
        assert!(reloaded.verify());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_trails_are_refused_and_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = runner_core::test_support::TempDir::new("audit-link").unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = AuditLog::open(&path).unwrap();
        log.append(LogLevel::Info, "a", "one");
        // Fresh trails are owner-only.
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "mode {mode:o}");
        // A symlinked trail fails closed everywhere (O_NOFOLLOW).
        let target = dir.path().join("secret");
        std::fs::write(&target, b"secret-body").unwrap();
        let link = dir.path().join("linked.jsonl");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(AuditLog::open(&link).unwrap_err().contains("symlink"));
        assert!(!verify_file(&link).ok());
        assert!(matches!(export_trail(&link), Err(ExportError::Tampered(_))));
        let mut planted = AuditLog::open(&path).unwrap();
        planted.path = link.clone();
        let entry = planted.append(LogLevel::Info, "a", "refused write");
        assert_eq!(entry.seq, 1);
        assert!(planted.verify());
        assert_eq!(std::fs::read(&target).unwrap(), b"secret-body");
    }

    #[test]
    fn oversized_lines_fail_closed_everywhere() {
        let dir = runner_core::test_support::TempDir::new("audit-huge").unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = AuditLog::open(&path).unwrap();
        log.append(LogLevel::Info, "a", "one");
        // Splice a >1 MiB line into the trail.
        let mut text = std::fs::read_to_string(&path).unwrap();
        text.push_str(&"x".repeat(MAX_AUDIT_LINE_BYTES + 1));
        text.push('\n');
        std::fs::write(&path, &text).unwrap();
        assert!(!verify_file(&path).ok());
        assert!(matches!(export_trail(&path), Err(ExportError::Tampered(_))));
        assert!(AuditLog::open(&path).is_err());
        assert!(checkpoint_for(&path).is_err());
    }

    #[test]
    fn rotation_seals_checkpoint_and_tail_follows() {
        let dir = runner_core::test_support::TempDir::new("audit-rotate").unwrap();
        let path = dir.path().join("audit.jsonl");
        assert_eq!(rotate_if_over(&path, 1).unwrap(), None);
        let mut log = AuditLog::open(&path).unwrap();
        log.append(LogLevel::Info, "a", "one");
        log.append(LogLevel::Info, "a", "two");
        // Under the cap: no rotation.
        assert_eq!(rotate_if_over(&path, u64::MAX).unwrap(), None);
        // Over the cap: sealed to the first segment.
        let segment = rotate_if_over(&path, 1).unwrap().expect("segment");
        assert_eq!(
            segment.file_name().unwrap().to_str().unwrap(),
            "audit.jsonl.000001.seg"
        );
        assert!(!path.exists());
        let checkpoint = checkpoint_for(&segment).unwrap();
        assert_eq!(checkpoint.entries, 2);
        assert_eq!(checkpoint.path, segment);
        assert!(checkpoint.bytes > 0);
        assert_ne!(checkpoint.tip_hash, "genesis");
        assert!(verify_file(&segment).ok());
        // The tail follows the latest segment while the base is gone.
        let tail = AuditLog::open_tail(&path).unwrap();
        assert_eq!(tail.len(), 2);
        assert!(tail.verify());
        // A second rotation takes the next index.
        let mut fresh = AuditLog::open(&path).unwrap();
        assert!(fresh.is_empty());
        fresh.append(LogLevel::Info, "a", "three");
        let second = rotate_if_over(&path, 1).unwrap().expect("segment");
        assert_eq!(
            second.file_name().unwrap().to_str().unwrap(),
            "audit.jsonl.000002.seg"
        );
        // Pure naming skips foreign siblings and fills after the max.
        let siblings = vec![
            dir.path().join("audit.jsonl.000007.seg"),
            dir.path().join("audit.jsonl.nope.seg"),
            dir.path().join("unrelated"),
        ];
        assert_eq!(
            next_segment_name(&path, &siblings),
            dir.path().join("audit.jsonl.000008.seg")
        );
    }
}

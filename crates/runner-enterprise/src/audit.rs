//! Tamper-evident audit trail: every entry embeds the SHA-256 hash of
//! its predecessor, so any insertion, deletion, or edit breaks the chain
//! and is detected by [`AuditLog::verify`]. Entries persist as JSONL.

use std::path::{Path, PathBuf};

use runner_telemetry::LogEvent;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use runner_telemetry::LogLevel;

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
            std::fs::create_dir_all(parent).map_err(|e| format!("audit dir: {e}"))?;
        }
        let mut log = Self {
            path: path.to_path_buf(),
            entries: Vec::new(),
        };
        if path.exists() {
            let text = std::fs::read_to_string(path).map_err(|e| format!("audit read: {e}"))?;
            for (line_no, line) in text.lines().enumerate() {
                if line.trim().is_empty() {
                    continue;
                }
                let entry: AuditEntry = serde_json::from_str(line)
                    .map_err(|e| format!("audit line {}: {e}", line_no + 1))?;
                log.entries.push(entry);
            }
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
        let seq = self.entries.len() as u64;
        let prev_hash = self
            .entries
            .last()
            .map(|e| e.hash.clone())
            .unwrap_or_else(|| "genesis".to_string());
        let event = LogEvent::now(level, source, message);
        let hash = entry_hash(seq, &prev_hash, &event.to_json(), fence_term);
        let entry = AuditEntry {
            seq,
            prev_hash,
            event,
            hash,
            fence_term,
        };
        match serde_json::to_string(&entry) {
            Ok(json) => {
                use std::io::Write;
                match std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&self.path)
                {
                    Ok(mut file) => {
                        if let Err(err) = writeln!(file, "{json}") {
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

/// Verify the JSONL trail at `path`: replays entries in order, recomputes
/// every link, and reports gaps, reorders, edits, or parse failures.
pub fn verify_file(path: &Path) -> VerifyOutcome {
    if !path.exists() {
        return VerifyOutcome::Absent {
            path: path.to_path_buf(),
        };
    }
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) => {
            return VerifyOutcome::Tampered {
                path: path.to_path_buf(),
                reason: format!("unreadable trail file: {e}"),
            }
        }
    };
    let mut entries = Vec::new();
    for (line_no, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<AuditEntry>(line) {
            Ok(entry) => entries.push(entry),
            Err(e) => {
                return VerifyOutcome::Tampered {
                    path: path.to_path_buf(),
                    reason: format!("line {} is not a valid entry: {e}", line_no + 1),
                }
            }
        }
    }
    let log = AuditLog {
        path: path.to_path_buf(),
        entries,
    };
    if log.verify() {
        VerifyOutcome::Intact {
            path: path.to_path_buf(),
            entries: log.len(),
        }
    } else {
        VerifyOutcome::Tampered {
            path: path.to_path_buf(),
            reason: "hash chain broken: gap, reorder, or edited entry".to_string(),
        }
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
/// compliance ingestion. The chain is verified first: any gap, reorder,
/// edit, or malformed line refuses the export with [`ExportError::Tampered`]
/// — partial or suspicious segments are never silently emitted.
pub fn export_trail(path: &Path) -> Result<String, ExportError> {
    match verify_file(path) {
        VerifyOutcome::Absent { path } => Err(ExportError::Absent(path)),
        VerifyOutcome::Tampered { reason, .. } => Err(ExportError::Tampered(reason)),
        VerifyOutcome::Intact { .. } => {
            let text = std::fs::read_to_string(path).map_err(|e| ExportError::Io(e.to_string()))?;
            let mut out = String::new();
            for line in text.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                // Re-parse + re-serialize so output is canonical JSONL.
                let entry: AuditEntry = serde_json::from_str(line).map_err(|e| {
                    ExportError::Tampered(format!("entry changed during export: {e}"))
                })?;
                out.push_str(
                    &serde_json::to_string(&entry)
                        .map_err(|e| ExportError::Io(format!("serialize entry: {e}")))?,
                );
                out.push('\n');
            }
            Ok(out)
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
}

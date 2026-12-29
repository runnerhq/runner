//! File-backed credential stores (tokens never logged or echoed).
//!
//! [`TokenStore`] keeps provider tokens in the `0600`
//! `~/.config/runner/env` secrets file (never in shareable
//! `runner.toml`); the daemon auto-loads that file on every
//! (re)start, so `runner auth` followed by `systemctl --user
//! restart runner` rotates credentials with no unit editing.
//!
//! [`AuthStore`] keeps one device-flow login in `~/.runner/auth.json`
//! (also `0600`, owner-only DACL on Windows), written atomically so
//! a failed save can never clobber working credentials.

#[cfg(all(unix, test))]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{compiler_fence, Ordering};

use crate::config::{
    default_env_path, BITBUCKET_CLIENT_ID_ENV, BITBUCKET_CLIENT_SECRET_ENV, GITHUB_TOKEN_ENV,
    GITLAB_TOKEN_ENV,
};

/// Wipe `bytes` in place so the compiler cannot elide the stores.
fn volatile_zero(bytes: &mut [u8]) {
    compiler_fence(Ordering::SeqCst);
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a unique mutable reference into `bytes`.
        unsafe {
            std::ptr::write_volatile(byte, 0u8);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

fn wipe_string(text: &mut str) {
    // SAFETY: writing zeros keeps the buffer valid UTF-8.
    unsafe {
        volatile_zero(text.as_bytes_mut());
    }
}

/// Heap secret that redacts in `Debug`/`Display` and wipes on drop.
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn wipe_in_place(&mut self) {
        let spare = self.0.capacity().saturating_sub(self.0.len());
        if spare > 0 {
            self.0.extend(std::iter::repeat_n('\0', spare));
        }
        wipe_string(&mut self.0);
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl Clone for SecretString {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl std::fmt::Display for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_secret(self.expose(), other.expose())
    }
}

impl Eq for SecretString {}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.wipe_in_place();
    }
}

pub fn ct_eq_secret(left: &str, right: &str) -> bool {
    let a = left.as_bytes();
    let b = right.as_bytes();
    let mut diff = a.len() ^ b.len();
    let max = a.len().max(b.len());
    for index in 0..max {
        let x = a.get(index).copied().unwrap_or(0);
        let y = b.get(index).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

mod secret_serde {
    use super::SecretString;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(value: &SecretString, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(value.expose())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<SecretString, D::Error>
    where
        D: Deserializer<'de>,
    {
        let text = String::deserialize(deserializer)?;
        Ok(SecretString::new(text))
    }
}

/// Credential slot for one provider's token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderSlot {
    Github,
    Gitlab,
    BitbucketClientId,
    BitbucketClientSecret,
}

impl ProviderSlot {
    /// Environment variable carrying this provider's token.
    pub fn env_var(&self) -> &'static str {
        match self {
            Self::Github => GITHUB_TOKEN_ENV,
            Self::Gitlab => GITLAB_TOKEN_ENV,
            Self::BitbucketClientId => BITBUCKET_CLIENT_ID_ENV,
            Self::BitbucketClientSecret => BITBUCKET_CLIENT_SECRET_ENV,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Gitlab => "gitlab",
            Self::BitbucketClientId => "bitbucket-client-id",
            Self::BitbucketClientSecret => "bitbucket-client-secret",
        }
    }
}

/// Insert or replace one `KEY=value` line, preserving comments, blanks,
/// ordering, and all other entries. Values are written bare (the env
/// parser also accepts quotes, which are never generated here).
pub fn upsert_env_var(text: &str, key: &str, value: &str) -> String {
    let mut out = Vec::new();
    let mut replaced = false;
    for line in text.lines() {
        let trimmed = line.trim_start();
        let is_target = !trimmed.starts_with('#')
            && trimmed
                .strip_prefix("export ")
                .or_else(|| trimmed.strip_prefix("export\t"))
                .unwrap_or(trimmed)
                .split_once('=')
                .is_some_and(|(k, _)| k.trim() == key);
        if is_target && !replaced {
            out.push(format!("{key}={value}"));
            replaced = true;
        } else if is_target {
            // Drop stale duplicates so exactly one entry survives.
        } else {
            out.push(line.to_string());
        }
    }
    if !replaced {
        out.push(format!("{key}={value}"));
    }
    let mut rendered = out.join("\n");
    rendered.push('\n');
    rendered
}

/// Mask a secret for display: keep the scheme prefix through the
/// first `_` or `-` (`ghp_`, `glpat-`, `bb_`), else the first two
/// characters, then bullets. The full value never appears in output.
pub fn mask_token(token: &str) -> String {
    let token = token.trim();
    if token.len() < 5 {
        return "••••••".to_string();
    }
    let prefix_len = token
        .find(['_', '-'])
        .map(|i| i + 1)
        .filter(|&n| n >= 3)
        .unwrap_or_else(|| token.chars().take(2).map(char::len_utf8).sum());
    format!("{}••••••", &token[..prefix_len])
}

/// Cap on credential-store file reads (env secrets, auth JSON):
/// stores hold credentials, never megabytes.
pub const MAX_STORE_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Guard for credential paths: symlinks and non-regular files
/// (FIFO, directory, socket) fail closed with `InvalidInput`.
/// `Ok(false)` is the missing-path case the callers treat as their
/// normal empty state. Only the leaf is inspected, so symlinked
/// ancestors (macOS `/var` temp dirs) keep working.
fn refuse_symlink_or_non_regular(path: &Path, context: &str) -> std::io::Result<bool> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{context} is a symlink, refusing: {}", path.display()),
        ));
    }
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{context} is not a regular file: {}", path.display()),
        ));
    }
    Ok(true)
}

/// Bounded private read: the symlink guard, then an `O_NOFOLLOW`
/// open on Unix (a link swapped in after the guard fails the open
/// itself), an `is_file` re-verification (open and check are two
/// syscalls), then at most `cap + 1` bytes, failing closed past
/// `cap`. Missing files read `Ok(None)`.
fn read_regular_private_file(
    path: &Path,
    cap: usize,
    context: &str,
) -> std::io::Result<Option<Vec<u8>>> {
    if !refuse_symlink_or_non_regular(path, context)? {
        return Ok(None);
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{context} is not a regular file: {}", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata()?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "{context} is group- or world-accessible: {}",
                    path.display()
                ),
            ));
        }
    }
    use std::io::Read as _;
    let mut bytes = Vec::new();
    file.take(cap as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > cap {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{context} exceeds {cap} bytes: {}", path.display()),
        ));
    }
    Ok(Some(bytes))
}

/// Token store backed by one env file.
#[derive(Debug, Clone)]
pub struct TokenStore {
    path: PathBuf,
}

impl TokenStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Default store (`~/.config/runner/env`).
    pub fn default_store() -> Option<Self> {
        default_env_path().map(Self::new)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock_path(&self) -> PathBuf {
        self.path.with_extension("lock")
    }

    /// Write or update a provider token through the shared atomic
    /// private writer: the whole read-modify-write holds the
    /// cross-process lock (concurrent writers serialize), and the
    /// file is private from creation. A pre-existing group- or
    /// world-readable file is refused rather than rewritten.
    /// Tokens with CR, LF, or NUL are rejected so a value cannot
    /// inject extra `KEY=value` lines. Returns the path.
    pub fn set_token(&self, slot: ProviderSlot, token: &str) -> std::io::Result<PathBuf> {
        let token = token.trim();
        if token.chars().any(|c| c == '\n' || c == '\r' || c == '\0') {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "token must not contain CR, LF, or NUL",
            ));
        }
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let _guard = StoreLock::acquire(&self.lock_path())?;
        let mut current =
            match read_regular_private_file(&self.path, MAX_STORE_FILE_BYTES, "token store")? {
                Some(bytes) => String::from_utf8(bytes).map_err(|e| {
                    let message = format!("token store is not UTF-8: {e}");
                    let mut raw = e.into_bytes();
                    volatile_zero(&mut raw);
                    std::io::Error::new(std::io::ErrorKind::InvalidData, message)
                })?,
                None => String::new(),
            };
        let write = atomic_private_write(
            &self.path,
            upsert_env_var(&current, slot.env_var(), token).as_bytes(),
        );
        wipe_string(&mut current);
        write?;
        Ok(self.path.clone())
    }

    /// Whether a non-empty token is stored (value never exposed).
    pub fn has_token(&self, slot: ProviderSlot) -> bool {
        self.masked_token(slot).is_some()
    }

    /// Masked token for `auth status` display (`ghp_••••••`), or None
    /// when the slot is empty. The full value never leaves this call.
    pub fn masked_token(&self, slot: ProviderSlot) -> Option<String> {
        let bytes = read_regular_private_file(&self.path, MAX_STORE_FILE_BYTES, "token store")
            .ok()
            .flatten()?;
        let mut text = match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(err) => {
                let mut raw = err.into_bytes();
                volatile_zero(&mut raw);
                return None;
            }
        };
        let masked = crate::config::parse_env_file(&text)
            .iter()
            .find(|(k, v)| k == slot.env_var() && !v.trim().is_empty())
            .map(|(_, v)| mask_token(v));
        wipe_string(&mut text);
        masked
    }
}

/// Default device-login store path (`~/.runner/auth.json`).
pub fn default_auth_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    Some(PathBuf::from(home).join(".runner").join("auth.json"))
}

/// One device-flow login: forge identity plus the bearer token. The
/// token value is never logged, echoed, or included in `Debug`
/// output anywhere in this codebase.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeviceCredential {
    pub forge: String,
    /// Storage key: forge host authority (`github.com`,
    /// `git.example.com:8443`), lowercased. Defaults empty so Phase
    /// 1 files (no host field) still parse for migration.
    #[serde(default)]
    pub host: String,
    pub username: String,
    pub scopes: Vec<String>,
    #[serde(with = "secret_serde")]
    pub access_token: SecretString,
}

impl std::fmt::Debug for DeviceCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceCredential")
            .field("forge", &self.forge)
            .field("host", &self.host)
            .field("username", &self.username)
            .field("scopes", &self.scopes)
            .field("access_token", &"<redacted>")
            .finish()
    }
}

/// Device-login store backed by one JSON file mapping forge host
/// to credential (`{ "github.com": {...}, "git.example.com": ...
/// }`). Saves are atomic (unique temp file plus rename) and private
/// from creation (`0600` at open on Unix, owner-only DACL on
/// Windows), so a failed or concurrent save can never expose or
/// clobber working credentials. Phase 1 single-credential files
/// migrate on first read (see [`load_all`](Self::load_all)).
#[derive(Debug, Clone)]
pub struct AuthStore {
    path: PathBuf,
}

/// Storage key for a legacy single credential: its own host when
/// present, else the well-known host for its forge name.
fn legacy_host_key(credential: &DeviceCredential) -> String {
    if !credential.host.trim().is_empty() {
        return credential.host.clone();
    }
    match credential.forge.trim().to_ascii_lowercase().as_str() {
        "github" => "github.com".to_string(),
        "gitlab" => "gitlab.com".to_string(),
        other => other.to_string(),
    }
}

/// Raw store read: absent files seed fresh maps, while I/O
/// failures and undecodable bytes are distinct errors (writers
/// fail closed on both; readers treat both as signed-out).
enum StoreRead {
    Missing,
    Bytes(Vec<u8>),
    Unreadable(String),
}

/// Lock acquisition budget: 50ms polls, ~2s total, then a loud
/// timeout (the critical section is milliseconds; anything longer
/// is a wedged peer, never silent waiting).
const LOCK_RETRIES: u32 = 40;
const LOCK_RETRY_WAIT: std::time::Duration = std::time::Duration::from_millis(50);

/// Process-wide disambiguator for atomic-write temp siblings
/// (pid + nanos alone can repeat across clock jumps).
static WRITE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Atomic private write shared by [`AuthStore`] and [`TokenStore`]:
/// a uniquely-named temp sibling (`create_new`, so a planted entry
/// fails instead of truncating), private from creation (`0600` at
/// open on Unix, owner-only DACL before rename on Windows), then an
/// atomic rename. Any failure scrubs the temp; nothing is left
/// behind and the destination is never half-written.
pub fn atomic_private_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    // Refuse symlinked or non-regular destinations before staging:
    // a planted link must fail here, never steer the rename, and
    // no temp sibling is left behind (missing is the normal
    // first-write case).
    refuse_symlink_or_non_regular(path, "credential store")?;
    let tmp = path.with_extension(format!(
        "tmp-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
        WRITE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let result = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp)?;
            use std::io::Write;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp)
                .and_then(|mut file| {
                    use std::io::Write;
                    file.write_all(bytes)
                })?;
            crate::winacl::restrict_to_owner(&tmp)?;
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Sibling lock path: `spend.json` becomes `spend.json.lock`.
pub fn lock_path_for(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .unwrap_or_else(|| std::ffi::OsStr::new("store"));
    let mut locked = std::ffi::OsString::from(name);
    locked.push(".lock");
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(locked),
        _ => PathBuf::from(locked),
    }
}

/// Create `path`'s parent when it has one, then take the sibling lock.
/// Hold the guard across the whole read-modify-write and persist with
/// [`atomic_private_write`].
pub fn acquire_path_lock(path: &Path) -> std::io::Result<StoreLock> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)?;
    }
    StoreLock::acquire(&lock_path_for(path))
}

/// Cross-process exclusive lock guarding read-modify-write.
/// Unix holds a POSIX `flock`; Windows holds the lock file open
/// with zero sharing. Both release on process death, so a crashed
/// writer can never wedge later ones.
pub struct StoreLock {
    _held: std::fs::File,
}

impl StoreLock {
    pub fn acquire(lock_path: &Path) -> std::io::Result<Self> {
        for _ in 0..LOCK_RETRIES {
            match Self::try_acquire(lock_path) {
                Ok(file) => return Ok(Self { _held: file }),
                Err(None) => std::thread::sleep(LOCK_RETRY_WAIT),
                Err(Some(e)) => return Err(e),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "another login is saving credentials; please retry",
        ))
    }

    /// Attempt once: `Ok` on acquisition, `None` when a peer holds
    /// it (retry), `Some(err)` on fatal errors.
    #[cfg(unix)]
    fn try_acquire(lock_path: &Path) -> Result<std::fs::File, Option<std::io::Error>> {
        // A planted lock link fails fatal (no retry): locking
        // through it would serialize on the wrong file.
        refuse_symlink_or_non_regular(lock_path, "lock").map_err(Some)?;
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(lock_path)
                .map_err(Some)?
        };
        if !file
            .metadata()
            .map(|meta| meta.file_type().is_file())
            .map_err(Some)?
        {
            return Err(Some(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("lock is not a regular file: {}", lock_path.display()),
            )));
        }
        // SAFETY: flock on a live fd; return code checked.
        let rc = unsafe {
            libc::flock(
                std::os::unix::io::AsRawFd::as_raw_fd(&file),
                libc::LOCK_EX | libc::LOCK_NB,
            )
        };
        if rc == 0 {
            return Ok(file);
        }
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
            return Err(None);
        }
        Err(Some(e))
    }

    #[cfg(not(unix))]
    fn try_acquire(lock_path: &Path) -> Result<std::fs::File, Option<std::io::Error>> {
        use std::os::windows::fs::OpenOptionsExt;
        refuse_symlink_or_non_regular(lock_path, "lock").map_err(Some)?;
        match std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .share_mode(0)
            .open(lock_path)
        {
            Ok(file) => Ok(file),
            // ERROR_SHARING_VIOLATION: a peer holds the lock.
            Err(e) if e.raw_os_error() == Some(32) => Err(None),
            Err(e) => Err(Some(e)),
        }
    }
}

impl AuthStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Default store (`~/.runner/auth.json`, `None` without a home).
    pub fn default_store() -> Option<Self> {
        default_auth_path().map(Self::new)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read_store(&self) -> StoreRead {
        match read_regular_private_file(&self.path, MAX_STORE_FILE_BYTES, "credential store") {
            Ok(None) => StoreRead::Missing,
            Ok(Some(bytes)) => StoreRead::Bytes(bytes),
            Err(e) => StoreRead::Unreadable(e.to_string()),
        }
    }

    /// Parse store bytes: the keyed shape, else a legacy single
    /// credential re-keyed by host (with the host field populated so
    /// round-trips stay canonical). The flag reports migrations so
    /// readers persist the upgrade exactly once.
    fn parse_store_bytes(
        bytes: &[u8],
    ) -> Result<(std::collections::HashMap<String, DeviceCredential>, bool), String> {
        if let Ok(map) =
            serde_json::from_slice::<std::collections::HashMap<String, DeviceCredential>>(bytes)
        {
            return Ok((map, false));
        }
        let mut legacy = serde_json::from_slice::<DeviceCredential>(bytes)
            .map_err(|_| "credentials file is not valid JSON".to_string())?;
        legacy.host = legacy_host_key(&legacy);
        let mut map = std::collections::HashMap::new();
        map.insert(legacy.host.clone(), legacy);
        Ok((map, true))
    }

    fn lock_path(&self) -> PathBuf {
        self.path.with_extension("lock")
    }

    /// Read the host map leniently: missing or corrupt files read
    /// empty (signed-out); legacy files migrate and persist the
    /// upgrade best-effort (under the mutation lock, re-verified so
    /// a concurrent migrator wins exactly once).
    fn load_map(&self) -> std::collections::HashMap<String, DeviceCredential> {
        let bytes = match self.read_store() {
            StoreRead::Missing => return std::collections::HashMap::new(),
            StoreRead::Bytes(bytes) => bytes,
            StoreRead::Unreadable(_) => return std::collections::HashMap::new(),
        };
        match Self::parse_store_bytes(&bytes) {
            Ok((map, migrated)) => {
                if migrated {
                    // Best-effort persist: re-check under the lock so
                    // concurrent migrators don't interleave.
                    if let Ok(_guard) = StoreLock::acquire(&self.lock_path()) {
                        let still_legacy = matches!(self.read_store(), StoreRead::Bytes(current) if current == bytes);
                        if still_legacy {
                            let _ = self.write_map(&map);
                        }
                    }
                }
                map
            }
            Err(_) => std::collections::HashMap::new(),
        }
    }

    /// Persist one forge credential, preserving every other forge.
    /// The whole read-modify-write holds the cross-process lock, so
    /// concurrent logins serialize instead of clobbering; unreadable
    /// stores fail closed instead of wiping unknown bytes.
    pub fn save(&self, credential: &DeviceCredential) -> std::io::Result<()> {
        if credential.host.trim().is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "credential has no forge host key",
            ));
        }
        // The lock file lives beside the store: ensure the parent
        // first so acquisition itself never fails on fresh homes.
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let _guard = StoreLock::acquire(&self.lock_path())?;
        let mut map = match self.read_store() {
            StoreRead::Missing => std::collections::HashMap::new(),
            StoreRead::Bytes(mut bytes) => {
                let parsed = Self::parse_store_bytes(&bytes)
                    .map(|(map, _)| map)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e));
                volatile_zero(&mut bytes);
                parsed?
            }
            StoreRead::Unreadable(e) => {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, e));
            }
        };
        map.insert(credential.host.clone(), credential.clone());
        let mut bytes = Self::encode_map(&map)?;
        let write = self.write_bytes(&bytes);
        volatile_zero(&mut bytes);
        write
    }

    /// Credentials for one host (`None` when that forge is signed out).
    /// Load one forge credential by store key. On a miss, retries
    /// once with a default-port suffix (`:443`/`:80`) stripped:
    /// store keys collapse default ports, but lookups assembled
    /// from registry references can carry them explicitly
    /// (`myregistry:443/…`). Exact hits always win.
    pub fn load_forge(&self, host: &str) -> Option<DeviceCredential> {
        let mut map = self.load_map();
        if let Some(credential) = map.remove(host) {
            return Some(credential);
        }
        let bare = host
            .strip_suffix(":443")
            .or_else(|| host.strip_suffix(":80"))?;
        map.remove(bare)
    }

    /// All stored credentials, sorted by host for stable display.
    pub fn load_all(&self) -> Vec<(String, DeviceCredential)> {
        let mut entries: Vec<_> = self.load_map().into_iter().collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        entries
    }

    fn encode_map(
        map: &std::collections::HashMap<String, DeviceCredential>,
    ) -> std::io::Result<Vec<u8>> {
        serde_json::to_vec_pretty(map)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    fn write_map(
        &self,
        map: &std::collections::HashMap<String, DeviceCredential>,
    ) -> std::io::Result<()> {
        let mut bytes = Self::encode_map(map)?;
        let write = self.write_bytes(&bytes);
        volatile_zero(&mut bytes);
        write
    }

    /// Atomic private write of pre-encoded bytes (unique temp plus
    /// rename, scrubbed on failure). Shared with [`TokenStore`].
    fn write_bytes(&self, bytes: &[u8]) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        atomic_private_write(&self.path, bytes)
    }

    /// Delete one forge entry, preserving the rest (`Ok(true)`
    /// when an entry was removed). An emptied file is deleted so the
    /// store never lingers as `{}`. Unreadable or undecodable files
    /// are an error, never an excuse to unlink: a targeted logout
    /// must not destroy the whole store on a read failure (only an
    /// explicit unqualified `clear()` removes what it cannot read).
    pub fn clear_forge(&self, host: &str) -> std::io::Result<bool> {
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _guard = StoreLock::acquire(&self.lock_path())?;
        let mut map = match self.read_store() {
            StoreRead::Missing => return Ok(false),
            StoreRead::Bytes(bytes) => match Self::parse_store_bytes(&bytes) {
                Ok((map, _)) => map,
                Err(e) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("cannot decode credential store: {e}"),
                    ));
                }
            },
            StoreRead::Unreadable(e) => {
                return Err(std::io::Error::other(format!(
                    "cannot read credential store: {e}"
                )));
            }
        };
        if map.remove(host).is_none() {
            return Ok(false);
        }
        if map.is_empty() {
            return self.unlink_locked();
        }
        self.write_map(&map)?;
        Ok(true)
    }

    /// Delete all stored credentials (`Ok(true)` when a file was
    /// removed, `Ok(false)` when already signed out). Serialized
    /// with savers so logout and login compose coherently.
    pub fn clear(&self) -> std::io::Result<bool> {
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _guard = StoreLock::acquire(&self.lock_path())?;
        self.unlink_locked()
    }

    /// Unlink the store file; callers hold the lock.
    fn unlink_locked(&self) -> std::io::Result<bool> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upsert_preserves_comments_and_replaces_in_place() {
        let before = "# runner env\nRUNNER_GITHUB_TOKEN=old\nOTHER=1\n";
        let after = upsert_env_var(before, "RUNNER_GITHUB_TOKEN", "new");
        assert_eq!(after, "# runner env\nRUNNER_GITHUB_TOKEN=new\nOTHER=1\n");
    }

    #[test]
    fn upsert_appends_and_dedupes() {
        assert_eq!(upsert_env_var("", "A", "1"), "A=1\n");
        let dupes = "A=1\nB=x\nA=2\n";
        assert_eq!(upsert_env_var(dupes, "A", "3"), "A=3\nB=x\n");
        // export-prefixed and quoted forms still match the key.
        let exported = "export A=\"1\"\n";
        assert_eq!(upsert_env_var(exported, "A", "2"), "A=2\n");
        assert_eq!(
            upsert_env_var("# only a comment\n", "A", "1"),
            "# only a comment\nA=1\n"
        );
    }

    #[test]
    fn store_round_trip_is_private() {
        let dir = crate::test_support::TempDir::new("auth").unwrap();
        let store = TokenStore::new(dir.path().join("env"));
        assert!(!store.has_token(ProviderSlot::Github));
        let path = store.set_token(ProviderSlot::Github, "ghp_secret").unwrap();
        assert_eq!(path, store.path());
        assert!(store.has_token(ProviderSlot::Github));
        #[cfg(unix)]
        {
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // Windows proves the same privacy via DACL, not modes.
        #[cfg(windows)]
        {
            use crate::winacl::{read_dacl_sids, DaclTarget};
            assert_eq!(read_dacl_sids(DaclTarget::File(&path)).unwrap().len(), 2);
        }
        // Rotation replaces without duplicating.
        store.set_token(ProviderSlot::Github, "ghp_next").unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.matches("RUNNER_GITHUB_TOKEN=").count(), 1);
        assert!(text.contains("ghp_next"));
    }

    #[test]
    fn concurrent_set_token_writes_preserve_all_slots() {
        let dir = crate::test_support::TempDir::new("auth-conc").unwrap();
        let store = TokenStore::new(dir.path().join("env"));
        let jobs = [
            (ProviderSlot::Github, "ghp_a"),
            (ProviderSlot::Gitlab, "glpat_b"),
            (ProviderSlot::BitbucketClientId, "bb_id"),
            (ProviderSlot::BitbucketClientSecret, "bb_secret"),
        ];
        let handles: Vec<_> = jobs
            .into_iter()
            .map(|(slot, token)| {
                let store = store.clone();
                std::thread::spawn(move || store.set_token(slot, token).unwrap())
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        let text = std::fs::read_to_string(store.path()).unwrap();
        for (env, value) in [
            ("RUNNER_GITHUB_TOKEN=", "ghp_a"),
            ("RUNNER_GITLAB_TOKEN=", "glpat_b"),
            ("RUNNER_BITBUCKET_CLIENT_ID=", "bb_id"),
            ("RUNNER_BITBUCKET_CLIENT_SECRET=", "bb_secret"),
        ] {
            assert!(text.contains(env), "{text}");
            assert!(text.contains(value), "{text}");
            assert_eq!(text.matches(env).count(), 1, "{text}");
        }
    }

    fn write_private_fixture(path: &Path, bytes: impl AsRef<[u8]>) {
        std::fs::write(path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    #[test]
    fn set_token_rejects_embedded_line_breaks() {
        let dir = crate::test_support::TempDir::new("auth-inject").unwrap();
        let store = TokenStore::new(dir.path().join("env"));
        store.set_token(ProviderSlot::Github, "ghp_ok").unwrap();
        for token in [
            "ghp_ok\nRUNNER_GITLAB_TOKEN=injected",
            "ghp_ok\rRUNNER_GITLAB_TOKEN=injected",
            "ghp_ok\0injected",
        ] {
            let err = store
                .set_token(ProviderSlot::Github, token)
                .expect_err("injected token must refuse");
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{err}");
        }
        let text = std::fs::read_to_string(store.path()).unwrap();
        assert!(text.contains("ghp_ok"), "{text}");
        assert!(!text.contains("injected"), "{text}");
        assert!(!text.contains("RUNNER_GITLAB_TOKEN="), "{text}");
    }

    #[test]
    fn set_token_refuses_preexisting_lax_file() {
        let dir = crate::test_support::TempDir::new("auth-tighten").unwrap();
        let path = dir.path().join("env");
        std::fs::write(&path, "RUNNER_GITHUB_TOKEN=ghp_old\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let store = TokenStore::new(path.clone());
            let err = store
                .set_token(ProviderSlot::Gitlab, "glpat_new")
                .expect_err("lax credential file must refuse");
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
            assert!(store.masked_token(ProviderSlot::Github).is_none());
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(text.contains("ghp_old"), "{text}");
            assert!(!text.contains("glpat_new"), "{text}");
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o644);
        }
        #[cfg(windows)]
        {
            let store = TokenStore::new(path.clone());
            store.set_token(ProviderSlot::Gitlab, "glpat_new").unwrap();
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(text.contains("ghp_old"), "{text}");
            assert!(text.contains("glpat_new"), "{text}");
            use crate::winacl::{read_dacl_sids, DaclTarget};
            assert_eq!(read_dacl_sids(DaclTarget::File(&path)).unwrap().len(), 2);
        }
    }

    #[test]
    fn set_token_failure_leaves_zero_temp_files() {
        let dir = crate::test_support::TempDir::new("auth-clean").unwrap();
        let sub = dir.path().join("ro");
        std::fs::create_dir_all(&sub).unwrap();
        let store = TokenStore::new(sub.join("env"));
        store.set_token(ProviderSlot::Github, "ghp_first").unwrap();
        // Unix: a read-only parent makes temp creation fail closed.
        // Windows: FILE_ATTRIBUTE_READONLY on a directory does not
        // block creates, so the token file itself is read-only and
        // the atomic rename fails with PermissionDenied.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o555)).unwrap();
        }
        #[cfg(windows)]
        let orig_perms = {
            let orig_perms = std::fs::metadata(store.path()).unwrap().permissions();
            let mut ro = orig_perms.clone();
            ro.set_readonly(true);
            std::fs::set_permissions(store.path(), ro).unwrap();
            orig_perms
        };
        assert!(store.set_token(ProviderSlot::Gitlab, "glpat_x").is_err());
        let leftovers: Vec<_> = std::fs::read_dir(&sub)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|e| e.file_name()))
            .filter(|name| name.to_string_lossy().contains("tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        // Original store untouched by the failed write.
        let text = std::fs::read_to_string(store.path()).unwrap();
        assert!(text.contains("ghp_first"), "{text}");
        assert!(!text.contains("glpat_x"), "{text}");
        #[cfg(windows)]
        {
            std::fs::set_permissions(store.path(), orig_perms).unwrap();
        }
        // Post-create failure (rename onto a directory) also
        // scrubs the staged temp instead of stranding it (fresh
        // writable sibling: the read-only dir above is never
        // mutated again).
        let wide = dir.path().join("wide");
        std::fs::create_dir_all(&wide).unwrap();
        let blocked = wide.join("adir");
        std::fs::create_dir_all(&blocked).unwrap();
        let stuck = TokenStore::new(blocked);
        assert!(stuck.set_token(ProviderSlot::Github, "ghp_z").is_err());
        let leftovers: Vec<_> = std::fs::read_dir(&wide)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|e| e.file_name()))
            .filter(|name| name.to_string_lossy().contains("tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn multiforge_slots_round_trip() {
        let dir = crate::test_support::TempDir::new("auth-multi").unwrap();
        let store = TokenStore::new(dir.path().join("env"));
        store.set_token(ProviderSlot::Gitlab, "glpat_x").unwrap();
        store
            .set_token(ProviderSlot::BitbucketClientId, "bb-id")
            .unwrap();
        store
            .set_token(ProviderSlot::BitbucketClientSecret, "bb-secret")
            .unwrap();
        assert!(store.has_token(ProviderSlot::Gitlab));
        assert!(store.has_token(ProviderSlot::BitbucketClientId));
        assert!(store.has_token(ProviderSlot::BitbucketClientSecret));
        assert!(!store.has_token(ProviderSlot::Github));
        let text = std::fs::read_to_string(store.path()).unwrap();
        assert!(text.contains("RUNNER_GITLAB_TOKEN=glpat_x"));
        assert!(text.contains("RUNNER_BITBUCKET_CLIENT_ID=bb-id"));
        assert!(text.contains("RUNNER_BITBUCKET_CLIENT_SECRET=bb-secret"));
    }

    #[test]
    fn masking_keeps_scheme_prefix_only() {
        assert_eq!(mask_token("ghp_deadbeef1234"), "ghp_••••••");
        assert_eq!(mask_token("glpat-xyz789"), "glpat-••••••");
        assert_eq!(mask_token("bb_secretvalue"), "bb_••••••");
        // Opaque secrets fall back to two leading characters.
        assert_eq!(mask_token("AbCdEfGh"), "Ab••••••");
        // Short or blank values reveal nothing at all.
        assert_eq!(mask_token("ab"), "••••••");
        assert_eq!(mask_token(""), "••••••");
        // Full values never survive masking.
        for secret in ["ghp_deadbeef1234", "glpat-xyz789", "bb_secretvalue"] {
            assert!(!mask_token(secret).contains(&secret[4..]));
        }
    }

    #[test]
    fn masked_token_reads_store_without_exposing_values() {
        let dir = crate::test_support::TempDir::new("auth-masked").unwrap();
        let store = TokenStore::new(dir.path().join("env"));
        assert_eq!(store.masked_token(ProviderSlot::Github), None);
        store
            .set_token(ProviderSlot::Github, "ghp_livevalue")
            .unwrap();
        assert_eq!(
            store.masked_token(ProviderSlot::Github).as_deref(),
            Some("ghp_••••••")
        );
        // has_token keeps its contract through the shared reader.
        assert!(store.has_token(ProviderSlot::Github));
        assert!(!store.has_token(ProviderSlot::Gitlab));
    }

    fn credential() -> DeviceCredential {
        DeviceCredential {
            forge: "github".to_string(),
            host: "github.com".to_string(),
            username: "octocat".to_string(),
            scopes: vec!["repo".to_string()],
            access_token: SecretString::new("[REDACTED]"),
        }
    }

    fn gitlab_credential() -> DeviceCredential {
        DeviceCredential {
            forge: "gitlab".to_string(),
            host: "git.example.com".to_string(),
            username: "dev".to_string(),
            scopes: vec!["api".to_string()],
            access_token: SecretString::new("glpat-secret"),
        }
    }

    #[test]
    fn device_credential_debug_redacts_token() {
        let rendered = format!("{:?}", credential());
        assert!(!rendered.contains("gho_secret"), "{rendered}");
        assert!(rendered.contains("octocat"), "{rendered}");
    }

    #[test]
    fn auth_store_roundtrips_and_clears_idempotently() {
        let dir = crate::test_support::TempDir::new("auth-json").unwrap();
        let store = AuthStore::new(dir.path().join("auth.json"));
        assert_eq!(store.load_forge("github.com"), None);
        assert!(store.load_all().is_empty());
        store.save(&credential()).unwrap();
        assert_eq!(store.load_forge("github.com"), Some(credential()));
        assert!(store.clear().unwrap());
        assert_eq!(store.load_forge("github.com"), None);
        assert!(!store.clear().unwrap());
    }

    #[test]
    fn auth_store_survives_corruption_as_signed_out() {
        let dir = crate::test_support::TempDir::new("auth-corrupt").unwrap();
        let path = dir.path().join("auth.json");
        std::fs::create_dir_all(dir.path()).unwrap();
        write_private_fixture(&path, "{not json");
        let store = AuthStore::new(path);
        assert_eq!(store.load_forge("github.com"), None);
        assert!(store.load_all().is_empty());
    }

    #[test]
    fn auth_store_failed_save_never_clobbers() {
        let dir = crate::test_support::TempDir::new("auth-noclobber").unwrap();
        let store = AuthStore::new(dir.path().join("auth.json"));
        store.save(&credential()).unwrap();
        // Early failure (unmakable parent): the error surfaces and
        // the working credentials are bit-identical afterwards.
        let blocker = dir.path().join("sub");
        std::fs::create_dir_all(&blocker).unwrap();
        std::fs::write(blocker.join("auth.json"), b"junk").unwrap();
        let dead = AuthStore::new(blocker.join("auth.json").join("nested.json"));
        assert!(dead.save(&credential()).is_err());
        assert_eq!(store.load_forge("github.com"), Some(credential()));
        // Late failure (rename onto a directory): the staging temp
        // is scrubbed, leaving no litter behind.
        let clash = dir.path().join("clash");
        std::fs::create_dir_all(clash.join("auth.json")).unwrap();
        let stuck = AuthStore::new(clash.join("auth.json"));
        assert!(stuck.save(&credential()).is_err());
        assert_eq!(
            std::fs::read_dir(&clash)
                .unwrap()
                .filter_map(|entry| entry.ok().map(|e| e.file_name()))
                .filter(|name| name.to_string_lossy().contains("tmp-"))
                .count(),
            0
        );
    }

    #[test]
    fn auth_store_isolates_forges_without_cross_clobber() {
        let dir = crate::test_support::TempDir::new("auth-multi").unwrap();
        let store = AuthStore::new(dir.path().join("auth.json"));
        store.save(&credential()).unwrap();
        // Second forge lands alongside; the first is untouched.
        store.save(&gitlab_credential()).unwrap();
        assert_eq!(store.load_forge("github.com"), Some(credential()));
        assert_eq!(
            store.load_forge("git.example.com"),
            Some(gitlab_credential())
        );
        let hosts: Vec<String> = store.load_all().into_iter().map(|(host, _)| host).collect();
        assert_eq!(hosts, vec!["git.example.com", "github.com"]);
        // Per-forge clear preserves the survivor; last one out
        // deletes the file instead of lingering as `{}`.
        assert!(store.clear_forge("git.example.com").unwrap());
        assert!(!store.clear_forge("git.example.com").unwrap());
        assert_eq!(store.load_forge("github.com"), Some(credential()));
        assert!(store.clear_forge("github.com").unwrap());
        assert!(!dir.path().join("auth.json").exists());
    }

    #[test]
    fn auth_store_concurrent_saves_lose_nothing() {
        let dir = crate::test_support::TempDir::new("auth-race").unwrap();
        let path = dir.path().join("auth.json");
        // Eight writers hammering distinct hosts: optimistic retry
        // merges every interleaving instead of last-write-wins.
        std::thread::scope(|scope| {
            for t in 0..8u32 {
                let path = path.clone();
                scope.spawn(move || {
                    let store = AuthStore::new(path);
                    for i in 0..25u32 {
                        let mut creds = credential();
                        creds.host = format!("h{t}.example.com");
                        creds.username = format!("u{t}-{i}");
                        store.save(&creds).unwrap();
                    }
                });
            }
        });
        let store = AuthStore::new(path);
        assert_eq!(store.load_all().len(), 8);
        for t in 0..8u32 {
            assert!(store.load_forge(&format!("h{t}.example.com")).is_some());
        }
    }

    #[test]
    fn auth_store_save_onto_corrupt_fails_without_wiping() {
        let dir = crate::test_support::TempDir::new("auth-corrupt-save").unwrap();
        let path = dir.path().join("auth.json");
        write_private_fixture(&path, "{not json");
        let store = AuthStore::new(path.clone());
        let err = store.save(&credential()).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        // Unknown bytes survive untouched for forensics/recovery.
        assert_eq!(std::fs::read(&path).unwrap(), b"{not json");
    }

    #[test]
    fn clear_forge_on_corrupt_errors_and_preserves() {
        let dir = crate::test_support::TempDir::new("auth-clear-corrupt").unwrap();
        let path = dir.path().join("auth.json");
        write_private_fixture(&path, "{junk");
        let store = AuthStore::new(path.clone());
        // A targeted logout never wipes what it cannot decode.
        let err = store.clear_forge("github.com").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(std::fs::read(&path).unwrap(), b"{junk");
    }

    #[test]
    fn clear_forge_on_unreadable_errors_and_preserves() {
        let dir = crate::test_support::TempDir::new("auth-clear-denied").unwrap();
        let path = dir.path().join("auth.json");
        // A directory at the store path is unreadable-as-a-file on
        // every platform (chmod 000 lies when tests run as root).
        std::fs::create_dir(&path).unwrap();
        let store = AuthStore::new(path.clone());
        // Read failure surfaces loudly; the entry survives.
        assert!(store.clear_forge("github.com").is_err());
        assert!(path.exists());
    }

    #[test]
    fn load_forge_strips_default_ports_on_miss() {
        let dir = crate::test_support::TempDir::new("auth-port-fallback").unwrap();
        let path = dir.path().join("auth.json");
        let store = AuthStore::new(path);
        store.save(&credential()).unwrap();
        // Keys collapse default ports; explicit-default lookups hit.
        assert!(store.load_forge("github.com").is_some());
        assert!(store.load_forge("github.com:443").is_some());
        assert!(store.load_forge("github.com:80").is_some());
        // Non-default ports stay distinct instances.
        assert!(store.load_forge("github.com:8443").is_none());
        assert!(store.load_forge("other.example.com:443").is_none());
    }

    #[test]
    fn auth_store_migrates_legacy_single_token() {
        let dir = crate::test_support::TempDir::new("auth-migrate").unwrap();
        let path = dir.path().join("auth.json");
        // Phase 1 shape: one bare credential, no host field.
        write_private_fixture(
            &path,
            serde_json::json!({
                "forge": "github",
                "username": "octocat",
                "scopes": ["repo"],
                "access_token": "[REDACTED]",
            })
            .to_string(),
        );
        let store = AuthStore::new(path.clone());
        let migrated = store.load_forge("github.com").unwrap();
        assert_eq!(migrated.username, "octocat");
        assert_eq!(migrated.access_token.expose(), "[REDACTED]");
        // The migrated record carries its canonical host, so a
        // re-save lands on the same key instead of forking a "" one.
        assert_eq!(migrated.host, "github.com");
        store.save(&migrated).unwrap();
        assert_eq!(store.load_all().len(), 1);
        // Migration persists: the file is now the keyed shape.
        let raw: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert!(raw.get("github.com").is_some(), "{raw}");
    }

    #[cfg(unix)]
    #[test]
    fn auth_store_file_is_owner_only() {
        let dir = crate::test_support::TempDir::new("auth-mode").unwrap();
        let path = dir.path().join("auth.json");
        AuthStore::new(path.clone()).save(&credential()).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "mode is {mode:o}");
    }

    #[cfg(unix)]
    #[test]
    fn token_store_refuses_symlinks_without_touching_target() {
        let dir = crate::test_support::TempDir::new("auth-link").unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, "RUNNER_GITHUB_TOKEN=ghp_real\n").unwrap();
        let link = dir.path().join("env");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let store = TokenStore::new(link);
        // Writes fail closed instead of following the link ...
        let err = store
            .set_token(ProviderSlot::Gitlab, "glpat_x")
            .expect_err("link must refuse");
        assert!(err.to_string().contains("symlink"), "{err}");
        // ... reads see nothing, and the target is byte-identical.
        assert!(store.masked_token(ProviderSlot::Github).is_none());
        assert!(!store.has_token(ProviderSlot::Github));
        assert_eq!(
            std::fs::read(&target).unwrap(),
            b"RUNNER_GITHUB_TOKEN=ghp_real\n"
        );
    }

    #[test]
    fn token_store_refuses_non_regular_files() {
        let dir = crate::test_support::TempDir::new("auth-dir").unwrap();
        // A directory at the env path fails closed on every platform.
        let sub = dir.path().join("env");
        std::fs::create_dir(&sub).unwrap();
        let store = TokenStore::new(sub);
        let err = store
            .set_token(ProviderSlot::Github, "ghp_x")
            .expect_err("dir must refuse");
        assert!(err.to_string().contains("regular file"), "{err}");
        assert!(store.masked_token(ProviderSlot::Github).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn auth_store_refuses_symlinks_without_touching_target() {
        let dir = crate::test_support::TempDir::new("auth-alink").unwrap();
        let target = dir.path().join("target.json");
        AuthStore::new(target.clone()).save(&credential()).unwrap();
        let before = std::fs::read(&target).unwrap();
        let link = dir.path().join("auth.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let store = AuthStore::new(link);
        // Readers treat the refused link as signed-out ...
        assert!(store.load_all().is_empty());
        assert!(store.load_forge("github.com").is_none());
        // ... writers fail closed, and the target survives intact.
        assert!(store.save(&credential()).is_err());
        assert!(store.clear_forge("github.com").is_err());
        assert_eq!(std::fs::read(&target).unwrap(), before);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_private_write_refuses_symlink_dest_without_staging() {
        let dir = crate::test_support::TempDir::new("auth-wlink").unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"original").unwrap();
        let link = dir.path().join("auth.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = atomic_private_write(&link, b"new").expect_err("link must refuse");
        assert!(err.to_string().contains("symlink"), "{err}");
        // Refused before staging: no tmp siblings, target intact.
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|entry| entry.ok().map(|e| e.file_name()))
            .filter(|name| name.to_string_lossy().contains("tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        assert_eq!(std::fs::read(&target).unwrap(), b"original");
    }

    #[cfg(unix)]
    #[test]
    fn store_lock_refuses_symlinks_without_locking_target() {
        let dir = crate::test_support::TempDir::new("auth-locklink").unwrap();
        let target = dir.path().join("target.lock");
        std::fs::write(&target, b"").unwrap();
        let link = dir.path().join("env.lock");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        // Fatal immediately (no 2s retry loop): the refusal is not
        // contention, so `acquire` surfaces it on the first attempt.
        let err = StoreLock::acquire(&link).err().expect("link must refuse");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("symlink"), "{err}");
        assert_eq!(std::fs::read(&target).unwrap(), b"");
    }

    #[test]
    fn secret_string_debug_and_display_are_redacted() {
        let secret = SecretString::new("gho_super_secret");
        let debug = format!("{secret:?}");
        let display = format!("{secret}");
        assert_eq!(debug, "<redacted>");
        assert_eq!(display, "<redacted>");
        assert!(!debug.contains("gho_super_secret"));
        assert!(!display.contains("gho_super_secret"));
        assert_eq!(secret.expose(), "gho_super_secret");
        assert!(!secret.is_empty());
        assert!(SecretString::new("").is_empty());
    }

    #[test]
    fn secret_string_equality_is_constant_time_xor() {
        let left = SecretString::new("same-token");
        let right = SecretString::from("same-token");
        let other = SecretString::from("same-tokeN".to_string());
        assert_eq!(left, right);
        assert_ne!(left, other);
        assert_ne!(left, SecretString::new("same-token-longer"));
        let cloned = left.clone();
        assert_eq!(cloned.expose(), "same-token");
    }

    #[test]
    fn secret_string_wipes_full_capacity_before_drop() {
        let mut inner = String::with_capacity(64);
        inner.push_str("wipe-me");
        assert!(inner.capacity() > inner.len());
        let mut secret = SecretString(inner);
        let capacity = secret.0.capacity();
        secret.wipe_in_place();
        assert_eq!(secret.0.len(), capacity);
        assert!(secret.0.as_bytes().iter().all(|byte| *byte == 0));
        let spare = unsafe { secret.0.as_mut_vec() };
        assert_eq!(spare.len(), spare.capacity());
        assert!(spare.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn auth_store_json_keeps_plain_access_token_string() {
        let dir = crate::test_support::TempDir::new("auth-plain-json").unwrap();
        let path = dir.path().join("auth.json");
        let store = AuthStore::new(path.clone());
        store.save(&credential()).unwrap();
        let raw: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(raw["github.com"]["access_token"], "[REDACTED]");
        assert_eq!(
            store
                .load_forge("github.com")
                .unwrap()
                .access_token
                .expose(),
            "[REDACTED]"
        );
    }
}

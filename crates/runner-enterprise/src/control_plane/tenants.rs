//! Multi-tenant machine governance for the control plane.
//!
//! [`TenantStore`] persists tenant records, SHA-256 hashed API
//! keys, and single-use expiring enrollment tokens in one JSON
//! file (atomic staging + rename). Raw secrets are returned once
//! at creation and never serialized, listed, or logged; stored
//! hashes compare in constant time (XOR accumulator, no new
//! crates). Per-tenant machine quotas gate control-plane
//! creates and forks.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Longest accepted tenant slug.
pub const MAX_TENANT_SLUG_LEN: usize = 63;
/// Default enrollment-token TTL (seconds).
pub const DEFAULT_ENROLLMENT_TTL_SECS: u64 = 3600;
/// API key id prefix (`ak_<12hex>.<64hex secret>`).
pub const API_KEY_PREFIX: &str = "ak_";
/// Enrollment token prefix (`enr_<64hex>`).
pub const ENROLLMENT_TOKEN_PREFIX: &str = "enr_";

/// Strict tenant slug: lowercase alnum start, then lowercase
/// alnum or hyphens (`1..=63` chars). URL-safe by construction.
pub fn validate_tenant_slug(slug: &str) -> Result<(), String> {
    if slug.is_empty() || slug.len() > MAX_TENANT_SLUG_LEN {
        return Err(format!(
            "tenant id must be 1..={MAX_TENANT_SLUG_LEN} chars: {slug:?}"
        ));
    }
    let mut chars = slug.chars();
    let first = chars.next().unwrap_or('\0');
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err(format!("tenant id must start [a-z0-9]: {slug:?}"));
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
        return Err(format!(
            "tenant id allows only [a-z0-9-] after the first char: {slug:?}"
        ));
    }
    Ok(())
}

/// Constant-time byte equality (XOR accumulator). Lengths must
/// match; compared strings are fixed-width hex digests.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Constant-time bearer compare that does not leak token length.
/// Both inputs are hashed to SHA-256 digests, then compared.
pub fn constant_time_token_eq(presented: &str, expected: &str) -> bool {
    use sha2::{Digest, Sha256};
    let left = Sha256::digest(presented.as_bytes());
    let right = Sha256::digest(expected.as_bytes());
    constant_time_eq(&left, &right)
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Resolve the tenant file: `RUNNER_TENANT_FILE` (when set and
/// non-blank) wins, then `$XDG_DATA_HOME/runner/tenants.json`,
/// then `~/.runner/tenants.json`.
pub fn resolve_tenant_file() -> PathBuf {
    if let Ok(file) = std::env::var("RUNNER_TENANT_FILE") {
        if !file.trim().is_empty() {
            return PathBuf::from(file.trim());
        }
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg.trim()).join("runner/tenants.json");
        }
    }
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(|home| PathBuf::from(home).join(".runner").join("tenants.json"))
        .unwrap_or_else(|| PathBuf::from(".runner-tenants.json"))
}

/// One tenant: machine quota and profile allowlist. Carries no
/// secrets: key/token hashes live in sibling maps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantRecord {
    pub tenant_id: String,
    pub name: String,
    pub max_machines: u32,
    /// Allowed workload profiles (snake_case); empty allows all.
    #[serde(default)]
    pub allowed_profiles: Vec<String>,
    pub created_secs: u64,
}

/// Sanitized tenant view for lists, SSE, and the dashboard.
/// Never carries key or token material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantSummary {
    pub tenant_id: String,
    pub name: String,
    pub max_machines: u32,
    pub machine_count: usize,
    pub allowed_profiles: Vec<String>,
    pub created_secs: u64,
}

/// Stored API key: id, owning tenant, and the SHA-256 of the raw
/// secret. The raw secret exists only at creation time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ApiKeyRecord {
    tenant_id: String,
    secret_sha256: String,
    created_secs: u64,
    revoked: bool,
}

/// Stored enrollment token: single-use, expiring, hashed.
/// The raw token exists only at creation time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EnrollmentTokenRecord {
    tenant_id: String,
    expires_secs: u64,
    used: bool,
    created_secs: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct TenantFile {
    #[serde(default)]
    tenants: HashMap<String, TenantRecord>,
    /// key id (`ak_<12hex>`) -> record.
    #[serde(default)]
    keys: HashMap<String, ApiKeyRecord>,
    /// token SHA-256 hex -> record.
    #[serde(default)]
    tokens: HashMap<String, EnrollmentTokenRecord>,
}

/// Persistent tenant + credential store. See the module docs.
pub struct TenantStore {
    path: PathBuf,
    file: TenantFile,
    #[cfg(test)]
    now_override: Option<u64>,
}

impl TenantStore {
    /// Open (creating parents) the tenant file. A missing file
    /// starts empty; a corrupt file fails closed.
    pub fn open(path: PathBuf) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("create tenant dir {}: {e}", parent.display()))?;
            }
        }
        let file = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice::<TenantFile>(&bytes)
                .map_err(|e| format!("decode {}: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => TenantFile::default(),
            Err(e) => return Err(format!("read {}: {e}", path.display())),
        };
        Ok(Self {
            path,
            file,
            #[cfg(test)]
            now_override: None,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(test)]
    pub fn set_now_override(&mut self, now: u64) {
        self.now_override = Some(now);
    }

    /// Hold the store-wide mutation lock, then reload from disk so
    /// concurrent requests (or processes) never lose updates.
    fn lock_and_reload(&mut self) -> Result<runner_core::auth::store::StoreLock, String> {
        let lock_path = self.path.with_extension("lock");
        let lock = runner_core::auth::store::StoreLock::acquire(&lock_path)
            .map_err(|e| format!("tenant store lock: {e}"))?;
        match std::fs::read(&self.path) {
            Ok(bytes) => {
                self.file = serde_json::from_slice::<TenantFile>(&bytes)
                    .map_err(|e| format!("decode {}: {e}", self.path.display()))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("read {}: {e}", self.path.display())),
        }
        Ok(lock)
    }

    fn now(&self) -> u64 {
        #[cfg(test)]
        if let Some(now) = self.now_override {
            return now;
        }
        now_secs()
    }

    fn persist(&self) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(&self.file)
            .map_err(|e| format!("encode {}: {e}", self.path.display()))?;
        runner_core::auth::store::atomic_private_write(&self.path, &bytes)
            .map_err(|e| format!("write {}: {e}", self.path.display()))?;
        Ok(())
    }

    /// Create a tenant (strict slug, `max_machines >= 1`) and mint
    /// its first API key. Returns the record plus the raw key,
    /// which is never stored and never returned again.
    pub fn create_tenant(
        &mut self,
        tenant_id: &str,
        name: &str,
        max_machines: u32,
        allowed_profiles: Vec<String>,
    ) -> Result<(TenantRecord, String), String> {
        validate_tenant_slug(tenant_id)?;
        let _lock = self.lock_and_reload()?;
        if self.file.tenants.contains_key(tenant_id) {
            return Err(format!("tenant {tenant_id:?} already exists"));
        }
        if max_machines == 0 {
            return Err("tenant max_machines must be >= 1".to_string());
        }
        if name.trim().is_empty() {
            return Err("tenant name must not be blank".to_string());
        }
        for profile in &allowed_profiles {
            if profile.trim().is_empty() {
                return Err("tenant allowed_profiles must not hold blanks".to_string());
            }
        }
        let record = TenantRecord {
            tenant_id: tenant_id.to_string(),
            name: name.trim().to_string(),
            max_machines,
            allowed_profiles,
            created_secs: self.now(),
        };
        self.file
            .tenants
            .insert(tenant_id.to_string(), record.clone());
        let raw_key = self.mint_key_locked(tenant_id)?;
        self.persist()?;
        Ok((record, raw_key))
    }

    /// Mint an additional API key for a tenant. Returns the raw
    /// `ak_<id>.<secret>` (stored as SHA-256, shown once).
    pub fn create_api_key(&mut self, tenant_id: &str) -> Result<String, String> {
        let _lock = self.lock_and_reload()?;
        if !self.file.tenants.contains_key(tenant_id) {
            return Err(format!("unknown tenant {tenant_id:?}"));
        }
        let raw = self.mint_key_locked(tenant_id)?;
        self.persist()?;
        Ok(raw)
    }

    fn mint_key_locked(&mut self, tenant_id: &str) -> Result<String, String> {
        let id_suffix = runner_core::mesh::invite::generate_secret_hex();
        let key_id = format!("{API_KEY_PREFIX}{}", &id_suffix[..12.min(id_suffix.len())]);
        if self.file.keys.contains_key(&key_id) {
            return Err("api key id collision; retry".to_string());
        }
        let secret = runner_core::mesh::invite::generate_secret_hex();
        self.file.keys.insert(
            key_id.clone(),
            ApiKeyRecord {
                tenant_id: tenant_id.to_string(),
                secret_sha256: sha256_hex(secret.as_bytes()),
                created_secs: self.now(),
                revoked: false,
            },
        );
        Ok(format!("{key_id}.{secret}"))
    }

    /// Verify a raw API key, returning the owning tenant. Unknown
    /// ids, revoked keys, and mismatched secrets all fail closed;
    /// the digest compare is constant-time (a dummy compare runs
    /// for unknown ids so timing stays uniform).
    pub fn verify_api_key(&self, raw: &str) -> Option<String> {
        let (key_id, secret) = raw.split_once('.')?;
        let presented = sha256_hex(secret.as_bytes());
        match self.file.keys.get(key_id) {
            Some(key) if !key.revoked => {
                if constant_time_eq(presented.as_bytes(), key.secret_sha256.as_bytes()) {
                    Some(key.tenant_id.clone())
                } else {
                    None
                }
            }
            _ => {
                // Dummy compare: unknown/revoked ids cost the same.
                let _ = constant_time_eq(presented.as_bytes(), presented.as_bytes());
                None
            }
        }
    }

    /// Revoke one API key by id. Unknown ids fail closed (they may
    /// be typo'd revocations that would otherwise pass silently).
    pub fn revoke_api_key(&mut self, key_id: &str) -> Result<(), String> {
        let _lock = self.lock_and_reload()?;
        let Some(key) = self.file.keys.get_mut(key_id) else {
            return Err(format!("unknown api key {key_id:?}"));
        };
        key.revoked = true;
        self.persist()
    }

    /// Mint a single-use enrollment token (`ttl_secs`, default 1h
    /// when 0). Returns the raw `enr_<hex>` (stored hashed, shown
    /// once) plus its expiry.
    pub fn create_enrollment_token(
        &mut self,
        tenant_id: &str,
        ttl_secs: u64,
    ) -> Result<(String, u64), String> {
        let _lock = self.lock_and_reload()?;
        if !self.file.tenants.contains_key(tenant_id) {
            return Err(format!("unknown tenant {tenant_id:?}"));
        }
        let ttl = if ttl_secs == 0 {
            DEFAULT_ENROLLMENT_TTL_SECS
        } else {
            ttl_secs
        };
        let now = self.now();
        let raw = format!(
            "{ENROLLMENT_TOKEN_PREFIX}{}",
            runner_core::mesh::invite::generate_secret_hex()
        );
        let expires = now.saturating_add(ttl);
        self.file.tokens.insert(
            sha256_hex(raw.as_bytes()),
            EnrollmentTokenRecord {
                tenant_id: tenant_id.to_string(),
                expires_secs: expires,
                used: false,
                created_secs: now,
            },
        );
        self.purge_expired_locked(now);
        self.persist()?;
        Ok((raw, expires))
    }

    /// Exchange an unexpired single-use token for a fresh API key.
    /// Marks the token used (persisted) before minting, so a crash
    /// between mint and persist can only strand an unused token,
    /// never double-spend one. Reused, expired, or unknown tokens
    /// fail closed.
    pub fn enroll_with_token(&mut self, raw: &str) -> Result<(String, String), String> {
        let _lock = self.lock_and_reload()?;
        let now = self.now();
        let digest = sha256_hex(raw.as_bytes());
        // Constant-time membership probe over digests (fixed 64
        // bytes each) so token validity is not oracle-timed.
        let mut matched: Option<String> = None;
        for stored in self.file.tokens.keys() {
            if constant_time_eq(digest.as_bytes(), stored.as_bytes()) {
                matched = Some(stored.clone());
            }
        }
        let Some(key) = matched else {
            return Err("unknown or expired enrollment token".to_string());
        };
        let record = self.file.tokens.get(&key).expect("probed above");
        if record.used {
            return Err("enrollment token already used".to_string());
        }
        if now >= record.expires_secs {
            return Err("enrollment token expired".to_string());
        }
        let tenant_id = record.tenant_id.clone();
        if let Some(entry) = self.file.tokens.get_mut(&key) {
            entry.used = true;
        }
        let api_key = self.mint_key_locked(&tenant_id)?;
        self.purge_expired_locked(now);
        self.persist()?;
        Ok((tenant_id, api_key))
    }

    fn purge_expired_locked(&mut self, now: u64) {
        self.file.tokens.retain(|_, token| {
            // Used tokens linger until expiry (replay attempts must
            // report "used", not "unknown"); expired tokens drop.
            now < token.expires_secs
        });
    }

    /// Enforce a tenant's machine quota: the tenant must exist and
    /// `current < max_machines`.
    pub fn check_quota(&self, tenant_id: &str, current: usize) -> Result<(), String> {
        let Some(tenant) = self.file.tenants.get(tenant_id) else {
            return Err(format!("unknown tenant {tenant_id:?}"));
        };
        if current >= tenant.max_machines as usize {
            return Err(format!(
                "tenant {tenant_id:?} machine quota reached (max_machines {})",
                tenant.max_machines
            ));
        }
        Ok(())
    }

    /// Enforce a tenant's profile allowlist (empty allows all).
    pub fn check_profile(&self, tenant_id: &str, profile: &str) -> Result<(), String> {
        let Some(tenant) = self.file.tenants.get(tenant_id) else {
            return Err(format!("unknown tenant {tenant_id:?}"));
        };
        if !tenant.allowed_profiles.is_empty()
            && !tenant.allowed_profiles.iter().any(|p| p == profile)
        {
            return Err(format!(
                "tenant {tenant_id:?} may not use profile {profile:?}"
            ));
        }
        Ok(())
    }

    /// Load one tenant record.
    pub fn load_tenant(&self, tenant_id: &str) -> Result<TenantRecord, String> {
        self.file
            .tenants
            .get(tenant_id)
            .cloned()
            .ok_or_else(|| format!("unknown tenant {tenant_id:?}"))
    }

    /// Sanitized tenant summaries (sorted by id) with live machine
    /// counts. Never exposes key or token material.
    pub fn list_summaries(&self, counts: &HashMap<String, usize>) -> Vec<TenantSummary> {
        let mut out: Vec<TenantSummary> = self
            .file
            .tenants
            .values()
            .map(|tenant| TenantSummary {
                tenant_id: tenant.tenant_id.clone(),
                name: tenant.name.clone(),
                max_machines: tenant.max_machines,
                machine_count: counts.get(&tenant.tenant_id).copied().unwrap_or(0),
                allowed_profiles: tenant.allowed_profiles.clone(),
                created_secs: tenant.created_secs,
            })
            .collect();
        out.sort_by(|a, b| a.tenant_id.cmp(&b.tenant_id));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(tag: &str) -> (runner_core::test_support::TempDir, TenantStore) {
        let dir = runner_core::test_support::TempDir::new(tag).unwrap();
        let path = dir.path().join("tenants.json");
        let store = TenantStore::open(path).unwrap();
        (dir, store)
    }

    #[test]
    fn slugs_accept_lowercase_hyphens_only() {
        assert!(validate_tenant_slug("acme").is_ok());
        assert!(validate_tenant_slug("acme-2").is_ok());
        assert!(validate_tenant_slug("9lives").is_ok());
        assert!(validate_tenant_slug("Acme").is_err());
        assert!(validate_tenant_slug("-acme").is_err());
        assert!(validate_tenant_slug("acme_corp").is_err());
        assert!(validate_tenant_slug("acme/corp").is_err());
        assert!(validate_tenant_slug("").is_err());
        assert!(validate_tenant_slug(&"a".repeat(64)).is_err());
    }

    #[test]
    fn constant_time_eq_compares_bytes() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn constant_time_token_eq_hides_length() {
        assert!(constant_time_token_eq("secret-token", "secret-token"));
        assert!(!constant_time_token_eq("secret-token", "secret-token-x"));
        assert!(!constant_time_token_eq("short", "much-longer-token"));
        assert!(!constant_time_token_eq("", "secret-token"));
    }

    #[test]
    fn api_key_roundtrip_verify_revoke_and_tamper() {
        let (_dir, mut store) = store("tenant-keys");
        let (record, raw) = store
            .create_tenant("acme", "Acme", 4, vec!["agent_workspace".to_string()])
            .unwrap();
        assert_eq!(record.tenant_id, "acme");
        assert!(raw.starts_with("ak_"));
        assert_eq!(store.verify_api_key(&raw), Some("acme".to_string()));
        // Tampered secrets fail closed.
        assert_eq!(store.verify_api_key(&format!("{raw}x")), None);
        assert_eq!(store.verify_api_key("ak_deadbeefcafe.00"), None);
        assert_eq!(store.verify_api_key("not-a-key"), None);
        // Revocation sticks.
        let key_id = raw.split_once('.').unwrap().0.to_string();
        store.revoke_api_key(&key_id).unwrap();
        assert_eq!(store.verify_api_key(&raw), None);
        assert!(store.revoke_api_key("ak_missing").is_err());
        // Raw secrets never touch the file.
        let bytes = std::fs::read(store.path()).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains(&raw));
        assert!(!text.contains(&raw[raw.len() - 16..]));
    }

    #[test]
    fn enrollment_tokens_are_single_use_and_expiring() {
        let (_dir, mut store) = store("tenant-enroll");
        store.create_tenant("acme", "Acme", 4, vec![]).unwrap();
        let (raw, expires) = store.create_enrollment_token("acme", 60).unwrap();
        assert!(raw.starts_with("enr_"));
        assert!(expires > store.now());
        // Exchange mints a working key for the tenant.
        let (tenant, api_key) = store.enroll_with_token(&raw).unwrap();
        assert_eq!(tenant, "acme");
        assert_eq!(store.verify_api_key(&api_key), Some("acme".to_string()));
        // Replay refused.
        let err = store.enroll_with_token(&raw).unwrap_err();
        assert!(err.contains("already used"), "{err}");
        // Unknown tokens refused without oracle detail.
        let err = store
            .enroll_with_token(
                "enr_0000000000000000000000000000000000000000000000000000000000000000",
            )
            .unwrap_err();
        assert!(err.contains("unknown or expired"), "{err}");
        // Expiry refused: mint at T, enroll at T+ttl.
        let (raw2, _) = store.create_enrollment_token("acme", 10).unwrap();
        store.set_now_override(store.now() + 11);
        let err = store.enroll_with_token(&raw2).unwrap_err();
        assert!(err.contains("expired"), "{err}");
        // Raw tokens never touch the file.
        let bytes = std::fs::read(store.path()).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains(&raw));
    }

    #[test]
    fn quota_and_profile_gates_behave() {
        let (_dir, mut store) = store("tenant-quota");
        store
            .create_tenant("acme", "Acme", 2, vec!["agent_workspace".to_string()])
            .unwrap();
        assert!(store.check_quota("acme", 0).is_ok());
        assert!(store.check_quota("acme", 1).is_ok());
        let err = store.check_quota("acme", 2).unwrap_err();
        assert!(err.contains("quota reached"), "{err}");
        assert!(store.check_quota("ghost", 0).is_err());
        assert!(store.check_profile("acme", "agent_workspace").is_ok());
        let err = store.check_profile("acme", "cuda_dev").unwrap_err();
        assert!(err.contains("may not use"), "{err}");
        // Empty allowlist allows everything.
        store.create_tenant("open", "Open", 1, vec![]).unwrap();
        assert!(store.check_profile("open", "nested_docker").is_ok());
    }

    #[test]
    fn summaries_carry_counts_without_secrets() {
        let (_dir, mut store) = store("tenant-list");
        store.create_tenant("b-corp", "B", 4, vec![]).unwrap();
        store.create_tenant("acme", "A", 2, vec![]).unwrap();
        let counts = HashMap::from([("acme".to_string(), 2usize)]);
        let summaries = store.list_summaries(&counts);
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].tenant_id, "acme");
        assert_eq!(summaries[0].machine_count, 2);
        assert_eq!(summaries[1].machine_count, 0);
        let json = serde_json::to_value(&summaries).unwrap().to_string();
        assert!(!json.contains("sha256"));
        assert!(!json.contains("secret"));
        assert!(!json.contains("token"));
    }

    #[test]
    fn creates_validate_slugs_names_and_caps() {
        let (_dir, mut store) = store("tenant-create");
        assert!(store.create_tenant("Bad", "B", 1, vec![]).is_err());
        assert!(store.create_tenant("ok", "  ", 1, vec![]).is_err());
        assert!(store.create_tenant("ok", "O", 0, vec![]).is_err());
        store.create_tenant("ok", "O", 1, vec![]).unwrap();
        assert!(store.create_tenant("ok", "O2", 1, vec![]).is_err());
        assert!(store.create_api_key("ghost").is_err());
        assert!(store.create_enrollment_token("ghost", 60).is_err());
    }

    #[test]
    fn persist_writes_private_json_and_leaves_no_staging_files() {
        let (dir, mut store) = store("tenant-persist-private");
        store.create_tenant("acme", "Acme", 2, vec![]).unwrap();
        let path = dir.path().join("tenants.json");
        // Valid JSON round-trip.
        let raw = std::fs::read_to_string(&path).unwrap();
        let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert!(
            value.get("tenants").and_then(|t| t.get("acme")).is_some(),
            "{value}"
        );
        // Clean directory: no staging or temp files left behind
        // (the store's own lock file is expected).
        let staging: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|entry| entry.ok().map(|entry| entry.file_name()))
            .filter(|name| {
                let name = name.to_string_lossy();
                name.contains("staging") || name.contains(".tmp-")
            })
            .collect();
        assert!(staging.is_empty(), "{staging:?}");
        // Owner-only file mode on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "mode is {mode:o}");
        }
    }
}

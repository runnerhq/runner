//! Offline EdDSA license verification.
//!
//! The process never places a call and never holds a signing key.
//! [`DEFAULT_LICENSE_PUBKEY_PEM`] is a public key. Callers and tests
//! pass their own public PEM, or set `RUNNER_LICENSE_PUBKEY`.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Public verification key. The matching secret is not in this repository.
pub const DEFAULT_LICENSE_PUBKEY_PEM: &str = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=
-----END PUBLIC KEY-----
";

/// Tokens larger than this are rejected before any parsing.
pub const MAX_LICENSE_TOKEN_BYTES: usize = 16_384;
/// Community open-core mesh cap: 1 coordinator + 4 remote peers
/// = 5 total physical PCs. Applies whenever no verified token
/// is active — missing, expired, and rejected tokens alike —
/// so a lapsed paid token can never escalate past open-core.
pub const COMMUNITY_DEFAULT_MAX_PEERS: usize = 4;
/// `iat` may lead the clock by this much (clock skew), never more.
const IAT_FUTURE_SKEW_SECS: u64 = 300;
/// Offline revocation list: comma/whitespace separated JTIs. No network, ever.
const REVOKED_JTIS_ENV: &str = "RUNNER_REVOKED_LICENSE_JTIS";

const COMMUNITY_FEATURES: &[&str] = &["local", "mesh"];
const TEAM_FEATURES: &[&str] = &["chargeback", "policy"];
const ENTERPRISE_FEATURES: &[&str] = &["ha", "enterprise"];

/// Commercial tier. Community is the open-core default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LicenseTier {
    Community,
    Team,
    Enterprise,
}

impl LicenseTier {
    fn rank(self) -> u8 {
        match self {
            Self::Community => 0,
            Self::Team => 1,
            Self::Enterprise => 2,
        }
    }

    /// Built-in features this tier includes. Extra names on a token are
    /// not implied by the tier; [`has_feature`] checks those separately.
    pub fn allows(self, feature: &str) -> bool {
        let needed = if COMMUNITY_FEATURES.contains(&feature) {
            Self::Community
        } else if TEAM_FEATURES.contains(&feature) {
            Self::Team
        } else if ENTERPRISE_FEATURES.contains(&feature) {
            Self::Enterprise
        } else {
            return false;
        };
        self.rank() >= needed.rank()
    }
}

/// Claims inside a verified license token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseClaims {
    pub sub: String,
    pub tier: LicenseTier,
    #[serde(default)]
    pub features: Vec<String>,
    #[serde(default)]
    pub max_nodes: Option<u32>,
    pub iat: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
}

/// Where the token was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LicenseSource {
    Env,
    File,
    None,
}

impl LicenseSource {
    fn as_str(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::File => "file",
            Self::None => "none",
        }
    }
}

/// Result of an offline check. Invalid tokens stay at Community,
/// capped at [`COMMUNITY_DEFAULT_MAX_PEERS`] remote peers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseStatus {
    pub verified: bool,
    pub tier: LicenseTier,
    pub source: String,
    pub customer: Option<String>,
    pub features: Vec<String>,
    pub max_nodes: Option<u32>,
    pub expires_at: Option<u64>,
    pub note: String,
    /// True when `RUNNER_LICENSE_PUBKEY` replaced the built-in key.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pubkey_override: bool,
}

/// Community fallback for callers whose verifier environment is
/// broken (invalid `RUNNER_LICENSE_PUBKEY`): capped, unverified,
/// no overrides. Missing and rejected tokens take the same path
/// through [`current_status`].
pub fn community_fallback() -> LicenseStatus {
    LicenseStatus::community(LicenseSource::None, "license verifier unavailable")
}

impl LicenseStatus {
    fn community(source: LicenseSource, note: impl Into<String>) -> Self {
        Self {
            verified: false,
            tier: LicenseTier::Community,
            source: source.as_str().to_string(),
            customer: None,
            features: COMMUNITY_FEATURES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            max_nodes: Some(COMMUNITY_DEFAULT_MAX_PEERS as u32),
            expires_at: None,
            note: note.into(),
            pubkey_override: false,
        }
    }
}

/// True when the feature is open-core, or the verified tier allows it,
/// or the verified token lists it.
pub fn has_feature(status: &LicenseStatus, feature: &str) -> bool {
    if LicenseTier::Community.allows(feature) {
        return true;
    }
    if !status.verified {
        return false;
    }
    status.tier.allows(feature) || status.features.iter().any(|name| name == feature)
}

/// Verifier holding only public key material. The parsed
/// `DecodingKey` is cached at construction (never re-parsed per
/// token); `kid_keys` routes `kid`-tagged tokens to rotated keys.
#[derive(Clone)]
pub struct LicenseVerifier {
    key: jsonwebtoken::DecodingKey,
    kid_keys: HashMap<String, jsonwebtoken::DecodingKey>,
    revoked_jtis: HashSet<String>,
    override_key: bool,
}

impl std::fmt::Debug for LicenseVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LicenseVerifier")
            .field("kid_keys", &self.kid_keys.keys().collect::<Vec<_>>())
            .field("revoked_jtis", &self.revoked_jtis.len())
            .field("override_key", &self.override_key)
            .finish_non_exhaustive()
    }
}

impl LicenseVerifier {
    pub fn from_pem(pem: &str) -> Result<Self, String> {
        let pem = pem.trim();
        if pem.is_empty() {
            return Err("license public key is empty".to_string());
        }
        let key = jsonwebtoken::DecodingKey::from_ed_pem(pem.as_bytes())
            .map_err(|err| format!("license public key rejected: {err}"))?;
        Ok(Self {
            key,
            kid_keys: HashMap::new(),
            revoked_jtis: HashSet::new(),
            override_key: false,
        })
    }

    pub fn custom_pubkey_override(&self) -> bool {
        self.override_key
    }

    /// Record that this key replaced the built-in license public key.
    pub fn with_pubkey_override(mut self) -> Self {
        self.override_key = true;
        self
    }

    /// Pin one `kid` to a public PEM for key rotation. Tokens without
    /// a `kid` still verify against the primary key.
    pub fn with_kid_key(mut self, kid: &str, pem: &str) -> Result<Self, String> {
        let pem = pem.trim();
        if kid.trim().is_empty() {
            return Err("license key id is empty".to_string());
        }
        let key = jsonwebtoken::DecodingKey::from_ed_pem(pem.as_bytes())
            .map_err(|err| format!("license kid key rejected: {err}"))?;
        self.kid_keys.insert(kid.trim().to_string(), key);
        Ok(self)
    }

    /// Revoke one `jti` on this verifier (offline; complements the
    /// `RUNNER_REVOKED_LICENSE_JTIS` environment set).
    pub fn with_revoked_jti(mut self, jti: &str) -> Self {
        let jti = jti.trim();
        if !jti.is_empty() {
            self.revoked_jtis.insert(jti.to_string());
        }
        self
    }

    /// `RUNNER_LICENSE_PUBKEY` when set and non-empty, otherwise the built-in key.
    /// A custom key warns once on stderr and is recorded on the verifier.
    pub fn from_env() -> Result<Self, String> {
        if let Ok(pem) = std::env::var("RUNNER_LICENSE_PUBKEY") {
            if !pem.trim().is_empty() {
                static WARNED: std::sync::atomic::AtomicBool =
                    std::sync::atomic::AtomicBool::new(false);
                if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    eprintln!(
                        "runner: warning: RUNNER_LICENSE_PUBKEY overrides the built-in license key"
                    );
                }
                return Ok(Self::from_pem(&pem)?.with_pubkey_override());
            }
        }
        Self::from_pem(DEFAULT_LICENSE_PUBKEY_PEM)
    }

    /// Verify one token. Failure is a Community status, not a panic.
    /// Signature first (EdDSA over the compact JWS), then `exp` /
    /// `nbf` / `iat` / `jti` claims — per RFC 8725, no claim is
    /// trusted before the signature verifies.
    pub fn verify(&self, token: &str, source: LicenseSource) -> LicenseStatus {
        let token = token.trim();
        if token.is_empty() {
            return LicenseStatus::community(source, "license is empty");
        }
        if token.len() > MAX_LICENSE_TOKEN_BYTES {
            return LicenseStatus::community(source, "license token too large");
        }
        if token.split('.').count() != 3 {
            return LicenseStatus::community(source, "license malformed");
        }
        let key = match self.key_for(token) {
            Ok(key) => key,
            Err(note) => return LicenseStatus::community(source, note),
        };
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::EdDSA);
        validation.leeway = 0;
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.set_required_spec_claims(&[] as &[&str]);
        let claims = match jsonwebtoken::decode::<LicenseClaims>(token, key, &validation) {
            Ok(data) => data.claims,
            Err(err) => return self.rejected(source, note_for(&err)),
        };
        if let Err(note) = check_claims(&claims) {
            return self.rejected(source, note);
        }
        if self.revoked(&claims) {
            return self.rejected(source, "license revoked");
        }
        let mut status = verified_status(claims, source);
        status.pubkey_override = self.override_key;
        status
    }

    /// Strict enterprise check: rejects `RUNNER_LICENSE_PUBKEY`
    /// overrides outright. Community (`local` / `mesh`) is
    /// unaffected — those features never consult the verifier.
    pub fn verify_strict(&self, token: &str, source: LicenseSource) -> LicenseStatus {
        if self.override_key {
            let mut status = LicenseStatus::community(
                source,
                "strict license check rejects a custom public key",
            );
            status.pubkey_override = true;
            return status;
        }
        self.verify(token, source)
    }

    /// Rejected status with token material scrubbed from the note.
    fn rejected(&self, source: LicenseSource, note: impl Into<String>) -> LicenseStatus {
        let mut status = LicenseStatus::community(source, scrub_token_text(&note.into()));
        status.pubkey_override = self.override_key;
        status
    }

    /// Signing key for this token: the `kid` keyring entry when the
    /// header names one, else the primary key.
    fn key_for(&self, token: &str) -> Result<&jsonwebtoken::DecodingKey, String> {
        let kid = match jsonwebtoken::decode_header(token) {
            Ok(header) => header.kid,
            // Unparseable header: no trustworthy `kid`; fall through
            // to the primary key so signature verification reports
            // the precise failure (algorithm/base64/JSON).
            Err(_) => None,
        };
        match kid {
            None => Ok(&self.key),
            Some(kid) => self
                .kid_keys
                .get(&kid)
                .ok_or_else(|| "license key id unknown".to_string()),
        }
    }

    /// True when the token's `jti` is revoked on this verifier or in
    /// the offline environment set.
    fn revoked(&self, claims: &LicenseClaims) -> bool {
        claims.jti.as_ref().is_some_and(|jti| {
            self.revoked_jtis.contains(jti) || global_revoked_jtis().contains(jti)
        })
    }
}

/// Offline revocation set from `RUNNER_REVOKED_LICENSE_JTIS`
/// (comma/whitespace separated). Read fresh per check so tests and
/// operators never fight a cache.
fn global_revoked_jtis() -> HashSet<String> {
    std::env::var(REVOKED_JTIS_ENV)
        .unwrap_or_default()
        .split([',', ' ', '\t', '\n'])
        .map(str::trim)
        .filter(|jti| !jti.is_empty())
        .map(str::to_string)
        .collect()
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// Evaluate time/identity claims after the signature has verified:
/// expiry, not-before, and bounded `iat` clock sanity.
fn check_claims(claims: &LicenseClaims) -> Result<(), String> {
    let now = unix_now_secs();
    if let Some(exp) = claims.exp {
        if now > exp {
            return Err("license expired".to_string());
        }
    }
    if let Some(nbf) = claims.nbf {
        if now < nbf {
            return Err("license not yet valid".to_string());
        }
    }
    if claims.iat > now.saturating_add(IAT_FUTURE_SKEW_SECS) {
        return Err("license issued in the future".to_string());
    }
    Ok(())
}

/// Scrub compact-serialization token material (`eyJ…` segments) from
/// error text so notes never echo a license.
fn scrub_token_text(note: &str) -> String {
    let bytes = note.as_bytes();
    let mut out = String::with_capacity(note.len());
    let mut i = 0;
    while i < bytes.len() {
        if note[i..].starts_with("eyJ") {
            let mut j = i + 3;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric()
                    || matches!(bytes[j], b'-' | b'_' | b'=' | b'.'))
            {
                j += 1;
            }
            out.push_str("[redacted]");
            i = j;
        } else {
            let ch = note[i..].chars().next().unwrap_or('\u{FFFD}');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Active mesh peer cap: a verified token's `max_nodes` claim
/// (`None` = unlimited, the Enterprise default). Every
/// unverified outcome — missing, expired, or rejected tokens,
/// even a broken verifier environment — falls back to
/// [`COMMUNITY_DEFAULT_MAX_PEERS`], so Community fleets stay at
/// 5 physical PCs and a lapsed paid token never escalates.
pub fn license_max_nodes() -> Option<usize> {
    let status = LicenseVerifier::from_env()
        .map(|verifier| current_status(&verifier))
        .unwrap_or_else(|_| community_fallback());
    if !status.verified {
        return Some(COMMUNITY_DEFAULT_MAX_PEERS);
    }
    status.max_nodes.map(|limit| limit as usize)
}

/// Minimum tier name for a paid feature, for upgrade hints.
fn min_tier_name(feature: &str) -> &'static str {
    if TEAM_FEATURES.contains(&feature) {
        "Team"
    } else if ENTERPRISE_FEATURES.contains(&feature) {
        "Enterprise"
    } else {
        "paid"
    }
}

/// Human peer-cap leg for status lines: `None` on a verified
/// token means unlimited nodes; Community always resolves to
/// the 5-PC cap, even for hand-built statuses that predate the
/// claim.
pub fn peer_cap_text(status: &LicenseStatus) -> String {
    match (status.verified, status.max_nodes) {
        (true, None) => "unlimited nodes".to_string(),
        (_, Some(limit)) => format!("{limit} remote peers"),
        (false, None) => format!("{} remote peers", COMMUNITY_DEFAULT_MAX_PEERS),
    }
}

/// Gate a paid CLI/server feature on the current license.
/// Open-core features (`local`, `mesh`) always pass; anything
/// else needs a verified token via [`has_feature`], else an
/// error naming the required tier. A broken verifier
/// environment fails closed to Community.
pub fn require_current_feature(feature: &str) -> Result<(), String> {
    if LicenseTier::Community.allows(feature) {
        return Ok(());
    }
    let status = LicenseVerifier::from_env()
        .map(|verifier| current_status(&verifier))
        .unwrap_or_else(|_| community_fallback());
    if has_feature(&status, feature) {
        return Ok(());
    }
    Err(format!(
        "{feature} requires a {} license (community covers local + mesh); refusing",
        min_tier_name(feature)
    ))
}

fn verified_status(claims: LicenseClaims, source: LicenseSource) -> LicenseStatus {
    let mut features = Vec::new();
    for name in COMMUNITY_FEATURES {
        features.push((*name).to_string());
    }
    if matches!(claims.tier, LicenseTier::Team | LicenseTier::Enterprise) {
        for name in TEAM_FEATURES {
            features.push((*name).to_string());
        }
    }
    if matches!(claims.tier, LicenseTier::Enterprise) {
        for name in ENTERPRISE_FEATURES {
            features.push((*name).to_string());
        }
    }
    for name in claims.features {
        if !features.iter().any(|have| have == &name) {
            features.push(name);
        }
    }
    LicenseStatus {
        verified: true,
        tier: claims.tier,
        source: source.as_str().to_string(),
        customer: Some(claims.sub),
        features,
        max_nodes: claims.max_nodes,
        expires_at: claims.exp,
        note: String::new(),
        pubkey_override: false,
    }
}

fn note_for(err: &jsonwebtoken::errors::Error) -> String {
    use jsonwebtoken::errors::ErrorKind;
    match err.kind() {
        ErrorKind::ExpiredSignature => "license expired".to_string(),
        ErrorKind::InvalidAlgorithm | ErrorKind::InvalidAlgorithmName => {
            "license algorithm rejected".to_string()
        }
        ErrorKind::InvalidSignature => "license signature rejected".to_string(),
        _ => format!("license rejected: {err}"),
    }
}

/// Read a small file without following a trailing symlink (unix
/// `O_NOFOLLOW`; plain read on Windows, where the metadata
/// pre-check is the guard). Bounded to one byte past
/// [`MAX_LICENSE_TOKEN_BYTES`] so a giant file cannot OOM the
/// reader — oversize content trips the token cap in [`verify`].
///
/// [`verify`]: LicenseVerifier::verify
fn read_file_no_follow(path: &Path) -> std::io::Result<String> {
    #[cfg(unix)]
    {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "linux")]
        const NOFOLLOW: i32 = 0o400_000;
        #[cfg(not(target_os = "linux"))]
        const NOFOLLOW: i32 = 0x200;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(NOFOLLOW)
            .open(path)?;
        let mut text = String::new();
        file.take((MAX_LICENSE_TOKEN_BYTES + 1) as u64)
            .read_to_string(&mut text)?;
        Ok(text)
    }
    #[cfg(not(unix))]
    {
        let file = std::fs::File::open(path)?;
        let mut text = String::new();
        use std::io::Read;
        file.take((MAX_LICENSE_TOKEN_BYTES + 1) as u64)
            .read_to_string(&mut text)?;
        Ok(text)
    }
}

/// `~/.config/runner/license` or `%APPDATA%\runner\license`.
pub fn license_path() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        std::env::var_os("HOME").map(|home| {
            PathBuf::from(home)
                .join(".config")
                .join("runner")
                .join("license")
        })
    }
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA").map(|dir| PathBuf::from(dir).join("runner").join("license"))
    }
}

fn refuse_symlink(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "license path is a symlink, refusing: {}",
            path.display()
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("license path {}: {err}", path.display())),
    }
}

/// Non-empty `RUNNER_LICENSE`, else the license file, else none.
pub fn current_status(verifier: &LicenseVerifier) -> LicenseStatus {
    if let Ok(token) = std::env::var("RUNNER_LICENSE") {
        if !token.trim().is_empty() {
            return verifier.verify(&token, LicenseSource::Env);
        }
    }
    let Some(path) = license_path() else {
        return LicenseStatus::community(LicenseSource::None, "no license; community open-core");
    };
    status_from_file(&path, verifier)
}

/// Status for an explicit env token and file. Env wins when non-empty.
pub fn status_from(
    env_token: Option<&str>,
    path: &Path,
    verifier: &LicenseVerifier,
) -> LicenseStatus {
    if let Some(token) = env_token {
        if !token.trim().is_empty() {
            return verifier.verify(token, LicenseSource::Env);
        }
    }
    status_from_file(path, verifier)
}

fn status_from_file(path: &Path, verifier: &LicenseVerifier) -> LicenseStatus {
    if let Err(note) = refuse_symlink(path) {
        return LicenseStatus::community(LicenseSource::File, note);
    }
    match read_file_no_follow(path) {
        Ok(token) if !token.trim().is_empty() => verifier.verify(&token, LicenseSource::File),
        Ok(_) => LicenseStatus::community(LicenseSource::None, "no license; community open-core"),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            LicenseStatus::community(LicenseSource::None, "no license; community open-core")
        }
        Err(err) => {
            LicenseStatus::community(LicenseSource::File, format!("license unreadable: {err}"))
        }
    }
}

/// Verify, then write. A rejected token leaves any existing file untouched.
pub fn activate(token: &str, verifier: &LicenseVerifier) -> Result<LicenseStatus, String> {
    let Some(path) = license_path() else {
        return Err("no home directory for the license file".to_string());
    };
    activate_at(&path, token, verifier)
}

pub fn activate_at(
    path: &Path,
    token: &str,
    verifier: &LicenseVerifier,
) -> Result<LicenseStatus, String> {
    let status = verifier.verify(token, LicenseSource::File);
    if !status.verified {
        return Err(status.note);
    }
    refuse_symlink(path)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            refuse_symlink(parent)?;
            std::fs::create_dir_all(parent).map_err(|err| format!("license dir: {err}"))?;
        }
    }
    runner_core::auth::store::atomic_private_write(path, token.trim().as_bytes())
        .map_err(|err| format!("license write: {err}"))?;
    Ok(status)
}

/// Remove a regular license file. Missing is success. A symlink is refused.
pub fn clear() -> Result<(), String> {
    let Some(path) = license_path() else {
        return Ok(());
    };
    clear_at(&path)
}

pub fn clear_at(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "license path is a symlink, refusing: {}",
            path.display()
        )),
        Ok(_) => std::fs::remove_file(path).map_err(|err| format!("license remove: {err}")),
        Err(err) => Err(format!("license path {}: {err}", path.display())),
    }
}

pub fn render_status_text(status: &LicenseStatus) -> String {
    format!(
        "verified: {}\ntier: {}\nsource: {}\ncustomer: {}\nfeatures: {}\nmax_nodes: {}\nexpires_at: {}\nnote: {}\n",
        status.verified,
        tier_name(status.tier),
        status.source,
        status.customer.as_deref().unwrap_or(""),
        status.features.join(","),
        status
            .max_nodes
            .map(|n| n.to_string())
            .unwrap_or_default(),
        if status.verified && status.expires_at.is_none() {
            "perpetual (no exp)".to_string()
        } else {
            status
                .expires_at
                .map(|n| n.to_string())
                .unwrap_or_default()
        },
        status.note,
    )
}

pub fn render_status_json(status: &LicenseStatus) -> Result<String, String> {
    serde_json::to_string_pretty(status).map_err(|err| format!("license json: {err}"))
}

fn tier_name(tier: LicenseTier) -> &'static str {
    match tier {
        LicenseTier::Community => "community",
        LicenseTier::Team => "team",
        LicenseTier::Enterprise => "enterprise",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

    #[test]
    fn community_open_core_needs_no_license_and_no_network() {
        let verifier = LicenseVerifier::from_pem(DEFAULT_LICENSE_PUBKEY_PEM).unwrap();
        let path = std::env::temp_dir().join(format!(
            "runner-license-missing-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let status = status_from(None, &path, &verifier);
        assert!(!status.verified);
        assert_eq!(status.tier, LicenseTier::Community);
        assert_eq!(status.source, "none");
        assert!(has_feature(&status, "local"));
        assert!(has_feature(&status, "mesh"));
        assert!(!has_feature(&status, "ha"));
        assert!(!has_feature(&status, "chargeback"));
        let rendered = render_status_text(&status);
        assert!(!rendered.contains("eyJ"));
    }

    #[test]
    fn team_and_enterprise_tokens_verify_and_bad_tokens_do_not() {
        let keys = ed25519::keypair();
        let verifier = LicenseVerifier::from_pem(&keys.public_pem).unwrap();
        let team = keys.token(LicenseClaims {
            sub: "acme".to_string(),
            tier: LicenseTier::Team,
            features: vec!["beta".to_string()],
            max_nodes: Some(20),
            iat: 1_700_000_000,
            exp: None,
            nbf: None,
            jti: None,
        });
        let status = verifier.verify(&team, LicenseSource::File);
        assert!(status.verified, "{}", status.note);
        assert_eq!(status.tier, LicenseTier::Team);
        assert_eq!(status.customer.as_deref(), Some("acme"));
        assert_eq!(status.expires_at, None);
        assert!(has_feature(&status, "chargeback"));
        assert!(has_feature(&status, "beta"));
        assert!(!has_feature(&status, "ha"));
        let shown = render_status_json(&status).unwrap();
        assert!(!shown.contains(&team));

        let enterprise = keys.token(LicenseClaims {
            sub: "globex".to_string(),
            tier: LicenseTier::Enterprise,
            features: Vec::new(),
            max_nodes: Some(1024),
            iat: 1_700_000_000,
            exp: Some(4_000_000_000),
            nbf: None,
            jti: None,
        });
        let status = verifier.verify(&enterprise, LicenseSource::Env);
        assert!(status.verified, "{}", status.note);
        assert!(has_feature(&status, "ha"));
        assert!(has_feature(&status, "enterprise"));
        assert_eq!(status.source, "env");

        let expired = keys.token(LicenseClaims {
            sub: "old".to_string(),
            tier: LicenseTier::Enterprise,
            features: Vec::new(),
            max_nodes: None,
            iat: 10,
            exp: Some(11),
            nbf: None,
            jti: None,
        });
        let status = verifier.verify(&expired, LicenseSource::File);
        assert!(!status.verified);
        assert_eq!(status.tier, LicenseTier::Community);
        assert!(status.note.contains("expired"), "{}", status.note);
        assert!(!has_feature(&status, "ha"));

        let mut chars: Vec<u8> = team.into_bytes();
        let last = chars.len() - 1;
        chars[last] ^= 0x01;
        let tampered = String::from_utf8(chars).unwrap();
        let status = verifier.verify(&tampered, LicenseSource::File);
        assert!(!status.verified);
        assert!(
            status.note.contains("signature")
                || status.note.contains("malformed")
                || status.note.contains("rejected"),
            "{}",
            status.note
        );

        let mut parts: Vec<&str> = enterprise.split('.').collect();
        let mut payload = parts[1].to_string();
        payload.push('A');
        parts[1] = &payload;
        let flipped = parts.join(".");
        let status = verifier.verify(&flipped, LicenseSource::File);
        assert!(!status.verified);

        let none = format!(
            "{}.{}.",
            b64("{\"alg\":\"none\",\"typ\":\"JWT\"}"),
            b64("{\"sub\":\"x\",\"tier\":\"enterprise\",\"iat\":1}")
        );
        let status = verifier.verify(&none, LicenseSource::File);
        assert!(!status.verified);
        assert!(
            status.note.contains("algorithm") || status.note.contains("rejected"),
            "{}",
            status.note
        );
        assert_eq!(status.tier, LicenseTier::Community);

        let hs = encode(
            &Header::new(Algorithm::HS256),
            &LicenseClaims {
                sub: "hs".to_string(),
                tier: LicenseTier::Enterprise,
                features: Vec::new(),
                max_nodes: None,
                iat: 1,
                exp: None,
                nbf: None,
                jti: None,
            },
            &EncodingKey::from_secret(b"not-the-ed25519-key"),
        )
        .unwrap();
        let status = verifier.verify(&hs, LicenseSource::File);
        assert!(!status.verified);
        assert!(
            status.note.contains("algorithm") || status.note.contains("rejected"),
            "{}",
            status.note
        );
        assert!(!has_feature(&status, "enterprise"));
    }

    #[test]
    fn env_beats_file_and_symlink_is_refused() {
        let keys = ed25519::keypair();
        let verifier = LicenseVerifier::from_pem(&keys.public_pem).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "runner-license-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("license");
        let file_token = keys.token(LicenseClaims {
            sub: "from-file".to_string(),
            tier: LicenseTier::Team,
            features: Vec::new(),
            max_nodes: Some(4),
            iat: 20,
            exp: None,
            nbf: None,
            jti: None,
        });
        activate_at(&path, &file_token, &verifier).unwrap();
        let from_file = status_from(None, &path, &verifier);
        assert_eq!(from_file.customer.as_deref(), Some("from-file"));
        assert_eq!(from_file.source, "file");

        let env_token = keys.token(LicenseClaims {
            sub: "from-env".to_string(),
            tier: LicenseTier::Enterprise,
            features: Vec::new(),
            max_nodes: Some(8),
            iat: 20,
            exp: None,
            nbf: None,
            jti: None,
        });
        let from_env = status_from(Some(&env_token), &path, &verifier);
        assert_eq!(from_env.customer.as_deref(), Some("from-env"));
        assert_eq!(from_env.source, "env");
        let shown = render_status_text(&from_env);
        assert!(!shown.contains(&env_token));

        let err = activate_at(&path, "not-a-token", &verifier).unwrap_err();
        assert!(
            err.contains("malformed") || err.contains("rejected"),
            "{err}"
        );
        let still = std::fs::read_to_string(&path).unwrap();
        assert_eq!(still.trim(), file_token);

        clear_at(&path).unwrap();
        assert!(!path.exists());
        clear_at(&path).unwrap();

        let target = dir.join("secret");
        std::fs::write(&target, b"secret-body").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&target, &path).unwrap();
            let status = status_from(None, &path, &verifier);
            assert!(!status.verified);
            assert!(status.note.contains("symlink"), "{}", status.note);
            assert!(!render_status_text(&status).contains("secret-body"));
            let err = activate_at(&path, &file_token, &verifier).unwrap_err();
            assert!(err.contains("symlink"), "{err}");
            assert!(path.symlink_metadata().unwrap().file_type().is_symlink());
            assert!(clear_at(&path).is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn b64(text: &str) -> String {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text.as_bytes())
    }

    /// Ephemeral Ed25519. The secret exists only inside this test module.
    mod ed25519 {
        use super::LicenseClaims;
        use sha2::{Digest, Sha512};

        pub struct Keys {
            seed: [u8; 32],
            pub public_pem: String,
        }

        pub fn keypair() -> Keys {
            let mut seed = [0u8; 32];
            for byte in &mut seed {
                *byte = rand::random();
            }
            let public = public_from_seed(&seed);
            Keys {
                seed,
                public_pem: pem("PUBLIC KEY", &spki(&public)),
            }
        }

        impl Keys {
            pub fn token(&self, claims: LicenseClaims) -> String {
                self.token_with_header(
                    &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA),
                    &claims,
                )
            }

            pub fn token_with_header(
                &self,
                header: &jsonwebtoken::Header,
                claims: &LicenseClaims,
            ) -> String {
                let private_pem = pem("PRIVATE KEY", &pkcs8(&self.seed));
                jsonwebtoken::encode(
                    header,
                    claims,
                    &jsonwebtoken::EncodingKey::from_ed_pem(private_pem.as_bytes()).unwrap(),
                )
                .unwrap()
            }
        }

        fn public_from_seed(seed: &[u8; 32]) -> [u8; 32] {
            let hash = sha512(seed);
            let mut scalar = [0u8; 32];
            scalar.copy_from_slice(&hash[..32]);
            clamp(&mut scalar);
            scalarmult_base(&scalar)
        }

        fn sha512(bytes: &[u8]) -> [u8; 64] {
            let digest = Sha512::digest(bytes);
            let mut out = [0u8; 64];
            out.copy_from_slice(&digest);
            out
        }

        fn clamp(scalar: &mut [u8; 32]) {
            scalar[0] &= 248;
            scalar[31] &= 63;
            scalar[31] |= 64;
        }

        fn pem(label: &str, der: &[u8]) -> String {
            use base64::Engine;
            let body = base64::engine::general_purpose::STANDARD.encode(der);
            let mut out = format!("-----BEGIN {label}-----\n");
            for chunk in body.as_bytes().chunks(64) {
                out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
                out.push('\n');
            }
            out.push_str(&format!("-----END {label}-----\n"));
            out
        }

        fn spki(public: &[u8; 32]) -> Vec<u8> {
            let mut der = vec![
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
            ];
            der.extend_from_slice(public);
            der
        }

        fn pkcs8(seed: &[u8; 32]) -> Vec<u8> {
            let mut der = vec![
                0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
                0x04, 0x20,
            ];
            der.extend_from_slice(seed);
            der
        }

        fn scalarmult_base(scalar: &[u8; 32]) -> [u8; 32] {
            let mut acc = Point::identity();
            let base = Point::base();
            for bit in (0..256).rev() {
                acc = acc.double();
                if (scalar[bit / 8] >> (bit % 8)) & 1 == 1 {
                    acc = acc.add(&base);
                }
            }
            acc.encode()
        }

        #[derive(Clone, Copy)]
        struct Point {
            x: [u8; 32],
            y: [u8; 32],
            z: [u8; 32],
            t: [u8; 32],
        }

        impl Point {
            fn identity() -> Self {
                Self {
                    x: fe_zero(),
                    y: fe_one(),
                    z: fe_one(),
                    t: fe_zero(),
                }
            }

            fn base() -> Self {
                let x = hex32("1ad5258f602d56c9b2a7259560c72c695cdcd6fd31e2a4c0fe536ecdd3366921");
                let y = hex32("5866666666666666666666666666666666666666666666666666666666666666");
                let t = fe_mul(&x, &y);
                Self {
                    x,
                    y,
                    z: fe_one(),
                    t,
                }
            }

            fn double(&self) -> Self {
                self.add(self)
            }

            fn add(&self, other: &Self) -> Self {
                let k = hex32("59f1b226949bd6eb56b183829a14e00030d1f3eef2808e19e7fcdf56dcd90624");
                let y1_x1 = fe_sub(&self.y, &self.x);
                let y2_x2 = fe_sub(&other.y, &other.x);
                let a = fe_mul(&y1_x1, &y2_x2);
                let y1x1 = fe_add(&self.y, &self.x);
                let y2x2 = fe_add(&other.y, &other.x);
                let b = fe_mul(&y1x1, &y2x2);
                let c = fe_mul(&fe_mul(&self.t, &k), &other.t);
                let d = fe_add(&fe_mul(&self.z, &other.z), &fe_mul(&self.z, &other.z));
                let e = fe_sub(&b, &a);
                let f = fe_sub(&d, &c);
                let g = fe_add(&d, &c);
                let h = fe_add(&b, &a);
                Self {
                    x: fe_mul(&e, &f),
                    y: fe_mul(&g, &h),
                    t: fe_mul(&e, &h),
                    z: fe_mul(&f, &g),
                }
            }

            fn encode(&self) -> [u8; 32] {
                let inv = fe_invert(&self.z);
                let x = fe_mul(&self.x, &inv);
                let mut y = fe_mul(&self.y, &inv);
                if x[0] & 1 == 1 {
                    y[31] |= 0x80;
                }
                y
            }
        }

        fn hex32(text: &str) -> [u8; 32] {
            let bytes = hex_decode(text);
            let mut out = [0u8; 32];
            out.copy_from_slice(&bytes);
            out
        }

        fn hex_decode(text: &str) -> Vec<u8> {
            (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap_or(0))
                .collect()
        }

        fn fe_zero() -> [u8; 32] {
            [0u8; 32]
        }

        fn fe_one() -> [u8; 32] {
            let mut out = [0u8; 32];
            out[0] = 1;
            out
        }

        fn fe_add(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
            let mut wide = [0u128; 33];
            for i in 0..32 {
                wide[i] = u128::from(a[i]) + u128::from(b[i]);
            }
            fe_from_wide(&wide)
        }

        fn fe_sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
            // a + (p - b)
            fe_add(a, &fe_neg(b))
        }

        fn fe_neg(b: &[u8; 32]) -> [u8; 32] {
            if b.iter().all(|byte| *byte == 0) {
                return fe_zero();
            }
            let p = field_prime();
            let mut out = [0u8; 32];
            let mut borrow = 0i16;
            for i in 0..32 {
                let diff = p[i] as i16 - b[i] as i16 - borrow;
                if diff < 0 {
                    out[i] = (diff + 256) as u8;
                    borrow = 1;
                } else {
                    out[i] = diff as u8;
                    borrow = 0;
                }
            }
            out
        }

        fn fe_mul(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
            let mut wide = [0u128; 64];
            for i in 0..32 {
                for j in 0..32 {
                    wide[i + j] += u128::from(a[i]) * u128::from(b[j]);
                }
            }
            fe_from_wide(&wide)
        }

        fn fe_from_wide(wide: &[u128]) -> [u8; 32] {
            let mut acc = [0u128; 64];
            for (i, value) in wide.iter().enumerate() {
                if i < acc.len() {
                    acc[i] = *value;
                }
            }
            for _ in 0..4 {
                for i in 0..63 {
                    acc[i + 1] += acc[i] >> 8;
                    acc[i] &= 0xff;
                }
                for k in 0..32 {
                    acc[k] += 38 * acc[32 + k];
                    acc[32 + k] = 0;
                }
            }
            let mut out = [0u8; 32];
            let mut carry = 0u128;
            for i in 0..32 {
                let sum = acc[i] + carry;
                out[i] = (sum & 0xff) as u8;
                carry = sum >> 8;
            }
            fe_canonical(&mut out);
            out
        }

        fn fe_canonical(out: &mut [u8; 32]) {
            for _ in 0..4 {
                if fe_ge_prime(out) {
                    fe_sub_prime(out);
                }
            }
        }

        fn fe_ge_prime(value: &[u8; 32]) -> bool {
            let p = field_prime();
            for i in (0..32).rev() {
                if value[i] > p[i] {
                    return true;
                }
                if value[i] < p[i] {
                    return false;
                }
            }
            true
        }

        fn fe_sub_prime(value: &mut [u8; 32]) {
            let p = field_prime();
            let mut borrow = 0i16;
            for i in 0..32 {
                let diff = value[i] as i16 - p[i] as i16 - borrow;
                if diff < 0 {
                    value[i] = (diff + 256) as u8;
                    borrow = 1;
                } else {
                    value[i] = diff as u8;
                    borrow = 0;
                }
            }
        }

        fn field_prime() -> [u8; 32] {
            let mut p = [0xffu8; 32];
            p[0] = 0xed;
            p[31] = 0x7f;
            p
        }

        fn fe_invert(value: &[u8; 32]) -> [u8; 32] {
            // a^(p-2) = a^(2^255 - 21)
            let mut result = fe_one();
            let mut base = *value;
            let exp = p_minus_2();
            for bit in 0..255 {
                if (exp[bit / 8] >> (bit % 8)) & 1 == 1 {
                    result = fe_mul(&result, &base);
                }
                base = fe_mul(&base, &base);
            }
            result
        }

        fn p_minus_2() -> [u8; 32] {
            // 2^255 - 21 = p - 2
            let mut exp = field_prime();
            exp[0] -= 2;
            exp
        }
    }

    #[test]
    fn pubkey_override_marks_verified_perpetual_tokens() {
        let keys = ed25519::keypair();
        let verifier = LicenseVerifier::from_pem(&keys.public_pem)
            .unwrap()
            .with_pubkey_override();
        assert!(verifier.custom_pubkey_override());
        let token = keys.token(LicenseClaims {
            sub: "perpetual".to_string(),
            tier: LicenseTier::Enterprise,
            features: Vec::new(),
            max_nodes: None,
            iat: 20,
            exp: None,
            nbf: None,
            jti: None,
        });
        let status = verifier.verify(&token, LicenseSource::File);
        assert!(status.verified, "{}", status.note);
        assert!(status.pubkey_override);
        assert!(status.expires_at.is_none());
        let text = render_status_text(&status);
        assert!(text.contains("perpetual (no exp)"), "{text}");
        assert!(!text.contains(&token), "{text}");
    }

    fn team_claims(sub: &str) -> LicenseClaims {
        LicenseClaims {
            sub: sub.to_string(),
            tier: LicenseTier::Team,
            features: Vec::new(),
            max_nodes: None,
            iat: 1_700_000_000,
            exp: None,
            nbf: None,
            jti: None,
        }
    }

    #[test]
    fn oversized_and_misshapen_tokens_rejected_before_crypto() {
        let keys = ed25519::keypair();
        let verifier = LicenseVerifier::from_pem(&keys.public_pem).unwrap();
        let huge = "a".repeat(MAX_LICENSE_TOKEN_BYTES + 1);
        let status = verifier.verify(&huge, LicenseSource::File);
        assert!(!status.verified);
        assert!(status.note.contains("too large"), "{}", status.note);
        for bad in ["", "   ", "one-segment", "two.segments", "a.b.c.d"] {
            let status = verifier.verify(bad, LicenseSource::Env);
            assert!(!status.verified, "{bad:?}");
            assert!(
                status.note.contains("empty") || status.note.contains("malformed"),
                "{bad:?}: {}",
                status.note
            );
        }
        // A fat-but-capped token still reaches signature verification
        // (and fails there, not on shape).
        let mut padded = keys.token(team_claims("pad"));
        assert!(padded.len() < MAX_LICENSE_TOKEN_BYTES);
        padded.push_str(&"a".repeat(1024));
        let status = verifier.verify(&padded, LicenseSource::File);
        assert!(!status.verified);
    }

    #[test]
    fn claims_evaluated_after_signature() {
        let keys = ed25519::keypair();
        let verifier = LicenseVerifier::from_pem(&keys.public_pem).unwrap();
        let now = unix_now_secs();
        // Future `nbf`: well-signed but not yet valid.
        let mut claims = team_claims("nbf");
        claims.nbf = Some(now + 3600);
        let status = verifier.verify(&keys.token(claims), LicenseSource::File);
        assert!(!status.verified);
        assert!(status.note.contains("not yet valid"), "{}", status.note);
        // Past `nbf`: valid.
        let mut claims = team_claims("nbf-ok");
        claims.nbf = Some(now.saturating_sub(10));
        let status = verifier.verify(&keys.token(claims), LicenseSource::File);
        assert!(status.verified, "{}", status.note);
        // Far-future `iat` beyond clock skew: rejected.
        let mut claims = team_claims("iat");
        claims.iat = now + IAT_FUTURE_SKEW_SECS + 3600;
        let status = verifier.verify(&keys.token(claims), LicenseSource::File);
        assert!(!status.verified);
        assert!(status.note.contains("future"), "{}", status.note);
        // Within skew: valid.
        let mut claims = team_claims("iat-ok");
        claims.iat = now + IAT_FUTURE_SKEW_SECS - 1;
        let status = verifier.verify(&keys.token(claims), LicenseSource::File);
        assert!(status.verified, "{}", status.note);
        // Revoked `jti` on the verifier: rejected after verifying.
        let mut claims = team_claims("revoked");
        claims.jti = Some("tok-1".to_string());
        let token = keys.token(claims);
        assert!(verifier.verify(&token, LicenseSource::File).verified);
        let strict = LicenseVerifier::from_pem(&keys.public_pem)
            .unwrap()
            .with_revoked_jti("tok-1");
        let status = strict.verify(&token, LicenseSource::File);
        assert!(!status.verified);
        assert!(status.note.contains("revoked"), "{}", status.note);
    }

    #[test]
    fn revoked_jtis_env_blocks_offline() {
        let _env = lock_env();
        let keys = ed25519::keypair();
        let verifier = LicenseVerifier::from_pem(&keys.public_pem).unwrap();
        let mut claims = team_claims("env-revoked");
        claims.jti = Some("tok-env-9".to_string());
        let token = keys.token(claims);
        assert!(verifier.verify(&token, LicenseSource::File).verified);
        let prior = std::env::var(REVOKED_JTIS_ENV).ok();
        std::env::set_var(REVOKED_JTIS_ENV, "tok-other, tok-env-9");
        let status = verifier.verify(&token, LicenseSource::File);
        assert!(!status.verified);
        assert!(status.note.contains("revoked"), "{}", status.note);
        match prior {
            Some(value) => std::env::set_var(REVOKED_JTIS_ENV, value),
            None => std::env::remove_var(REVOKED_JTIS_ENV),
        }
    }

    #[test]
    fn kid_keyring_routes_by_header() {
        let primary = ed25519::keypair();
        let rotated = ed25519::keypair();
        let verifier = LicenseVerifier::from_pem(&primary.public_pem)
            .unwrap()
            .with_kid_key("rotated", &rotated.public_pem)
            .unwrap();
        // Untagged tokens still use the primary key.
        let plain = primary.token(team_claims("plain"));
        assert!(verifier.verify(&plain, LicenseSource::File).verified);
        // `kid`-tagged tokens route to the keyring entry.
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
        header.kid = Some("rotated".to_string());
        let tagged = rotated.token_with_header(&header, &team_claims("tagged"));
        let status = verifier.verify(&tagged, LicenseSource::File);
        assert!(status.verified, "{}", status.note);
        // Same tag, wrong signer: signature rejected.
        let forged = primary.token_with_header(&header, &team_claims("forged"));
        let status = verifier.verify(&forged, LicenseSource::File);
        assert!(!status.verified);
        assert!(
            status.note.contains("signature") || status.note.contains("rejected"),
            "{}",
            status.note
        );
        // Unknown tag: rejected without trying every key.
        header.kid = Some("nope".to_string());
        let unknown = primary.token_with_header(&header, &team_claims("unknown"));
        let status = verifier.verify(&unknown, LicenseSource::File);
        assert!(!status.verified);
        assert!(status.note.contains("key id"), "{}", status.note);
    }

    #[test]
    fn verify_strict_rejects_pubkey_override() {
        let keys = ed25519::keypair();
        let token = keys.token(team_claims("strict"));
        let plain = LicenseVerifier::from_pem(&keys.public_pem).unwrap();
        assert!(plain.verify_strict(&token, LicenseSource::File).verified);
        let overridden = LicenseVerifier::from_pem(&keys.public_pem)
            .unwrap()
            .with_pubkey_override();
        // Plain verification still honors the override ...
        assert!(overridden.verify(&token, LicenseSource::File).verified);
        // ... while strict checks refuse it, leaving Community intact.
        let status = overridden.verify_strict(&token, LicenseSource::File);
        assert!(!status.verified);
        assert!(status.pubkey_override);
        assert!(status.note.contains("strict"), "{}", status.note);
        assert!(has_feature(&status, "local"));
        assert!(has_feature(&status, "mesh"));
        assert!(!has_feature(&status, "ha"));
    }

    #[test]
    fn error_text_never_echoes_token_material() {
        // Compact-serialization prefix, built from pieces so no
        // literal token material appears in source.
        let head: String = ['e', 'y', 'J'].into_iter().collect();
        let material = format!("{head}h.{head}w.SigPart9");
        assert_eq!(
            scrub_token_text(&format!("oops {material} end")),
            "oops [redacted] end"
        );
        assert_eq!(scrub_token_text("plain note"), "plain note");
        let keys = ed25519::keypair();
        let verifier = LicenseVerifier::from_pem(&keys.public_pem).unwrap();
        for bad in [
            format!("{head}h.{head}w.{head}z"),
            format!("{head}hbGciOiJFZERTQSJ9..sig"),
        ] {
            let status = verifier.verify(&bad, LicenseSource::File);
            assert!(!status.verified);
            assert!(!status.note.contains(&head), "{}", status.note);
            assert!(!render_status_text(&status).contains(&head));
        }
    }

    static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn lock_env() -> std::sync::MutexGuard<'static, ()> {
        ENV_MUTEX
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Save/set/restore `RUNNER_LICENSE*` vars; hold the returned
    /// guard for the whole test so env-mutating tests serialize.
    struct LicenseEnv {
        license: Option<String>,
        pubkey: Option<String>,
    }

    impl LicenseEnv {
        fn set(token: &str, pubkey: &str) -> (std::sync::MutexGuard<'static, ()>, Self) {
            let guard = lock_env();
            let saved = Self {
                license: std::env::var("RUNNER_LICENSE").ok(),
                pubkey: std::env::var("RUNNER_LICENSE_PUBKEY").ok(),
            };
            std::env::set_var("RUNNER_LICENSE", token);
            std::env::set_var("RUNNER_LICENSE_PUBKEY", pubkey);
            (guard, saved)
        }
    }

    impl Drop for LicenseEnv {
        fn drop(&mut self) {
            match &self.license {
                Some(value) => std::env::set_var("RUNNER_LICENSE", value),
                None => std::env::remove_var("RUNNER_LICENSE"),
            }
            match &self.pubkey {
                Some(value) => std::env::set_var("RUNNER_LICENSE_PUBKEY", value),
                None => std::env::remove_var("RUNNER_LICENSE_PUBKEY"),
            }
        }
    }

    #[test]
    fn community_status_carries_five_pc_cap() {
        assert_eq!(COMMUNITY_DEFAULT_MAX_PEERS, 4);
        for source in [LicenseSource::None, LicenseSource::Env, LicenseSource::File] {
            let status = LicenseStatus::community(source, "probe");
            assert!(!status.verified);
            assert_eq!(status.tier, LicenseTier::Community);
            assert_eq!(status.max_nodes, Some(4));
        }
        // Rejected env tokens (never touching the license file)
        // fall back to the community cap, not unlimited.
        let keys = ed25519::keypair();
        let (_guard, _env) = LicenseEnv::set("not.a.token", &keys.public_pem);
        assert_eq!(license_max_nodes(), Some(4));
    }

    #[test]
    fn expired_tokens_fall_back_to_community_cap() {
        let keys = ed25519::keypair();
        let mut claims = team_claims("lapsed");
        claims.exp = Some(1);
        claims.max_nodes = Some(64);
        let token = keys.token(claims);
        let (_guard, _env) = LicenseEnv::set(&token, &keys.public_pem);
        let verifier = LicenseVerifier::from_env().unwrap();
        let status = current_status(&verifier);
        assert!(!status.verified, "{}", status.note);
        assert!(status.note.contains("expired"), "{}", status.note);
        // The lapsed 64-node claim must not survive expiry.
        assert_eq!(status.max_nodes, Some(4));
        assert_eq!(license_max_nodes(), Some(4));
    }

    #[test]
    fn verified_tokens_keep_their_node_claim() {
        let keys = ed25519::keypair();
        let enterprise = keys.token(LicenseClaims {
            sub: "globex".to_string(),
            tier: LicenseTier::Enterprise,
            features: Vec::new(),
            max_nodes: None,
            iat: 1_700_000_000,
            exp: None,
            nbf: None,
            jti: None,
        });
        {
            let (_guard, _env) = LicenseEnv::set(&enterprise, &keys.public_pem);
            assert_eq!(license_max_nodes(), None);
        }
        let team = keys.token(LicenseClaims {
            sub: "acme".to_string(),
            tier: LicenseTier::Team,
            features: Vec::new(),
            max_nodes: Some(20),
            iat: 1_700_000_000,
            exp: None,
            nbf: None,
            jti: None,
        });
        {
            let (_guard, _env) = LicenseEnv::set(&team, &keys.public_pem);
            assert_eq!(license_max_nodes(), Some(20));
        }
    }

    #[test]
    fn require_current_feature_gates_by_tier() {
        // Open-core never consults the license.
        assert!(require_current_feature("local").is_ok());
        assert!(require_current_feature("mesh").is_ok());
        let keys = ed25519::keypair();
        {
            let (_guard, _env) = LicenseEnv::set("not.a.token", &keys.public_pem);
            let err = require_current_feature("policy").unwrap_err();
            assert!(err.contains("Team"), "{err}");
            let err = require_current_feature("ha").unwrap_err();
            assert!(err.contains("Enterprise"), "{err}");
        }
        let team = keys.token(team_claims("gated"));
        {
            let (_guard, _env) = LicenseEnv::set(&team, &keys.public_pem);
            assert!(require_current_feature("policy").is_ok());
            assert!(require_current_feature("ha").is_err());
        }
    }
}

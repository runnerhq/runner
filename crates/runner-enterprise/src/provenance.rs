//! In-toto Statement v1 / SLSA Provenance v1, signed as a DSSE
//! envelope. HMAC-SHA256 remains the `sign_statement` path.
//! Asymmetric Ed25519 and ECDSA P-256 verification uses `jsonwebtoken`.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use hmac::{Hmac, Mac};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::control_plane::auth::Claims;

type HmacSha256 = Hmac<Sha256>;

const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
const PREDICATE_TYPE: &str = "https://slsa.dev/provenance/v1";
const MAX_DER_BYTES: usize = 16_384;

const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

/// Where the build ran. Only [`SandboxTier::MicroVm`] may claim L3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SandboxTier {
    MicroVm,
    Tier2Sandbox,
    HostGoverned,
}

impl SandboxTier {
    pub fn parse(text: &str) -> Result<Self, String> {
        match text {
            "MicroVm" => Ok(Self::MicroVm),
            "Tier2Sandbox" => Ok(Self::Tier2Sandbox),
            "HostGoverned" => Ok(Self::HostGoverned),
            other => Err(format!("unknown sandbox tier {other:?}")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::MicroVm => "MicroVm",
            Self::Tier2Sandbox => "Tier2Sandbox",
            Self::HostGoverned => "HostGoverned",
        }
    }

    pub fn slsa_level(self) -> &'static str {
        match self {
            Self::MicroVm => "L3",
            Self::Tier2Sandbox => "L2",
            Self::HostGoverned => "L1",
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::HostGoverned => 0,
            Self::Tier2Sandbox => 1,
            Self::MicroVm => 2,
        }
    }
}

/// Egress driver recorded on the statement.
pub const EGRESS_DRIVERS: &[&str] = &[
    "ebpf",
    "nftables",
    "seatbelt",
    "wfp-package",
    "wfp-app",
    "none",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    pub name: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxClaim {
    pub tier: SandboxTier,
    pub rootfs_or_image_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressClaim {
    pub driver: String,
    pub enforced: bool,
    pub air_gapped: bool,
    pub rules_installed: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provenance {
    pub subjects: Vec<Subject>,
    pub sandbox: SandboxClaim,
    pub egress: EgressClaim,
    pub actor: Option<String>,
    pub issuer: Option<String>,
}

/// Actor is the verified email when present, otherwise the subject.
pub fn actor_from_claims(claims: &Claims) -> String {
    claims
        .email
        .clone()
        .filter(|email| !email.trim().is_empty())
        .unwrap_or_else(|| claims.sub.clone())
}

impl Provenance {
    pub fn statement_json(&self) -> Result<Value, String> {
        validate_provenance(self)?;
        let mut predicate = json!({
            "sandbox": {
                "tier": self.sandbox.tier.as_str(),
                "slsa_level": self.sandbox.tier.slsa_level(),
                "rootfs_or_image_digest": self.sandbox.rootfs_or_image_digest,
            },
            "egress": {
                "driver": self.egress.driver,
                "enforced": self.egress.enforced,
                "air_gapped": self.egress.air_gapped,
                "rules_installed": self.egress.rules_installed,
            },
        });
        if let Some(actor) = &self.actor {
            predicate["actor"] = json!(actor);
        }
        if let Some(issuer) = &self.issuer {
            predicate["issuer"] = json!(issuer);
        }
        Ok(json!({
            "_type": STATEMENT_TYPE,
            "subject": self.subjects.iter().map(|subject| json!({
                "name": subject.name,
                "digest": { "sha256": subject.sha256 },
            })).collect::<Vec<_>>(),
            "predicateType": PREDICATE_TYPE,
            "predicate": predicate,
        }))
    }
}

fn validate_provenance(provenance: &Provenance) -> Result<(), String> {
    if provenance.subjects.is_empty() {
        return Err("provenance needs at least one subject".to_string());
    }
    for subject in &provenance.subjects {
        if !is_sha256_hex(&subject.sha256) {
            return Err(format!(
                "subject digest {:?} is not 64 lowercase hex",
                subject.sha256
            ));
        }
    }
    if !EGRESS_DRIVERS.contains(&provenance.egress.driver.as_str()) {
        return Err(format!(
            "unknown egress driver {:?}",
            provenance.egress.driver
        ));
    }
    Ok(())
}

pub fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

/// DSSE PAE: `DSSEv1 <len> <type> <len> <payload>`.
fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = b"DSSEv1 ".to_vec();
    out.extend(payload_type.len().to_string().into_bytes());
    out.push(b' ');
    out.extend(payload_type.as_bytes());
    out.push(b' ');
    out.extend(payload.len().to_string().into_bytes());
    out.push(b' ');
    out.extend(payload);
    out
}

fn sign_bytes(secret: &[u8], payload_type: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    if secret.is_empty() {
        return Err("audit secret is empty".to_string());
    }
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|err| format!("hmac: {err}"))?;
    mac.update(&pae(payload_type, payload));
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Sign a statement. The envelope's payload is standard base64.
pub fn sign_statement(secret: &str, provenance: &Provenance) -> Result<Value, String> {
    let payload = serde_json::to_vec(&provenance.statement_json()?)
        .map_err(|err| format!("statement json: {err}"))?;
    let sig = sign_bytes(secret.as_bytes(), PAYLOAD_TYPE, &payload)?;
    Ok(json!({
        "payloadType": PAYLOAD_TYPE,
        "payload": base64::engine::general_purpose::STANDARD.encode(&payload),
        "signatures": [{
            "keyid": "hmac-sha256",
            "sig": base64::engine::general_purpose::STANDARD.encode(sig),
        }],
    }))
}

/// Verify the envelope and the scoped SLSA level. Any failure is `Err`.
pub fn verify_statement(secret: &str, envelope: &Value) -> Result<Provenance, String> {
    if secret.is_empty() {
        return Err("audit secret is empty".to_string());
    }
    let payload_type = envelope
        .get("payloadType")
        .and_then(|value| value.as_str())
        .ok_or_else(|| "statement payloadType is missing".to_string())?;
    if payload_type != PAYLOAD_TYPE {
        return Err(format!("unexpected payloadType {payload_type:?}"));
    }
    let payload_b64 = envelope
        .get("payload")
        .and_then(|value| value.as_str())
        .ok_or_else(|| "statement payload is missing".to_string())?;
    let payload = base64::engine::general_purpose::STANDARD
        .decode(payload_b64)
        .map_err(|_| "statement payload is not valid base64".to_string())?;
    let sig_b64 = envelope
        .pointer("/signatures/0/sig")
        .and_then(|value| value.as_str())
        .ok_or_else(|| "statement signature is missing".to_string())?;
    let sig = base64::engine::general_purpose::STANDARD
        .decode(sig_b64)
        .map_err(|_| "statement signature is not valid base64".to_string())?;
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).map_err(|err| format!("hmac: {err}"))?;
    mac.update(&pae(payload_type, &payload));
    mac.verify_slice(&sig)
        .map_err(|_| "statement HMAC-SHA256 tag is invalid".to_string())?;
    let statement: Value = serde_json::from_slice(&payload)
        .map_err(|_| "statement payload is not JSON".to_string())?;
    provenance_from_statement(&statement)
}

fn provenance_from_statement(statement: &Value) -> Result<Provenance, String> {
    if statement.get("_type").and_then(|value| value.as_str()) != Some(STATEMENT_TYPE) {
        return Err("statement _type is not in-toto Statement v1".to_string());
    }
    let subjects = statement
        .get("subject")
        .and_then(|value| value.as_array())
        .ok_or_else(|| "statement subjects are missing".to_string())?;
    if subjects.is_empty() {
        return Err("statement subjects are empty".to_string());
    }
    let mut parsed = Vec::new();
    for subject in subjects {
        let name = subject
            .get("name")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string();
        let sha256 = subject
            .pointer("/digest/sha256")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string();
        if !is_sha256_hex(&sha256) {
            return Err(format!("subject digest {sha256:?} is not 64 lowercase hex"));
        }
        parsed.push(Subject { name, sha256 });
    }
    let sandbox = statement
        .pointer("/predicate/sandbox")
        .ok_or_else(|| "sandbox claim is missing".to_string())?;
    let tier = SandboxTier::parse(
        sandbox
            .get("tier")
            .and_then(|value| value.as_str())
            .unwrap_or(""),
    )?;
    let level = sandbox
        .get("slsa_level")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    if level == "L3" && tier != SandboxTier::MicroVm {
        return Err("SLSA L3 is only valid for MicroVm".to_string());
    }
    if level != tier.slsa_level() {
        return Err(format!(
            "SLSA level {level:?} does not match tier {}",
            tier.as_str()
        ));
    }
    let driver = statement
        .pointer("/predicate/egress/driver")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_string();
    if !EGRESS_DRIVERS.contains(&driver.as_str()) {
        return Err(format!("unknown egress driver {driver:?}"));
    }
    Ok(Provenance {
        subjects: parsed,
        sandbox: SandboxClaim {
            tier,
            rootfs_or_image_digest: sandbox
                .get("rootfs_or_image_digest")
                .and_then(|value| value.as_str())
                .unwrap_or("")
                .to_string(),
        },
        egress: EgressClaim {
            driver,
            enforced: statement
                .pointer("/predicate/egress/enforced")
                .and_then(|value| value.as_bool())
                .unwrap_or(false),
            air_gapped: statement
                .pointer("/predicate/egress/air_gapped")
                .and_then(|value| value.as_bool())
                .unwrap_or(false),
            rules_installed: statement
                .pointer("/predicate/egress/rules_installed")
                .and_then(|value| value.as_u64())
                .unwrap_or(0) as usize,
        },
        actor: statement
            .pointer("/predicate/actor")
            .and_then(|value| value.as_str())
            .map(str::to_string),
        issuer: statement
            .pointer("/predicate/issuer")
            .and_then(|value| value.as_str())
            .map(str::to_string),
    })
}

/// Asymmetric signature algorithm accepted by [`TrustedKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigAlg {
    Ed25519,
    EcdsaP256,
}

/// Public verifying key used by [`EnvelopeVerifier`].
#[derive(Clone)]
pub struct TrustedKey {
    pub keyid: String,
    pub alg: SigAlg,
    decoding: DecodingKey,
}

impl std::fmt::Debug for TrustedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustedKey")
            .field("keyid", &self.keyid)
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

impl TrustedKey {
    /// Load an Ed25519 verifying key from SPKI PEM.
    pub fn from_ed25519_pem(keyid: impl Into<String>, pem: &str) -> Result<Self, String> {
        let der = decode_pem_label(pem, "PUBLIC KEY")?;
        let key = Self::from_spki_der(keyid, &der)?;
        if key.alg != SigAlg::Ed25519 {
            return Err("SPKI PEM is not an Ed25519 public key".to_string());
        }
        Ok(key)
    }

    /// Load an ECDSA P-256 verifying key from SPKI PEM.
    pub fn from_ecdsa_p256_pem(keyid: impl Into<String>, pem: &str) -> Result<Self, String> {
        let der = decode_pem_label(pem, "PUBLIC KEY")?;
        let key = Self::from_spki_der(keyid, &der)?;
        if key.alg != SigAlg::EcdsaP256 {
            return Err("SPKI PEM is not an ECDSA P-256 public key".to_string());
        }
        Ok(key)
    }

    /// Load a verifying key from SPKI DER. Rejects the wrong OID or length.
    pub fn from_spki_der(keyid: impl Into<String>, der: &[u8]) -> Result<Self, String> {
        let (alg, raw) = parse_spki(der)?;
        Ok(Self {
            keyid: keyid.into(),
            alg,
            decoding: decoding_from_raw(alg, &raw),
        })
    }
}

fn decoding_from_raw(alg: SigAlg, raw: &[u8]) -> DecodingKey {
    match alg {
        SigAlg::Ed25519 => DecodingKey::from_ed_der(raw),
        SigAlg::EcdsaP256 => DecodingKey::from_ec_der(raw),
    }
}

fn jwt_alg(alg: SigAlg) -> Algorithm {
    match alg {
        SigAlg::Ed25519 => Algorithm::EdDSA,
        SigAlg::EcdsaP256 => Algorithm::ES256,
    }
}

fn encode_standard(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn decode_standard(text: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .map_err(|_| "value is not valid standard base64".to_string())
}

fn decode_url_nopad(text: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text.trim())
        .map_err(|_| "value is not valid URL-safe base64".to_string())
}

fn encode_url_nopad(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Sign a statement with Ed25519 over the DSSE PAE.
pub fn sign_ed25519_statement(
    private_pem: &str,
    keyid: &str,
    provenance: &Provenance,
) -> Result<Value, String> {
    sign_asymmetric_statement(SigAlg::Ed25519, private_pem, keyid, provenance)
}

/// Sign a statement with ECDSA P-256 over the DSSE PAE.
pub fn sign_ecdsa_p256_statement(
    private_pem: &str,
    keyid: &str,
    provenance: &Provenance,
) -> Result<Value, String> {
    sign_asymmetric_statement(SigAlg::EcdsaP256, private_pem, keyid, provenance)
}

/// Sign a statement with the requested asymmetric algorithm.
pub fn sign_asymmetric_statement(
    alg: SigAlg,
    private_pem: &str,
    keyid: &str,
    provenance: &Provenance,
) -> Result<Value, String> {
    if keyid.trim().is_empty() {
        return Err("asymmetric keyid is empty".to_string());
    }
    if keyid == "hmac-sha256" {
        return Err("asymmetric envelopes cannot use keyid hmac-sha256".to_string());
    }
    let payload = serde_json::to_vec(&provenance.statement_json()?)
        .map_err(|err| format!("statement json: {err}"))?;
    let sig = sign_asymmetric_bytes(alg, private_pem, &pae(PAYLOAD_TYPE, &payload))?;
    Ok(json!({
        "payloadType": PAYLOAD_TYPE,
        "payload": encode_standard(&payload),
        "signatures": [{
            "keyid": keyid,
            "sig": encode_standard(&sig),
        }],
    }))
}

fn sign_asymmetric_bytes(
    alg: SigAlg,
    private_pem: &str,
    message: &[u8],
) -> Result<Vec<u8>, String> {
    let key = match alg {
        SigAlg::Ed25519 => EncodingKey::from_ed_pem(private_pem.as_bytes())
            .map_err(|err| format!("Ed25519 signing key rejected: {err}"))?,
        SigAlg::EcdsaP256 => EncodingKey::from_ec_pem(private_pem.as_bytes())
            .map_err(|err| format!("ECDSA P-256 signing key rejected: {err}"))?,
    };
    let url = jsonwebtoken::crypto::sign(message, &key, jwt_alg(alg))
        .map_err(|err| format!("asymmetric sign failed: {err}"))?;
    decode_url_nopad(&url)
}

fn verify_asymmetric_bytes(key: &TrustedKey, message: &[u8], sig: &[u8]) -> Result<(), String> {
    let url = encode_url_nopad(sig);
    match jsonwebtoken::crypto::verify(&url, message, &key.decoding, jwt_alg(key.alg)) {
        Ok(true) => Ok(()),
        Ok(false) => Err("asymmetric signature is invalid".to_string()),
        Err(err) => Err(format!("asymmetric signature rejected: {err}")),
    }
}

fn verify_dsse_sig(key: &TrustedKey, pae_bytes: &[u8], sig_b64: &str) -> Result<(), String> {
    let sig = decode_standard(sig_b64)
        .map_err(|_| "statement signature is not valid base64".to_string())?;
    if sig.is_empty() {
        return Err("statement signature is empty".to_string());
    }
    verify_asymmetric_bytes(key, pae_bytes, &sig)
}

/// Quorum policy for [`EnvelopeVerifier::verify_quorum`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyPolicy {
    pub threshold: u8,
    pub min_tier: Option<SandboxTier>,
    pub require_tlog: bool,
}

/// Statement accepted by a quorum check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedStatement {
    pub provenance: Provenance,
    pub verified_keyids: Vec<String>,
    pub slsa_level: &'static str,
}

/// Asymmetric DSSE verifier. `version` is pinned to 1.
#[derive(Clone)]
pub struct EnvelopeVerifier {
    pub version: u8,
    pub trusted_keys: Vec<TrustedKey>,
    pub pinned_x509_roots: Vec<TrustedKey>,
    pub tlog_keys: Vec<TrustedKey>,
    pub now_unix_secs: Option<u64>,
    pub max_cert_ttl_secs: Option<u64>,
}

impl std::fmt::Debug for EnvelopeVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvelopeVerifier")
            .field("version", &self.version)
            .field(
                "trusted_keys",
                &self
                    .trusted_keys
                    .iter()
                    .map(|key| key.keyid.as_str())
                    .collect::<Vec<_>>(),
            )
            .field("pinned_x509_roots", &self.pinned_x509_roots.len())
            .field("tlog_keys", &self.tlog_keys.len())
            .field("now_unix_secs", &self.now_unix_secs)
            .field("max_cert_ttl_secs", &self.max_cert_ttl_secs)
            .finish()
    }
}

impl EnvelopeVerifier {
    fn now(&self) -> Result<u64, String> {
        match self.now_unix_secs {
            Some(now) => Ok(now),
            None => unix_now(),
        }
    }

    /// Verify a DSSE envelope against the trusted keys and policy.
    pub fn verify_quorum(
        &self,
        envelope: &Value,
        policy: &VerifyPolicy,
    ) -> Result<VerifiedStatement, String> {
        if self.version != 1 {
            return Err(format!(
                "envelope verifier version {} is not 1",
                self.version
            ));
        }
        if policy.threshold == 0 {
            return Err("quorum threshold must be at least 1".to_string());
        }
        let payload_type = envelope
            .get("payloadType")
            .and_then(Value::as_str)
            .ok_or_else(|| "statement payloadType is missing".to_string())?;
        if payload_type != PAYLOAD_TYPE {
            return Err(format!("unexpected payloadType {payload_type:?}"));
        }
        let payload_b64 = envelope
            .get("payload")
            .and_then(Value::as_str)
            .ok_or_else(|| "statement payload is missing".to_string())?;
        let payload = decode_standard(payload_b64)
            .map_err(|_| "statement payload is not valid base64".to_string())?;
        let pae_bytes = pae(payload_type, &payload);
        let signatures = envelope
            .get("signatures")
            .and_then(Value::as_array)
            .ok_or_else(|| "statement signatures are missing".to_string())?;
        if signatures.is_empty() {
            return Err("statement signatures are empty".to_string());
        }

        let mut seen = Vec::new();
        let mut verified_keyids = Vec::new();
        for entry in signatures {
            let keyid = entry
                .get("keyid")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if keyid == "hmac-sha256" {
                return Err("asymmetric verifier rejects keyid hmac-sha256".to_string());
            }
            if seen.iter().any(|seen_id| seen_id == &keyid) {
                return Err(format!("duplicate signature keyid {keyid:?}"));
            }
            seen.push(keyid.clone());
            let sig_b64 = entry
                .get("sig")
                .and_then(Value::as_str)
                .ok_or_else(|| "statement signature is missing".to_string())?;
            if sig_b64.trim().is_empty() {
                return Err("statement signature is empty".to_string());
            }
            if let Some(cert) = entry.get("cert").and_then(Value::as_str) {
                let leaf = self.verify_leaf_cert(cert, &keyid)?;
                verify_dsse_sig(&leaf, &pae_bytes, sig_b64)?;
                verified_keyids.push(keyid);
                continue;
            }
            if let Some(trusted) = self.trusted_keys.iter().find(|key| key.keyid == keyid) {
                verify_dsse_sig(trusted, &pae_bytes, sig_b64)?;
                verified_keyids.push(keyid);
            }
        }
        if verified_keyids.len() < usize::from(policy.threshold) {
            return Err(format!(
                "verified key count {} is below threshold {}",
                verified_keyids.len(),
                policy.threshold
            ));
        }
        let statement: Value = serde_json::from_slice(&payload)
            .map_err(|_| "statement payload is not JSON".to_string())?;
        let provenance = provenance_from_statement(&statement)?;
        if let Some(min_tier) = policy.min_tier {
            if provenance.sandbox.tier.rank() < min_tier.rank() {
                return Err(format!(
                    "sandbox tier {} is below minimum {}",
                    provenance.sandbox.tier.as_str(),
                    min_tier.as_str()
                ));
            }
        }
        if policy.require_tlog {
            return Err("transparency log proof is required".to_string());
        }
        Ok(VerifiedStatement {
            slsa_level: provenance.sandbox.tier.slsa_level(),
            provenance,
            verified_keyids,
        })
    }

    /// Verify a short-lived leaf certificate against the pinned roots.
    pub fn verify_leaf_cert(&self, cert_text: &str, keyid: &str) -> Result<TrustedKey, String> {
        let der = decode_cert_blob(cert_text)?;
        let parsed = parse_certificate(&der)?;
        if parsed.not_after < parsed.not_before {
            return Err("certificate notAfter is before notBefore".to_string());
        }
        let now = self.now()?;
        if now < parsed.not_before || now > parsed.not_after {
            return Err("certificate is outside its validity window".to_string());
        }
        if let Some(max_ttl) = self.max_cert_ttl_secs {
            let ttl = parsed.not_after.saturating_sub(parsed.not_before);
            if ttl > max_ttl {
                return Err("certificate TTL exceeds max_cert_ttl_secs".to_string());
            }
        }
        verify_issuer_signature(
            &parsed.tbs_raw,
            &parsed.sig_oid,
            &parsed.signature,
            &self.pinned_x509_roots,
        )?;
        Ok(TrustedKey {
            keyid: keyid.to_string(),
            alg: parsed.alg,
            decoding: decoding_from_raw(parsed.alg, &parsed.key),
        })
    }

    /// Verify a signed checkpoint with this verifier's transparency-log keys.
    pub fn verify_checkpoint(
        &self,
        origin: &str,
        tree_size: u64,
        root: &[u8; 32],
        keyid: &str,
        sig_b64: &str,
    ) -> Result<(), String> {
        verify_signed_checkpoint(&self.tlog_keys, origin, tree_size, root, keyid, sig_b64)
    }
}

fn unix_now() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| "system clock is before the Unix epoch".to_string())
}

struct DerTlv<'a> {
    tag: u8,
    value: &'a [u8],
    raw: &'a [u8],
}

struct DerCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> DerCursor<'a> {
    fn new(data: &'a [u8]) -> Result<Self, String> {
        if data.len() > MAX_DER_BYTES {
            return Err("DER input exceeds the size bound".to_string());
        }
        Ok(Self { data, pos: 0 })
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    fn peek_tag(&self) -> Result<u8, String> {
        self.data
            .get(self.pos)
            .copied()
            .ok_or_else(|| "DER ended early".to_string())
    }

    fn read_tlv(&mut self) -> Result<DerTlv<'a>, String> {
        let start = self.pos;
        let tag = self.peek_tag()?;
        self.pos += 1;
        let len = self.read_len()?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "DER length overflow".to_string())?;
        if end > self.data.len() {
            return Err("DER length exceeds the remaining bytes".to_string());
        }
        let value = &self.data[self.pos..end];
        self.pos = end;
        Ok(DerTlv {
            tag,
            value,
            raw: &self.data[start..end],
        })
    }

    fn read_len(&mut self) -> Result<usize, String> {
        let first = *self
            .data
            .get(self.pos)
            .ok_or_else(|| "DER length is missing".to_string())?;
        self.pos += 1;
        if first & 0x80 == 0 {
            return Ok(usize::from(first));
        }
        let nbytes = usize::from(first & 0x7f);
        if nbytes == 0 {
            return Err("DER indefinite length is rejected".to_string());
        }
        if nbytes > 3 {
            return Err("DER length is too large".to_string());
        }
        if self.pos + nbytes > self.data.len() {
            return Err("DER length bytes are truncated".to_string());
        }
        if self.data[self.pos] == 0 {
            return Err("DER length is not minimally encoded".to_string());
        }
        let mut len = 0usize;
        for _ in 0..nbytes {
            len = (len << 8) | usize::from(self.data[self.pos]);
            self.pos += 1;
        }
        if len < 128 {
            return Err("DER length is not minimally encoded".to_string());
        }
        Ok(len)
    }

    fn expect_tag(&mut self, tag: u8) -> Result<DerTlv<'a>, String> {
        let tlv = self.read_tlv()?;
        if tlv.tag != tag {
            return Err(format!("DER tag {tag:#04x} expected, got {:#04x}", tlv.tag));
        }
        Ok(tlv)
    }

    fn expect_end(&self) -> Result<(), String> {
        if self.is_empty() {
            Ok(())
        } else {
            Err("DER has trailing bytes".to_string())
        }
    }
}

fn bit_string_bytes(value: &[u8]) -> Result<&[u8], String> {
    let unused = *value
        .first()
        .ok_or_else(|| "BIT STRING is empty".to_string())?;
    if unused != 0 {
        return Err("BIT STRING unused bits must be 0".to_string());
    }
    Ok(&value[1..])
}

fn decode_pem_label(pem: &str, label: &str) -> Result<Vec<u8>, String> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = pem
        .find(&begin)
        .ok_or_else(|| format!("PEM {label} header is missing"))?
        + begin.len();
    let stop = pem[start..]
        .find(&end)
        .ok_or_else(|| format!("PEM {label} footer is missing"))?
        + start;
    let body: String = pem[start..stop]
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect();
    if body.is_empty() {
        return Err(format!("PEM {label} body is empty"));
    }
    decode_standard(&body).map_err(|_| format!("PEM {label} body is not valid base64"))
}

fn decode_cert_blob(text: &str) -> Result<Vec<u8>, String> {
    let trimmed = text.trim();
    if trimmed.contains("-----BEGIN CERTIFICATE-----") {
        return decode_pem_label(trimmed, "CERTIFICATE");
    }
    let der = decode_standard(trimmed)
        .map_err(|_| "certificate is not PEM or standard-base64 DER".to_string())?;
    if der.first() != Some(&0x30) {
        return Err("certificate DER does not start with a SEQUENCE".to_string());
    }
    if der.len() > MAX_DER_BYTES {
        return Err("certificate exceeds the size bound".to_string());
    }
    Ok(der)
}

fn parse_spki(der: &[u8]) -> Result<(SigAlg, Vec<u8>), String> {
    let mut outer = DerCursor::new(der)?;
    let spki = outer.expect_tag(0x30)?;
    outer.expect_end()?;
    let mut inner = DerCursor::new(spki.value)?;
    let alg = inner.expect_tag(0x30)?;
    let bits = inner.expect_tag(0x03)?;
    inner.expect_end()?;
    let key = bit_string_bytes(bits.value)?;
    let mut alg_cur = DerCursor::new(alg.value)?;
    let oid = alg_cur.expect_tag(0x06)?;
    if oid.value == OID_ED25519 {
        if !alg_cur.is_empty() {
            return Err("Ed25519 SPKI must omit algorithm parameters".to_string());
        }
        if key.len() != 32 {
            return Err("Ed25519 public key must be 32 bytes".to_string());
        }
        return Ok((SigAlg::Ed25519, key.to_vec()));
    }
    if oid.value == OID_EC_PUBLIC_KEY {
        let curve = alg_cur.expect_tag(0x06)?;
        alg_cur.expect_end()?;
        if curve.value != OID_P256 {
            return Err("ECDSA curve is not P-256".to_string());
        }
        if key.len() != 65 || key.first() != Some(&0x04) {
            return Err("P-256 public key must be an uncompressed 65-byte point".to_string());
        }
        return Ok((SigAlg::EcdsaP256, key.to_vec()));
    }
    Err("SPKI algorithm OID is not Ed25519 or P-256".to_string())
}

struct ParsedLeaf {
    tbs_raw: Vec<u8>,
    sig_oid: Vec<u8>,
    signature: Vec<u8>,
    not_before: u64,
    not_after: u64,
    alg: SigAlg,
    key: Vec<u8>,
}

fn parse_certificate(der: &[u8]) -> Result<ParsedLeaf, String> {
    let mut outer = DerCursor::new(der)?;
    let cert = outer.expect_tag(0x30)?;
    outer.expect_end()?;
    let mut body = DerCursor::new(cert.value)?;
    let tbs = body.expect_tag(0x30)?;
    let sig_alg = body.expect_tag(0x30)?;
    let sig_bits = body.expect_tag(0x03)?;
    body.expect_end()?;
    let signature = bit_string_bytes(sig_bits.value)?.to_vec();
    let sig_oid = parse_sig_alg_oid(sig_alg.value)?.to_vec();
    let (not_before, not_after, alg, key) = parse_tbs(tbs.value)?;
    Ok(ParsedLeaf {
        tbs_raw: tbs.raw.to_vec(),
        sig_oid,
        signature,
        not_before,
        not_after,
        alg,
        key,
    })
}

fn parse_sig_alg_oid(value: &[u8]) -> Result<&[u8], String> {
    let mut cur = DerCursor::new(value)?;
    let oid = cur.expect_tag(0x06)?;
    if !cur.is_empty() {
        let params = cur.read_tlv()?;
        if params.tag != 0x05 || !params.value.is_empty() {
            return Err("unsupported signature algorithm parameters".to_string());
        }
        cur.expect_end()?;
    }
    Ok(oid.value)
}

fn parse_tbs(value: &[u8]) -> Result<(u64, u64, SigAlg, Vec<u8>), String> {
    let mut cur = DerCursor::new(value)?;
    if cur.peek_tag()? == 0xa0 {
        let version = cur.read_tlv()?;
        let mut ver = DerCursor::new(version.value)?;
        let integer = ver.expect_tag(0x02)?;
        ver.expect_end()?;
        if integer.value.is_empty() {
            return Err("certificate version is empty".to_string());
        }
    }
    let _serial = cur.expect_tag(0x02)?;
    let _sig_alg = cur.expect_tag(0x30)?;
    let _issuer = cur.expect_tag(0x30)?;
    let validity = cur.expect_tag(0x30)?;
    let _subject = cur.expect_tag(0x30)?;
    let spki = cur.expect_tag(0x30)?;
    let (not_before, not_after) = parse_validity(validity.value)?;
    let (alg, key) = parse_spki(spki.raw)?;
    Ok((not_before, not_after, alg, key))
}

fn parse_validity(value: &[u8]) -> Result<(u64, u64), String> {
    let mut cur = DerCursor::new(value)?;
    let not_before = parse_time(&cur.read_tlv()?)?;
    let not_after = parse_time(&cur.read_tlv()?)?;
    cur.expect_end()?;
    Ok((not_before, not_after))
}

fn parse_time(tlv: &DerTlv<'_>) -> Result<u64, String> {
    let text =
        std::str::from_utf8(tlv.value).map_err(|_| "certificate time is not ASCII".to_string())?;
    match tlv.tag {
        0x17 => parse_utc_time(text),
        0x18 => parse_generalized_time(text),
        other => Err(format!("certificate time tag {other:#04x} is unsupported")),
    }
}

fn parse_utc_time(text: &str) -> Result<u64, String> {
    if text.len() != 13 || !text.ends_with('Z') {
        return Err("UTCTime must be YYMMDDHHMMSSZ".to_string());
    }
    let year = parse_digits(&text[0..2])?;
    let year = if year >= 50 { 1900 + year } else { 2000 + year };
    unix_from_civil(
        year,
        parse_digits(&text[2..4])?,
        parse_digits(&text[4..6])?,
        parse_digits(&text[6..8])?,
        parse_digits(&text[8..10])?,
        parse_digits(&text[10..12])?,
    )
}

fn parse_generalized_time(text: &str) -> Result<u64, String> {
    if text.len() != 15 || !text.ends_with('Z') {
        return Err("GeneralizedTime must be YYYYMMDDHHMMSSZ".to_string());
    }
    unix_from_civil(
        parse_digits(&text[0..4])?,
        parse_digits(&text[4..6])?,
        parse_digits(&text[6..8])?,
        parse_digits(&text[8..10])?,
        parse_digits(&text[10..12])?,
        parse_digits(&text[12..14])?,
    )
}

fn parse_digits(text: &str) -> Result<u32, String> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("certificate time field {text:?} is not decimal"));
    }
    text.parse::<u32>()
        .map_err(|_| format!("certificate time field {text:?} is not decimal"))
}

fn unix_from_civil(
    year: u32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Result<u64, String> {
    if !(1..=12).contains(&month) {
        return Err("certificate month is out of range".to_string());
    }
    if hour > 23 || minute > 59 || second > 59 {
        return Err("certificate time of day is out of range".to_string());
    }
    let dim = days_in_month(year, month);
    if day == 0 || day > dim {
        return Err("certificate day is out of range".to_string());
    }
    let days = days_from_civil(year as i32, month, day);
    let secs = days
        .checked_mul(86_400)
        .and_then(|base| base.checked_add(i64::from(hour) * 3_600))
        .and_then(|base| base.checked_add(i64::from(minute) * 60))
        .and_then(|base| base.checked_add(i64::from(second)))
        .ok_or_else(|| "certificate time overflow".to_string())?;
    u64::try_from(secs).map_err(|_| "certificate time is before the Unix epoch".to_string())
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn is_leap(year: u32) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = (year - era * 400) as u32;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    i64::from(era) * 146_097 + i64::from(doe) - 719_468
}

fn verify_issuer_signature(
    tbs_raw: &[u8],
    sig_oid: &[u8],
    signature: &[u8],
    roots: &[TrustedKey],
) -> Result<(), String> {
    if roots.is_empty() {
        return Err("no pinned X.509 roots".to_string());
    }
    let mut matched_alg = false;
    for root in roots {
        let attempt = if sig_oid == OID_ED25519 && root.alg == SigAlg::Ed25519 {
            matched_alg = true;
            if signature.len() != 64 {
                Err("Ed25519 certificate signature must be 64 bytes".to_string())
            } else {
                verify_asymmetric_bytes(root, tbs_raw, signature)
            }
        } else if sig_oid == OID_ECDSA_SHA256 && root.alg == SigAlg::EcdsaP256 {
            matched_alg = true;
            let p1363 = ecdsa_der_to_p1363(signature)?;
            verify_asymmetric_bytes(root, tbs_raw, &p1363)
        } else {
            continue;
        };
        if attempt.is_ok() {
            return Ok(());
        }
    }
    if matched_alg {
        Err("leaf certificate is not signed by a pinned root".to_string())
    } else {
        Err("leaf certificate signature algorithm does not match a pinned root".to_string())
    }
}

fn ecdsa_der_to_p1363(der: &[u8]) -> Result<[u8; 64], String> {
    let mut outer = DerCursor::new(der)?;
    let seq = outer.expect_tag(0x30)?;
    outer.expect_end()?;
    let mut inner = DerCursor::new(seq.value)?;
    let r = inner.expect_tag(0x02)?;
    let s = inner.expect_tag(0x02)?;
    inner.expect_end()?;
    let mut out = [0u8; 64];
    write_p256_integer(r.value, &mut out[..32])?;
    write_p256_integer(s.value, &mut out[32..])?;
    Ok(out)
}

fn write_p256_integer(integer: &[u8], dest: &mut [u8]) -> Result<(), String> {
    if integer.is_empty() {
        return Err("ECDSA INTEGER is empty".to_string());
    }
    if integer[0] & 0x80 != 0 {
        return Err("ECDSA INTEGER is negative".to_string());
    }
    let mut bytes = integer;
    if bytes.len() > 1 && bytes[0] == 0 {
        if bytes[1] & 0x80 == 0 {
            return Err("ECDSA INTEGER is not minimally encoded".to_string());
        }
        bytes = &bytes[1..];
    }
    if bytes.len() > dest.len() {
        return Err("ECDSA INTEGER exceeds 32 bytes".to_string());
    }
    if bytes.iter().all(|byte| *byte == 0) {
        return Err("ECDSA INTEGER is zero".to_string());
    }
    let start = dest.len() - bytes.len();
    dest[start..].copy_from_slice(bytes);
    Ok(())
}

/// RFC 9162 leaf hash: `SHA256(0x00 || entry)`.
pub fn merkle_leaf_hash(entry: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(entry);
    hasher.finalize().into()
}

/// RFC 9162 node hash: `SHA256(0x01 || left || right)`.
pub fn merkle_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Constant-time equality for two 32-byte hashes.
pub fn ct_eq_32(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// RFC 9162 section 2.1.3.2 inclusion proof verification.
pub fn verify_inclusion(
    leaf_hash: &[u8; 32],
    leaf_index: u64,
    tree_size: u64,
    inclusion_path: &[[u8; 32]],
    root_hash: &[u8; 32],
) -> Result<(), String> {
    if tree_size == 0 || leaf_index >= tree_size {
        return Err("inclusion leaf_index is outside the tree".to_string());
    }
    let mut fn_ = leaf_index;
    let mut sn = tree_size - 1;
    let mut root = *leaf_hash;
    for sibling in inclusion_path {
        if sn == 0 {
            return Err("inclusion proof length is invalid".to_string());
        }
        if (fn_ & 1) == 1 || fn_ == sn {
            root = merkle_node_hash(sibling, &root);
            if (fn_ & 1) == 0 {
                while (fn_ & 1) == 0 && fn_ != 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            root = merkle_node_hash(&root, sibling);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    if sn == 0 && ct_eq_32(&root, root_hash) {
        Ok(())
    } else {
        Err("inclusion proof does not match the root".to_string())
    }
}

/// RFC 9162 section 2.1.4.2 consistency proof verification.
pub fn verify_consistency(
    first: u64,
    second: u64,
    first_hash: &[u8; 32],
    second_hash: &[u8; 32],
    consistency_path: &[[u8; 32]],
) -> Result<(), String> {
    if first == 0 || first > second {
        return Err("consistency tree sizes are invalid".to_string());
    }
    if first == second {
        if !consistency_path.is_empty() {
            return Err("equal-size consistency proof must be empty".to_string());
        }
        if ct_eq_32(first_hash, second_hash) {
            return Ok(());
        }
        return Err("equal-size consistency roots do not match".to_string());
    }
    if consistency_path.is_empty() {
        return Err("consistency proof is empty".to_string());
    }
    let mut path = consistency_path.to_vec();
    if first.is_power_of_two() {
        path.insert(0, *first_hash);
    }
    let mut fn_ = first - 1;
    let mut sn = second - 1;
    while (fn_ & 1) == 1 {
        fn_ >>= 1;
        sn >>= 1;
    }
    let mut nodes = path.iter();
    let first_node = nodes
        .next()
        .ok_or_else(|| "consistency proof is empty".to_string())?;
    let mut first_root = *first_node;
    let mut second_root = *first_node;
    for node in nodes {
        if sn == 0 {
            return Err("consistency proof length is invalid".to_string());
        }
        if (fn_ & 1) == 1 || fn_ == sn {
            first_root = merkle_node_hash(node, &first_root);
            second_root = merkle_node_hash(node, &second_root);
            if (fn_ & 1) == 0 {
                while (fn_ & 1) == 0 && fn_ != 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            second_root = merkle_node_hash(&second_root, node);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    if ct_eq_32(&first_root, first_hash) && ct_eq_32(&second_root, second_hash) && sn == 0 {
        Ok(())
    } else {
        Err("consistency proof does not match the tree heads".to_string())
    }
}

/// Canonical checkpoint body: `{origin}\n{tree_size}\n{STANDARD.encode(root)}`.
pub fn checkpoint_message(origin: &str, tree_size: u64, root: &[u8; 32]) -> String {
    format!("{origin}\n{tree_size}\n{}", encode_standard(root))
}

/// Verify a checkpoint signature against the transparency-log keys.
pub fn verify_signed_checkpoint(
    tlog_keys: &[TrustedKey],
    origin: &str,
    tree_size: u64,
    root: &[u8; 32],
    keyid: &str,
    sig_b64: &str,
) -> Result<(), String> {
    if keyid == "hmac-sha256" {
        return Err("checkpoint rejects keyid hmac-sha256".to_string());
    }
    let key = tlog_keys
        .iter()
        .find(|candidate| candidate.keyid == keyid)
        .ok_or_else(|| format!("unknown tlog keyid {keyid:?}"))?;
    let message = checkpoint_message(origin, tree_size, root);
    let sig = decode_standard(sig_b64)
        .map_err(|_| "checkpoint signature is not valid base64".to_string())?;
    verify_asymmetric_bytes(key, message.as_bytes(), &sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditLog;

    const NOW: u64 = 1_800_000_000;

    const ED1_PRIVATE_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIB0QNF4U1n6+qqc5bMJaG7ZZX8RzYAx6YkVLBU1Ho/CA\n-----END PRIVATE KEY-----\n";
    const ED1_PUBLIC_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAt1CMiaT132Rl5JtxSpwT+Z9Q69KncIYMZ6WeZ7BAyso=\n-----END PUBLIC KEY-----\n";
    const ED2_PRIVATE_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIA0n8xXv1zIVJTo1BXG6RB/rNpT3DNVFguTSqXVOuU1C\n-----END PRIVATE KEY-----\n";
    const ED2_PUBLIC_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAfk1SPfW4ydV6CUWUzQrG1Vlq5y5C7wFT7BrO76iXAl0=\n-----END PUBLIC KEY-----\n";
    const EC1_PRIVATE_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJArSv/CCBuT+/OeU\nGcJCU1M3SugVZWn63tXPHWuNUoShRANCAARdKGsyUSCGycMytzuSZQkica6siGYt\n0P6ohxxRz9O+/m/4604WcQrI7C5FL+Xu4azqvDVq/tZ7z9QrD8BCpdmO\n-----END PRIVATE KEY-----\n";
    const EC1_PUBLIC_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEXShrMlEghsnDMrc7kmUJInGurIhm\nLdD+qIccUc/Tvv5v+OtOFnEKyOwuRS/l7uGs6rw1av7We8/UKw/AQqXZjg==\n-----END PUBLIC KEY-----\n";
    const EC2_PRIVATE_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgmhWfcxwZ7tncC84q\n0wzRQDlgN2JkJxbf/s8zzdr1efihRANCAARxFAuE0leBTuSaUi4AfKJO//kVl7ad\ne+oiTDdcmEzzLfE6E7DGgNRmC4H56xw7PpKA+3/9AJq5FKY0d/at0v2q\n-----END PRIVATE KEY-----\n";
    const EC2_PUBLIC_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEcRQLhNJXgU7kmlIuAHyiTv/5FZe2\nnXvqIkw3XJhM8y3xOhOwxoDUZguB+escOz6SgPt//QCauRSmNHf2rdL9qg==\n-----END PUBLIC KEY-----\n";

    fn sample(tier: SandboxTier) -> Provenance {
        Provenance {
            subjects: vec![Subject {
                name: "rootfs".to_string(),
                sha256: "ab".repeat(32),
            }],
            sandbox: SandboxClaim {
                tier,
                rootfs_or_image_digest: "cd".repeat(32),
            },
            egress: EgressClaim {
                driver: "ebpf".to_string(),
                enforced: true,
                air_gapped: false,
                rules_installed: 15,
            },
            actor: None,
            issuer: None,
        }
    }

    #[test]
    fn signature_verifies_and_tamper_fails_closed() {
        let signed = sign_statement("secret", &sample(SandboxTier::MicroVm)).unwrap();
        let verified = verify_statement("secret", &signed).unwrap();
        assert_eq!(verified.sandbox.tier, SandboxTier::MicroVm);
        assert_eq!(verified.sandbox.tier.slsa_level(), "L3");
        let mut tampered = signed.clone();
        tampered["payload"] = json!("bm90LWpzb24");
        assert!(verify_statement("secret", &tampered).is_err());
        assert!(verify_statement("", &signed).unwrap_err().contains("empty"));
        assert!(sign_statement("", &sample(SandboxTier::HostGoverned)).is_err());
    }

    #[test]
    fn l3_on_a_host_tier_is_rejected_even_with_a_valid_tag() {
        let mut provenance = sample(SandboxTier::HostGoverned);
        let mut statement = provenance.statement_json().unwrap();
        statement["predicate"]["sandbox"]["slsa_level"] = json!("L3");
        let payload = serde_json::to_vec(&statement).unwrap();
        let sig = sign_bytes(b"secret", PAYLOAD_TYPE, &payload).unwrap();
        let envelope = json!({
            "payloadType": PAYLOAD_TYPE,
            "payload": base64::engine::general_purpose::STANDARD.encode(&payload),
            "signatures": [{ "keyid": "hmac-sha256", "sig": base64::engine::general_purpose::STANDARD.encode(sig) }],
        });
        let err = verify_statement("secret", &envelope).unwrap_err();
        assert!(err.contains("L3"), "{err}");
        provenance.subjects[0].sha256 = "ZZ".to_string();
        assert!(provenance.statement_json().is_err());
    }

    #[test]
    fn oidc_actor_binds_email_and_the_audit_log_appends() {
        let claims = Claims {
            sub: "sub-1".to_string(),
            email: Some("dev@example.com".to_string()),
            groups: vec!["runner-admin".to_string()],
            exp: 10,
            nonce: None,
        };
        let mut provenance = sample(SandboxTier::Tier2Sandbox);
        provenance.actor = Some(actor_from_claims(&claims));
        provenance.issuer = Some("https://idp.example".to_string());
        let signed = sign_statement("secret", &provenance).unwrap();
        let verified = verify_statement("secret", &signed).unwrap();
        assert_eq!(verified.actor.as_deref(), Some("dev@example.com"));
        assert_eq!(verified.issuer.as_deref(), Some("https://idp.example"));
        assert_eq!(verified.sandbox.tier.slsa_level(), "L2");
        let dir = runner_core::test_support::TempDir::new("prov-audit").unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = AuditLog::open(&path).unwrap();
        log.append(
            crate::audit::LogLevel::Info,
            "provenance",
            &signed.to_string(),
        );
        assert_eq!(log.len(), 1);
        assert!(log.verify());
    }

    fn policy(threshold: u8) -> VerifyPolicy {
        VerifyPolicy {
            threshold,
            min_tier: None,
            require_tlog: false,
        }
    }

    fn verifier(keys: Vec<TrustedKey>) -> EnvelopeVerifier {
        EnvelopeVerifier {
            version: 1,
            trusted_keys: keys,
            pinned_x509_roots: Vec::new(),
            tlog_keys: Vec::new(),
            now_unix_secs: Some(NOW),
            max_cert_ttl_secs: Some(3_600),
        }
    }

    fn tamper_b64(text: &str) -> String {
        let mut bytes = decode_standard(text).unwrap();
        bytes[0] ^= 0x01;
        encode_standard(&bytes)
    }

    #[test]
    fn ed25519_dsse_round_trip_and_tamper_fails() {
        let signed =
            sign_ed25519_statement(ED1_PRIVATE_PEM, "ed1", &sample(SandboxTier::MicroVm)).unwrap();
        let key = TrustedKey::from_ed25519_pem("ed1", ED1_PUBLIC_PEM).unwrap();
        let der = decode_pem_label(ED1_PUBLIC_PEM, "PUBLIC KEY").unwrap();
        assert_eq!(
            TrustedKey::from_spki_der("ed1", &der).unwrap().alg,
            SigAlg::Ed25519
        );
        let verified = verifier(vec![key])
            .verify_quorum(&signed, &policy(1))
            .unwrap();
        assert_eq!(verified.verified_keyids, vec!["ed1".to_string()]);
        assert_eq!(verified.slsa_level, "L3");
        let mut tampered_payload = signed.clone();
        tampered_payload["payload"] = json!(tamper_b64(signed["payload"].as_str().unwrap()));
        assert!(verifier(vec![
            TrustedKey::from_ed25519_pem("ed1", ED1_PUBLIC_PEM).unwrap()
        ])
        .verify_quorum(&tampered_payload, &policy(1))
        .is_err());
        let mut tampered_sig = signed.clone();
        tampered_sig["signatures"][0]["sig"] =
            json!(tamper_b64(signed["signatures"][0]["sig"].as_str().unwrap()));
        assert!(verifier(vec![
            TrustedKey::from_ed25519_pem("ed1", ED1_PUBLIC_PEM).unwrap()
        ])
        .verify_quorum(&tampered_sig, &policy(1))
        .is_err());
    }

    #[test]
    fn ecdsa_p256_dsse_round_trip_and_tamper_fails() {
        let signed =
            sign_ecdsa_p256_statement(EC1_PRIVATE_PEM, "ec1", &sample(SandboxTier::Tier2Sandbox))
                .unwrap();
        let key = TrustedKey::from_ecdsa_p256_pem("ec1", EC1_PUBLIC_PEM).unwrap();
        let der = decode_pem_label(EC1_PUBLIC_PEM, "PUBLIC KEY").unwrap();
        assert_eq!(
            TrustedKey::from_spki_der("ec1", &der).unwrap().alg,
            SigAlg::EcdsaP256
        );
        let verified = verifier(vec![key])
            .verify_quorum(&signed, &policy(1))
            .unwrap();
        assert_eq!(verified.slsa_level, "L2");
        let mut tampered_payload = signed.clone();
        tampered_payload["payload"] = json!(tamper_b64(signed["payload"].as_str().unwrap()));
        assert!(verifier(vec![
            TrustedKey::from_ecdsa_p256_pem("ec1", EC1_PUBLIC_PEM).unwrap()
        ])
        .verify_quorum(&tampered_payload, &policy(1))
        .is_err());
        let mut tampered_sig = signed.clone();
        tampered_sig["signatures"][0]["sig"] =
            json!(tamper_b64(signed["signatures"][0]["sig"].as_str().unwrap()));
        assert!(verifier(vec![
            TrustedKey::from_ecdsa_p256_pem("ec1", EC1_PUBLIC_PEM).unwrap()
        ])
        .verify_quorum(&tampered_sig, &policy(1))
        .is_err());
    }

    #[test]
    fn quorum_two_distinct_keys_meet_threshold_two() {
        let first =
            sign_ed25519_statement(ED1_PRIVATE_PEM, "ed1", &sample(SandboxTier::MicroVm)).unwrap();
        let second =
            sign_ecdsa_p256_statement(EC1_PRIVATE_PEM, "ec1", &sample(SandboxTier::MicroVm))
                .unwrap();
        let mut envelope = first.clone();
        envelope["signatures"] = json!([
            first["signatures"][0].clone(),
            second["signatures"][0].clone()
        ]);
        let keys = vec![
            TrustedKey::from_ed25519_pem("ed1", ED1_PUBLIC_PEM).unwrap(),
            TrustedKey::from_ecdsa_p256_pem("ec1", EC1_PUBLIC_PEM).unwrap(),
        ];
        let verified = verifier(keys).verify_quorum(&envelope, &policy(2)).unwrap();
        assert_eq!(verified.verified_keyids.len(), 2);
    }

    #[test]
    fn quorum_replayed_signature_does_not_meet_threshold_two() {
        let signed =
            sign_ed25519_statement(ED1_PRIVATE_PEM, "ed1", &sample(SandboxTier::MicroVm)).unwrap();
        let mut envelope = signed.clone();
        envelope["signatures"] = json!([
            signed["signatures"][0].clone(),
            signed["signatures"][0].clone()
        ]);
        let err = verifier(vec![
            TrustedKey::from_ed25519_pem("ed1", ED1_PUBLIC_PEM).unwrap()
        ])
        .verify_quorum(&envelope, &policy(2))
        .unwrap_err();
        assert!(err.contains("duplicate"), "{err}");
    }

    #[test]
    fn quorum_rejects_hmac_sha256_and_wrong_version() {
        let hmac = sign_statement("secret", &sample(SandboxTier::MicroVm)).unwrap();
        let err = verifier(Vec::new())
            .verify_quorum(&hmac, &policy(1))
            .unwrap_err();
        assert!(err.contains("hmac-sha256"), "{err}");
        let signed =
            sign_ed25519_statement(ED1_PRIVATE_PEM, "ed1", &sample(SandboxTier::MicroVm)).unwrap();
        let mut bad = verifier(vec![
            TrustedKey::from_ed25519_pem("ed1", ED1_PUBLIC_PEM).unwrap()
        ]);
        bad.version = 2;
        let err = bad.verify_quorum(&signed, &policy(1)).unwrap_err();
        assert!(err.contains("version"), "{err}");
        let err = verifier(vec![
            TrustedKey::from_ed25519_pem("ed1", ED1_PUBLIC_PEM).unwrap()
        ])
        .verify_quorum(&signed, &policy(0))
        .unwrap_err();
        assert!(err.contains("threshold"), "{err}");
    }

    #[test]
    fn quorum_min_tier_rejects_a_lower_tier() {
        let signed =
            sign_ed25519_statement(ED1_PRIVATE_PEM, "ed1", &sample(SandboxTier::HostGoverned))
                .unwrap();
        let mut policy = policy(1);
        policy.min_tier = Some(SandboxTier::MicroVm);
        let err = verifier(vec![
            TrustedKey::from_ed25519_pem("ed1", ED1_PUBLIC_PEM).unwrap()
        ])
        .verify_quorum(&signed, &policy)
        .unwrap_err();
        assert!(err.contains("below minimum"), "{err}");
        policy.min_tier = Some(SandboxTier::HostGoverned);
        verifier(vec![
            TrustedKey::from_ed25519_pem("ed1", ED1_PUBLIC_PEM).unwrap()
        ])
        .verify_quorum(&signed, &policy)
        .unwrap();
    }

    fn der_len(len: usize) -> Vec<u8> {
        if len < 128 {
            vec![len as u8]
        } else if len < 256 {
            vec![0x81, len as u8]
        } else {
            vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
        }
    }

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend(der_len(value.len()));
        out.extend_from_slice(value);
        out
    }

    fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for part in parts {
            body.extend_from_slice(part);
        }
        der_tlv(0x30, &body)
    }

    fn der_oid(bytes: &[u8]) -> Vec<u8> {
        der_tlv(0x06, bytes)
    }

    fn name_cn(cn: &str) -> Vec<u8> {
        der_seq(&[der_tlv(
            0x31,
            &der_seq(&[der_oid(&[0x55, 0x04, 0x03]), der_tlv(0x0c, cn.as_bytes())]),
        )])
    }

    fn utc_time(secs: u64) -> Vec<u8> {
        let (year, month, day, hour, minute, second) = civil_from_unix(secs);
        let text = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            year % 100,
            month,
            day,
            hour,
            minute,
            second
        );
        der_tlv(0x17, text.as_bytes())
    }

    fn civil_from_unix(secs: u64) -> (u32, u32, u32, u32, u32, u32) {
        let days = (secs / 86_400) as i64;
        let rem = secs % 86_400;
        let hour = (rem / 3_600) as u32;
        let minute = ((rem % 3_600) / 60) as u32;
        let second = (rem % 60) as u32;
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097) as u32;
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let year = yoe as i32 + era as i32 * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = if month <= 2 { year + 1 } else { year };
        (year as u32, month, day, hour, minute, second)
    }

    fn spki_from_public_pem(pem: &str) -> Vec<u8> {
        decode_pem_label(pem, "PUBLIC KEY").unwrap()
    }

    fn p1363_to_der(sig: &[u8]) -> Vec<u8> {
        fn enc_int(bytes: &[u8]) -> Vec<u8> {
            let mut value = bytes;
            while value.len() > 1 && value[0] == 0 {
                value = &value[1..];
            }
            let mut body = Vec::new();
            if value[0] & 0x80 != 0 {
                body.push(0);
            }
            body.extend_from_slice(value);
            der_tlv(0x02, &body)
        }
        der_seq(&[enc_int(&sig[..32]), enc_int(&sig[32..])])
    }

    fn sign_raw(alg: SigAlg, private_pem: &str, message: &[u8]) -> Vec<u8> {
        sign_asymmetric_bytes(alg, private_pem, message).unwrap()
    }

    fn build_v3_cert(
        leaf_public_pem: &str,
        issuer_alg: SigAlg,
        issuer_private_pem: &str,
        not_before: u64,
        not_after: u64,
    ) -> String {
        let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
        let serial = der_tlv(0x02, &[0x01]);
        let sig_alg = match issuer_alg {
            SigAlg::Ed25519 => der_seq(&[der_oid(OID_ED25519)]),
            SigAlg::EcdsaP256 => der_seq(&[der_oid(OID_ECDSA_SHA256)]),
        };
        let validity = der_seq(&[utc_time(not_before), utc_time(not_after)]);
        let tbs_body = [
            version,
            serial,
            sig_alg.clone(),
            name_cn("runner-ad1"),
            validity,
            name_cn("runner-ad1"),
            spki_from_public_pem(leaf_public_pem),
        ]
        .concat();
        let tbs = der_tlv(0x30, &tbs_body);
        let raw_sig = sign_raw(issuer_alg, issuer_private_pem, &tbs);
        let signature = match issuer_alg {
            SigAlg::Ed25519 => raw_sig,
            SigAlg::EcdsaP256 => p1363_to_der(&raw_sig),
        };
        let mut bit_string = vec![0x00];
        bit_string.extend_from_slice(&signature);
        let cert = der_seq(&[tbs, sig_alg, der_tlv(0x03, &bit_string)]);
        let body = encode_standard(&cert);
        format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n")
    }

    fn leaf_verifier(root: TrustedKey) -> EnvelopeVerifier {
        EnvelopeVerifier {
            version: 1,
            trusted_keys: Vec::new(),
            pinned_x509_roots: vec![root],
            tlog_keys: Vec::new(),
            now_unix_secs: Some(NOW),
            max_cert_ttl_secs: Some(3_600),
        }
    }

    #[test]
    fn short_lived_ed25519_and_es256_leaves_accept_a_valid_window() {
        let ed_cert = build_v3_cert(
            ED1_PUBLIC_PEM,
            SigAlg::Ed25519,
            ED2_PRIVATE_PEM,
            NOW - 60,
            NOW + 600,
        );
        let ed_root = TrustedKey::from_ed25519_pem("root-ed", ED2_PUBLIC_PEM).unwrap();
        let leaf = leaf_verifier(ed_root)
            .verify_leaf_cert(&ed_cert, "leaf-ed")
            .unwrap();
        assert_eq!(leaf.alg, SigAlg::Ed25519);

        let ec_cert = build_v3_cert(
            EC1_PUBLIC_PEM,
            SigAlg::EcdsaP256,
            EC2_PRIVATE_PEM,
            NOW - 60,
            NOW + 600,
        );
        let ec_root = TrustedKey::from_ecdsa_p256_pem("root-ec", EC2_PUBLIC_PEM).unwrap();
        let leaf = leaf_verifier(ec_root)
            .verify_leaf_cert(&ec_cert, "leaf-ec")
            .unwrap();
        assert_eq!(leaf.alg, SigAlg::EcdsaP256);

        let signed =
            sign_ed25519_statement(ED1_PRIVATE_PEM, "leaf-ed", &sample(SandboxTier::MicroVm))
                .unwrap();
        let mut envelope = signed.clone();
        envelope["signatures"][0]["cert"] = json!(ed_cert);
        leaf_verifier(TrustedKey::from_ed25519_pem("root-ed", ED2_PUBLIC_PEM).unwrap())
            .verify_quorum(&envelope, &policy(1))
            .unwrap();
    }

    #[test]
    fn short_lived_leaf_rejects_expiry_future_ttl_and_wrong_root() {
        let root = TrustedKey::from_ed25519_pem("root-ed", ED2_PUBLIC_PEM).unwrap();
        let expired = build_v3_cert(
            ED1_PUBLIC_PEM,
            SigAlg::Ed25519,
            ED2_PRIVATE_PEM,
            NOW - 600,
            NOW - 1,
        );
        let err = leaf_verifier(root.clone())
            .verify_leaf_cert(&expired, "leaf")
            .unwrap_err();
        assert!(err.contains("validity"), "{err}");

        let future = build_v3_cert(
            ED1_PUBLIC_PEM,
            SigAlg::Ed25519,
            ED2_PRIVATE_PEM,
            NOW + 10,
            NOW + 600,
        );
        let err = leaf_verifier(root.clone())
            .verify_leaf_cert(&future, "leaf")
            .unwrap_err();
        assert!(err.contains("validity"), "{err}");

        let long = build_v3_cert(
            ED1_PUBLIC_PEM,
            SigAlg::Ed25519,
            ED2_PRIVATE_PEM,
            NOW - 60,
            NOW + 10_000,
        );
        let err = leaf_verifier(root.clone())
            .verify_leaf_cert(&long, "leaf")
            .unwrap_err();
        assert!(err.contains("TTL"), "{err}");

        let valid = build_v3_cert(
            ED1_PUBLIC_PEM,
            SigAlg::Ed25519,
            ED2_PRIVATE_PEM,
            NOW - 60,
            NOW + 600,
        );
        let wrong = TrustedKey::from_ed25519_pem("wrong", ED1_PUBLIC_PEM).unwrap();
        let err = leaf_verifier(wrong)
            .verify_leaf_cert(&valid, "leaf")
            .unwrap_err();
        assert!(err.contains("pinned root"), "{err}");

        let ec_root = TrustedKey::from_ecdsa_p256_pem("root-ec", EC2_PUBLIC_PEM).unwrap();
        let ec_expired = build_v3_cert(
            EC1_PUBLIC_PEM,
            SigAlg::EcdsaP256,
            EC2_PRIVATE_PEM,
            NOW - 600,
            NOW - 1,
        );
        assert!(leaf_verifier(ec_root.clone())
            .verify_leaf_cert(&ec_expired, "leaf")
            .is_err());
        let ec_future = build_v3_cert(
            EC1_PUBLIC_PEM,
            SigAlg::EcdsaP256,
            EC2_PRIVATE_PEM,
            NOW + 10,
            NOW + 600,
        );
        assert!(leaf_verifier(ec_root.clone())
            .verify_leaf_cert(&ec_future, "leaf")
            .is_err());
        let ec_long = build_v3_cert(
            EC1_PUBLIC_PEM,
            SigAlg::EcdsaP256,
            EC2_PRIVATE_PEM,
            NOW - 60,
            NOW + 10_000,
        );
        assert!(leaf_verifier(ec_root.clone())
            .verify_leaf_cert(&ec_long, "leaf")
            .is_err());
        let ec_valid = build_v3_cert(
            EC1_PUBLIC_PEM,
            SigAlg::EcdsaP256,
            EC2_PRIVATE_PEM,
            NOW - 60,
            NOW + 600,
        );
        let ec_wrong = TrustedKey::from_ecdsa_p256_pem("wrong-ec", EC1_PUBLIC_PEM).unwrap();
        assert!(leaf_verifier(ec_wrong)
            .verify_leaf_cert(&ec_valid, "leaf")
            .is_err());
    }

    fn split_point(n: usize) -> usize {
        let mut k = 1;
        while k * 2 < n {
            k *= 2;
        }
        k
    }

    fn mth(leaves: &[[u8; 32]]) -> [u8; 32] {
        match leaves.len() {
            0 => Sha256::digest([]).into(),
            1 => leaves[0],
            n => {
                let k = split_point(n);
                merkle_node_hash(&mth(&leaves[..k]), &mth(&leaves[k..]))
            }
        }
    }

    fn inclusion_path(index: usize, leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
        let n = leaves.len();
        if n <= 1 {
            return Vec::new();
        }
        let k = split_point(n);
        if index < k {
            let mut path = inclusion_path(index, &leaves[..k]);
            path.push(mth(&leaves[k..]));
            path
        } else {
            let mut path = inclusion_path(index - k, &leaves[k..]);
            path.push(mth(&leaves[..k]));
            path
        }
    }

    fn subproof(m: usize, leaves: &[[u8; 32]], known: bool) -> Vec<[u8; 32]> {
        let n = leaves.len();
        if m == n {
            if known {
                return Vec::new();
            }
            return vec![mth(leaves)];
        }
        let k = split_point(n);
        if m <= k {
            let mut proof = subproof(m, &leaves[..k], known);
            proof.push(mth(&leaves[k..]));
            proof
        } else {
            let mut proof = subproof(m - k, &leaves[k..], false);
            proof.push(mth(&leaves[..k]));
            proof
        }
    }

    fn tree_leaves(size: usize) -> Vec<[u8; 32]> {
        (0..size)
            .map(|index| merkle_leaf_hash(format!("leaf-{index}").as_bytes()))
            .collect()
    }

    #[test]
    fn merkle_inclusion_and_consistency_for_sizes_1_3_4_7() {
        for size in [1usize, 3, 4, 7] {
            let leaves = tree_leaves(size);
            let root = mth(&leaves);
            for index in 0..size {
                let path = inclusion_path(index, &leaves);
                verify_inclusion(&leaves[index], index as u64, size as u64, &path, &root).unwrap();
            }
            verify_consistency(size as u64, size as u64, &root, &root, &[]).unwrap();
            for first in 1..size {
                let first_root = mth(&leaves[..first]);
                let proof = subproof(first, &leaves, true);
                verify_consistency(first as u64, size as u64, &first_root, &root, &proof).unwrap();
            }
        }
    }

    #[test]
    fn merkle_domain_separation_and_bad_proof_length() {
        let entry = b"entry";
        let leaf = merkle_leaf_hash(entry);
        let mut prefixed = vec![0x00];
        prefixed.extend_from_slice(entry);
        let expect_leaf: [u8; 32] = Sha256::digest(&prefixed).into();
        assert!(ct_eq_32(&leaf, &expect_leaf));
        let node = merkle_node_hash(&leaf, &leaf);
        let mut node_pre = vec![0x01];
        node_pre.extend_from_slice(&leaf);
        node_pre.extend_from_slice(&leaf);
        let expect_node: [u8; 32] = Sha256::digest(&node_pre).into();
        assert!(ct_eq_32(&node, &expect_node));
        assert!(!ct_eq_32(&leaf, &node));
        let wrong_prefix: [u8; 32] = Sha256::digest(entry).into();
        assert!(!ct_eq_32(&leaf, &wrong_prefix));

        let leaves = tree_leaves(3);
        let root = mth(&leaves);
        let mut path = inclusion_path(0, &leaves);
        path.push(leaf);
        assert!(verify_inclusion(&leaves[0], 0, 3, &path, &root).is_err());
        let short = inclusion_path(0, &leaves);
        assert!(verify_inclusion(&leaves[0], 0, 3, &short[..short.len() - 1], &root).is_err());
        assert!(verify_inclusion(&leaves[0], 3, 3, &[], &root).is_err());
        assert!(verify_consistency(3, 3, &root, &root, &[leaf]).is_err());
    }

    #[test]
    fn signed_checkpoint_verifies_and_tamper_fails() {
        let leaves = tree_leaves(4);
        let root = mth(&leaves);
        let origin = "runner.tlog";
        let message = checkpoint_message(origin, 4, &root);
        let sig = sign_raw(SigAlg::Ed25519, ED1_PRIVATE_PEM, message.as_bytes());
        let key = TrustedKey::from_ed25519_pem("tlog", ED1_PUBLIC_PEM).unwrap();
        verify_signed_checkpoint(
            std::slice::from_ref(&key),
            origin,
            4,
            &root,
            "tlog",
            &encode_standard(&sig),
        )
        .unwrap();
        assert!(verify_signed_checkpoint(
            std::slice::from_ref(&key),
            "other.tlog",
            4,
            &root,
            "tlog",
            &encode_standard(&sig)
        )
        .is_err());
        assert!(verify_signed_checkpoint(
            std::slice::from_ref(&key),
            origin,
            5,
            &root,
            "tlog",
            &encode_standard(&sig)
        )
        .is_err());
        let mut tampered_root = root;
        tampered_root[0] ^= 0x01;
        assert!(verify_signed_checkpoint(
            &[key],
            origin,
            4,
            &tampered_root,
            "tlog",
            &encode_standard(&sig)
        )
        .is_err());
        let mut verifier = verifier(Vec::new());
        verifier.tlog_keys = vec![TrustedKey::from_ed25519_pem("tlog", ED1_PUBLIC_PEM).unwrap()];
        verifier
            .verify_checkpoint(origin, 4, &root, "tlog", &encode_standard(&sig))
            .unwrap();
    }
}

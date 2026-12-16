//! In-toto Statement v1 / SLSA Provenance v1, signed as a DSSE
//! envelope with HMAC-SHA256. No new signature crate: `hmac`,
//! `sha2`, and `base64` only.

use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;

use crate::control_plane::auth::Claims;

type HmacSha256 = Hmac<Sha256>;

const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
const PREDICATE_TYPE: &str = "https://slsa.dev/provenance/v1";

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditLog;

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
}

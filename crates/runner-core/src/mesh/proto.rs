//! WAN peer message protocol: job dispatch over Noise-encrypted UDP.
//!
//! Messages ride inside boringtun sessions wrapped in a framing-only
//! IPv4 header — boringtun rejects non-IP inner bytes (`InvalidPacket`),
//! so `wrap_ipv4` prepends a minimal 20-byte header (10.9.x overlay
//! addresses, protocol 253 experimental) that `unwrap_ipv4` strips.
//! The header is never routed; it exists only to satisfy the WG data
//! path. `JoinAnnounce` alone travels plaintext (no session exists yet).

use serde::{Deserialize, Serialize};

/// Protocol tag carried by every message (wire-compat sentinel).
pub const PROTO_TAG: &str = "wan1";
/// IPv4 protocol number for framed payloads (experimental use).
pub const FRAME_PROTO: u8 = 253;
/// Framing-only overlay addresses (match the `10.9.0.0/24` convention
/// printed by `runner join`; never routed).
pub const FRAME_SRC: [u8; 4] = [10, 9, 0, 1];
pub const FRAME_DST: [u8; 4] = [10, 9, 0, 2];
/// Minimal IPv4 header length (no options).
pub const FRAME_HEADER_LEN: usize = 20;
/// Maximum JSON payload per datagram (single-datagram messages only;
/// larger offers fail closed rather than fragmenting).
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024;

/// Physical vs burst provenance of a mesh node. Own hardware
/// consumes a license slot; managed burst nodes are exempt from
/// the personal 5-PC cap.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeOrigin {
    /// A physical PC (default for pre-L2 records).
    #[default]
    OwnHardware,
    /// A provider burst VM (fixed-host or cloud).
    ManagedCloud,
}

impl NodeOrigin {
    /// Parse the `runner join --origin` value.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "own-hardware" | "own_hardware" | "hardware" => Ok(Self::OwnHardware),
            "managed-cloud" | "managed_cloud" | "cloud" => Ok(Self::ManagedCloud),
            other => Err(format!(
                "origin must be own-hardware or managed-cloud, got {other:?}"
            )),
        }
    }

    /// Stable CLI spelling.
    pub fn name(self) -> &'static str {
        match self {
            Self::OwnHardware => "own-hardware",
            Self::ManagedCloud => "managed-cloud",
        }
    }

    /// `true` for the default, for `skip_serializing_if` (old
    /// wire bytes and configs omit the key entirely).
    pub fn is_own_hardware(origin: &NodeOrigin) -> bool {
        matches!(origin, NodeOrigin::OwnHardware)
    }
}

/// Join request (plaintext UDP): proves invitation, publishes identity.
/// `reflexive` (STUN-discovered public mapping) and `lan` (reachable
/// LAN address) are v1.6.0 NAT-traversal candidates, optional so older
/// peers still parse; older coordinators reject v1.6.0 announces
/// (`deny_unknown_fields`), so wire compat is one-directional by design.
/// `host_id` / `node_origin` follow the same rule: new coordinators
/// default them for old peers; old coordinators reject new announces.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinAnnounce {
    pub proto: String,
    pub node_id: String,
    pub pubkey_b64: String,
    pub token: String,
    pub listen_port: u16,
    pub max_cores: u32,
    pub max_ram_mb: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_vram_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reflexive: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan: Option<String>,
    /// Stable physical-host id for 5-PC slot dedup (`--attach-host`
    /// override or the OS machine id; absent on old announces,
    /// which key by `node_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    /// Burst nodes announce [`NodeOrigin::ManagedCloud`] (exempt
    /// from the personal cap); everything else is own hardware.
    #[serde(default, skip_serializing_if = "NodeOrigin::is_own_hardware")]
    pub node_origin: NodeOrigin,
}

/// Join acceptance (encrypted, coordinator → peer, sent once per
/// session establishment): proves liveness and publishes the
/// coordinator's own reflexive address for diagnostics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinAccept {
    pub proto: String,
    pub accepted: bool,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reflexive: Option<String>,
}

/// One job offered for remote execution (encrypted). `repo` is the
/// v1.7.0 `owner/name` scope for the peer's cache namespace, optional
/// so older coordinators still parse; older peers reject v1.7.0 offers
/// (`deny_unknown_fields`), so wire compat is one-directional by
/// design — upgrade peers before relying on scoped WAN cache.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobOffer {
    pub proto: String,
    pub provider: String,
    pub job_id: u64,
    pub run_id: u64,
    pub name: String,
    pub labels: Vec<String>,
    pub jit_blob: String,
    pub worker_version: String,
    pub timeout_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
}

/// Immediate accept/reject for an offer (encrypted).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobAccept {
    pub proto: String,
    pub job_id: u64,
    pub accepted: bool,
    pub reason: String,
}

/// Final outcome (encrypted; the worker reports logs to GitHub itself,
/// so only completion status crosses the mesh).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobResult {
    pub proto: String,
    pub provider: String,
    pub job_id: u64,
    pub exit_code: Option<i32>,
    pub killed: bool,
}

/// Any wire message; the `kind` tag makes parsing unambiguous.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum PeerMessage {
    JoinAnnounce(JoinAnnounce),
    JoinAccept(JoinAccept),
    JobOffer(JobOffer),
    JobAccept(JobAccept),
    JobResult(JobResult),
}

/// Prepend the framing-only IPv4 header (version 4, IHL 5, exact total
/// length, protocol 253). boringtun checks only nibble + minimum size +
/// length bound — no checksum — so this passes validation untouched.
pub(crate) fn wrap_ipv4(payload: &[u8]) -> Vec<u8> {
    let total = FRAME_HEADER_LEN + payload.len();
    let mut frame = vec![0u8; total];
    frame[0] = 0x45;
    frame[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    frame[8] = 64; // TTL (never routed; nonzero for well-formedness)
    frame[9] = FRAME_PROTO;
    frame[12..16].copy_from_slice(&FRAME_SRC);
    frame[16..20].copy_from_slice(&FRAME_DST);
    frame[FRAME_HEADER_LEN..].copy_from_slice(payload);
    frame
}

/// Strip and strictly validate the framing header.
pub fn unwrap_ipv4(frame: &[u8]) -> Result<Vec<u8>, String> {
    if frame.len() < FRAME_HEADER_LEN {
        return Err(format!("frame too short: {} bytes", frame.len()));
    }
    if frame[0] != 0x45 {
        return Err("frame is not a v4/IHL5 header".to_string());
    }
    if frame[9] != FRAME_PROTO {
        return Err(format!("unexpected frame protocol {}", frame[9]));
    }
    let total = u16::from_be_bytes([frame[2], frame[3]]) as usize;
    if total != frame.len() {
        return Err(format!(
            "frame length mismatch: header says {total}, got {}",
            frame.len()
        ));
    }
    Ok(frame[FRAME_HEADER_LEN..].to_vec())
}

/// Serialize + frame one message, enforcing the size cap.
pub fn encode_message(msg: &PeerMessage) -> Result<Vec<u8>, String> {
    let json = serde_json::to_vec(msg).map_err(|e| format!("encode peer message: {e}"))?;
    if json.len() > MAX_MESSAGE_BYTES {
        return Err(format!(
            "peer message too large: {} bytes (max {MAX_MESSAGE_BYTES})",
            json.len()
        ));
    }
    Ok(wrap_ipv4(&json))
}

/// Serialize one message as plaintext JSON (join-announce path only:
/// no session exists yet, so framing is skipped and the datagram is
/// recognized by its leading `{`).
pub fn encode_plaintext(msg: &PeerMessage) -> Result<Vec<u8>, String> {
    match msg {
        PeerMessage::JoinAnnounce(_) => {}
        other => {
            return Err(format!(
                "only JoinAnnounce may travel plaintext, got {other:?}"
            ))
        }
    }
    let json = serde_json::to_vec(msg).map_err(|e| format!("encode peer message: {e}"))?;
    if json.len() > MAX_MESSAGE_BYTES {
        return Err(format!(
            "peer message too large: {} bytes (max {MAX_MESSAGE_BYTES})",
            json.len()
        ));
    }
    Ok(json)
}

/// Parse one framed message.
pub fn decode_message(frame: &[u8]) -> Result<PeerMessage, String> {
    let payload = unwrap_ipv4(frame)?;
    serde_json::from_slice(&payload).map_err(|e| format!("decode peer message: {e}"))
}

/// Parse one plaintext datagram (must be a join-announce).
pub fn decode_plaintext(datagram: &[u8]) -> Result<JoinAnnounce, String> {
    if datagram.first() != Some(&b'{') {
        return Err("plaintext datagram is not JSON".to_string());
    }
    match serde_json::from_slice::<PeerMessage>(datagram)
        .map_err(|e| format!("decode peer message: {e}"))?
    {
        PeerMessage::JoinAnnounce(announce) => Ok(announce),
        other => Err(format!(
            "only JoinAnnounce may travel plaintext, got {other:?}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_offer() -> PeerMessage {
        PeerMessage::JobOffer(JobOffer {
            proto: PROTO_TAG.to_string(),
            provider: "github".to_string(),
            job_id: 7,
            run_id: 100,
            name: "wan-job".to_string(),
            labels: vec!["self-hosted".to_string()],
            jit_blob: "BLOB".to_string(),
            worker_version: "2.338.2".to_string(),
            timeout_secs: 60,
            repo: Some("acme/web".to_string()),
        })
    }

    #[test]
    fn framing_round_trips_and_validates_strictly() {
        let frame = wrap_ipv4(b"hello");
        assert_eq!(frame[0], 0x45);
        assert_eq!(frame[9], FRAME_PROTO);
        assert_eq!(unwrap_ipv4(&frame).unwrap(), b"hello");

        assert!(unwrap_ipv4(&frame[..10]).is_err());
        let mut bad_nibble = frame.clone();
        bad_nibble[0] = 0x60;
        assert!(unwrap_ipv4(&bad_nibble).is_err());
        let mut bad_proto = frame.clone();
        bad_proto[9] = 6;
        assert!(unwrap_ipv4(&bad_proto).is_err());
        let mut bad_len = frame.clone();
        bad_len[2..4].copy_from_slice(&9999u16.to_be_bytes());
        assert!(unwrap_ipv4(&bad_len).is_err());
    }

    #[test]
    fn messages_round_trip_with_kind_tags() {
        let msg = sample_offer();
        let frame = encode_message(&msg).unwrap();
        assert_eq!(decode_message(&frame).unwrap(), msg);

        let announce = PeerMessage::JoinAnnounce(JoinAnnounce {
            proto: PROTO_TAG.to_string(),
            node_id: "bob".to_string(),
            pubkey_b64: "KEY".to_string(),
            token: "runner1.e30.sig".to_string(),
            listen_port: 40001,
            max_cores: 4,
            max_ram_mb: 8192,
            max_vram_mb: Some(24576),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
            reflexive: Some("198.51.100.7:45001".to_string()),
            lan: Some("192.168.1.10:40001".to_string()),
            host_id: Some("host-1".to_string()),
            node_origin: NodeOrigin::OwnHardware,
        });
        let plain = encode_plaintext(&announce).unwrap();
        assert_eq!(plain[0], b'{');
        let decoded = decode_plaintext(&plain).unwrap();
        assert_eq!(decoded.node_id, "bob");
        assert_eq!(decoded.reflexive.as_deref(), Some("198.51.100.7:45001"));
        assert_eq!(decoded.lan.as_deref(), Some("192.168.1.10:40001"));

        // Unknown fields and wrong plaintext kinds fail loudly.
        assert!(decode_plaintext(b"{\"kind\":\"JobOffer\"}").is_err());
        assert!(encode_plaintext(&msg).is_err());
        assert!(decode_plaintext(b"not json").is_err());
    }

    #[test]
    fn v14_announce_without_candidates_still_parses() {
        // A pre-v1.6.0 announce (no reflexive/lan keys) must parse with
        // both candidates defaulting to None.
        let old = br#"{"kind":"JoinAnnounce","proto":"wan1","node_id":"bob","pubkey_b64":"KEY","token":"runner1.e30.sig","listen_port":40001,"max_cores":4,"max_ram_mb":8192}"#;
        let decoded = decode_plaintext(old).unwrap();
        assert_eq!(decoded.node_id, "bob");
        assert_eq!(decoded.reflexive, None);
        assert_eq!(decoded.lan, None);

        // Serializing without candidates omits the keys entirely (old
        // coordinators accept these announces byte-for-byte).
        let plain = encode_plaintext(&PeerMessage::JoinAnnounce(decoded)).unwrap();
        let text = String::from_utf8(plain).unwrap();
        assert!(!text.contains("reflexive"), "{text}");
        assert!(!text.contains("\"lan\""), "{text}");
    }

    #[test]
    fn v18_announce_without_vram_caps_still_parses() {
        // A pre-v2.18.0 announce (no vram/capability keys) must parse
        // with both defaulting empty.
        let old = br#"{"kind":"JoinAnnounce","proto":"wan1","node_id":"bob","pubkey_b64":"KEY","token":"runner1.e30.sig","listen_port":40001,"max_cores":4,"max_ram_mb":8192}"#;
        let decoded = decode_plaintext(old).unwrap();
        assert_eq!(decoded.max_vram_mb, None);
        assert!(decoded.capabilities.is_empty());

        // Serializing without them omits the keys entirely (old
        // coordinators accept these announces byte-for-byte; set
        // values are one-directional by design, like reflexive/lan).
        let plain = encode_plaintext(&PeerMessage::JoinAnnounce(decoded)).unwrap();
        let text = String::from_utf8(plain).unwrap();
        assert!(!text.contains("vram"), "{text}");
        assert!(!text.contains("capabilities"), "{text}");

        // Set values round-trip through the wire encoding.
        let full = PeerMessage::JoinAnnounce(JoinAnnounce {
            proto: PROTO_TAG.to_string(),
            node_id: "gpu1".to_string(),
            pubkey_b64: "KEY".to_string(),
            token: "runner1.e30.sig".to_string(),
            listen_port: 40001,
            max_cores: 16,
            max_ram_mb: 65536,
            max_vram_mb: Some(24576),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
            reflexive: None,
            lan: None,
            host_id: None,
            node_origin: NodeOrigin::ManagedCloud,
        });
        let bytes = encode_plaintext(&full).unwrap();
        let back = decode_plaintext(&bytes).unwrap();
        assert_eq!(back.max_vram_mb, Some(24576));
        assert_eq!(
            back.capabilities,
            vec!["gpu".to_string(), "cuda".to_string()]
        );
    }

    #[test]
    fn join_accept_round_trips_encrypted_only() {
        let accept = PeerMessage::JoinAccept(JoinAccept {
            proto: PROTO_TAG.to_string(),
            accepted: true,
            reason: String::new(),
            reflexive: Some("203.0.113.9:40000".to_string()),
        });
        let frame = encode_message(&accept).unwrap();
        assert_eq!(decode_message(&frame).unwrap(), accept);
        // Never plaintext: only JoinAnnounce may skip the session.
        assert!(encode_plaintext(&accept).is_err());
    }

    #[test]
    fn v16_offer_without_repo_still_parses() {
        // A pre-v1.7.0 offer (no repo key) parses with repo None;
        // serializing it omits the key (old peers accept it as-is).
        let msg = sample_offer();
        let frame = encode_message(&msg).unwrap();
        let decoded = decode_message(&frame).unwrap();
        assert_eq!(decoded, msg);
        let PeerMessage::JobOffer(offer) = decoded else {
            panic!("test setup");
        };
        assert_eq!(offer.repo.as_deref(), Some("acme/web"));
        let mut legacy = offer.clone();
        legacy.repo = None;
        let json = serde_json::to_vec(&PeerMessage::JobOffer(legacy.clone())).unwrap();
        let text = String::from_utf8(json).unwrap();
        assert!(!text.contains("\"repo\""), "{text}");
        let back: PeerMessage = serde_json::from_slice(text.as_bytes()).unwrap();
        assert_eq!(back, PeerMessage::JobOffer(legacy));
    }

    #[test]
    fn oversized_messages_fail_closed() {
        let mut big = sample_offer();
        let PeerMessage::JobOffer(ref mut offer) = big else {
            panic!("test setup");
        };
        offer.jit_blob = "x".repeat(MAX_MESSAGE_BYTES + 1);
        let err = encode_message(&big).unwrap_err();
        assert!(err.contains("too large"), "{err}");
    }

    #[test]
    fn node_origin_parses_cli_spellings() {
        assert_eq!(
            NodeOrigin::parse("own-hardware").unwrap(),
            NodeOrigin::OwnHardware
        );
        assert_eq!(
            NodeOrigin::parse("managed-cloud").unwrap(),
            NodeOrigin::ManagedCloud
        );
        assert_eq!(
            NodeOrigin::parse("CLOUD").unwrap(),
            NodeOrigin::ManagedCloud
        );
        assert_eq!(NodeOrigin::OwnHardware.name(), "own-hardware");
        assert_eq!(NodeOrigin::ManagedCloud.name(), "managed-cloud");
        assert_eq!(NodeOrigin::default(), NodeOrigin::OwnHardware);
        assert!(NodeOrigin::parse("planet").is_err());
    }

    #[test]
    fn pre_l2_announce_defaults_identity_and_omits_keys() {
        // Old wire bytes (no host_id/node_origin keys) parse with
        // node-keyed hardware defaults.
        let old = br#"{"kind":"JoinAnnounce","proto":"wan1","node_id":"bob","pubkey_b64":"KEY","token":"runner1.e30.sig","listen_port":40001,"max_cores":4,"max_ram_mb":8192}"#;
        let decoded = decode_plaintext(old).unwrap();
        assert_eq!(decoded.host_id, None);
        assert_eq!(decoded.node_origin, NodeOrigin::OwnHardware);
        // Serializing defaults omits the keys entirely.
        let plain = encode_plaintext(&PeerMessage::JoinAnnounce(decoded)).unwrap();
        let text = String::from_utf8(plain).unwrap();
        assert!(!text.contains("host_id"), "{text}");
        assert!(!text.contains("node_origin"), "{text}");
        // Set values ride the wire and round-trip.
        let mut full: JoinAnnounce = serde_json::from_str(
            r#"{"proto":"wan1","node_id":"gpu1","pubkey_b64":"KEY","token":"t","listen_port":40001,"max_cores":16,"max_ram_mb":65536}"#,
        )
        .unwrap();
        full.host_id = Some("host-h".to_string());
        full.node_origin = NodeOrigin::ManagedCloud;
        let bytes = encode_plaintext(&PeerMessage::JoinAnnounce(full)).unwrap();
        let back = decode_plaintext(&bytes).unwrap();
        assert_eq!(back.host_id.as_deref(), Some("host-h"));
        assert_eq!(back.node_origin, NodeOrigin::ManagedCloud);
    }
}

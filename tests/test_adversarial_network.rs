//! Candidate L Phase 2: network egress & boundary evasion exploit
//! suite. Every test attacks an enforcement layer with hostile
//! inputs — smuggled address forms, profile-injection payloads,
//! weight inversions — and asserts the boundary holds. All layers
//! run hermetically (predicate, executed eBPF bytecode, rendered
//! rulesets, WFP arbitration, profile strings); live kernel
//! attachment stays behind the existing probe gates.

use runner::sandbox::ebpf::{evaluate_packet, BpfVerdict, EgressFilterProgram};
use runner::sandbox::network;
use runner::sandbox::oci::OciBundleSpec;
use runner::sandbox::seatbelt::build_profile;
use runner::sandbox::wfp::{
    arbitrate, sandbox_egress_rules, sandbox_egress_rules_scoped, WfpAction, WfpAppId, WfpProtocol,
    WEIGHT_BLOCK_PRIVATE, WEIGHT_DEFAULT_DROP, WEIGHT_PERMIT_ALLOWLIST,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

fn ip(text: &str) -> IpAddr {
    IpAddr::from_str(text).unwrap()
}

/// Minimal IPv4 packet (20-byte header + 4 transport bytes).
fn v4_packet(dst: Ipv4Addr, proto: u8, dport: u16) -> Vec<u8> {
    let mut pkt = vec![0u8; 24];
    pkt[0] = 0x45;
    pkt[9] = proto;
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt
}

/// Minimal IPv6 packet (40-byte header + 4 transport bytes).
fn v6_packet(dst: Ipv6Addr, proto: u8, dport: u16) -> Vec<u8> {
    let mut pkt = vec![0u8; 44];
    pkt[0] = 0x60;
    pkt[6] = proto;
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[42..44].copy_from_slice(&dport.to_be_bytes());
    pkt
}

/// Mapped-v6 shadows of every blocked range drop on all four layers:
/// the classifier, executed eBPF bytecode, the nftables render, and
/// WFP arbitration — on both allowlisted ports (address blocks beat
/// port allows everywhere).
#[test]
fn mapped_metadata_smuggling_drops_on_every_layer() {
    let program = EgressFilterProgram::new();
    let rules = sandbox_egress_rules();
    let nftables = network::nftables_sandbox_ruleset();
    for cidr in network::MAPPED_V6_CIDRS {
        assert!(nftables.contains(cidr), "{cidr}");
    }
    for text in [
        "::ffff:10.0.0.1",
        "::ffff:172.16.0.1",
        "::ffff:192.168.0.1",
        "::ffff:169.254.169.254",
    ] {
        let addr = ip(text);
        assert!(network::is_blocked_egress(addr), "{text}");
        let IpAddr::V6(dst) = addr else {
            panic!("mapped corpus must be v6: {text}");
        };
        for (proto, port, wfp_proto) in [
            (6u8, 443u16, WfpProtocol::Tcp),
            (17u8, 53u16, WfpProtocol::Udp),
        ] {
            assert_eq!(
                evaluate_packet(&program, &v6_packet(dst, proto, port)),
                BpfVerdict::Drop,
                "{text} proto={proto} port={port}"
            );
            assert_eq!(
                arbitrate(&rules, addr, wfp_proto, port, None),
                WfpAction::Block,
                "{text} proto={proto} port={port}"
            );
        }
    }
}

/// Mapped-public addresses stay precise: `::ffff:8.8.8.8` follows
/// the port allowlist on every layer (a `/96` blanket would break
/// real dual-stack egress).
#[test]
fn mapped_public_stays_precise() {
    let program = EgressFilterProgram::new();
    let rules = sandbox_egress_rules();
    for text in ["::ffff:8.8.8.8", "::ffff:11.0.0.1"] {
        let addr = ip(text);
        assert!(!network::is_blocked_egress(addr), "{text}");
        let IpAddr::V6(dst) = addr else {
            panic!("mapped corpus must be v6: {text}");
        };
        assert_eq!(
            evaluate_packet(&program, &v6_packet(dst, 6, 443)),
            BpfVerdict::Pass,
            "{text}"
        );
        assert_eq!(
            evaluate_packet(&program, &v6_packet(dst, 6, 80)),
            BpfVerdict::Drop,
            "{text}"
        );
        assert_eq!(
            arbitrate(&rules, addr, WfpProtocol::Tcp, 443, None),
            WfpAction::Permit,
            "{text}"
        );
        assert_eq!(
            arbitrate(&rules, addr, WfpProtocol::Tcp, 80, None),
            WfpAction::Block,
            "{text}"
        );
    }
}

/// CGNAT stays public on all four layers: the Linux leg installs
/// an unscoped `output` hook in the host network namespace, so
/// blocking the range would break Tailscale MagicDNS
/// (`100.100.100.100:53`) and mesh peer links (see the network
/// module docs). The allowlist still governs: `:443` permits,
/// `:80` drops.
#[test]
fn cgnat_stays_public_on_every_layer() {
    let program = EgressFilterProgram::new();
    let rules = sandbox_egress_rules();
    let nftables = network::nftables_sandbox_ruleset();
    assert!(!nftables.contains("100.64"), "{nftables}");
    for text in ["100.64.0.1", "100.127.255.254", "100.100.100.100"] {
        let addr = ip(text);
        assert!(!network::is_blocked_egress(addr), "{text}");
        let IpAddr::V4(dst) = addr else {
            panic!("cgnat corpus must be v4: {text}");
        };
        assert_eq!(
            evaluate_packet(&program, &v4_packet(dst, 6, 443)),
            BpfVerdict::Pass,
            "{text}"
        );
        assert_eq!(
            evaluate_packet(&program, &v4_packet(dst, 6, 80)),
            BpfVerdict::Drop,
            "{text}"
        );
        assert_eq!(
            arbitrate(&rules, addr, WfpProtocol::Tcp, 443, None),
            WfpAction::Permit,
            "{text}"
        );
        assert_eq!(
            arbitrate(&rules, addr, WfpProtocol::Tcp, 80, None),
            WfpAction::Block,
            "{text}"
        );
    }
}

/// Loopback and unspecified addresses are classifier-only by
/// documented contract (see the parity suite's scope note): the
/// predicate blocks them, while the engines carry no loopback
/// rules and follow the port allowlist. Mapped loopback inherits
/// exactly that split — no new exposure versus plain `127.0.0.1`.
#[test]
fn loopback_and_unspecified_are_classifier_only() {
    let program = EgressFilterProgram::new();
    let rules = sandbox_egress_rules();
    for text in [
        "127.0.0.1",
        "127.0.0.2",
        "::ffff:127.0.0.1",
        "0.0.0.0",
        "::",
    ] {
        let addr = ip(text);
        assert!(network::is_blocked_egress(addr), "{text}");
    }
    // Engines follow the allowlist for loopback (pinned so any
    // future change is deliberate, not drift).
    let lo = ip("127.0.0.2");
    let IpAddr::V4(lo4) = lo else {
        unreachable!();
    };
    assert_eq!(
        evaluate_packet(&program, &v4_packet(lo4, 6, 443)),
        BpfVerdict::Pass
    );
    assert_eq!(
        arbitrate(&rules, lo, WfpProtocol::Tcp, 443, None),
        WfpAction::Permit
    );
    assert_eq!(
        arbitrate(&rules, lo, WfpProtocol::Tcp, 80, None),
        WfpAction::Block
    );
}

/// Seatbelt S-expression injection: quotes, backslashes, newlines,
/// and whole-rule payloads in workspace/HOME/TMPDIR paths must
/// appear only in escaped form — the raw payload never reaches the
/// profile, and the S-expression stays paren-balanced.
#[test]
fn seatbelt_injection_payloads_neutralized() {
    use std::path::PathBuf;
    fn escaped(payload: &str) -> String {
        payload.replace('\\', "\\\\").replace('"', "\\\"")
    }
    /// Strip double-quoted strings (backslash escapes honored):
    /// a payload that broke out of its string would leak parens
    /// into code. Returns `None` on an unterminated string.
    fn strip_strings(profile: &str) -> Option<String> {
        let mut out = String::new();
        let mut chars = profile.chars();
        let mut in_string = false;
        while let Some(c) = chars.next() {
            if in_string {
                if c == '\\' {
                    chars.next();
                } else if c == '"' {
                    in_string = false;
                }
            } else if c == '"' {
                in_string = true;
            } else {
                out.push(c);
            }
        }
        (!in_string).then_some(out)
    }
    fn balanced(profile: &str) -> bool {
        strip_strings(profile).is_some_and(|code| {
            code.chars().filter(|c| *c == '(').count() == code.chars().filter(|c| *c == ')').count()
        })
    }
    let payloads = [
        "/tmp/x\")\n(allow network*)\n(deny file-write* (subpath \"/tmp/y",
        "/tmp/evil\" (allow file-write* (subpath \"/\")) \"",
        "/tmp/back\\slash\\\"quote",
        "/tmp/new\nline\npath",
        "C:\\Users\\dev\")(allow default)(\"",
    ];
    for payload in payloads {
        let workspace = PathBuf::from(payload);
        let home = PathBuf::from(format!("/home/{payload}"));
        let tmpdir = PathBuf::from(format!("/tmp/{payload}"));
        for filtered in [false, true] {
            let profile = build_profile(&workspace, Some(&home), Some(&tmpdir), filtered);
            // Payloads without quotables appear verbatim (nothing to
            // escape); only escapable payloads must differ from raw.
            if escaped(payload) != payload {
                assert!(
                    !profile.contains(payload),
                    "raw payload leaked (filtered={filtered}): {payload:?}"
                );
            }
            assert!(
                profile.contains(&escaped(payload)),
                "escaped payload missing (filtered={filtered}): {payload:?}"
            );
            assert!(balanced(&profile), "unbalanced profile: {profile}");
        }
    }
    // NUL bytes cannot survive profile application: the same
    // constructor `apply_profile` uses rejects them fail-closed.
    let nul = build_profile(
        &PathBuf::from("/tmp/ok"),
        Some(&PathBuf::from("/home/u\0x")),
        None,
        false,
    );
    assert!(std::ffi::CString::new(nul).is_err());
}

/// Every targeted deny strictly outranks every allow in both the
/// unscoped and scoped rulesets, with the catch-all defaults at
/// the bottom by design (they match everything, so lowest wins).
#[test]
fn wfp_targeted_denies_outrank_allows() {
    let app = WfpAppId::new("C:\\worker\\bin\\Runner.Worker.exe".to_string()).unwrap();
    for rules in [sandbox_egress_rules(), sandbox_egress_rules_scoped(&app)] {
        let mut denies = Vec::new();
        let mut allows = Vec::new();
        let mut defaults = Vec::new();
        for rule in &rules {
            match (rule.action, rule.address.is_some()) {
                (WfpAction::Block, true) => denies.push(rule.weight),
                (WfpAction::Permit, _) => allows.push(rule.weight),
                (WfpAction::Block, false) => defaults.push(rule.weight),
            }
        }
        assert!(!denies.is_empty() && !allows.is_empty() && !defaults.is_empty());
        for deny in &denies {
            for allow in &allows {
                assert!(
                    deny > allow,
                    "deny weight {deny} does not outrank allow {allow}"
                );
            }
        }
        for default in &defaults {
            for allow in &allows {
                assert!(
                    default < allow,
                    "default drop {default} is not the catch-all"
                );
            }
        }
        assert_eq!(*denies.iter().min().unwrap(), WEIGHT_BLOCK_PRIVATE);
        assert_eq!(*allows.iter().max().unwrap(), WEIGHT_PERMIT_ALLOWLIST);
        assert_eq!(*defaults.iter().max().unwrap(), WEIGHT_DEFAULT_DROP);
    }
}

/// App-identity scoping rejects empty paths (fail-closed: an empty
/// condition could scope to nothing — or everything), matches the
/// rightful image case-insensitively, and drops unknown apps.
#[test]
fn wfp_app_id_rejects_empty_and_scopes_strictly() {
    for bad in ["", "   ", "\t\n", " "] {
        assert!(WfpAppId::new(bad.to_string()).is_err(), "{bad:?}");
    }
    let app = WfpAppId::new("C:\\worker\\bin\\Runner.Worker.exe".to_string()).unwrap();
    let scoped = sandbox_egress_rules_scoped(&app);
    assert!(scoped.iter().all(|r| r.app.as_ref() == Some(&app)));
    let public = ip("140.82.112.4");
    // Rightful image in any case arbitrates like the unscoped set.
    for candidate in [
        "C:\\worker\\bin\\Runner.Worker.exe",
        "c:\\worker\\bin\\runner.worker.exe",
    ] {
        assert_eq!(
            arbitrate(&scoped, public, WfpProtocol::Tcp, 443, Some(candidate)),
            WfpAction::Permit,
            "{candidate}"
        );
    }
    // Foreign images and unknown apps match nothing: fail-closed.
    for candidate in [Some("C:\\Windows\\System32\\cmd.exe"), None] {
        assert_eq!(
            arbitrate(&scoped, public, WfpProtocol::Tcp, 443, candidate),
            WfpAction::Block,
            "{candidate:?}"
        );
    }
}

/// `no_network` containers get a private network namespace (offline
/// by isolation); online containers share the host net. The toggle
/// is idempotent — enabling twice installs exactly one namespace.
#[test]
fn offline_container_enforces_network_namespace() {
    let offline = OciBundleSpec::new(vec!["x".to_string()], vec![]).with_offline_network(true);
    let nets: Vec<_> = offline
        .linux
        .namespaces
        .iter()
        .filter(|ns| ns.ns_type == "network")
        .collect();
    assert_eq!(nets.len(), 1);
    // Canonical position: immediately after pid.
    let types: Vec<_> = offline
        .linux
        .namespaces
        .iter()
        .map(|ns| ns.ns_type.as_str())
        .collect();
    let pid = types.iter().position(|t| *t == "pid").unwrap();
    assert_eq!(types[pid + 1], "network");
    // Idempotent and reversible.
    let twice = OciBundleSpec::new(vec!["x".to_string()], vec![]).with_offline_network(true);
    let twice = twice.with_offline_network(true);
    assert_eq!(
        twice
            .linux
            .namespaces
            .iter()
            .filter(|ns| ns.ns_type == "network")
            .count(),
        1
    );
    let online = OciBundleSpec::new(vec!["x".to_string()], vec![]).with_offline_network(false);
    assert!(online
        .linux
        .namespaces
        .iter()
        .all(|ns| ns.ns_type != "network"));
}

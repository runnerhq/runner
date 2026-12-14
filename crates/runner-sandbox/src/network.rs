//! Network boundary: block private/link-local egress from job sandboxes.
//!
//! Phase 4 enforcement is an nftables ruleset: drop RFC 1918, link-local,
//! ULA, and mapped-v6-shadow destinations; allow only DNS (UDP 53)
//! and public HTTPS (TCP 443); drop everything else. eBPF attachment at
//! the veth/TAP is the hardening follow-up for Tier-1 microVMs.
//!
//! CGNAT (`100.64.0.0/10`) is deliberately NOT blocked: the Linux leg
//! installs an unscoped `output` hook in the host network namespace,
//! which OCI pulls and host traffic share — dropping the range there
//! would break Tailscale MagicDNS (`100.100.100.100:53`) and mesh
//! peer links across the host. CGNAT blocking requires per-job netns
//! scoping (follow-up); until then the range stays public here.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// In-process eBPF egress program (no external `nftables` CLI needed).
pub use super::ebpf::EgressFilterProgram;

/// Reserved private ranges (RFC 1918).
pub const RFC1918_CIDRS: [&str; 3] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];
/// Link-local / cloud-metadata range.
pub const LINK_LOCAL_CIDR: &str = "169.254.0.0/16";
/// IPv6 unique-local range (RFC 4193 `fc00::/7`, covering both the
/// `fc00::/8` centrally-assigned and `fd00::/8` locally-assigned halves).
pub const ULA_CIDR: &str = "fc00::/7";
/// IPv4-mapped IPv6 shadows of every blocked v4 range (`::ffff:0:0/96`
/// plus the v4 prefix bits): without these, `::ffff:169.254.169.254`
/// reaches the cloud metadata endpoint through the v6 path while the
/// plain v4 address drops. Hex form (never dotted-quad tails) so the
/// nftables and WFP renderers parse identical CIDR grammar.
pub const MAPPED_V6_CIDRS: [&str; 4] = [
    "::ffff:a00:0/104",  // mapped 10.0.0.0/8
    "::ffff:ac10:0/108", // mapped 172.16.0.0/12
    "::ffff:c0a8:0/112", // mapped 192.168.0.0/16
    "::ffff:a9fe:0/112", // mapped 169.254.0.0/16
];
/// Allowed egress: DNS.
pub const ALLOW_DNS_PORT: u16 = 53;
/// Allowed egress: public HTTPS.
pub const ALLOW_HTTPS_PORT: u16 = 443;

/// True if the address falls in `10/8`, `172.16/12`, or `192.168/16`.
pub fn is_rfc1918(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || (o[0] == 172 && (o[1] & 0xf0) == 16) || (o[0] == 192 && o[1] == 168)
}

/// True for link-local `169.254/16` (also the cloud metadata endpoint).
pub fn is_link_local(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 169 && o[1] == 254
}

/// True for IPv6 unique-local `fc00::/7`.
pub fn is_ula(ip: Ipv6Addr) -> bool {
    (ip.octets()[0] & 0xfe) == 0xfc
}

/// True when outbound traffic to `ip` must be dropped. IPv4-mapped
/// IPv6 unwraps to its inner v4 address first: the mapped form is
/// the same destination on the wire, so `::ffff:169.254.169.254`
/// drops exactly like `169.254.169.254`.
pub fn is_blocked_egress(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(mapped) => is_blocked_v4(mapped),
            None => is_ula(v6) || v6.is_loopback() || v6.is_unspecified(),
        },
    }
}

/// The v4 verdict shared by plain and mapped-unwrapped addresses.
fn is_blocked_v4(v4: Ipv4Addr) -> bool {
    is_rfc1918(v4) || is_link_local(v4) || v4.is_loopback() || v4.is_unspecified()
}

/// Render nftables egress-drop rules for the sandbox output chain.
pub fn nftables_egress_rules() -> String {
    RFC1918_CIDRS
        .iter()
        .map(|cidr| format!("ip daddr {cidr} drop"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Declared network posture for a sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkProfile {
    /// No egress at all.
    Offline,
    /// Public DNS + HTTPS only (the shared egress contract).
    FilteredPublic,
    /// Filtered base plus a validated domain allowlist.
    DomainAllowlist(Vec<String>),
    /// No L3 interface: vsock-mux transport only (the
    /// persistent-microVM default; no host bridge is implied).
    PrivateVnet,
}

/// Selected enforcement backend for a resolved policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkBackend {
    /// Linux `nftables` output chain.
    Nftables,
    /// Linux in-process eBPF filter program.
    Ebpf,
    /// macOS Seatbelt profile fragment.
    Seatbelt,
    /// Windows Filtering Platform ALE filters.
    Wfp,
    /// No L3 at all: vsock-mux transport only.
    VsockMux,
    /// Nothing enforces: reachable only with `strict == false`,
    /// and the resolution says so out loud.
    Unenforced,
}

/// A validated, backend-bound network policy: the profile, the
/// enforcement backend selected for this host, the rendered
/// enforcement text, and whether kernel/hypervisor enforcement
/// actually backs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedNetworkPolicy {
    pub profile: NetworkProfile,
    pub backend: NetworkBackend,
    /// Rendered enforcement text (an `nftables` ruleset, an
    /// eBPF build summary, a Seatbelt fragment, or a WFP
    /// condition summary — empty when unenforced).
    pub ruleset: String,
    /// Canonical allowlist domains (`DomainAllowlist` only).
    pub domains: Vec<String>,
    /// Kernel/hypervisor enforcement backs this resolution.
    pub enforced: bool,
}

/// Resolve a declared profile against host capabilities into an
/// enforceable policy. Domain allowlists validate fail-closed
/// (wildcards and private/link-local/loopback literals refuse
/// under every strictness); `PrivateVnet` resolves to the
/// vsock-mux transport with no host bridge; every other profile
/// renders for the platform-primary backend (Linux `nftables`
/// then eBPF, macOS Seatbelt, Windows WFP). `strict == true`
/// refuses when no enforcement backend exists instead of
/// resolving `Unenforced`.
pub fn resolve_network_policy(
    profile: &NetworkProfile,
    caps: &crate::egress::HostCaps,
    strict: bool,
) -> Result<ResolvedNetworkPolicy, String> {
    let domains = match profile {
        NetworkProfile::DomainAllowlist(domains) => validate_allowlist_domains(domains)?,
        _ => Vec::new(),
    };
    if *profile == NetworkProfile::PrivateVnet {
        if strict && !caps.vsock_mux {
            return Err(
                "PrivateVnet needs the vsock mux transport, which this host lacks".to_string(),
            );
        }
        return Ok(ResolvedNetworkPolicy {
            profile: profile.clone(),
            backend: NetworkBackend::VsockMux,
            ruleset: "# private vnet: no L3 interface, vsock mux only (no host bridge)".to_string(),
            domains,
            enforced: caps.vsock_mux,
        });
    }
    let backend = select_backend(caps);
    let offline = *profile == NetworkProfile::Offline;
    let mut ruleset = match backend {
        NetworkBackend::Nftables if offline => nftables_offline_ruleset(),
        NetworkBackend::Nftables => nftables_sandbox_ruleset(),
        NetworkBackend::Ebpf => {
            let program = if offline {
                EgressFilterProgram::offline()
            } else {
                EgressFilterProgram::new()
            };
            program
                .to_instructions()
                .map_err(|e| format!("ebpf program invalid: {e}"))?;
            format!(
                "ebpf: {} blocked nets, ports {:?} (assembly validated)",
                program.blocked_v4.len(),
                program.allowed_ports,
            )
        }
        NetworkBackend::Seatbelt => crate::seatbelt::network_fragment(if offline {
            crate::seatbelt::SeatbeltEgress::Offline
        } else {
            crate::seatbelt::SeatbeltEgress::DnsHttps
        }),
        NetworkBackend::Wfp => {
            let rules = if offline {
                crate::wfp::offline_egress_rules()
            } else {
                crate::wfp::sandbox_egress_rules()
            };
            render_wfp_summary(&rules)
        }
        // `select_backend` never yields `VsockMux` (`PrivateVnet`
        // returns early); defend as unenforced if it ever does.
        NetworkBackend::VsockMux | NetworkBackend::Unenforced => String::new(),
    };
    if !domains.is_empty() {
        if !ruleset.is_empty() && !ruleset.ends_with('\n') {
            ruleset.push('\n');
        }
        ruleset.push_str(&format!(
            "# allowlist domains (DNS-resolution enforcement is not attached): {}\n",
            domains.join(", ")
        ));
    }
    let enforced = !matches!(
        backend,
        NetworkBackend::Unenforced | NetworkBackend::VsockMux
    );
    if strict && !enforced {
        return Err(format!(
            "{profile:?} needs kernel enforcement, but this host has none \
             (nftables/ebpf/seatbelt/wfp all missing)"
        ));
    }
    if !enforced {
        eprintln!("runner: network {profile:?} is UNENFORCED on this host (strict=false)");
    }
    Ok(ResolvedNetworkPolicy {
        profile: profile.clone(),
        backend,
        ruleset,
        domains,
        enforced,
    })
}

/// Platform-primary backend selection: Linux prefers `nftables`,
/// then the in-process eBPF program; macOS takes Seatbelt;
/// Windows takes WFP. Anything else is `Unenforced` (the
/// `netns` leg is sensed for the per-job-netns follow-up and
/// does not select a backend today).
#[cfg(target_os = "linux")]
fn select_backend(caps: &crate::egress::HostCaps) -> NetworkBackend {
    if caps.nftables {
        NetworkBackend::Nftables
    } else if caps.cgroup_ebpf {
        NetworkBackend::Ebpf
    } else {
        NetworkBackend::Unenforced
    }
}

/// Platform-primary backend selection (see the Linux leg).
#[cfg(target_os = "macos")]
fn select_backend(caps: &crate::egress::HostCaps) -> NetworkBackend {
    if caps.seatbelt {
        NetworkBackend::Seatbelt
    } else {
        NetworkBackend::Unenforced
    }
}

/// Platform-primary backend selection (see the Linux leg).
#[cfg(windows)]
fn select_backend(caps: &crate::egress::HostCaps) -> NetworkBackend {
    if caps.wfp {
        NetworkBackend::Wfp
    } else {
        NetworkBackend::Unenforced
    }
}

/// Platform-primary backend selection (see the Linux leg).
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn select_backend(_caps: &crate::egress::HostCaps) -> NetworkBackend {
    NetworkBackend::Unenforced
}

/// One-line-per-rule WFP summary with lowered native condition
/// plans (see [`crate::wfp::plan_conditions`]).
fn render_wfp_summary(rules: &[crate::wfp::WfpFilterRule]) -> String {
    let mut out = format!("wfp: {} rules", rules.len());
    for rule in rules {
        let plans = crate::wfp::plan_conditions(rule);
        out.push_str(&format!("\n- {} [{:?}]: {plans:?}", rule.name, rule.action));
    }
    out
}

/// Validate allowlist entries fail-closed: no wildcards, no
/// private/RFC1918/link-local/loopback literals, strict domain
/// syntax (lowercased, dot-separated labels). Returns the
/// canonical sorted-deduped list.
pub fn validate_allowlist_domains(domains: &[String]) -> Result<Vec<String>, String> {
    if domains.is_empty() {
        return Err("DomainAllowlist needs at least one domain".to_string());
    }
    let mut canonical = Vec::with_capacity(domains.len());
    for domain in domains {
        let trimmed = domain.trim();
        if trimmed.is_empty() {
            return Err("DomainAllowlist carries an empty domain".to_string());
        }
        if trimmed.contains('*') {
            return Err(format!("DomainAllowlist rejects wildcards: {trimmed:?}"));
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            if is_blocked_egress(ip) {
                return Err(format!(
                    "DomainAllowlist rejects private/link-local/loopback literals: {trimmed:?}"
                ));
            }
            canonical.push(trimmed.to_string());
            continue;
        }
        validate_domain_syntax(trimmed)?;
        canonical.push(trimmed.to_ascii_lowercase());
    }
    canonical.sort();
    canonical.dedup();
    Ok(canonical)
}

/// Strict domain syntax: `1..=253` chars, dot-separated labels
/// of `1..=63` ASCII alphanumerics/hyphens (no leading or
/// trailing hyphens), at least two labels. Single-label names
/// refuse: `localhost` and intranet stubs would punch loopback.
fn validate_domain_syntax(domain: &str) -> Result<(), String> {
    if domain.is_empty() || domain.len() > 253 {
        return Err(format!("domain {domain:?} must be 1..=253 characters"));
    }
    if !domain
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
    {
        return Err(format!("domain {domain:?} holds invalid characters"));
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err(format!("domain {domain:?} needs at least two labels"));
    }
    for label in labels {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("domain {domain:?} has a bad label length"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!("domain {domain:?} has a bad hyphen label"));
        }
    }
    Ok(())
}

/// Render the offline output-chain ruleset: drop everything,
/// established flows included (a fresh sandbox has none to keep).
pub fn nftables_offline_ruleset() -> String {
    "chain runner_egress {\n\
     \x20 type filter hook output priority 0; policy accept;\n\
     \x20 drop\n\
     }"
    .to_string()
}

/// Render the full sandbox output-chain ruleset: drop private ranges
/// (plus the mapped-v6 shadows), allow DNS + public HTTPS only,
/// drop the rest.
pub fn nftables_sandbox_ruleset() -> String {
    format!(
        "chain runner_egress {{\n\
         \x20 type filter hook output priority 0; policy accept;\n\
         \x20 ip daddr {{ {rfc1918}, {link_local} }} drop\n\
         \x20 ip6 daddr {{ {ula}, {mapped} }} drop\n\
         \x20 ct state established,related accept\n\
         \x20 udp dport {dns} accept\n\
         \x20 tcp dport {https} accept\n\
         \x20 drop\n\
         }}",
        rfc1918 = RFC1918_CIDRS.join(", "),
        link_local = LINK_LOCAL_CIDR,
        ula = ULA_CIDR,
        mapped = MAPPED_V6_CIDRS.join(", "),
        dns = ALLOW_DNS_PORT,
        https = ALLOW_HTTPS_PORT,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn classifies_private_ranges() {
        for ip in [
            "10.0.0.1",
            "10.255.255.255",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.0.1",
        ] {
            assert!(is_rfc1918(Ipv4Addr::from_str(ip).unwrap()), "{ip}");
        }
        for ip in [
            "8.8.8.8",
            "172.15.0.1",
            "172.32.0.1",
            "192.167.0.1",
            "140.82.112.4",
        ] {
            assert!(!is_rfc1918(Ipv4Addr::from_str(ip).unwrap()), "{ip}");
        }
    }

    #[test]
    fn blocks_link_local_ula_and_loopback() {
        assert!(is_blocked_egress(
            IpAddr::from_str("169.254.169.254").unwrap()
        ));
        assert!(is_blocked_egress(IpAddr::from_str("fd00::1").unwrap()));
        assert!(is_blocked_egress(IpAddr::from_str("127.0.0.1").unwrap()));
        assert!(is_blocked_egress(IpAddr::from_str("::1").unwrap()));
        assert!(!is_blocked_egress(
            IpAddr::from_str("140.82.112.4").unwrap()
        ));
        assert!(!is_blocked_egress(IpAddr::from_str("8.8.8.8").unwrap()));
    }

    #[test]
    fn ruleset_allows_only_dns_and_https() {
        let rules = nftables_sandbox_ruleset();
        assert!(rules.contains("10.0.0.0/8"));
        assert!(rules.contains("169.254.0.0/16"));
        assert!(rules.contains("fc00::/7"));
        for mapped in MAPPED_V6_CIDRS {
            assert!(rules.contains(mapped), "{mapped}");
        }
        // CGNAT stays out: the unscoped host hook must not break
        // Tailscale/MagicDNS (see the module docs).
        assert!(!rules.contains("100.64"), "{rules}");
        assert!(rules.contains("udp dport 53 accept"));
        assert!(rules.contains("tcp dport 443 accept"));
    }

    #[test]
    fn cgnat_stays_public_for_host_shared_namespace() {
        // The whole range — including MagicDNS and its mapped
        // shadow — classifies public until per-job netns scoping
        // lands (see the module docs).
        for public in [
            "100.64.0.1",
            "100.127.255.254",
            "100.100.100.100",
            "100.63.255.255",
            "100.128.0.1",
            "101.0.0.1",
            "::ffff:100.64.0.1",
        ] {
            assert!(
                !is_blocked_egress(IpAddr::from_str(public).unwrap()),
                "{public}"
            );
        }
    }

    #[test]
    fn mapped_shadow_classification() {
        // Mapped shadows drop exactly like their inner v4 selves.
        for (mapped, inner) in [
            ("::ffff:10.0.0.1", "10.0.0.1"),
            ("::ffff:172.16.0.1", "172.16.0.1"),
            ("::ffff:192.168.0.1", "192.168.0.1"),
            ("::ffff:169.254.169.254", "169.254.169.254"),
            ("::ffff:127.0.0.1", "127.0.0.1"),
            ("::ffff:8.8.8.8", "8.8.8.8"),
        ] {
            assert_eq!(
                is_blocked_egress(IpAddr::from_str(mapped).unwrap()),
                is_blocked_egress(IpAddr::from_str(inner).unwrap()),
                "{mapped} vs {inner}"
            );
        }
        assert!(is_blocked_egress(
            IpAddr::from_str("::ffff:169.254.169.254").unwrap()
        ));
        assert!(!is_blocked_egress(
            IpAddr::from_str("::ffff:8.8.8.8").unwrap()
        ));
    }

    #[test]
    fn profiles_serialize_roundtrip() {
        for profile in [
            NetworkProfile::Offline,
            NetworkProfile::FilteredPublic,
            NetworkProfile::DomainAllowlist(vec!["example.com".to_string()]),
            NetworkProfile::PrivateVnet,
        ] {
            let json = serde_json::to_string(&profile).unwrap();
            let back: NetworkProfile = serde_json::from_str(&json).unwrap();
            assert_eq!(back, profile);
        }
        let tagged: serde_json::Value =
            serde_json::from_str(r#"{"DomainAllowlist":["example.com"]}"#).unwrap();
        assert_eq!(
            serde_json::from_value::<NetworkProfile>(tagged).unwrap(),
            NetworkProfile::DomainAllowlist(vec!["example.com".to_string()])
        );
    }

    #[test]
    fn allowlist_validation_table() {
        // Canonical form: trimmed, lowercased, sorted, deduped.
        assert_eq!(
            validate_allowlist_domains(&[
                "Example.COM".to_string(),
                "xx.io".to_string(),
                "example.com".to_string(),
            ])
            .unwrap(),
            vec!["example.com".to_string(), "xx.io".to_string()]
        );
        // Public IP literals pass through untouched.
        assert_eq!(
            validate_allowlist_domains(&["8.8.8.8".to_string(), "1.1.1.1".to_string()]).unwrap(),
            vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()]
        );
        assert!(validate_allowlist_domains(&[]).is_err());
        for bad in [
            "",
            "  ",
            "*",
            "*.example.com",
            "exa*mple.com",
            "no-dot",
            "localhost",
            "bad..dots",
            ".lead.com",
            "trail.com.",
            "-lead.com",
            "trail-.com",
            "exa mple.com",
            "under_score.com",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "127.0.0.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "::ffff:10.0.0.1",
            "[::1]",
        ] {
            assert!(
                validate_allowlist_domains(&[bad.to_string()]).is_err(),
                "{bad} must refuse"
            );
        }
        let long_label = format!("{}.com", "a".repeat(64));
        assert!(validate_allowlist_domains(&[long_label]).is_err());
        let long_name = format!("{}.com", "a".repeat(250));
        assert!(validate_allowlist_domains(&[long_name]).is_err());
        // Error needles discriminate the refusal class.
        let err = validate_allowlist_domains(&["*".to_string()]).unwrap_err();
        assert!(err.contains("wildcard"), "{err}");
        let err = validate_allowlist_domains(&["10.1.2.3".to_string()]).unwrap_err();
        assert!(err.contains("private"), "{err}");
    }

    fn caps_with(
        netns: bool,
        nftables: bool,
        cgroup_ebpf: bool,
        seatbelt: bool,
        wfp: bool,
        vsock_mux: bool,
    ) -> crate::egress::HostCaps {
        crate::egress::HostCaps {
            netns,
            nftables,
            cgroup_ebpf,
            seatbelt,
            wfp,
            vsock_mux,
        }
    }

    #[test]
    fn resolve_selects_platform_primary_backend() {
        let profile = NetworkProfile::FilteredPublic;
        // No capabilities anywhere: unenforced without strict,
        // refused with it.
        let open =
            resolve_network_policy(&profile, &crate::egress::HostCaps::default(), false).unwrap();
        assert_eq!(open.backend, NetworkBackend::Unenforced);
        assert!(!open.enforced);
        assert!(open.ruleset.is_empty());
        let err = resolve_network_policy(&profile, &crate::egress::HostCaps::default(), true)
            .unwrap_err();
        assert!(err.contains("needs kernel enforcement"), "{err}");
        // Off-primary legs never select (platform-primary rule).
        #[cfg(target_os = "linux")]
        {
            let nft = resolve_network_policy(
                &profile,
                &caps_with(false, true, false, false, false, true),
                false,
            )
            .unwrap();
            assert_eq!(nft.backend, NetworkBackend::Nftables);
            assert!(nft.enforced);
            assert!(nft.ruleset.contains("runner_egress"), "{}", nft.ruleset);
            // nftables wins over eBPF when both exist.
            let both = resolve_network_policy(
                &profile,
                &caps_with(false, true, true, false, false, true),
                false,
            )
            .unwrap();
            assert_eq!(both.backend, NetworkBackend::Nftables);
            let ebpf = resolve_network_policy(
                &profile,
                &caps_with(false, false, true, false, false, true),
                false,
            )
            .unwrap();
            assert_eq!(ebpf.backend, NetworkBackend::Ebpf);
            assert!(
                ebpf.ruleset.contains("assembly validated"),
                "{}",
                ebpf.ruleset
            );
            // Seatbelt/WFP caps do not select on Linux.
            let foreign = resolve_network_policy(
                &profile,
                &caps_with(false, false, false, true, true, true),
                false,
            )
            .unwrap();
            assert_eq!(foreign.backend, NetworkBackend::Unenforced);
        }
        #[cfg(target_os = "macos")]
        {
            let sb = resolve_network_policy(
                &profile,
                &caps_with(false, false, false, true, false, false),
                false,
            )
            .unwrap();
            assert_eq!(sb.backend, NetworkBackend::Seatbelt);
            assert!(sb.ruleset.contains("network-outbound"), "{}", sb.ruleset);
        }
        #[cfg(windows)]
        {
            let wfp = resolve_network_policy(
                &profile,
                &caps_with(false, false, false, false, true, false),
                false,
            )
            .unwrap();
            assert_eq!(wfp.backend, NetworkBackend::Wfp);
            assert!(wfp.ruleset.contains("wfp: 15 rules"), "{}", wfp.ruleset);
        }
    }

    #[test]
    fn resolve_offline_renders_per_backend() {
        let profile = NetworkProfile::Offline;
        // Direct renders: identical on every platform.
        let nft = nftables_offline_ruleset();
        assert!(nft.contains("runner_egress"), "{nft}");
        assert!(nft.contains("drop"), "{nft}");
        // No accept *rules* (the `policy accept` chain line stays).
        assert!(!nft.contains(" accept\n"), "{nft}");
        let program = EgressFilterProgram::offline();
        assert!(program.allowed_ports.is_empty());
        let fragment = crate::seatbelt::network_fragment(crate::seatbelt::SeatbeltEgress::Offline);
        assert_eq!(fragment, "(deny network*)\n");
        let wfp = render_wfp_summary(&crate::wfp::offline_egress_rules());
        assert!(wfp.contains("wfp: 4 rules"), "{wfp}");
        assert!(wfp.contains("RemoteAddressV4"), "{wfp}");
        assert!(wfp.contains("RemoteAddressV6"), "{wfp}");
        // Resolved offline through live caps.
        #[cfg(target_os = "linux")]
        {
            let nft = resolve_network_policy(
                &profile,
                &caps_with(false, true, false, false, false, true),
                false,
            )
            .unwrap();
            assert_eq!(nft.backend, NetworkBackend::Nftables);
            assert!(nft.ruleset.contains("\n  drop\n"), "{}", nft.ruleset);
            let ebpf = resolve_network_policy(
                &profile,
                &caps_with(false, false, true, false, false, true),
                false,
            )
            .unwrap();
            assert_eq!(ebpf.backend, NetworkBackend::Ebpf);
            assert!(ebpf.ruleset.contains("ports []"), "{}", ebpf.ruleset);
        }
        #[cfg(target_os = "macos")]
        {
            let sb = resolve_network_policy(
                &profile,
                &caps_with(false, false, false, true, false, false),
                false,
            )
            .unwrap();
            assert_eq!(sb.backend, NetworkBackend::Seatbelt);
            assert!(sb.ruleset.contains("(deny network*)"), "{}", sb.ruleset);
        }
        #[cfg(windows)]
        {
            let wfp = resolve_network_policy(
                &profile,
                &caps_with(false, false, false, false, true, false),
                false,
            )
            .unwrap();
            assert_eq!(wfp.backend, NetworkBackend::Wfp);
            assert!(wfp.ruleset.contains("wfp: 4 rules"), "{}", wfp.ruleset);
        }
    }

    #[test]
    fn resolve_private_vnet_is_vsock_only() {
        let profile = NetworkProfile::PrivateVnet;
        let mux = resolve_network_policy(
            &profile,
            &caps_with(false, false, false, false, false, true),
            true,
        )
        .unwrap();
        assert_eq!(mux.backend, NetworkBackend::VsockMux);
        assert!(mux.enforced);
        assert!(mux.ruleset.contains("no host bridge"), "{}", mux.ruleset);
        assert!(mux.domains.is_empty());
        // Strict without the transport refuses; open admits but
        // reports unenforced.
        let err = resolve_network_policy(&profile, &crate::egress::HostCaps::default(), true)
            .unwrap_err();
        assert!(err.contains("vsock mux"), "{err}");
        let open =
            resolve_network_policy(&profile, &crate::egress::HostCaps::default(), false).unwrap();
        assert_eq!(open.backend, NetworkBackend::VsockMux);
        assert!(!open.enforced);
    }

    #[test]
    fn resolve_domain_allowlist_carries_validated_domains() {
        let profile =
            NetworkProfile::DomainAllowlist(vec!["B.COM".to_string(), "a.example.com".to_string()]);
        let resolved = resolve_network_policy(
            &profile,
            &caps_with(false, false, false, false, false, true),
            false,
        )
        .unwrap();
        assert_eq!(
            resolved.domains,
            vec!["a.example.com".to_string(), "b.com".to_string()]
        );
        assert!(
            resolved.ruleset.contains("a.example.com, b.com"),
            "{}",
            resolved.ruleset
        );
        assert!(
            resolved
                .ruleset
                .contains("DNS-resolution enforcement is not attached"),
            "{}",
            resolved.ruleset
        );
        // Validation refuses before any backend is consulted.
        let bad = NetworkProfile::DomainAllowlist(vec!["*".to_string()]);
        let err =
            resolve_network_policy(&bad, &caps_with(true, true, true, true, true, true), false)
                .unwrap_err();
        assert!(err.contains("wildcard"), "{err}");
    }
}

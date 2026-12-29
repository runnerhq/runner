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
            None => is_blocked_v6(v6),
        },
    }
}

/// IPv6 destinations that must never leave a job sandbox: ULA,
/// loopback, unspecified, link-local `fe80::/10`, site-local
/// `fec0::/10`, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, Teredo
/// `2001::/32`, and 6to4 `2002::/16`.
fn is_blocked_v6(v6: Ipv6Addr) -> bool {
    let s = v6.segments();
    is_ula(v6)
        || v6.is_loopback()
        || v6.is_unspecified()
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xffc0) == 0xfec0
        || (s[0] == 0x0064
            && s[1] == 0xff9b
            && (s[2] == 1 || (s[2] == 0 && s[3] == 0 && s[4] == 0)))
        || (s[0] == 0x2001 && s[1] == 0)
        || s[0] == 0x2002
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
    /// Filtered base plus a validated public CIDR allowlist.
    CidrAllowlist(Vec<String>),
    /// No L3 interface: vsock-mux transport only (the
    /// persistent-microVM default; no host bridge is implied).
    PrivateVnet,
}

/// Inclusive IPv4/IPv6 CIDR used by allowlist validation and matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    /// IPv4 network with host bits masked.
    V4 { network: u32, prefix: u8 },
    /// IPv6 network with host bits masked.
    V6 { network: u128, prefix: u8 },
}

impl IpCidr {
    /// True when `ip` falls inside this network. IPv4-mapped IPv6
    /// unwraps to its inner v4 address first, matching
    /// [`is_blocked_egress`].
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, unwrap_mapped(ip)) {
            (Self::V4 { network, prefix }, IpAddr::V4(v4)) => {
                let mask = v4_mask(*prefix);
                (u32::from(v4) & mask) == *network
            }
            (Self::V6 { network, prefix }, IpAddr::V6(v6)) => {
                let mask = v6_mask(*prefix);
                (u128::from(v6) & mask) == *network
            }
            _ => false,
        }
    }

    /// Inclusive range overlap, including mapped-v6 against blocked v4.
    pub fn overlaps(&self, other: &Self) -> bool {
        if let (Some(a), Some(b)) = (self.as_v4_range(), other.as_v4_range()) {
            return ranges_overlap_u32(a, b);
        }
        if let (Some(a), Some(b)) = (self.as_v6_range(), other.as_v6_range()) {
            return ranges_overlap_u128(a, b);
        }
        false
    }

    fn as_v4_range(&self) -> Option<(u32, u32)> {
        match self {
            Self::V4 { network, prefix } => {
                let mask = v4_mask(*prefix);
                let start = *network;
                let end = start | !mask;
                Some((start, end))
            }
            Self::V6 { network, prefix } => mapped_v6_v4_range(*network, *prefix),
        }
    }

    fn as_v6_range(&self) -> Option<(u128, u128)> {
        match self {
            Self::V6 { network, prefix } => {
                let mask = v6_mask(*prefix);
                let start = *network;
                let end = start | !mask;
                Some((start, end))
            }
            Self::V4 { .. } => None,
        }
    }

    fn canonical_text(&self) -> String {
        match self {
            Self::V4 { network, prefix } => {
                format!("{}/{}", Ipv4Addr::from(*network), prefix)
            }
            Self::V6 { network, prefix } => {
                format!("{}/{}", Ipv6Addr::from(*network), prefix)
            }
        }
    }
}

fn unwrap_mapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(mapped) => IpAddr::V4(mapped),
            None => ip,
        },
        IpAddr::V4(_) => ip,
    }
}

fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn v6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

fn ranges_overlap_u32(a: (u32, u32), b: (u32, u32)) -> bool {
    a.0 <= b.1 && b.0 <= a.1
}

fn ranges_overlap_u128(a: (u128, u128), b: (u128, u128)) -> bool {
    a.0 <= b.1 && b.0 <= a.1
}

fn mapped_v6_v4_range(network: u128, prefix: u8) -> Option<(u32, u32)> {
    if prefix < 96 {
        return None;
    }
    if (network >> 32) != 0xffff {
        return None;
    }
    let v4_prefix = prefix - 96;
    let start = (network as u32) & v4_mask(v4_prefix);
    let end = start | !v4_mask(v4_prefix);
    Some((start, end))
}

/// Strict ASCII CIDR parse. Rejects whitespace, newlines, `/0`, and
/// prefixes wider than the family. Host bits are masked.
pub fn parse_cidr(raw: &str) -> Result<IpCidr, String> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte == b'\n' || byte == b'\r')
    {
        return Err(format!("CIDR {raw:?} holds whitespace or is empty"));
    }
    if !raw.is_ascii() {
        return Err(format!("CIDR {raw:?} must be ASCII"));
    }
    let (addr_text, prefix_text) = raw
        .split_once('/')
        .ok_or_else(|| format!("CIDR {raw:?} needs a prefix"))?;
    if prefix_text.is_empty() || !prefix_text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("CIDR {raw:?} has an invalid prefix"));
    }
    let prefix: u8 = prefix_text
        .parse()
        .map_err(|_| format!("CIDR {raw:?} has an invalid prefix"))?;
    if prefix == 0 {
        return Err(format!("CIDR {raw:?} rejects /0"));
    }
    if let Ok(v4) = addr_text.parse::<Ipv4Addr>() {
        if prefix > 32 {
            return Err(format!("CIDR {raw:?} prefix exceeds 32"));
        }
        let network = u32::from(v4) & v4_mask(prefix);
        return Ok(IpCidr::V4 { network, prefix });
    }
    if let Ok(v6) = addr_text.parse::<Ipv6Addr>() {
        if prefix > 128 {
            return Err(format!("CIDR {raw:?} prefix exceeds 128"));
        }
        let network = u128::from(v6) & v6_mask(prefix);
        return Ok(IpCidr::V6 { network, prefix });
    }
    Err(format!("CIDR {raw:?} is not a valid address"))
}

fn blocked_allowlist_cidrs() -> Vec<IpCidr> {
    [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "127.0.0.0/8",
        "0.0.0.0/8",
        "fc00::/7",
        "::1/128",
        "::/128",
        "::ffff:a00:0/104",
        "::ffff:ac10:0/108",
        "::ffff:c0a8:0/112",
        "::ffff:a9fe:0/112",
        "::ffff:7f00:0/104",
        "::ffff:0:0/104",
    ]
    .into_iter()
    .map(|text| parse_cidr(text).expect("blocked CIDR literals parse"))
    .collect()
}

/// Validate allowlist CIDRs fail-closed: non-empty, no `/0`, no
/// overlap with blocked ranges. Returns sorted, deduped canonical CIDRs.
pub fn validate_allowlist_cidrs(cidrs: &[String]) -> Result<Vec<IpCidr>, String> {
    if cidrs.is_empty() {
        return Err("CidrAllowlist needs at least one CIDR".to_string());
    }
    let blocked = blocked_allowlist_cidrs();
    let mut parsed = Vec::with_capacity(cidrs.len());
    for raw in cidrs {
        let cidr = parse_cidr(raw.trim())?;
        if raw.bytes().any(|byte| byte.is_ascii_whitespace()) {
            return Err(format!("CIDR {raw:?} holds whitespace"));
        }
        if blocked.iter().any(|blocked| cidr.overlaps(blocked)) {
            return Err(format!(
                "CidrAllowlist rejects blocked or overlapping range {raw:?}"
            ));
        }
        parsed.push(cidr);
    }
    parsed.sort_by_key(|cidr| cidr.canonical_text());
    parsed.dedup();
    Ok(parsed)
}

/// True when `ip` is public and contained in at least one allowlist CIDR.
pub fn cidr_allowlist_permits(cidrs: &[IpCidr], ip: IpAddr) -> bool {
    if is_blocked_egress(ip) {
        return false;
    }
    cidrs.iter().any(|cidr| cidr.contains(ip))
}

/// Drop blocked resolved IPs, sort and dedup, fail closed when empty.
pub fn filter_resolved_allowlist_ips(ips: &[IpAddr]) -> Result<Vec<IpAddr>, String> {
    let mut safe: Vec<IpAddr> = ips
        .iter()
        .copied()
        .filter(|ip| !is_blocked_egress(*ip))
        .collect();
    safe.sort();
    safe.dedup();
    if safe.is_empty() {
        return Err("allowlist resolved to no safe public IPs".to_string());
    }
    Ok(safe)
}

/// Build a [`NetworkProfile`] from security flags. One explicit mode.
pub fn build_profile_from_flags(
    filtering_enabled: bool,
    offline: bool,
    allow_domains: &[String],
    allow_cidrs: &[String],
) -> Result<Option<NetworkProfile>, String> {
    if !filtering_enabled {
        if offline || !allow_domains.is_empty() || !allow_cidrs.is_empty() {
            return Err(
                "egress filtering disabled conflicts with offline or allowlist policy".to_string(),
            );
        }
        return Ok(None);
    }
    if offline {
        if !allow_domains.is_empty() || !allow_cidrs.is_empty() {
            return Err("offline egress conflicts with domain or CIDR allowlists".to_string());
        }
        return Ok(Some(NetworkProfile::Offline));
    }
    if !allow_domains.is_empty() && !allow_cidrs.is_empty() {
        return Err("domain and CIDR allowlists cannot be combined".to_string());
    }
    if !allow_cidrs.is_empty() {
        let validated = validate_allowlist_cidrs(allow_cidrs)?;
        return Ok(Some(NetworkProfile::CidrAllowlist(
            validated
                .into_iter()
                .map(|cidr| cidr.canonical_text())
                .collect(),
        )));
    }
    if !allow_domains.is_empty() {
        return Ok(Some(NetworkProfile::DomainAllowlist(
            validate_allowlist_domains(allow_domains)?,
        )));
    }
    Ok(Some(NetworkProfile::FilteredPublic))
}

fn cidrs_from_ips(ips: &[IpAddr]) -> (Vec<IpCidr>, Vec<IpCidr>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for ip in ips {
        match unwrap_mapped(*ip) {
            IpAddr::V4(addr) => v4.push(IpCidr::V4 {
                network: u32::from(addr),
                prefix: 32,
            }),
            IpAddr::V6(addr) => v6.push(IpCidr::V6 {
                network: u128::from(addr),
                prefix: 128,
            }),
        }
    }
    v4.sort_by_key(|cidr| cidr.canonical_text());
    v6.sort_by_key(|cidr| cidr.canonical_text());
    v4.dedup();
    v6.dedup();
    (v4, v6)
}

fn split_cidrs(cidrs: &[IpCidr]) -> (Vec<IpCidr>, Vec<IpCidr>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for cidr in cidrs {
        match cidr {
            IpCidr::V4 { .. } => v4.push(*cidr),
            IpCidr::V6 { network, prefix } => {
                if mapped_v6_v4_range(*network, *prefix).is_some() {
                    // Mapped-v6 allow entries are rewritten as their v4
                    // equivalents so nftables ip daddr matches the wire.
                    if let Some((start, _)) = mapped_v6_v4_range(*network, *prefix) {
                        v4.push(IpCidr::V4 {
                            network: start,
                            prefix: prefix.saturating_sub(96),
                        });
                    }
                } else {
                    v6.push(*cidr);
                }
            }
        }
    }
    (v4, v6)
}

/// Render an nftables allowlist chain. Blocked drops come first.
pub fn nftables_allowlist_ruleset(v4: &[IpCidr], v6: &[IpCidr]) -> Result<String, String> {
    if v4.is_empty() && v6.is_empty() {
        return Err("allowlist ruleset needs at least one public CIDR".to_string());
    }
    let mut allow = String::new();
    if !v4.is_empty() {
        let list = v4
            .iter()
            .map(IpCidr::canonical_text)
            .collect::<Vec<_>>()
            .join(", ");
        allow.push_str(&format!(
            "  ip daddr {{ {list} }} tcp dport {https} accept\n",
            https = ALLOW_HTTPS_PORT
        ));
    }
    if !v6.is_empty() {
        let list = v6
            .iter()
            .map(IpCidr::canonical_text)
            .collect::<Vec<_>>()
            .join(", ");
        allow.push_str(&format!(
            "  ip6 daddr {{ {list} }} tcp dport {https} accept\n",
            https = ALLOW_HTTPS_PORT
        ));
    }
    Ok(format!(
        "chain runner_egress {{\n\
         \x20 type filter hook output priority 0; policy accept;\n\
         \x20 ip daddr {{ {rfc1918}, {link_local}, 127.0.0.0/8, 0.0.0.0/8 }} drop\n\
         \x20 ip6 daddr {{ {ula}, ::1/128, ::/128, {mapped}, ::ffff:7f00:0/104, ::ffff:0:0/104 }} drop\n\
         \x20 ct state established,related accept\n\
         \x20 udp dport {dns} accept\n\
         {allow}\
         \x20 drop\n\
         }}",
        rfc1918 = RFC1918_CIDRS.join(", "),
        link_local = LINK_LOCAL_CIDR,
        ula = ULA_CIDR,
        mapped = MAPPED_V6_CIDRS.join(", "),
        dns = ALLOW_DNS_PORT,
    ))
}

/// Render the nftables chain for one profile. Domain allowlists need
/// previously resolved public IPs.
pub fn nftables_ruleset_for_profile(
    profile: &NetworkProfile,
    resolved_domain_ips: &[IpAddr],
) -> Result<String, String> {
    match profile {
        NetworkProfile::Offline => Ok(nftables_offline_ruleset()),
        NetworkProfile::FilteredPublic => Ok(nftables_sandbox_ruleset()),
        NetworkProfile::CidrAllowlist(cidrs) => {
            let validated = validate_allowlist_cidrs(cidrs)?;
            let (v4, v6) = split_cidrs(&validated);
            nftables_allowlist_ruleset(&v4, &v6)
        }
        NetworkProfile::DomainAllowlist(domains) => {
            validate_allowlist_domains(domains)?;
            let safe = filter_resolved_allowlist_ips(resolved_domain_ips)?;
            let (v4, v6) = cidrs_from_ips(&safe);
            nftables_allowlist_ruleset(&v4, &v6)
        }
        NetworkProfile::PrivateVnet => {
            Err("PrivateVnet has no nftables ruleset: vsock mux only".to_string())
        }
    }
}

/// Resolve DomainAllowlist hosts to socket IPs.
pub async fn resolve_domain_allowlist_ips(domains: &[String]) -> Result<Vec<IpAddr>, String> {
    let canonical = validate_allowlist_domains(domains)?;
    let mut ips = Vec::new();
    for domain in canonical {
        if let Ok(ip) = domain.parse::<IpAddr>() {
            ips.push(ip);
            continue;
        }
        let looked_up = tokio::net::lookup_host((domain.as_str(), ALLOW_HTTPS_PORT))
            .await
            .map_err(|e| format!("allowlist DNS lookup failed for {domain}: {e}"))?;
        ips.extend(looked_up.map(|addr| addr.ip()));
    }
    filter_resolved_allowlist_ips(&ips)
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
    let cidrs = match profile {
        NetworkProfile::CidrAllowlist(cidrs) => validate_allowlist_cidrs(cidrs)?,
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
        NetworkBackend::Nftables if !cidrs.is_empty() => {
            let (v4, v6) = split_cidrs(&cidrs);
            nftables_allowlist_ruleset(&v4, &v6)?
        }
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
            } else if !cidrs.is_empty() {
                crate::wfp::types::allowlist_egress_rules(&cidrs)?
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
    let allowlist = matches!(
        profile,
        NetworkProfile::DomainAllowlist(_) | NetworkProfile::CidrAllowlist(_)
    );
    let enforced = if allowlist && matches!(backend, NetworkBackend::Seatbelt) {
        false
    } else {
        !matches!(
            backend,
            NetworkBackend::Unenforced | NetworkBackend::VsockMux
        )
    };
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
         \x20 ip daddr {{ {rfc1918}, {link_local}, 127.0.0.0/8, 0.0.0.0/8 }} drop\n\
         \x20 ip6 daddr {{ {ula}, {mapped}, ::1/128, ::/128, fe80::/10 }} drop\n\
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
        assert!(is_blocked_egress(IpAddr::from_str("fe80::1").unwrap()));
        assert!(is_blocked_egress(IpAddr::from_str("fec0::1").unwrap()));
        assert!(is_blocked_egress(
            IpAddr::from_str("64:ff9b::192.0.2.1").unwrap()
        ));
        assert!(is_blocked_egress(IpAddr::from_str("2001::1").unwrap()));
        assert!(is_blocked_egress(IpAddr::from_str("2002::1").unwrap()));
        assert!(!is_blocked_egress(
            IpAddr::from_str("140.82.112.4").unwrap()
        ));
        assert!(!is_blocked_egress(IpAddr::from_str("8.8.8.8").unwrap()));
        assert!(!is_blocked_egress(
            IpAddr::from_str("2606:4700:4700::1111").unwrap()
        ));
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
        for cidr in ["127.0.0.0/8", "0.0.0.0/8", "::1/128", "::/128", "fe80::/10"] {
            assert!(rules.contains(cidr), "{cidr}");
        }
        let drop_loop = rules.find("127.0.0.0/8").expect("loopback drop");
        let drop_unspec = rules.find("0.0.0.0/8").expect("unspecified drop");
        let drop_ll = rules.find("fe80::/10").expect("link-local drop");
        let dns = rules.find("udp dport 53 accept").expect("dns");
        let https = rules.find("tcp dport 443 accept").expect("https");
        assert!(drop_loop < dns && drop_unspec < dns && drop_ll < dns);
        assert!(drop_loop < https && drop_unspec < https && drop_ll < https);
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
            NetworkProfile::CidrAllowlist(vec!["1.1.1.1/32".to_string()]),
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

    #[test]
    fn parse_cidr_masks_host_bits_and_rejects_bad_input() {
        assert_eq!(
            parse_cidr("10.1.2.3/8").unwrap(),
            IpCidr::V4 {
                network: u32::from(Ipv4Addr::new(10, 0, 0, 0)),
                prefix: 8
            }
        );
        assert_eq!(
            parse_cidr("2001:db8::1/32").unwrap(),
            IpCidr::V6 {
                network: u128::from("2001:db8::".parse::<Ipv6Addr>().unwrap()),
                prefix: 32
            }
        );
        assert!(parse_cidr("1.1.1.1/0").unwrap_err().contains("/0"));
        assert!(parse_cidr("1.1.1.1/33").is_err());
        assert!(parse_cidr("2001:db8::/129").is_err());
        assert!(parse_cidr("1.1.1.1/32\n").is_err());
        assert!(parse_cidr("1.1.1.1 /32").is_err());
        assert!(parse_cidr("1.1.1.1/32 ").is_err());
    }

    #[test]
    fn validate_allowlist_cidrs_rejects_blocked_overlaps() {
        for cidr in [
            "10.0.0.0/7",
            "172.16.0.0/16",
            "192.168.1.0/24",
            "169.254.169.254/32",
            "127.0.0.0/24",
            "0.0.0.0/24",
            "fc00::/8",
            "fd00::/8",
            "::1/128",
            "::ffff:a9fe:0/112",
            "::ffff:10.0.0.1/128",
        ] {
            let err = validate_allowlist_cidrs(&[cidr.to_string()]).unwrap_err();
            assert!(
                err.contains("blocked") || err.contains("overlap") || err.contains("/0"),
                "{cidr}: {err}"
            );
        }
        let ok = validate_allowlist_cidrs(&["8.8.8.8/32".to_string(), "1.1.1.0/24".to_string()])
            .unwrap();
        assert_eq!(ok.len(), 2);
    }

    #[test]
    fn cidr_allowlist_permits_public_matches_only() {
        let cidrs = validate_allowlist_cidrs(&["1.1.1.0/24".to_string()]).unwrap();
        assert!(!cidr_allowlist_permits(
            &cidrs,
            IpAddr::from_str("10.0.0.1").unwrap()
        ));
        assert!(!cidr_allowlist_permits(
            &cidrs,
            IpAddr::from_str("169.254.169.254").unwrap()
        ));
        assert!(cidr_allowlist_permits(
            &cidrs,
            IpAddr::from_str("1.1.1.1").unwrap()
        ));
        assert!(!cidr_allowlist_permits(
            &cidrs,
            IpAddr::from_str("8.8.8.8").unwrap()
        ));
    }

    #[test]
    fn filter_resolved_allowlist_ips_strips_blocked_and_fails_closed() {
        let mixed = [
            IpAddr::from_str("1.1.1.1").unwrap(),
            IpAddr::from_str("10.0.0.1").unwrap(),
            IpAddr::from_str("169.254.169.254").unwrap(),
            IpAddr::from_str("127.0.0.1").unwrap(),
            IpAddr::from_str("::ffff:10.0.0.1").unwrap(),
            IpAddr::from_str("8.8.8.8").unwrap(),
        ];
        let safe = filter_resolved_allowlist_ips(&mixed).unwrap();
        assert_eq!(
            safe,
            vec![
                IpAddr::from_str("1.1.1.1").unwrap(),
                IpAddr::from_str("8.8.8.8").unwrap()
            ]
        );
        let err = filter_resolved_allowlist_ips(&[
            IpAddr::from_str("192.168.0.1").unwrap(),
            IpAddr::from_str("::1").unwrap(),
        ])
        .unwrap_err();
        assert!(err.contains("no safe public IPs"), "{err}");
    }

    #[test]
    fn nftables_allowlist_ruleset_drops_blocked_before_allows() {
        let v4 = validate_allowlist_cidrs(&["1.1.1.0/24".to_string()]).unwrap();
        let ruleset = nftables_allowlist_ruleset(&v4, &[]).unwrap();
        let drop_rfc = ruleset.find("10.0.0.0/8").expect("rfc1918 drop");
        let drop_meta = ruleset.find("169.254.0.0/16").expect("metadata drop");
        let drop_loop = ruleset.find("127.0.0.0/8").expect("loopback drop");
        let allow = ruleset
            .find("ip daddr { 1.1.1.0/24 } tcp dport 443 accept")
            .expect("allow");
        let dns = ruleset.find("udp dport 53 accept").expect("dns");
        let trailing = ruleset.rfind("drop").expect("trailing drop");
        assert!(drop_rfc < allow && drop_meta < allow && drop_loop < allow);
        assert!(dns < allow);
        assert!(allow < trailing);
        assert!(nftables_allowlist_ruleset(&[], &[]).is_err());
    }

    #[test]
    fn resolve_allowlists_fail_closed_on_seatbelt_when_strict() {
        let caps = caps_with(false, false, false, true, false, false);
        for profile in [
            NetworkProfile::DomainAllowlist(vec!["example.com".to_string()]),
            NetworkProfile::CidrAllowlist(vec!["1.1.1.1/32".to_string()]),
        ] {
            let open = resolve_network_policy(&profile, &caps, false).unwrap();
            #[cfg(target_os = "macos")]
            {
                assert_eq!(open.backend, NetworkBackend::Seatbelt);
                assert!(!open.enforced);
            }
            #[cfg(not(target_os = "macos"))]
            {
                // Seatbelt is macOS-primary; this host must still refuse
                // to claim enforcement for an allowlist it cannot attach.
                assert!(!open.enforced);
            }
            let err = resolve_network_policy(&profile, &caps, true).unwrap_err();
            assert!(err.contains("needs kernel enforcement"), "{err}");
        }
    }

    #[test]
    fn build_profile_from_flags_rejects_conflicts() {
        assert!(build_profile_from_flags(false, true, &[], &[])
            .unwrap_err()
            .contains("conflicts"));
        assert!(
            build_profile_from_flags(false, false, &["example.com".to_string()], &[])
                .unwrap_err()
                .contains("conflicts")
        );
        assert!(
            build_profile_from_flags(true, true, &["example.com".to_string()], &[])
                .unwrap_err()
                .contains("offline")
        );
        assert!(build_profile_from_flags(
            true,
            false,
            &["example.com".to_string()],
            &["1.1.1.1/32".to_string()]
        )
        .unwrap_err()
        .contains("combined"));
        assert_eq!(
            build_profile_from_flags(true, false, &[], &[]).unwrap(),
            Some(NetworkProfile::FilteredPublic)
        );
        assert_eq!(
            build_profile_from_flags(false, false, &[], &[]).unwrap(),
            None
        );
    }
}

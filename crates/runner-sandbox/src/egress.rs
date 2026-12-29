//! Job-scoped network egress guard (v2.6.0 Phase 4).
//!
//! [`EgressGuard::acquire`] runs before a job spawns and the guard is
//! held across the job's duration, so enforcement covers the whole
//! child process tree and drops on completion. Any acquisition
//! failure aborts the job with a descriptive error — never executes
//! unfiltered.
//!
//! Platform legs:
//!
//! * Windows: opens a dynamic WFP engine session and installs the 15
//!   sandbox filters — live kernel enforcement — scoped to the
//!   worker image when resolvable, unscoped otherwise (both bounded
//!   in time by the dynamic session).
//! * Linux, privileged: validates the filter program, runs the
//!   canary packets, then attaches the rendered ruleset as a unique
//!   nftables table (RAII-torn-down). A failed attach after a
//!   successful probe aborts the job — capable yet broken never runs
//!   unfiltered.
//! * Linux, unprivileged, and macOS: builds the filter program,
//!   validates its assembly, and runs canary packets through the
//!   executed bytecode before the job runs (no kernel attachment).
//!   [`EgressGuard::is_live`] reports true exactly when kernel
//!   enforcement backs the guard.

#[cfg(not(windows))]
use crate::ebpf::{evaluate_packet, BpfVerdict, EgressFilterProgram};

/// Job-scoped egress enforcement handle.
#[derive(Debug)]
pub struct EgressGuard {
    /// Live WFP session (Windows only; dynamic teardown on drop).
    #[cfg(windows)]
    _session: crate::wfp::WfpEngineSession,
    /// Scoping identity when filters attach per-app (Windows only).
    #[cfg(windows)]
    scoped_app: Option<crate::wfp::WfpAppId>,
    /// Validated filter program, held live across the job.
    #[cfg(not(windows))]
    _program: EgressFilterProgram,
    /// Live nftables attachment when the kernel accepted our table
    /// (Linux privileged path; `None` in canary mode).
    #[cfg(not(windows))]
    _attachment: Option<crate::ebpf::nft::NftEgressAttachment>,
}

impl EgressGuard {
    /// Acquire enforcement for one job. Returns `None` when disabled
    /// (bypassed); otherwise engages the platform leg and fails
    /// closed with a descriptive error on any failure.
    pub fn acquire(enabled: bool) -> Result<Option<Self>, String> {
        Self::acquire_scoped(enabled, None)
    }

    /// Package SID first, then the worker image, then unscoped rules.
    /// Disabled filtering returns no guard so an AppContainer launch
    /// still proceeds.
    pub fn acquire_for_package(
        enabled: bool,
        package: Option<&crate::wfp::WfpPackageId>,
        app_path: Option<&str>,
    ) -> Result<Option<Self>, String> {
        if !enabled {
            return Ok(None);
        }
        #[cfg(windows)]
        if let Some(package) = package {
            let session = crate::wfp::WfpEngineSession::open().map_err(|e| {
                format!("network egress filtering: failed to open WFP engine session: {e}")
            })?;
            match session.install_sandbox_rules_for_package(package) {
                Ok(_) => {
                    return Ok(Some(EgressGuard {
                        _session: session,
                        scoped_app: None,
                    }));
                }
                Err(err) => {
                    eprintln!(
                        "wfp: package SID install failed ({err}); falling back to app-id scoping"
                    );
                }
            }
        }
        #[cfg(not(windows))]
        {
            let _ = package;
        }
        Self::acquire_scoped(enabled, app_path)
    }

    /// Acquire enforcement scoped to one application image. With no
    /// path, installs the unscoped session rules (clean fallback).
    /// On Windows a resolvable path scopes all 15 filters to that
    /// image; when resolution fails the guard falls back to unscoped
    /// filters with a loud log — filtering (the invariant) is
    /// preserved while precision degrades, never the reverse. Off
    /// Windows the path validates non-empty and is otherwise ignored
    /// (app scoping is a Windows-kernel concept).
    pub fn acquire_scoped(enabled: bool, app_path: Option<&str>) -> Result<Option<Self>, String> {
        if !enabled {
            return Ok(None);
        }
        let app = app_path
            .map(|path| crate::wfp::WfpAppId::new(path.to_string()))
            .transpose()?;
        #[cfg(windows)]
        {
            let session = crate::wfp::WfpEngineSession::open().map_err(|e| {
                format!("network egress filtering: failed to open WFP engine session: {e}")
            })?;
            match app {
                Some(app) => match session.install_sandbox_rules_scoped(&app) {
                    Ok(_) => Ok(Some(EgressGuard {
                        _session: session,
                        scoped_app: Some(app),
                    })),
                    Err(e) => {
                        // Partial scoped filters may already be
                        // installed; they share weights/actions with
                        // the unscoped set, so verdicts stay identical
                        // and everything dies with the session.
                        eprintln!(
                            "wfp: app-id resolution failed for '{}': {e}; \
                             falling back to unscoped session filters",
                            app.path
                        );
                        session.install_sandbox_rules().map_err(|e| {
                            format!(
                                "network egress filtering: failed to install sandbox filters: {e}"
                            )
                        })?;
                        Ok(Some(EgressGuard {
                            _session: session,
                            scoped_app: None,
                        }))
                    }
                },
                None => {
                    session.install_sandbox_rules().map_err(|e| {
                        format!("network egress filtering: failed to install sandbox filters: {e}")
                    })?;
                    Ok(Some(EgressGuard {
                        _session: session,
                        scoped_app: None,
                    }))
                }
            }
        }
        #[cfg(not(windows))]
        {
            let _ = app;
            let mut guard = Self::acquire_from(&EgressFilterProgram::new())?;
            // Privileged Linux attaches live kernel enforcement; the
            // probe failing means incapable (unprivileged, no nft),
            // which degrades to canary mode — but a failed attach
            // AFTER a successful probe aborts (capable yet broken
            // must never run unfiltered).
            if crate::ebpf::nft::probe_nft_egress() {
                guard._attachment = Some(crate::ebpf::nft::NftEgressAttachment::attach().map_err(
                    |e| format!("network egress filtering: nftables attach failed: {e}"),
                )?);
            }
            Ok(Some(guard))
        }
    }

    /// Validated-leg acquisition over an explicit program (the seam
    /// fail-closed tests use to prove broken programs abort). Always
    /// canary mode: callers that want kernel enforcement attach
    /// separately (see [`EgressGuard::acquire`]).
    #[cfg(not(windows))]
    pub fn acquire_from(program: &EgressFilterProgram) -> Result<Self, String> {
        program
            .to_instructions()
            .map_err(|e| format!("network egress filtering: filter program invalid: {e}"))?;
        check_canaries(program)?;
        Ok(EgressGuard {
            _program: program.clone(),
            _attachment: None,
        })
    }

    /// Acquire enforcement for an explicit [`crate::network::NetworkProfile`].
    /// `None` disables filtering. `FilteredPublic` keeps the existing
    /// [`Self::acquire_scoped`] path.
    pub fn acquire_for_profile(
        profile: Option<&crate::network::NetworkProfile>,
        resolved_domain_ips: &[std::net::IpAddr],
        app_path: Option<&str>,
    ) -> Result<Option<Self>, String> {
        let Some(profile) = profile else {
            return Ok(None);
        };
        match profile {
            crate::network::NetworkProfile::FilteredPublic => Self::acquire_scoped(true, app_path),
            crate::network::NetworkProfile::PrivateVnet => {
                Err("PrivateVnet cannot be acquired outside the MicroVM transport".to_string())
            }
            crate::network::NetworkProfile::Offline
            | crate::network::NetworkProfile::CidrAllowlist(_)
            | crate::network::NetworkProfile::DomainAllowlist(_) => {
                Self::acquire_restricted_profile(profile, resolved_domain_ips, app_path)
            }
        }
    }

    fn acquire_restricted_profile(
        profile: &crate::network::NetworkProfile,
        resolved_domain_ips: &[std::net::IpAddr],
        app_path: Option<&str>,
    ) -> Result<Option<Self>, String> {
        let _ = app_path
            .map(|path| crate::wfp::WfpAppId::new(path.to_string()))
            .transpose()?;
        let ruleset = crate::network::nftables_ruleset_for_profile(profile, resolved_domain_ips)?;
        #[cfg(windows)]
        {
            let _ = ruleset;
            let session = crate::wfp::WfpEngineSession::open().map_err(|e| {
                format!("network egress filtering: failed to open WFP engine session: {e}")
            })?;
            let rules = windows_rules_for_profile(profile, resolved_domain_ips)?;
            session.install_egress_rules(&rules).map_err(|e| {
                format!("network egress filtering: failed to install sandbox filters: {e}")
            })?;
            Ok(Some(EgressGuard {
                _session: session,
                scoped_app: None,
            }))
        }
        #[cfg(not(windows))]
        {
            let program = if matches!(profile, crate::network::NetworkProfile::Offline) {
                EgressFilterProgram::offline()
            } else {
                EgressFilterProgram::new()
            };
            #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
            let mut guard = Self::acquire_from(&program)?;
            #[cfg(target_os = "linux")]
            if crate::ebpf::nft::probe_nft_egress() {
                guard._attachment = Some(
                    crate::ebpf::nft::NftEgressAttachment::attach_ruleset(&ruleset).map_err(
                        |e| format!("network egress filtering: nftables attach failed: {e}"),
                    )?,
                );
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = ruleset;
            }
            Ok(Some(guard))
        }
    }

    /// Resolve DomainAllowlist hosts when needed, acquire the matching
    /// guard, and fail closed when live enforcement is required.
    pub async fn acquire_for_launch(
        filtering_enabled: bool,
        profile: Option<&crate::network::NetworkProfile>,
        app_path: Option<&str>,
        strict: bool,
        require_live_restricted: bool,
    ) -> Result<Option<Self>, String> {
        let Some(profile) = profile else {
            return if app_path.is_some() {
                Self::acquire_scoped(filtering_enabled, app_path)
            } else {
                Self::acquire(filtering_enabled)
            };
        };
        let resolved = match profile {
            crate::network::NetworkProfile::DomainAllowlist(domains) => {
                crate::network::resolve_domain_allowlist_ips(domains).await?
            }
            _ => Vec::new(),
        };
        let guard = Self::acquire_for_profile(Some(profile), &resolved, app_path)?;
        let restricted = matches!(
            profile,
            crate::network::NetworkProfile::Offline
                | crate::network::NetworkProfile::CidrAllowlist(_)
                | crate::network::NetworkProfile::DomainAllowlist(_)
        );
        if restricted
            && (strict || require_live_restricted)
            && !guard.as_ref().is_some_and(|held| held.is_live())
        {
            return Err(
                "network egress filtering: restricted profile needs live enforcement".to_string(),
            );
        }
        Ok(guard)
    }

    /// Fail closed when filtering is requested and this host cannot
    /// enforce it. Linux needs an attached nftables table, Windows
    /// needs the WFP session, and macOS accepts a Seatbelt child
    /// profile because that is the platform network boundary.
    pub fn require_live_enforcement(
        guard: Option<&Self>,
        filtering: bool,
        seatbelt_child: bool,
    ) -> Result<(), String> {
        if !filtering {
            return Ok(());
        }
        if guard.is_some_and(|held| held.is_live()) {
            return Ok(());
        }
        #[cfg(target_os = "macos")]
        if seatbelt_child && crate::seatbelt::probe_seatbelt() {
            return Ok(());
        }
        let _ = seatbelt_child;
        Err("network egress filtering: live enforcement required".to_string())
    }

    /// True when live kernel enforcement (not just a validated
    /// program) backs this guard: a WFP session on Windows, an
    /// attached nftables table on Linux, never in canary mode.
    pub fn is_live(&self) -> bool {
        #[cfg(windows)]
        {
            true
        }
        #[cfg(not(windows))]
        {
            self._attachment.is_some()
        }
    }

    /// True when the installed filters carry an app-identity
    /// condition (Windows scoped installs only).
    pub fn is_scoped(&self) -> bool {
        #[cfg(windows)]
        {
            self.scoped_app.is_some()
        }
        #[cfg(not(windows))]
        {
            false
        }
    }
}

#[cfg(windows)]
fn windows_rules_for_profile(
    profile: &crate::network::NetworkProfile,
    resolved_domain_ips: &[std::net::IpAddr],
) -> Result<Vec<crate::wfp::WfpFilterRule>, String> {
    match profile {
        crate::network::NetworkProfile::Offline => Ok(crate::wfp::offline_egress_rules()),
        crate::network::NetworkProfile::CidrAllowlist(cidrs) => {
            let validated = crate::network::validate_allowlist_cidrs(cidrs)?;
            crate::wfp::types::allowlist_egress_rules(&validated)
        }
        crate::network::NetworkProfile::DomainAllowlist(domains) => {
            crate::network::validate_allowlist_domains(domains)?;
            let safe = crate::network::filter_resolved_allowlist_ips(resolved_domain_ips)?;
            let cidrs = safe
                .into_iter()
                .map(|ip| match ip {
                    std::net::IpAddr::V4(v4) => crate::network::IpCidr::V4 {
                        network: u32::from(v4),
                        prefix: 32,
                    },
                    std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                        Some(mapped) => crate::network::IpCidr::V4 {
                            network: u32::from(mapped),
                            prefix: 32,
                        },
                        None => crate::network::IpCidr::V6 {
                            network: u128::from(v6),
                            prefix: 128,
                        },
                    },
                })
                .collect::<Vec<_>>();
            crate::wfp::types::allowlist_egress_rules(&cidrs)
        }
        other => Err(format!(
            "network egress filtering: {other:?} is not a restricted profile"
        )),
    }
}

/// How the job process was actually confined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confinement {
    UserNs,
    AppContainer,
    Seatbelt,
    Unconfined,
    RestrictedToken,
}

impl Confinement {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UserNs => "user-ns",
            Self::AppContainer => "app-container",
            Self::Seatbelt => "seatbelt",
            Self::Unconfined => "unconfined",
            Self::RestrictedToken => "restricted-token",
        }
    }

    /// Kernel-enforced isolation. A restricted token and an unconfined
    /// process are not.
    pub fn kernel_enforced(self) -> bool {
        matches!(self, Self::UserNs | Self::AppContainer | Self::Seatbelt)
    }
}

/// Per-job isolation report. `egress_live` is true only when the guard
/// attached a real filter, and never for a restricted token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsolationAttestation {
    pub tier: &'static str,
    pub confined: Confinement,
    pub strict: bool,
    pub egress_live: bool,
}

impl IsolationAttestation {
    pub fn render(self) -> String {
        let live = self.egress_live && self.confined.kernel_enforced();
        format!(
            "isolation tier={} confined={} strict={} egress_live={} kernel_enforced={}",
            self.tier,
            self.confined.as_str(),
            self.strict,
            live,
            self.confined.kernel_enforced() && live
        )
    }
}

/// Print one isolation line. `egress_live` must be true only when a
/// live guard backs the job. Restricted tokens and unconfined processes
/// never render `kernel_enforced=true`.
pub fn log_isolation_attestation(
    tier: &'static str,
    confined: Confinement,
    strict: bool,
    egress_live: bool,
) {
    eprintln!(
        "runner: {}",
        IsolationAttestation {
            tier,
            confined,
            strict,
            egress_live,
        }
        .render()
    );
}

/// Confinement a process-tier launch intends. The Windows worker path
/// replaces this with the mode `spawn_confined` actually used.
pub fn host_confinement(sandboxed: bool) -> Confinement {
    if !sandboxed {
        return Confinement::Unconfined;
    }
    #[cfg(windows)]
    {
        Confinement::AppContainer
    }
    #[cfg(target_os = "macos")]
    {
        Confinement::Seatbelt
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Confinement::UserNs
    }
}

/// Host network-confinement capabilities: what
/// [`crate::network::resolve_network_policy`] may select. Probed
/// live, never cached, so privilege changes are never stale.
/// Off-platform legs report `false` without errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HostCaps {
    /// Linux network-namespace confinement available.
    pub netns: bool,
    /// `nftables` tables can be created (privileged probe).
    pub nftables: bool,
    /// cgroup/eBPF socket-filter attachment available.
    pub cgroup_ebpf: bool,
    /// macOS Seatbelt profiles apply to children.
    pub seatbelt: bool,
    /// Windows Filtering Platform engine opens.
    pub wfp: bool,
    /// UDS-backed vsock mux transport available.
    pub vsock_mux: bool,
}

/// Probe host confinement capabilities. The `nftables`, Seatbelt,
/// and WFP legs run their real facility probes (a process spawn
/// or engine open); the rest are platform/static signals. Every
/// leg fails open to `false` — resolution decides strictness.
pub fn probe_host_caps() -> HostCaps {
    HostCaps {
        netns: probe_netns(),
        nftables: probe_nftables(),
        cgroup_ebpf: crate::ebpf::probe_ebpf(),
        seatbelt: probe_seatbelt_cap(),
        wfp: probe_wfp_cap(),
        vsock_mux: cfg!(unix),
    }
}

#[cfg(target_os = "linux")]
fn probe_netns() -> bool {
    std::path::Path::new("/proc/self/ns/net").exists()
}

#[cfg(not(target_os = "linux"))]
fn probe_netns() -> bool {
    false
}

#[cfg(unix)]
fn probe_nftables() -> bool {
    crate::ebpf::nft::probe_nft_egress()
}

#[cfg(not(unix))]
fn probe_nftables() -> bool {
    false
}

#[cfg(target_os = "macos")]
fn probe_seatbelt_cap() -> bool {
    crate::seatbelt::probe_seatbelt()
}

#[cfg(not(target_os = "macos"))]
fn probe_seatbelt_cap() -> bool {
    false
}

#[cfg(windows)]
fn probe_wfp_cap() -> bool {
    crate::wfp::WfpEngineSession::open().is_ok()
}

#[cfg(not(windows))]
fn probe_wfp_cap() -> bool {
    false
}

/// Prove the program enforces before any job runs: each canary must
/// produce its contract verdict, or acquisition fails closed.
#[cfg(not(windows))]
fn check_canaries(program: &EgressFilterProgram) -> Result<(), String> {
    let canaries = [
        (
            canary_v4([10, 0, 0, 1], 6, 443),
            BpfVerdict::Drop,
            "rfc1918",
        ),
        (
            canary_v4([169, 254, 169, 254], 6, 80),
            BpfVerdict::Drop,
            "metadata",
        ),
        (canary_v4([8, 8, 8, 8], 6, 443), BpfVerdict::Pass, "https"),
        (canary_v4([8, 8, 8, 8], 17, 53), BpfVerdict::Pass, "dns"),
        (canary_v6(0xfd, 6, 443), BpfVerdict::Drop, "ula"),
        (canary_v6(0x20, 6, 443), BpfVerdict::Pass, "public-v6"),
    ];
    for (packet, expected, name) in canaries {
        let verdict = evaluate_packet(program, &packet);
        if verdict != expected {
            return Err(format!(
                "network egress filtering: filter self-check failed (canary {name} \
                 evaluated to {verdict:?}, want {expected:?}); refusing to run unfiltered"
            ));
        }
    }
    Ok(())
}

/// Minimal IPv4 packet for canaries (20-byte header + 4 transport bytes).
#[cfg(not(windows))]
fn canary_v4(dst: [u8; 4], proto: u8, dport: u16) -> Vec<u8> {
    let mut packet = vec![0u8; 24];
    packet[0] = 0x45;
    packet[9] = proto;
    packet[16..20].copy_from_slice(&dst);
    packet[22..24].copy_from_slice(&dport.to_be_bytes());
    packet
}

/// Minimal IPv6 packet for canaries (40-byte header + 4 transport bytes).
#[cfg(not(windows))]
fn canary_v6(first_dst_byte: u8, proto: u8, dport: u16) -> Vec<u8> {
    let mut packet = vec![0u8; 44];
    packet[0] = 0x60;
    packet[6] = proto;
    packet[24] = first_dst_byte;
    packet[42..44].copy_from_slice(&dport.to_be_bytes());
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_caps_probe_platform_legs_honestly() {
        let caps = probe_host_caps();
        // Static legs: exact platform truth, no probing.
        assert_eq!(caps.vsock_mux, cfg!(unix));
        #[cfg(target_os = "linux")]
        assert_eq!(
            caps.netns,
            std::path::Path::new("/proc/self/ns/net").exists()
        );
        #[cfg(not(target_os = "linux"))]
        assert!(!caps.netns);
        #[cfg(not(target_os = "macos"))]
        assert!(!caps.seatbelt);
        #[cfg(not(windows))]
        assert!(!caps.wfp);
        #[cfg(not(unix))]
        assert!(!caps.nftables);
        // Live legs agree with their own probes.
        assert_eq!(caps.cgroup_ebpf, crate::ebpf::probe_ebpf());
        #[cfg(unix)]
        assert_eq!(caps.nftables, crate::ebpf::nft::probe_nft_egress());
        // The default is total incapability (fail-closed tests).
        assert_eq!(
            HostCaps::default(),
            HostCaps {
                netns: false,
                nftables: false,
                cgroup_ebpf: false,
                seatbelt: false,
                wfp: false,
                vsock_mux: false,
            }
        );
    }

    #[test]
    fn acquire_for_profile_refuses_private_vnet() {
        let err = EgressGuard::acquire_for_profile(
            Some(&crate::network::NetworkProfile::PrivateVnet),
            &[],
            None,
        )
        .unwrap_err();
        assert!(err.contains("PrivateVnet"), "{err}");
    }

    #[test]
    fn acquire_disabled_bypasses() {
        assert!(EgressGuard::acquire(false).unwrap().is_none());
        assert!(
            EgressGuard::acquire_scoped(false, Some("C:\\w\\Worker.exe"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn acquire_scoped_rejects_empty_path() {
        let err = EgressGuard::acquire_scoped(true, Some("  ")).unwrap_err();
        assert!(err.contains("must not be empty"), "{err}");
    }

    #[cfg(not(windows))]
    #[test]
    fn acquire_scoped_validates_then_behaves_validated() {
        // App scoping is a Windows-kernel concept: elsewhere the path
        // validates and the guard holds the validated program.
        let guard = EgressGuard::acquire_scoped(true, Some("C:\\w\\Worker.exe"))
            .unwrap()
            .expect("guard");
        assert_eq!(guard.is_live(), crate::ebpf::nft::probe_nft_egress());
        assert!(!guard.is_scoped());
    }

    #[cfg(not(windows))]
    #[test]
    fn acquire_enabled_matches_probe() {
        // Unprivileged boxes hold the validated program (canary
        // mode); privileged Linux attaches live. Either way,
        // `is_live` tracks the probe exactly.
        let guard = EgressGuard::acquire(true).unwrap().expect("guard");
        assert_eq!(guard.is_live(), crate::ebpf::nft::probe_nft_egress());
    }

    #[cfg(not(windows))]
    #[test]
    fn acquire_from_rejects_broken_program() {
        // No blocked ranges: the rfc1918 canary passes instead of
        // dropping, so acquisition fails with a descriptive error.
        let unblocked = EgressFilterProgram {
            blocked_v4: Vec::new(),
            allowed_ports: vec![(17, 53), (6, 443)],
        };
        let err = EgressGuard::acquire_from(&unblocked).unwrap_err();
        assert!(err.contains("network egress filtering"), "{err}");
        assert!(err.contains("rfc1918"), "{err}");
        // No allowlist: the https canary drops instead of passing.
        let unallowed = EgressFilterProgram {
            blocked_v4: EgressFilterProgram::new().blocked_v4,
            allowed_ports: Vec::new(),
        };
        let err = EgressGuard::acquire_from(&unallowed).unwrap_err();
        assert!(err.contains("network egress filtering"), "{err}");
        assert!(err.contains("https"), "{err}");
    }

    /// Live acquisition: dynamic session plus 15 installed filters.
    /// Requires elevated Windows plus `RUNNER_LIVE_WFP=1` (the CI
    /// windows-native job sets it).
    #[cfg(windows)]
    #[test]
    fn live_acquire_installs_session() {
        if std::env::var("RUNNER_LIVE_WFP").is_err() {
            eprintln!("live egress-guard harness skipped (needs RUNNER_LIVE_WFP=1)");
            return;
        }
        let guard = EgressGuard::acquire(true)
            .expect("acquire live guard")
            .expect("guard");
        assert!(guard.is_live());
    }

    /// Live scoped acquisition: filters attach with the app-id
    /// condition resolved from this test binary's own image. Same
    /// elevation + `RUNNER_LIVE_WFP=1` gate as the unscoped test.
    #[cfg(windows)]
    #[test]
    fn live_acquire_scoped_installs() {
        if std::env::var("RUNNER_LIVE_WFP").is_err() {
            eprintln!("live egress-guard harness skipped (needs RUNNER_LIVE_WFP=1)");
            return;
        }
        let exe = std::env::current_exe().expect("own exe path");
        let guard = EgressGuard::acquire_scoped(true, exe.to_str())
            .expect("acquire live scoped guard")
            .expect("guard");
        assert!(guard.is_live());
        assert!(guard.is_scoped());
    }

    #[test]
    fn render_hides_kernel_enforcement_without_a_live_kernel_guard() {
        for confined in [Confinement::RestrictedToken, Confinement::Unconfined] {
            let line = IsolationAttestation {
                tier: "process",
                confined,
                strict: true,
                egress_live: true,
            }
            .render();
            assert!(!line.contains("kernel_enforced=true"), "{line}");
            assert!(!line.contains("egress_live=true"), "{line}");
        }
        let quiet = IsolationAttestation {
            tier: "process",
            confined: Confinement::UserNs,
            strict: true,
            egress_live: false,
        }
        .render();
        assert!(!quiet.contains("kernel_enforced=true"), "{quiet}");
        assert!(!quiet.contains("egress_live=true"), "{quiet}");
        let live = IsolationAttestation {
            tier: "process",
            confined: Confinement::AppContainer,
            strict: false,
            egress_live: true,
        }
        .render();
        assert!(live.contains("egress_live=true"), "{live}");
        assert!(live.contains("kernel_enforced=true"), "{live}");
    }
}

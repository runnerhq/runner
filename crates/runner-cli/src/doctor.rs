//! System diagnostics (`runner doctor`): kernel, cgroups, sandboxes,
//! daemon, MCP registration, and (with `--enterprise`) fleet policy and
//! audit continuity. Checks are pure over gathered facts and unit-tested;
//! only [`run_all`] touches the live system.

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

/// Check severity: exit code is 0 unless a [`Status::Fail`] exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pass,
    Warn,
    Fail,
}

impl Status {
    fn glyph(&self) -> &'static str {
        match self {
            Self::Pass => "[✓]",
            Self::Warn => "[!]",
            Self::Fail => "[✗]",
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

/// One diagnostic result.
#[derive(Debug, Clone)]
pub struct Check {
    pub name: String,
    pub status: Status,
    pub detail: String,
}

impl Check {
    fn pass(name: &str, detail: String) -> Self {
        Self {
            name: name.to_string(),
            status: Status::Pass,
            detail,
        }
    }

    fn warn(name: &str, detail: String) -> Self {
        Self {
            name: name.to_string(),
            status: Status::Warn,
            detail,
        }
    }

    fn fail(name: &str, detail: String) -> Self {
        Self {
            name: name.to_string(),
            status: Status::Fail,
            detail,
        }
    }
}

/// Parse `(major, minor)` from a kernel release like `5.15.0-91-generic`.
pub fn parse_kernel_release(text: &str) -> Option<(u32, u32)> {
    let mut parts = text.trim().split(|c: char| !c.is_ascii_digit());
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next().filter(|s| !s.is_empty())?.parse().ok()?;
    Some((major, minor))
}

/// Windows has no `/proc` telemetry; the check names the gap instead
/// of probing paths that can never exist.
#[cfg(windows)]
fn check_kernel() -> Check {
    Check::fail(
        "kernel",
        "feature unavailable on Windows: kernel PSI telemetry (/proc)".to_string(),
    )
}

#[cfg(unix)]
fn check_kernel() -> Check {
    let release =
        std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_else(|_| "?".to_string());
    let release = release.trim().to_string();
    let mut missing = Vec::new();
    for file in ["cpu", "memory", "io"] {
        if !std::path::Path::new(&format!("/proc/pressure/{file}")).exists() {
            missing.push(file);
        }
    }
    match parse_kernel_release(&release) {
        Some((major, minor)) if (major, minor) >= (5, 8) && missing.is_empty() => {
            Check::pass("kernel", format!("{release} with PSI (cpu/memory/io)"))
        }
        Some(_) if !missing.is_empty() => Check::fail(
            "kernel",
            format!(
                "{release} but /proc/pressure missing: {}",
                missing.join(",")
            ),
        ),
        _ => Check::fail(
            "kernel",
            format!("{release}: need Linux >= 5.8 with PSI support"),
        ),
    }
}

/// Windows governor probe result (pure input for the verdict).
#[cfg(any(test, target_os = "windows"))]
struct JobFacts {
    available: bool,
}

/// Pure governor verdict for Windows. The check keeps the
/// `"cgroupsv2"` name for JSON stability; only the verdict text is
/// platform-aware.
#[cfg(any(test, target_os = "windows"))]
fn job_verdict(facts: &JobFacts) -> Check {
    if facts.available {
        Check::pass(
            "cgroupsv2",
            "active (Job Objects): worker trees governed".to_string(),
        )
    } else {
        Check::fail(
            "cgroupsv2",
            "Job Objects unavailable: jobs run governed-direct (governor degraded)".to_string(),
        )
    }
}

#[cfg(windows)]
fn check_cgroup() -> Check {
    job_verdict(&JobFacts {
        available: runner_core::governor::windows::probe_jobs(),
    })
}

#[cfg(unix)]
fn check_cgroup() -> Check {
    match std::fs::read_to_string("/sys/fs/cgroup/cgroup.controllers") {
        Ok(text) => {
            let controllers: Vec<&str> = text.split_whitespace().collect();
            if controllers.is_empty() {
                Check::warn(
                    "cgroupsv2",
                    "mounted but no controllers enabled".to_string(),
                )
            } else {
                Check::pass(
                    "cgroupsv2",
                    format!("controllers: {}", controllers.join(" ")),
                )
            }
        }
        Err(_) => Check::fail(
            "cgroupsv2",
            "/sys/fs/cgroup/cgroup.controllers unreadable (need cgroups v2)".to_string(),
        ),
    }
}

/// macOS Tier-2 facility probe result (pure input for the verdict).
#[cfg(any(test, target_os = "macos"))]
struct SeatbeltFacts {
    available: bool,
}

/// Pure Tier-2 verdict for macOS. The check keeps the `"userns"` name
/// for JSON stability; only the verdict text is platform-aware.
#[cfg(any(test, target_os = "macos"))]
fn seatbelt_verdict(facts: &SeatbeltFacts) -> Check {
    if facts.available {
        Check::pass(
            "userns",
            "active (Seatbelt): sandbox will apply to job children".to_string(),
        )
    } else {
        Check::warn(
            "userns",
            "Seatbelt unavailable: jobs run governed-direct (Tier-2 degraded)".to_string(),
        )
    }
}

fn check_userns() -> Check {
    #[cfg(target_os = "macos")]
    {
        seatbelt_verdict(&SeatbeltFacts {
            available: runner_sandbox::seatbelt::probe_seatbelt(),
        })
    }
    #[cfg(windows)]
    {
        windows_tier2_verdict(runner_sandbox::winbox::probe_ready())
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        if runner_sandbox::mounts::probe_userns() {
            Check::pass(
                "userns",
                "unprivileged user+mount namespaces work (Tier-2)".to_string(),
            )
        } else {
            Check::warn(
                "userns",
                "user namespaces unavailable; jobs run governed-direct (Tier-2 degraded)"
                    .to_string(),
            )
        }
    }
}

/// Pure Windows Tier-2 verdict. The check keeps the `"userns"` name.
#[cfg(any(windows, test))]
fn windows_tier2_verdict(ready: bool) -> Check {
    if ready {
        Check::pass(
            "userns",
            "active (AppContainer or restricted token): Tier-2 Windows confinement".to_string(),
        )
    } else {
        Check::warn(
            "userns",
            "Windows Tier-2 confinement unavailable; jobs run governed-direct".to_string(),
        )
    }
}

/// Pure tool-cache verdict.
fn tool_cache_verdict(resolved: Result<&std::path::Path, &str>) -> Check {
    match resolved {
        Ok(path) => Check::pass("toolcache", format!("RUNNER_TOOL_CACHE {}", path.display())),
        Err(err) => Check::warn("toolcache", err.to_string()),
    }
}

fn check_tool_cache() -> Check {
    match runner_sandbox::worker::resolve_tool_cache_dir(None) {
        Ok(path) => tool_cache_verdict(Ok(&path)),
        Err(err) => tool_cache_verdict(Err(&err)),
    }
}

fn check_kvm() -> Check {
    if runner_sandbox::microvm::probe_kvm() {
        Check::pass("kvm", "/dev/kvm ready (Tier-1 microVM)".to_string())
    } else {
        Check::warn(
            "kvm",
            "/dev/kvm missing; Tier-1 microVMs unavailable".to_string(),
        )
    }
}

/// Read-only accelerator report (routing telemetry only — never
/// enforcement): VRAM totals plus capability tokens, or unknown.
/// Platform extras ride along: the Windows driver model
/// (TCC/WDDM), the macOS UMA wired limit, and Linux
/// hardware-slice counts.
fn check_gpu() -> Check {
    let caps = runner_core::governor::vram::detect_host_capabilities();
    let mut extras = GpuVerdictExtras::default();
    #[cfg(windows)]
    {
        extras.driver_model = Some(runner_core::governor::windows::detect_gpu_driver_model());
    }
    #[cfg(target_os = "macos")]
    {
        extras.uma_wired_mib = runner_core::governor::darwin::read_iogpu_wired_limit_mb().ok();
    }
    #[cfg(target_os = "linux")]
    {
        extras.slices = runner_core::governor::vram::count_gpu_slices_from(
            std::path::Path::new("/proc/driver/nvidia"),
            std::path::Path::new("/sys/class/drm"),
        );
    }
    gpu_verdict_with(&caps, &extras)
}

/// Platform extras for the GPU verdict: driver model (Windows
/// TCC/WDDM sensing), Apple UMA wired limit (macOS sysctl),
/// and parsed hardware-slice counts (Linux sysfs walks).
#[derive(Debug, Clone, Copy, Default)]
pub struct GpuVerdictExtras {
    pub driver_model: Option<runner_core::governor::vram::GpuDriverModel>,
    pub uma_wired_mib: Option<u64>,
    pub slices: runner_core::governor::vram::SliceInventoryCounts,
}

/// Pure GPU verdict over sensed capabilities: known totals show
/// free/total, totals without host-free (macOS) say so plainly
/// instead of echoing total/total, and bare tokens show alone.
/// Sensed SKU slugs append so `gpu-<sku>` pins are auditable.
/// Test-only shorthand: production always routes through
/// [`gpu_verdict_with`] with live platform extras.
#[cfg(test)]
fn gpu_verdict(caps: &runner_core::governor::vram::HostCapabilities) -> Check {
    gpu_verdict_with(caps, &GpuVerdictExtras::default())
}

/// [`gpu_verdict`] plus platform extras: the driver model
/// label (TCC/WDDM; unknown omits), the UMA wired limit, and
/// nonzero hardware-slice counts.
fn gpu_verdict_with(
    caps: &runner_core::governor::vram::HostCapabilities,
    extras: &GpuVerdictExtras,
) -> Check {
    use runner_core::governor::vram::{GpuDriverModel, HostCapabilities};
    let tokens = |caps: &HostCapabilities| {
        if caps.capabilities.is_empty() {
            "generic".to_string()
        } else {
            caps.capabilities.join(",")
        }
    };
    let skus = caps.sku_inventory().join(",");
    let mut bits = Vec::new();
    match extras.driver_model {
        Some(GpuDriverModel::Tcc) => bits.push("driver: TCC".to_string()),
        Some(GpuDriverModel::Wddm) => bits.push("driver: WDDM".to_string()),
        Some(GpuDriverModel::Unknown) | None => {}
    }
    if let Some(wired) = extras.uma_wired_mib {
        bits.push(format!("uma wired {wired} MiB"));
    }
    let slices = [
        ("mig", extras.slices.mig),
        ("amd_partition", extras.slices.amd_partition),
        ("xe_vf", extras.slices.xe_vf),
    ];
    let kinds: Vec<String> = slices
        .iter()
        .filter(|(_, count)| *count > 0)
        .map(|(kind, count)| format!("{kind}={count}"))
        .collect();
    if !kinds.is_empty() {
        bits.push(format!("slices: {}", kinds.join(" ")));
    }
    let with_extras = |detail: String| {
        let mut detail = if skus.is_empty() {
            detail
        } else {
            format!("{detail}; skus: {skus}")
        };
        for bit in &bits {
            detail.push_str("; ");
            detail.push_str(bit);
        }
        detail
    };
    match (caps.vram_mb, caps.vram_free_mb) {
        (Some(total), Some(free)) => Check::pass(
            "gpu",
            with_extras(format!("VRAM {free}/{total} MB free ({})", tokens(caps))),
        ),
        (Some(total), None) => Check::pass(
            "gpu",
            with_extras(format!(
                "VRAM {total} MB total, host free unknown ({})",
                tokens(caps)
            )),
        ),
        (None, _) if caps.capabilities.is_empty() => Check::warn(
            "gpu",
            with_extras("no accelerator sensed; GPU jobs route elsewhere".to_string()),
        ),
        (None, _) => Check::pass(
            "gpu",
            with_extras(format!("no VRAM reading ({})", caps.capabilities.join(","))),
        ),
    }
}

/// Read-only hardware-slicing report: extended CPU topology
/// (compute units, P/E/LP-E split, NUMA nodes, processor
/// groups), cache-QoS availability, and the `dmem`
/// controller. Informational — never enforcement.
fn check_hardware_slicing() -> Check {
    let topo = runner_core::governor::topology::detect_extended_topology().ok();
    let qos = runner_core::governor::cgroup::probe_hw_cache_qos_from(std::path::Path::new("/sys"));
    let dmem = runner_core::governor::cgroup::CgroupSlice::system_default().dmem_available();
    let mut check = hardware_slicing_verdict(topo.as_ref(), qos, dmem);
    check.detail.push_str(&hypervisor_detail());
    check
}

fn hypervisor_detail() -> String {
    let mut bits = Vec::new();
    if runner_sandbox::microvm::probe_cloud_hypervisor() {
        bits.push("cloud-hypervisor");
    }
    if runner_sandbox::microvm::probe_windows_hcs() {
        bits.push("windows-hcs");
    }
    format!(
        "; hypervisors: {}",
        if bits.is_empty() {
            "none".to_string()
        } else {
            bits.join("/")
        }
    )
}

/// Pure hardware-slicing verdict: topology, cache-QoS
/// mechanisms, and `dmem` in one line. Unreadable topology
/// warns (placement falls back to logical counts); the QoS
/// and `dmem` legs are fail-open by construction.
fn hardware_slicing_verdict(
    topo: Option<&runner_core::governor::topology::ExtendedCpuTopology>,
    qos: runner_core::governor::cgroup::CacheQos,
    dmem_available: bool,
) -> Check {
    use runner_core::governor::topology::{compute_units, CoreClass};
    let Some(topo) = topo else {
        return Check::warn(
            "hardware-slicing",
            "CPU topology unreadable; placement falls back to logical counts".to_string(),
        );
    };
    let mut classes = [0u32; 4];
    for (_, class) in &topo.class_by_cpu {
        classes[match class {
            CoreClass::Performance => 0,
            CoreClass::Efficiency => 1,
            CoreClass::LowPowerEfficiency => 2,
            CoreClass::Standard => 3,
        }] += 1;
    }
    let mut detail = format!(
        "{} logical / {} physical CPUs, {:.1} compute units (P{}/E{}/LP{}/S{})",
        topo.logical,
        topo.physical,
        compute_units(topo),
        classes[0],
        classes[1],
        classes[2],
        classes[3],
    );
    if !topo.numa_nodes.is_empty() {
        detail.push_str(&format!(", {} NUMA nodes", topo.numa_nodes.len()));
    }
    if !topo.processor_groups.is_empty() {
        detail.push_str(&format!("; processor groups {:?}", topo.processor_groups));
    }
    let mut qos_bits = Vec::new();
    if qos.intel_rdt {
        qos_bits.push("RDT");
    }
    if qos.amd_pqos {
        qos_bits.push("PQOS");
    }
    if qos.arm_mpam {
        qos_bits.push("MPAM");
    }
    detail.push_str(&format!(
        "; cache-qos: {}; dmem: {}",
        if qos_bits.is_empty() {
            "none".to_string()
        } else {
            qos_bits.join("/")
        },
        if dmem_available {
            "available"
        } else {
            "unavailable"
        },
    ));
    Check::pass("hardware-slicing", detail)
}

/// Pure scheduling verdict: the fleet selection default jobs use
/// unless a `policy-*` label overrides them. Informational —
/// always passes, since every policy is a valid default.
fn scheduling_verdict(policy: &str) -> Check {
    Check::pass(
        "scheduling",
        format!("default selection policy {policy}; per-job policy-* labels override"),
    )
}

fn check_scheduling(config: &runner_core::config::RunnerConfig) -> Check {
    scheduling_verdict(config.coordinator.selection_policy.name())
}

fn check_ebpf() -> Check {
    if runner_sandbox::ebpf::probe_ebpf() {
        Check::pass(
            "ebpf",
            "unprivileged socket-filter attach works".to_string(),
        )
    } else {
        Check::warn(
            "ebpf",
            "socket-filter attach unavailable; network policy degraded".to_string(),
        )
    }
}

/// OCI container runtime probe, pure over the probe outcome (the
/// caller gathers via [`probe_oci_runtime`](runner_sandbox::oci::probe_oci_runtime)).
fn check_container_runtime(probe: &Result<std::path::PathBuf, String>) -> Check {
    match probe {
        Ok(path) => {
            let name = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .unwrap_or("runtime");
            Check::pass("container", format!("{name} ({})", path.display()))
        }
        Err(_) => Check::warn(
            "container",
            format!("None detected. {}", runner_sandbox::oci::install_guidance()),
        ),
    }
}

/// OCI container device report, pure over gathered outcomes (the
/// caller discovers CDI specs and verifies `/dev/kvm`): how many
/// GPU specs are available and whether KVM containers can
/// isolate. Missing pieces warn (strict launches refuse them).
fn check_container_devices(cdi_specs: &Result<usize, String>, kvm_verified: bool) -> Check {
    match (cdi_specs, kvm_verified) {
        (Ok(count), true) => Check::pass(
            "container-devices",
            format!("{count} CDI specs, /dev/kvm char 10:232 verified"),
        ),
        (Ok(count), false) => Check::warn(
            "container-devices",
            format!(
                "{count} CDI specs, /dev/kvm unavailable (KVM containers refuse under --strict)"
            ),
        ),
        (Err(_), true) => Check::warn(
            "container-devices",
            "/dev/kvm verified, CDI specs unreadable (GPU containers refuse under --strict)"
                .to_string(),
        ),
        (Err(_), false) => Check::warn(
            "container-devices",
            "no CDI specs, no /dev/kvm (GPU/KVM containers refuse under --strict)".to_string(),
        ),
    }
}

async fn check_daemon() -> Check {
    check_daemon_at(&runner_core::ipc::resolve_sock_path()).await
}

/// Daemon liveness against one endpoint (split for tests, which bind
/// an isolated server instead of the production socket).
async fn check_daemon_at(sock: &std::path::Path) -> Check {
    #[cfg(windows)]
    {
        // Pipes have no filesystem presence or POSIX modes: a live
        // ping is the whole signal.
        return match runner_core::ipc::ipc_call(sock, "ping").await {
            Ok(_) => Check::pass(
                "daemon",
                format!("IPC alive at {} (named pipe)", sock.display()),
            ),
            Err(_) => Check::warn("daemon", "daemon not responding".to_string()),
        };
    }
    #[cfg(not(windows))]
    {
        if !sock.exists() {
            return Check::warn(
                "daemon",
                format!("socket {} absent; daemon not running?", sock.display()),
            );
        }
        let mode_ok = std::fs::metadata(sock)
            .map(|m| m.permissions().mode() & 0o777 == 0o600)
            .unwrap_or(false);
        match runner_core::ipc::ipc_call(sock, "ping").await {
            Ok(_) if mode_ok => {
                Check::pass("daemon", format!("IPC alive at {} (0600)", sock.display()))
            }
            Ok(_) => Check::warn(
                "daemon",
                format!(
                    "IPC alive at {} but permissions are not 0600",
                    sock.display()
                ),
            ),
            Err(e) => Check::warn("daemon", format!("socket present but ping failed: {e}")),
        }
    }
}

fn mcp_entry_present(path: &std::path::Path) -> bool {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .and_then(|doc| doc.get("mcpServers")?.get("runner").cloned())
        .is_some()
}

fn check_mcp() -> Check {
    use runner_core::mcp::install::{default_target_path, McpTarget};

    let mut registered = Vec::new();
    for target in [McpTarget::Cursor, McpTarget::Claude] {
        if let Some(path) = default_target_path(target) {
            if mcp_entry_present(&path) {
                registered.push(target.name());
            }
        }
    }
    if registered.is_empty() {
        Check::warn(
            "mcp",
            "no agent registration found; run `runner mcp install --target cursor|claude`"
                .to_string(),
        )
    } else {
        Check::pass("mcp", format!("registered for: {}", registered.join(", ")))
    }
}

fn check_policy() -> Check {
    use runner_enterprise::policy::default_policy_path;
    check_policy_at(default_policy_path().as_deref())
}

fn check_policy_at(path: Option<&std::path::Path>) -> Check {
    use runner_enterprise::policy::load_checked;

    match path {
        Some(path) => match load_checked(path) {
            Ok((policy, note)) if note.starts_with("loaded") => Check::pass(
                "policy",
                format!("{} tenants active ({})", policy.tenants.len(), note),
            ),
            Ok((_, note)) => Check::warn(
                "policy",
                format!("{note} (enterprise dormant until configured)"),
            ),
            Err(err) => Check::fail("policy", err),
        },
        None => Check::warn("policy", "no HOME; cannot locate fleet policy".to_string()),
    }
}

fn check_license() -> Check {
    use runner_enterprise::license::{current_status, LicenseVerifier};

    let verifier = match LicenseVerifier::from_env() {
        Ok(verifier) => verifier,
        Err(err) => return Check::warn("license", err),
    };
    license_verdict(&current_status(&verifier))
}

/// Enterprise license check. A missing license is a Community pass.
/// An explicit token that does not verify warns. `--strict` does not
/// escalate that warning, matching policy and audit warnings.
pub fn license_verdict(status: &runner_enterprise::license::LicenseStatus) -> Check {
    use runner_enterprise::license::{peer_cap_text, LicenseTier};

    let cap = peer_cap_text(status);
    if status.verified {
        let customer = status.customer.as_deref().unwrap_or("");
        let tier = match status.tier {
            LicenseTier::Community => "community",
            LicenseTier::Team => "team",
            LicenseTier::Enterprise => "enterprise",
        };
        let perpetual = if status.expires_at.is_none() {
            " perpetual (no exp)"
        } else {
            ""
        };
        let detail = format!(
            "{tier} license for {customer} via {} (token omitted){perpetual}, {cap}",
            status.source
        );
        if status.pubkey_override {
            return Check::warn(
                "license",
                format!("{detail}; RUNNER_LICENSE_PUBKEY override"),
            );
        }
        return Check::pass("license", detail);
    }
    if status.source == "env" || status.source == "file" {
        return Check::warn(
            "license",
            format!(
                "explicit license rejected: {} (source {}; {cap})",
                status.note, status.source
            ),
        );
    }
    let note = if status.note.is_empty() {
        "no license configured"
    } else {
        status.note.as_str()
    };
    Check::pass("license", format!("community open-core ({note}; {cap})"))
}

fn check_audit() -> Check {
    use runner_enterprise::audit::{default_audit_path, verify_file, VerifyOutcome};

    match default_audit_path() {
        Some(path) => match verify_file(&path) {
            VerifyOutcome::Intact { entries, .. } => {
                Check::pass("audit", format!("SHA-256 chain intact ({entries} entries)"))
            }
            VerifyOutcome::Absent { .. } => Check::warn(
                "audit",
                "no audit trail yet; chain starts on first entry".to_string(),
            ),
            VerifyOutcome::Tampered { reason, .. } => Check::fail("audit", reason),
        },
        None => Check::warn(
            "audit",
            "no home directory; cannot locate audit trail".to_string(),
        ),
    }
}

/// Per-probe TCP connect timeout: the egress check must stay fast
/// even when the network silently drops packets (no RST).
const EGRESS_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// One egress expectation: `target` should be reachable iff `allow`.
struct EgressProbe {
    name: &'static str,
    target: std::net::SocketAddr,
    allow: bool,
}

/// Egress compliance probes. Report-only by design: cloud CI runners
/// legitimately reach instance metadata, and offline hosts cannot
/// reach public HTTPS — so unexpected outcomes are `Warn`, never
/// `Fail`, and can never flip [`overall_ok`].
fn egress_probes() -> Vec<EgressProbe> {
    use std::net::{IpAddr, Ipv4Addr};
    vec![
        EgressProbe {
            name: "egress:metadata",
            target: std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 80),
            allow: false,
        },
        EgressProbe {
            name: "egress:rfc1918",
            target: std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 255, 255, 1)), 443),
            allow: false,
        },
        EgressProbe {
            name: "egress:https",
            target: std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443),
            allow: true,
        },
    ]
}

/// Map a probe outcome to a [`Check`]: matches expectation → `Pass`,
/// anything else → `Warn` (report-only; see [`egress_probes`]).
fn egress_verdict(probe: &EgressProbe, reachable: bool) -> Check {
    let expected = if probe.allow { "allowed" } else { "blocked" };
    let observed = if reachable { "reachable" } else { "blocked" };
    let detail = format!("{}: expected {expected}, observed {observed}", probe.target);
    if reachable == probe.allow {
        Check::pass(probe.name, detail)
    } else {
        Check::warn(probe.name, detail)
    }
}

/// Attempt a TCP connect with a short timeout. `false` covers refused,
/// timed-out, and administratively filtered targets alike.
fn tcp_reachable(target: std::net::SocketAddr) -> bool {
    std::net::TcpStream::connect_timeout(&target, EGRESS_PROBE_TIMEOUT).is_ok()
}

/// Run the egress compliance probes (blocking; each is timeout-bounded).
fn check_egress() -> Vec<Check> {
    egress_probes()
        .iter()
        .map(|probe| egress_verdict(probe, tcp_reachable(probe.target)))
        .collect()
}

/// Compact duration rendering for TTL details (`7d`, `12h`, `90s`).
fn format_ttl(ttl_secs: u64) -> String {
    if ttl_secs == 0 {
        return "disabled".to_string();
    }
    if ttl_secs.is_multiple_of(86_400) {
        return format!("{}d", ttl_secs / 86_400);
    }
    if ttl_secs.is_multiple_of(3600) {
        return format!("{}h", ttl_secs / 3600);
    }
    format!("{ttl_secs}s")
}

/// Gathered cache facts; verdict logic lives in [`cache_verdict`].
struct CacheFacts {
    listen: String,
    writable: bool,
    reachable: bool,
    reachable_known: bool,
    ttl_secs: u64,
}

/// Cache verdict: Pass only when the store is writable, the proxy
/// answers on loopback, and TTL is enabled. Anything else is Warn —
/// a stopped daemon or a fresh host must never fail `doctor`.
fn cache_verdict(facts: &CacheFacts) -> Check {
    let ttl = format_ttl(facts.ttl_secs);
    if !facts.writable {
        return Check::warn(
            "cache",
            format!("store not writable; proxy on {}", facts.listen),
        );
    }
    if !facts.reachable_known {
        return Check::warn(
            "cache",
            format!(
                "store writable, but listen {:?} is unparseable",
                facts.listen
            ),
        );
    }
    if !facts.reachable {
        return Check::warn(
            "cache",
            format!(
                "proxy on {} unreachable (daemon down?), store writable, TTL {ttl}",
                facts.listen
            ),
        );
    }
    if facts.ttl_secs == 0 {
        return Check::warn(
            "cache",
            format!("proxy on {}, store writable, TTL disabled", facts.listen),
        );
    }
    Check::pass(
        "cache",
        format!(
            "proxy on {}, store writable, TTL {ttl} active",
            facts.listen
        ),
    )
}

/// Gathered swarm facts; verdict logic lives in [`swarm_verdict`].
struct SwarmFacts {
    spend_cap_usd: f64,
    rate_usd: f64,
    slots: Result<runner_core::governor::topology::SlotReport, String>,
}

/// Swarm supervisor readiness: the `[swarm]` budget posture plus
/// live host execution slots and memory headroom. Slot detection
/// failure warns (host-specific probe gap), never fails.
fn swarm_verdict(facts: &SwarmFacts) -> Check {
    let cap = if facts.spend_cap_usd > 0.0 {
        format!("cap ${:.2}", facts.spend_cap_usd)
    } else {
        "cap unenforced".to_string()
    };
    match &facts.slots {
        Err(e) => Check::warn("swarm", format!("host slots unreadable: {e}")),
        Ok(report) => Check::pass(
            "swarm",
            format!(
                "ready ({}, ${:.2}/core-hour; {} cores, {} avail, {} slots)",
                cap,
                facts.rate_usd,
                report.topology.logical,
                crate::cache::format_bytes(report.mem_avail_mb * 1024 * 1024),
                report.slots,
            ),
        ),
    }
}

fn check_swarm(config: &runner_core::config::RunnerConfig) -> Check {
    swarm_verdict(&SwarmFacts {
        spend_cap_usd: config.swarm.monthly_spend_cap_usd,
        rate_usd: config.swarm.effective_rate(),
        slots: runner_core::governor::topology::detect_slots(false).map_err(|e| e.to_string()),
    })
}

/// Swarm event bus integrity: a live session round-trips a status
/// transition through a subscribed receiver (no daemon needed —
/// the bus is per-session in-memory).
fn check_swarm_bus() -> Check {
    use runner_core::mcp::swarm::{transition_swarm_status, SwarmSession, SwarmStatus};
    use std::collections::HashMap;

    let mut sessions: HashMap<String, SwarmSession> = HashMap::new();
    sessions.insert(
        "doctor-probe".to_string(),
        SwarmSession::new("doctor-probe".to_string(), 1.0, 512),
    );
    let mut rx = match sessions.get("doctor-probe") {
        Some(session) => session.subscribe(),
        None => return Check::warn("swarm-events", "probe session missing".to_string()),
    };
    if transition_swarm_status(
        &mut sessions,
        "doctor-probe",
        SwarmStatus::Draining,
        std::time::Instant::now(),
    )
    .is_err()
    {
        return Check::warn("swarm-events", "probe transition failed".to_string());
    }
    match rx.try_recv() {
        Ok(runner_core::mcp::swarm::SwarmEvent::StatusChanged {
            status: SwarmStatus::Draining,
            ..
        }) => Check::pass(
            "swarm-events",
            "event bus live (status_changed roundtrip ok)".to_string(),
        ),
        _ => Check::warn("swarm-events", "event bus did not deliver".to_string()),
    }
}

/// Gathered storage facts; verdict logic lives in [`storage_verdict`].
struct StorageFacts {
    metrics: Result<runner_sandbox::oci::gc::VolumeMetrics, String>,
    high_watermark_pct: f64,
}

/// Storage diagnostic: cache volume utilization, free space, and
/// pressure status against the high watermark. Pressure warns
/// (actionable, not fatal); unreadable volumes warn, never fail.
fn storage_verdict(facts: &StorageFacts) -> Check {
    match &facts.metrics {
        Err(e) => Check::warn("storage", format!("cache volume unreadable: {e}")),
        Ok(metrics) => {
            let detail = format!(
                "cache volume {:.1}% used, {} free (evict above {:.0}%)",
                metrics.used_pct(),
                crate::cache::format_bytes(metrics.free_bytes),
                facts.high_watermark_pct,
            );
            if metrics.used_pct() >= facts.high_watermark_pct {
                Check::warn("storage", format!("disk pressure: {detail}"))
            } else {
                Check::pass("storage", detail)
            }
        }
    }
}

fn check_storage(config: &runner_core::config::RunnerConfig) -> Check {
    use runner_sandbox::oci::cache::LayerCache;
    use runner_sandbox::oci::gc::sense_volume;

    let dir = config
        .sandbox
        .container
        .cache_dir
        .clone()
        .unwrap_or_else(LayerCache::default_dir);
    storage_verdict(&StorageFacts {
        metrics: sense_volume(&dir).map_err(|e| e.to_string()),
        high_watermark_pct: f64::from(config.storage.gc.high_watermark_pct),
    })
}

/// Gathered copy-on-write facts; verdict logic lives in
/// [`cow_storage_verdict`].
struct CowFacts {
    dir: std::path::PathBuf,
    capability: Result<runner_core::fs::cow::CowCapability, String>,
    filesystem: String,
    snapshots: Option<(usize, std::path::PathBuf)>,
}

/// CoW storage diagnostic: native block cloning passes; fallback
/// and probe failures warn (snapshots still work through plain
/// copies, so nothing here is fatal).
fn cow_storage_verdict(facts: &CowFacts) -> Check {
    use runner_core::fs::cow::CowCapability;

    let mut detail = format!(
        "{} ({}) at {}",
        facts.filesystem,
        match &facts.capability {
            Ok(CowCapability::Native) => "native block cloning".to_string(),
            Ok(CowCapability::Unsupported { reason }) => format!("copy fallback: {reason}"),
            Err(e) => format!("unprobed: {e}"),
        },
        facts.dir.display()
    );
    match &facts.snapshots {
        Some((count, root)) => detail.push_str(&format!(
            "; {count} workspace snapshots under {}",
            root.display()
        )),
        None => detail.push_str("; not inside a git repository"),
    }
    match &facts.capability {
        Ok(CowCapability::Native) => Check::pass("storage-cow", detail),
        _ => Check::warn(
            "storage-cow",
            format!("{detail} — {}", cow_fallback_guidance()),
        ),
    }
}

/// Platform guidance for hosts stuck on copy fallback.
fn cow_fallback_guidance() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        "for instant snapshots use Btrfs or XFS with reflink"
    }
    #[cfg(target_os = "windows")]
    {
        "for instant snapshots use a ReFS Dev Drive"
    }
    #[cfg(target_os = "macos")]
    {
        "for instant snapshots use an APFS volume"
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        "native cloning unavailable on this platform"
    }
}

/// Workspace snapshot census from an explicit start path (the live
/// check passes the process working directory; tests pass temp
/// dirs): `Some` count plus store root inside a repository, `None`
/// outside one. Listing never fails, so neither does this.
fn workspace_snapshot_summary(start: &std::path::Path) -> Option<(usize, std::path::PathBuf)> {
    let store = runner_core::fs::snapshot::WorkspaceSnapshots::for_repository(start).ok()?;
    Some((store.list().len(), store.dir().to_path_buf()))
}

fn check_cow_storage(config: &runner_core::config::RunnerConfig) -> Check {
    use runner_core::fs::cow::{filesystem_type, probe_cow_capability};
    use runner_sandbox::oci::cache::LayerCache;

    let dir = config
        .sandbox
        .container
        .cache_dir
        .clone()
        .unwrap_or_else(LayerCache::default_dir);
    // Fresh installs have no cache dir yet; create it so the probe
    // tests the real volume instead of erroring on a missing path
    // (mirrors the writability-probe precedent below).
    let capability = match std::fs::create_dir_all(&dir) {
        Ok(()) => probe_cow_capability(&dir).map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    let snapshots = std::env::current_dir()
        .ok()
        .and_then(|cwd| workspace_snapshot_summary(&cwd));
    cow_storage_verdict(&CowFacts {
        filesystem: filesystem_type(&dir),
        dir,
        capability,
        snapshots,
    })
}

/// Storage health report for `runner doctor --storage-json`:
/// the cache volume's filesystem, CoW capability, dirent-type
/// support, space pressure, WSL cross-mount risk, and block
/// traits, plus the verdict. A standalone JSON shape — the
/// checks JSON (`["checks", "ok"]`) stays byte-identical.
#[derive(Debug, Clone)]
pub struct StorageHealthReport {
    pub cache_dir: std::path::PathBuf,
    pub filesystem: String,
    pub cow_native: bool,
    pub cow_detail: String,
    pub d_type_supported: Option<bool>,
    pub volume_used_pct: Option<u32>,
    pub volume_free_bytes: Option<u64>,
    pub wsl_cross_mount_warning: Option<String>,
    pub nvme_backed: Option<bool>,
    pub rotational: Option<bool>,
    /// Cache dir sits on a 9p/WSL9p mount, or `filesystem` is `9p`.
    pub ninep: bool,
    /// Volume filesystem is ReFS.
    pub refs_volume: bool,
    /// ReFS volume, the filesystem Dev Drive uses.
    pub dev_drive: bool,
    pub healthy: bool,
    pub reasons: Vec<String>,
}

/// Facts feeding [`classify_storage_health`] (pure for tests).
#[derive(Debug, Clone)]
pub struct StorageHealthFacts {
    pub filesystem: String,
    pub cow_native: bool,
    pub d_type_supported: Option<bool>,
    pub volume_used_pct: Option<u32>,
    pub wsl_cross_mount_warning: Option<String>,
    pub ninep: bool,
    pub refs_volume: bool,
    pub dev_drive: bool,
}

/// Classify storage health: WSL cross-mounts, missing dirent
/// types, and ≥95% full volumes fail (exit 1); unknown
/// filesystems and copy fallbacks are notes (the volume still
/// works, just slower or blinder).
pub fn classify_storage_health(facts: &StorageHealthFacts) -> (bool, Vec<String>) {
    let mut healthy = true;
    let mut reasons = Vec::new();
    if let Some(warning) = facts.wsl_cross_mount_warning.as_deref() {
        healthy = false;
        reasons.push(warning.to_string());
    }
    if facts.d_type_supported == Some(false) {
        healthy = false;
        reasons.push(
            "directory entries lack types (d_type unsupported): overlay-style checkouts may misbehave"
                .to_string(),
        );
    }
    if let Some(pct) = facts.volume_used_pct {
        if pct >= 95 {
            healthy = false;
            reasons.push(format!(
                "cache volume is {pct}% full: garbage-collect or grow it before jobs fail on ENOSPC"
            ));
        }
    }
    if facts.filesystem.starts_with("unknown") {
        reasons.push(
            "filesystem type is unknown: CoW and dirent probes ran blind; verify manually"
                .to_string(),
        );
    }
    if !facts.cow_native {
        reasons.push(
            "no native block cloning: snapshots fall back to plain copies (slower, not broken)"
                .to_string(),
        );
    }
    if facts.ninep {
        healthy = false;
        reasons.push(
            "cache dir is on a 9p/WSL9p mount: file latency is severe there; move it under the Linux filesystem"
                .to_string(),
        );
    }
    (healthy, reasons)
}

/// `true` when `cache_dir` is covered by a `9p` entry in `/proc/mounts` text.
pub fn ninep_mount_covers(mounts: &str, cache_dir: &std::path::Path) -> bool {
    let cache = cache_dir.to_string_lossy();
    let mut best = 0usize;
    let mut hit = false;
    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        let _device = fields.next();
        let Some(point) = fields.next() else {
            continue;
        };
        let Some(fstype) = fields.next() else {
            continue;
        };
        if fstype != "9p" {
            continue;
        }
        let point = unescape_mount(point);
        let covered = cache == point || cache.starts_with(&format!("{point}/"));
        if covered && point.len() >= best {
            best = point.len();
            hit = true;
        }
    }
    hit
}

fn unescape_mount(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let oct = &raw[i + 1..i + 4];
            if let Ok(v) = u8::from_str_radix(oct, 8) {
                out.push(v as char);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

/// ReFS and Dev Drive (Dev Drive volumes are ReFS).
pub fn refs_and_dev_drive(filesystem: &str) -> (bool, bool) {
    let refs = filesystem.eq_ignore_ascii_case("ReFS");
    (refs, refs)
}

/// Collect the storage health report for the configured cache
/// dir. Every leg fails open to unknown except the verdict
/// inputs, which only fire on proven signals.
pub fn collect_storage_report(config: &runner_core::config::RunnerConfig) -> StorageHealthReport {
    use runner_core::fs::cow::{filesystem_type, probe_cow_capability, CowCapability};
    use runner_sandbox::oci::cache::LayerCache;
    use runner_sandbox::oci::gc::sense_volume;

    let dir = config
        .sandbox
        .container
        .cache_dir
        .clone()
        .unwrap_or_else(LayerCache::default_dir);
    // Fresh installs have no cache dir yet; create it so probes
    // test the real volume (mirrors `check_cow_storage`).
    let _ = std::fs::create_dir_all(&dir);
    let filesystem = filesystem_type(&dir);
    let (cow_native, cow_detail) = match probe_cow_capability(&dir) {
        Ok(CowCapability::Native) => (true, "native block cloning".to_string()),
        Ok(CowCapability::Unsupported { reason }) => (false, format!("copy fallback: {reason}")),
        Err(e) => (false, format!("unprobed: {e}")),
    };
    let (volume_used_pct, volume_free_bytes) = match sense_volume(&dir) {
        Ok(metrics) => (
            Some((metrics.used_pct().round() as u32).min(100)),
            Some(metrics.free_bytes),
        ),
        Err(_) => (None, None),
    };
    let wsl_cross_mount_warning = wsl_cross_mount_warning(
        &dir,
        &std::fs::read_to_string("/proc/version").unwrap_or_default(),
        std::env::var("WSL_DISTRO_NAME")
            .ok()
            .filter(|s| !s.is_empty())
            .as_deref(),
    );
    let (nvme_backed, rotational) = probe_block_traits(&dir);
    let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    let ninep = filesystem == "9p" || ninep_mount_covers(&mounts, &dir);
    let (refs_volume, dev_drive) = refs_and_dev_drive(&filesystem);
    let facts = StorageHealthFacts {
        filesystem: filesystem.clone(),
        cow_native,
        d_type_supported: probe_dirent_type_supported(&dir),
        volume_used_pct,
        wsl_cross_mount_warning: wsl_cross_mount_warning.clone(),
        ninep,
        refs_volume,
        dev_drive,
    };
    let (healthy, reasons) = classify_storage_health(&facts);
    StorageHealthReport {
        cache_dir: dir,
        filesystem,
        cow_native,
        cow_detail,
        d_type_supported: facts.d_type_supported,
        volume_used_pct,
        volume_free_bytes,
        wsl_cross_mount_warning,
        nvme_backed,
        rotational,
        ninep,
        refs_volume,
        dev_drive,
        healthy,
        reasons,
    }
}

/// Render the storage report as pretty JSON with stable keys.
pub fn render_storage_json(report: &StorageHealthReport) -> String {
    let value = serde_json::json!({
        "cache_dir": report.cache_dir.to_string_lossy(),
        "filesystem": report.filesystem,
        "cow_native": report.cow_native,
        "cow_detail": report.cow_detail,
        "d_type_supported": report.d_type_supported,
        "volume_used_pct": report.volume_used_pct,
        "volume_free_bytes": report.volume_free_bytes,
        "wsl_cross_mount_warning": report.wsl_cross_mount_warning,
        "nvme_backed": report.nvme_backed,
        "rotational": report.rotational,
        "ninep": report.ninep,
        "refs_volume": report.refs_volume,
        "dev_drive": report.dev_drive,
        "healthy": report.healthy,
        "reasons": report.reasons,
    });
    serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".to_string())
}

/// Warn when the cache sits on a WSL `/mnt/` cross-mount (pure
/// for tests): 9P round-trips make cache-heavy jobs crawl.
fn wsl_cross_mount_warning(
    cache_dir: &std::path::Path,
    proc_version: &str,
    distro: Option<&str>,
) -> Option<String> {
    use std::path::Component;
    let lowered = proc_version.to_ascii_lowercase();
    let wsl = distro.is_some() || lowered.contains("microsoft") || lowered.contains("wsl");
    if !wsl {
        return None;
    }
    let mut components = cache_dir.components();
    let under_mnt = matches!(components.next(), Some(Component::RootDir))
        && matches!(components.next(), Some(Component::Normal(name)) if name == "mnt");
    if !under_mnt {
        return None;
    }
    Some(format!(
        "cache dir {} sits on a WSL /mnt/ cross-mount: file latency is severe there; move it under the Linux filesystem",
        cache_dir.display()
    ))
}

/// Probe dirent-type support with raw `getdents64`: any entry
/// with `DT_UNKNOWN` proves the filesystem hides types
/// (`Some(false)`); fully typed entries prove support. Empty
/// reads and syscall failures answer unknown (`None`), never a
/// verdict — only a proven signal may fail the report.
/// Linux-only: off Linux there is no dirent-type concept to
/// probe, so the answer is always unknown.
#[cfg(target_os = "linux")]
fn probe_dirent_type_supported(dir: &std::path::Path) -> Option<bool> {
    use std::os::unix::io::AsRawFd;
    let file = std::fs::File::open(dir).ok()?;
    let fd = file.as_raw_fd();
    let mut buf = [0u8; 8192];
    let mut saw_any = false;
    loop {
        // SAFETY: valid fd, valid buffer, direct syscall.
        let n = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                fd as libc::c_long,
                buf.as_mut_ptr() as libc::c_long,
                buf.len() as libc::c_long,
            )
        };
        if n < 0 {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if errno == libc::EINTR {
                continue;
            }
            return None;
        }
        if n == 0 {
            break;
        }
        // `linux_dirent64`: d_ino u64, d_off i64, d_reclen u16
        // at 16, d_type u8 at 18.
        let mut off = 0usize;
        while off + 19 <= n as usize {
            let reclen = u16::from_ne_bytes(buf[off + 16..off + 18].try_into().ok()?) as usize;
            if reclen == 0 {
                break;
            }
            saw_any = true;
            if buf[off + 18] == libc::DT_UNKNOWN {
                return Some(false);
            }
            off += reclen;
        }
    }
    if saw_any {
        Some(true)
    } else {
        None
    }
}

#[cfg(not(target_os = "linux"))]
fn probe_dirent_type_supported(_dir: &std::path::Path) -> Option<bool> {
    None
}

/// Block traits for the volume holding `path`: NVMe-backed and
/// rotational, each unknown (`None`) when sysfs cannot prove
/// it. Linux-only; elsewhere always unknown.
#[cfg(target_os = "linux")]
fn probe_block_traits(path: &std::path::Path) -> (Option<bool>, Option<bool>) {
    use std::os::unix::fs::MetadataExt;
    let dev = match std::fs::metadata(path) {
        Ok(meta) => meta.dev(),
        Err(_) => return (None, None),
    };
    block_traits_for_device(
        std::path::Path::new("/sys"),
        libc::major(dev),
        libc::minor(dev),
    )
}

#[cfg(not(target_os = "linux"))]
fn probe_block_traits(_path: &std::path::Path) -> (Option<bool>, Option<bool>) {
    (None, None)
}

/// Resolve `major:minor` under `sys_root` to its disk and read
/// `queue/rotational`: the disk name decides NVMe (`nvme*`),
/// the queue file decides rotation. Any miss answers unknown.
#[cfg(target_os = "linux")]
fn block_traits_for_device(
    sys_root: &std::path::Path,
    major: u32,
    minor: u32,
) -> (Option<bool>, Option<bool>) {
    let link = sys_root.join(format!("dev/block/{major}:{minor}"));
    let canonical = match std::fs::canonicalize(&link) {
        Ok(path) => path,
        Err(_) => return (None, None),
    };
    for ancestor in canonical.ancestors() {
        let queue = ancestor.join("queue/rotational");
        if queue.is_file() {
            let name = ancestor
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            let rotational = std::fs::read_to_string(&queue)
                .ok()
                .map(|text| text.trim() != "0");
            return (Some(name.starts_with("nvme")), rotational);
        }
    }
    (None, None)
}

/// Facts feeding the `machines` verdict (pure for tests).
struct MachineFacts {
    enabled: bool,
    dir: std::path::PathBuf,
    store_open: Result<usize, String>,
    cow: Result<String, String>,
    kvm_ready: bool,
    oci_ready: bool,
    gpu_count: u32,
    gpu_tokens: String,
}

/// Pure machines verdict: store dir + writability, machine
/// count, CoW support, KVM/OCI readiness, and universal GPU
/// count/inventory. Additive surface, so problems warn (never
/// fail the whole report).
fn machines_verdict(facts: &MachineFacts) -> Check {
    if !facts.enabled {
        return Check::warn(
            "machines",
            "sandbox.machines disabled; machine slots unavailable".to_string(),
        );
    }
    let count = match &facts.store_open {
        Ok(count) => count.to_string(),
        Err(e) => {
            return Check::warn(
                "machines",
                format!("store {} unusable: {e}", facts.dir.display()),
            );
        }
    };
    let cow = match &facts.cow {
        Ok(kind) => kind.clone(),
        Err(e) => format!("cow probe failed ({e})"),
    };
    let kvm = if facts.kvm_ready { "ready" } else { "missing" };
    let oci = if facts.oci_ready { "ready" } else { "missing" };
    Check::pass(
        "machines",
        format!(
            "store {} ({} machines, cow {cow}; kvm {kvm}, oci {oci}; gpus {} [{}])",
            facts.dir.display(),
            count,
            facts.gpu_count,
            facts.gpu_tokens,
        ),
    )
}

fn check_machines(config: &runner_core::config::RunnerConfig) -> Check {
    use runner_core::fs::cow::probe_cow_capability;
    use runner_core::fs::machine::resolve_machine_dir;

    let machines = &config.sandbox.machines;
    let dir = resolve_machine_dir(machines.dir.as_deref());
    let store_open = runner_sandbox::machine_runtime::MachineRuntime::open(machines)
        .map_err(|e| e.to_string())
        .and_then(|runtime| {
            runtime
                .store()
                .list_machines()
                .map(|records| records.len())
                .map_err(|e| e.to_string())
        });
    // Probe CoW on the store root (creating it mirrors the cache
    // check precedent so the probe tests the real volume).
    let cow = match std::fs::create_dir_all(&dir) {
        Ok(()) => probe_cow_capability(&dir)
            .map(|cap| format!("{cap:?}"))
            .map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    let caps = runner_core::governor::vram::detect_host_capabilities();
    let gpu_tokens = if caps.capabilities.is_empty() {
        "generic".to_string()
    } else {
        caps.capabilities.join(",")
    };
    machines_verdict(&MachineFacts {
        enabled: machines.enabled,
        dir,
        store_open,
        cow: cow.map_err(|e| e.to_string()),
        kvm_ready: runner_sandbox::microvm::probe_kvm(),
        oci_ready: runner_sandbox::oci::probe_oci_runtime(
            config.sandbox.container.runtime_path.as_deref(),
        )
        .is_ok(),
        gpu_count: caps.gpu_count(),
        gpu_tokens,
    })
}

/// Real writability proof: permission bits lie under ACLs and
/// overlays, so create the directory and round-trip a probe file.
fn store_writable(dir: &std::path::Path) -> bool {
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(".doctor-write-probe");
    if std::fs::write(&probe, b"ok").is_err() {
        return false;
    }
    std::fs::remove_file(&probe).is_ok()
}

fn check_cache(config: &runner_core::config::RunnerConfig) -> Check {
    use runner_core::config::resolve_cache_dir;
    use std::str::FromStr;

    let dir = resolve_cache_dir(&config.cache);
    let writable = store_writable(&dir);
    let listen = config.cache.listen.clone();
    let (reachable, reachable_known) = match std::net::SocketAddr::from_str(&listen) {
        Ok(addr) => (tcp_reachable(addr), true),
        Err(_) => (false, false),
    };
    cache_verdict(&CacheFacts {
        listen,
        writable,
        reachable,
        reachable_known,
        ttl_secs: config.cache.ttl_secs,
    })
}

/// Gathered workstation-guard facts; verdict in [`guards_verdict`].
struct GuardFacts {
    temp_c: Option<f64>,
    discharging: bool,
}

/// Guard verdict: always Pass except on battery (Warn: the governor
/// halts intake while discharging, which operators should know).
/// Missing sensors read as no-temp / AC, never as failure.
fn guards_verdict(facts: &GuardFacts) -> Check {
    let temp = facts
        .temp_c
        .map(|t| format!("{t:.1}°C"))
        .unwrap_or_else(|| "n/a (no sensor)".to_string());
    let power = if facts.discharging { "battery" } else { "AC" };
    let detail = format!("temp {temp}, power {power} (85°C latch armed)");
    if facts.discharging {
        Check::warn("guards", detail)
    } else {
        Check::pass("guards", detail)
    }
}

fn check_workstation_guards() -> Check {
    use runner_core::governor::thermal::{package_temp_c, power_state, PowerState};

    guards_verdict(&GuardFacts {
        temp_c: package_temp_c(),
        discharging: power_state() == PowerState::Discharging,
    })
}

/// Gathered AFK facts; verdict in [`afk_verdict`].
struct AfkFacts {
    mode: String,
    detector: bool,
}

/// AFK verdict: the configured mode (canonicalized) plus detector
/// presence. A missing detector is Warn, never Fail: headless hosts
/// without logind govern safely via fail-safe Active.
fn afk_verdict(facts: &AfkFacts) -> Check {
    if facts.detector {
        Check::pass("afk", format!("mode {}, idle detector ready", facts.mode))
    } else {
        Check::warn(
            "afk",
            format!(
                "mode {}, no loginctl detector (headless-safe: reads Active)",
                facts.mode
            ),
        )
    }
}

/// No-op pump handler: the doctor only needs the transport socket
/// for STUN, never for mesh traffic.
struct NoopHandler;

impl runner_core::mesh::transport::PeerHandler for NoopHandler {
    fn on_announce<'a>(
        &'a self,
        _tx: &'a runner_core::mesh::transport::PeerTransport,
        _announce: runner_core::mesh::proto::JoinAnnounce,
        _src: runner_core::mesh::transport::Endpoint,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {})
    }

    fn on_established<'a>(
        &'a self,
        _tx: &'a runner_core::mesh::transport::PeerTransport,
        _node_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {})
    }

    fn on_message<'a>(
        &'a self,
        _tx: &'a runner_core::mesh::transport::PeerTransport,
        _node_id: &'a str,
        _msg: runner_core::mesh::proto::PeerMessage,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {})
    }
}

struct NatFacts {
    reflexive: Option<std::net::SocketAddr>,
    /// `direct` (no NAT), `cone`, `symmetric`, or `unknown` (one server).
    class: Option<String>,
    error: Option<String>,
}

/// NAT class name: reflexive == source IP toward the server means no
/// NAT in the path (`direct`); otherwise the two-server comparison
/// decides, or `unknown` when only one server answered.
fn nat_class_name(nat: Option<runner_core::mesh::stun::NatClass>, direct: bool) -> String {
    if direct {
        return "direct".to_string();
    }
    match nat {
        Some(runner_core::mesh::stun::NatClass::Cone) => "cone".to_string(),
        Some(runner_core::mesh::stun::NatClass::Symmetric) => "symmetric".to_string(),
        None => "unknown".to_string(),
    }
}

/// Cleartext relay listener. Disabled is a pass. Loopback and
/// private binds warn. A public or unspecified bind warns, and
/// strict mode fails it (the detail contains `public`).
fn check_relay(config: &runner_core::config::RunnerConfig) -> Check {
    use runner_core::mesh::relay::{classify_relay_listen, RelayBind};
    match config.mesh.relay_listen.as_deref() {
        None => Check::pass("relay", "disabled".to_string()),
        Some(listen) => match classify_relay_listen(listen) {
            RelayBind::Invalid => {
                Check::fail("relay", format!("relay_listen {listen:?} is not IP:port"))
            }
            RelayBind::Loopback => {
                Check::warn("relay", format!("cleartext HTTP on loopback {listen}"))
            }
            RelayBind::Private => {
                Check::warn("relay", format!("cleartext HTTP on private {listen}"))
            }
            RelayBind::Public => Check::warn("relay", format!("cleartext HTTP on public {listen}")),
        },
    }
}

fn nat_verdict(facts: &NatFacts) -> Check {
    match (&facts.reflexive, &facts.class) {
        (Some(addr), Some(class)) if class == "symmetric" => Check::warn(
            "nat",
            format!(
                "reflexive {addr}, symmetric NAT — unreachable peers fall back to cloud burst same-tick"
            ),
        ),
        (Some(addr), Some(class)) => {
            Check::pass("nat", format!("reflexive {addr}, NAT class: {class}"))
        }
        (Some(addr), None) => Check::pass("nat", format!("reflexive {addr}")),
        (None, _) => match &facts.error {
            Some(_) => Check::warn(
                "nat",
                "STUN unavailable. WAN peers route via observed source only".to_string(),
            ),
            None => Check::warn(
                "nat",
                "STUN disabled or no usable IPv4 endpoints; WAN peers route via observed source only".to_string(),
            ),
        },
    }
}

/// WAN NAT readiness: reflexive address + class via the configured
/// STUN servers. Warns (never fails) when offline, disabled, or
/// symmetric — the mesh degrades gracefully in all three cases.
async fn check_nat(config: &runner_core::config::RunnerConfig) -> Check {
    use runner_core::mesh::stun::{
        discover_via_transport, local_addr_for, resolve_stun_candidates, stun_servers,
        StunCandidateFilter,
    };
    use runner_core::mesh::transport::{PeerTransport, TransportConfig};

    let mut servers = resolve_stun_candidates(
        &stun_servers(&config.mesh),
        &StunCandidateFilter::default(),
        &config.mesh.stun_allowlist,
        false,
    )
    .await;
    // The local probe binds an IPv4 socket.
    servers.retain(std::net::SocketAddr::is_ipv4);
    if servers.is_empty() {
        return nat_verdict(&NatFacts {
            reflexive: None,
            class: None,
            error: None,
        });
    }
    let tx = match PeerTransport::spawn(
        TransportConfig {
            listen: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
            keys: runner_core::mesh::peer::generate_keypair(),
        },
        std::sync::Arc::new(NoopHandler),
    )
    .await
    {
        Ok(tx) => tx,
        Err(e) => {
            return nat_verdict(&NatFacts {
                reflexive: None,
                class: None,
                error: Some(e),
            });
        }
    };
    let source_ip = servers.first().and_then(|s| local_addr_for(*s));
    match discover_via_transport(&tx, &servers).await {
        Ok(found) => {
            let direct = source_ip.is_some_and(|ip| ip == found.reflexive.ip());
            let class = nat_class_name(found.nat, direct);
            nat_verdict(&NatFacts {
                reflexive: Some(found.reflexive),
                class: Some(class),
                error: None,
            })
        }
        Err(e) => nat_verdict(&NatFacts {
            reflexive: None,
            class: None,
            error: Some(e),
        }),
    }
}

struct WslFacts {
    proc_version: String,
    distro: Option<String>,
    systemd_active: bool,
}

fn wsl_verdict(facts: &WslFacts) -> Check {
    let lowered = facts.proc_version.to_ascii_lowercase();
    if !lowered.contains("microsoft") && facts.distro.is_none() {
        return Check::pass("wsl", "not running under WSL".to_string());
    }
    let generation = if lowered.contains("wsl2") {
        "WSL2"
    } else {
        "WSL"
    };
    let distro = facts
        .distro
        .clone()
        .unwrap_or_else(|| "unknown distro".to_string());
    if facts.systemd_active {
        Check::pass("wsl", format!("{generation} ({distro}), systemd active"))
    } else {
        Check::warn(
            "wsl",
            format!(
                "{generation} ({distro}) without systemd; set [boot] systemd=true in /etc/wsl.conf and run: wsl --shutdown"
            ),
        )
    }
}

/// Windows Subsystem for Linux identity + systemd readiness. Never
/// fails: native Linux passes trivially, WSL without systemd warns
/// with the exact remediation (see docs/windows.md).
fn check_wsl() -> Check {
    wsl_verdict(&WslFacts {
        proc_version: std::fs::read_to_string("/proc/version").unwrap_or_default(),
        distro: std::env::var("WSL_DISTRO_NAME")
            .ok()
            .filter(|s| !s.is_empty()),
        systemd_active: std::path::Path::new("/run/systemd/system").is_dir(),
    })
}

fn check_afk_boost(config: &runner_core::config::RunnerConfig) -> Check {
    use runner_core::governor::afk::{detector_available, AfkMode};

    afk_verdict(&AfkFacts {
        mode: AfkMode::parse(&config.governor.afk_mode).name().to_string(),
        detector: detector_available(),
    })
}

/// Gather every check; `enterprise` adds policy + audit continuity,
/// `egress` adds the report-only network compliance probes.
pub async fn run_all(
    config: &runner_core::config::RunnerConfig,
    enterprise: bool,
    egress: bool,
) -> Vec<Check> {
    let mut checks = vec![
        check_kernel(),
        check_cgroup(),
        check_userns(),
        check_kvm(),
        check_tool_cache(),
        check_gpu(),
        check_hardware_slicing(),
        check_scheduling(config),
        check_ebpf(),
        check_container_runtime(&runner_sandbox::oci::probe_oci_runtime(
            config.sandbox.container.runtime_path.as_deref(),
        )),
        check_container_devices(
            &runner_sandbox::oci::cdi::discover_cdi_specs(
                &config
                    .sandbox
                    .container
                    .cdi_dirs
                    .clone()
                    .unwrap_or_else(|| {
                        runner_sandbox::oci::cdi::DEFAULT_CDI_DIRS
                            .iter()
                            .map(std::path::PathBuf::from)
                            .collect()
                    }),
            )
            .map(|specs| specs.len()),
            runner_sandbox::oci::cdi::verify_kvm_node().is_ok(),
        ),
        check_swarm(config),
        check_swarm_bus(),
        check_storage(config),
        check_cow_storage(config),
        check_machines(config),
        check_daemon().await,
        check_mcp(),
        check_cache(config),
        check_workstation_guards(),
        check_afk_boost(config),
        check_nat(config).await,
        check_wsl(),
        check_relay(config),
        check_ha(config),
    ];
    if enterprise {
        checks.push(check_policy());
        checks.push(check_audit());
        checks.push(check_license());
    }
    if egress {
        checks.extend(check_egress());
    }
    checks
}

/// True when no check failed (warnings allowed).
pub fn overall_ok(checks: &[Check]) -> bool {
    !checks.iter().any(|c| c.status == Status::Fail)
}

/// Strict-mode escalation: warnings on the sandbox-guardrail checks
/// (`userns`, `ebpf`, `cgroupsv2`) become failures. Everything else
/// keeps its verdict.
pub fn apply_strict(checks: &mut [Check]) {
    for check in checks {
        if matches!(check.name.as_str(), "userns" | "ebpf" | "cgroupsv2")
            && check.status == Status::Warn
        {
            check.status = Status::Fail;
        }
        // Public cleartext relay fails under strict. Loopback and
        // private warnings stay warnings.
        if check.name == "relay" && check.status == Status::Warn && check.detail.contains("public")
        {
            check.status = Status::Fail;
        }
        if check.name == "ha" && check.status == Status::Warn {
            check.status = Status::Fail;
        }
    }
}

fn check_ha(config: &runner_core::config::RunnerConfig) -> Check {
    if !config.ha.enabled {
        return Check::pass("ha", "disabled (single node)".to_string());
    }
    let explicit_id = !config.ha.node_id.trim().is_empty();
    let checkpoint = config.ha.checkpoint_path.is_some();
    if explicit_id && checkpoint {
        return Check::pass(
            "ha",
            format!(
                "enabled node '{}' with a file checkpoint",
                config.ha.node_id.trim()
            ),
        );
    }
    let mut why = Vec::new();
    if !explicit_id {
        why.push("node_id defaults to \"local\"");
    }
    if !checkpoint {
        why.push("checkpoint_path is unset (memory backend)");
    }
    Check::warn("ha", format!("enabled but {}", why.join("; ")))
}

/// Human-readable checklist.
pub fn render_text(checks: &[Check]) -> String {
    let mut out = String::from("runner doctor\n");
    for check in checks {
        out.push_str(&format!(
            "{} {:<10} {}\n",
            check.status.glyph(),
            check.name,
            check.detail
        ));
    }
    out.push_str(if overall_ok(checks) {
        "result: healthy\n"
    } else {
        "result: FAILURES PRESENT\n"
    });
    out
}

/// Machine-readable report.
pub fn render_json(checks: &[Check]) -> String {
    let items: Vec<serde_json::Value> = checks
        .iter()
        .map(|c| {
            serde_json::json!({ "name": c.name, "status": c.status.name(), "detail": c.detail })
        })
        .collect();
    serde_json::to_string_pretty(&serde_json::json!({ "checks": items, "ok": overall_ok(checks) }))
        .unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine_facts() -> MachineFacts {
        MachineFacts {
            enabled: true,
            dir: std::path::PathBuf::from("/data/machines"),
            store_open: Ok(3),
            cow: Ok("Reflink".to_string()),
            kvm_ready: true,
            oci_ready: false,
            gpu_count: 2,
            gpu_tokens: "cuda".to_string(),
        }
    }

    #[test]
    fn machines_verdict_reports_store_cow_kvm_oci_and_gpus() {
        let pass = machines_verdict(&machine_facts());
        assert_eq!(pass.name, "machines");
        assert!(matches!(pass.status, Status::Pass));
        assert!(pass.detail.contains("/data/machines"), "{}", pass.detail);
        assert!(pass.detail.contains("3 machines"), "{}", pass.detail);
        assert!(pass.detail.contains("cow Reflink"), "{}", pass.detail);
        assert!(pass.detail.contains("kvm ready"), "{}", pass.detail);
        assert!(pass.detail.contains("oci missing"), "{}", pass.detail);
        assert!(pass.detail.contains("gpus 2 [cuda]"), "{}", pass.detail);

        let mut disabled = machine_facts();
        disabled.enabled = false;
        let verdict = machines_verdict(&disabled);
        assert!(matches!(verdict.status, Status::Warn));
        assert!(verdict.detail.contains("disabled"), "{}", verdict.detail);

        let mut broken = machine_facts();
        broken.store_open = Err("lock wedged".to_string());
        let verdict = machines_verdict(&broken);
        assert!(matches!(verdict.status, Status::Warn));
        assert!(verdict.detail.contains("unusable"), "{}", verdict.detail);
    }

    #[test]
    fn windows_tier2_and_tool_cache_verdicts() {
        let ready = windows_tier2_verdict(true);
        assert_eq!(ready.name, "userns");
        assert!(matches!(ready.status, Status::Pass));
        assert!(ready.detail.contains("AppContainer"), "{}", ready.detail);
        let missing = windows_tier2_verdict(false);
        assert_eq!(missing.name, "userns");
        assert!(matches!(missing.status, Status::Warn));
        let path = std::path::Path::new("/var/cache/runner/toolcache");
        let ok = tool_cache_verdict(Ok(path));
        assert_eq!(ok.name, "toolcache");
        assert!(matches!(ok.status, Status::Pass));
        assert!(ok.detail.contains("RUNNER_TOOL_CACHE"), "{}", ok.detail);
        assert!(ok.detail.contains("toolcache"), "{}", ok.detail);
        let bad = tool_cache_verdict(Err("tool cache path is a symlink, refusing"));
        assert_eq!(bad.name, "toolcache");
        assert!(matches!(bad.status, Status::Warn));
        assert!(bad.detail.contains("symlink"), "{}", bad.detail);
    }

    #[test]
    fn gpu_verdict_covers_known_and_unknown_free() {
        use runner_core::governor::vram::HostCapabilities;
        // Known free: free/total line.
        let check = gpu_verdict(&HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(24576),
            vram_free_mb: Some(20000),
            cuda_devices: Vec::new(),
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        });
        assert_eq!(check.name, "gpu");
        assert!(matches!(check.status, Status::Pass));
        assert!(check.detail.contains("20000/24576"), "{}", check.detail);
        // Total without host free (macOS): says unknown, never
        // echoes total/total.
        let check = gpu_verdict(&HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(24576),
            vram_free_mb: None,
            cuda_devices: Vec::new(),
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "metal".to_string()],
        });
        assert!(matches!(check.status, Status::Pass));
        assert!(check.detail.contains("unknown"), "{}", check.detail);
        assert!(!check.detail.contains("24576/24576"), "{}", check.detail);
        // Bare tokens without readings.
        let check = gpu_verdict(&HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: None,
            vram_free_mb: None,
            cuda_devices: Vec::new(),
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["kvm".to_string()],
        });
        assert!(check.detail.contains("no VRAM reading"), "{}", check.detail);
        // Nothing at all: warn.
        let check = gpu_verdict(&HostCapabilities::default());
        assert!(matches!(check.status, Status::Warn));
    }

    #[test]
    fn gpu_verdict_appends_sensed_skus() {
        use runner_core::governor::vram::{DeviceId, HostCapabilities, VramSample};
        let caps = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(98304),
            vram_free_mb: Some(98304),
            cuda_devices: vec![
                VramSample {
                    id: DeviceId::Cuda(0),
                    total_mb: 81920,
                    free_mb: Some(81920),
                    product_name: Some("NVIDIA H100 80GB HBM3".to_string()),
                    gpu_sku: Some("h100".to_string()),
                    compute_cap: Some((9, 0)),
                },
                VramSample {
                    id: DeviceId::Cuda(1),
                    total_mb: 16384,
                    free_mb: Some(16384),
                    product_name: Some("Tesla T4".to_string()),
                    gpu_sku: Some("t4".to_string()),
                    compute_cap: Some((7, 5)),
                },
            ],
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        let check = gpu_verdict(&caps);
        assert!(matches!(check.status, Status::Pass));
        assert!(check.detail.contains("skus: h100,t4"), "{}", check.detail);
        // No inventory: no suffix (detail shape unchanged).
        let bare = gpu_verdict(&HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(24576),
            vram_free_mb: Some(20000),
            cuda_devices: Vec::new(),
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        });
        assert!(!bare.detail.contains("skus:"), "{}", bare.detail);
    }

    #[test]
    fn gpu_verdict_with_appends_platform_extras() {
        use runner_core::governor::vram::{GpuDriverModel, HostCapabilities, SliceInventoryCounts};
        let caps = HostCapabilities {
            generic_devices: Vec::new(),
            vram_mb: Some(81920),
            vram_free_mb: Some(80000),
            cuda_devices: Vec::new(),
            rocm_devices: Vec::new(),
            rocm_ordinals: Vec::new(),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
        };
        let check = gpu_verdict_with(
            &caps,
            &GpuVerdictExtras {
                driver_model: Some(GpuDriverModel::Tcc),
                uma_wired_mib: None,
                slices: SliceInventoryCounts {
                    mig: 2,
                    amd_partition: 0,
                    xe_vf: 4,
                },
            },
        );
        assert!(check.detail.contains("driver: TCC"), "{}", check.detail);
        assert!(
            check.detail.contains("slices: mig=2 xe_vf=4"),
            "{}",
            check.detail
        );
        assert!(!check.detail.contains("amd_partition"), "{}", check.detail);
        let check = gpu_verdict_with(
            &caps,
            &GpuVerdictExtras {
                driver_model: Some(GpuDriverModel::Wddm),
                uma_wired_mib: Some(12288),
                slices: SliceInventoryCounts::default(),
            },
        );
        assert!(check.detail.contains("driver: WDDM"), "{}", check.detail);
        assert!(
            check.detail.contains("uma wired 12288 MiB"),
            "{}",
            check.detail
        );
        assert!(!check.detail.contains("slices:"), "{}", check.detail);
        // Unknown driver and empty extras render nothing extra.
        let plain = gpu_verdict(&caps);
        let check = gpu_verdict_with(
            &caps,
            &GpuVerdictExtras {
                driver_model: Some(GpuDriverModel::Unknown),
                ..GpuVerdictExtras::default()
            },
        );
        assert_eq!(check.detail, plain.detail);
    }

    #[test]
    fn hardware_slicing_verdict_reports_topology_qos_and_dmem() {
        use runner_core::governor::cgroup::CacheQos;
        use runner_core::governor::topology::{CoreClass, ExtendedCpuTopology};
        let topo = ExtendedCpuTopology {
            logical: 8,
            physical: 6,
            class_by_cpu: vec![
                (0, CoreClass::Performance),
                (1, CoreClass::Performance),
                (2, CoreClass::Efficiency),
                (3, CoreClass::Efficiency),
                (4, CoreClass::LowPowerEfficiency),
                (5, CoreClass::Standard),
                (6, CoreClass::Standard),
                (7, CoreClass::Standard),
            ],
            sibling_count_by_cpu: Vec::new(),
            capacity_by_cpu: Vec::new(),
            l3_clusters: Vec::new(),
            numa_nodes: vec![(0, vec![0, 1, 2, 3]), (1, vec![4, 5, 6, 7])],
            processor_groups: vec![8],
        };
        let check = hardware_slicing_verdict(
            Some(&topo),
            CacheQos {
                intel_rdt: true,
                arm_mpam: false,
                amd_pqos: false,
            },
            true,
        );
        assert_eq!(check.name, "hardware-slicing");
        assert!(matches!(check.status, Status::Pass));
        assert!(
            check.detail.contains("8 logical / 6 physical"),
            "{}",
            check.detail
        );
        assert!(check.detail.contains("P2/E2/LP1/S3"), "{}", check.detail);
        assert!(check.detail.contains("compute units"), "{}", check.detail);
        assert!(check.detail.contains("2 NUMA nodes"), "{}", check.detail);
        assert!(
            check.detail.contains("processor groups [8]"),
            "{}",
            check.detail
        );
        assert!(check.detail.contains("cache-qos: RDT"), "{}", check.detail);
        assert!(check.detail.contains("dmem: available"), "{}", check.detail);
        // Bare topology: no NUMA/groups legs, QoS none, dmem off.
        let check = hardware_slicing_verdict(
            Some(&ExtendedCpuTopology {
                logical: 4,
                physical: 4,
                ..ExtendedCpuTopology::default()
            }),
            CacheQos::default(),
            false,
        );
        assert!(matches!(check.status, Status::Pass));
        assert!(!check.detail.contains("NUMA"), "{}", check.detail);
        assert!(
            !check.detail.contains("processor groups"),
            "{}",
            check.detail
        );
        assert!(check.detail.contains("cache-qos: none"), "{}", check.detail);
        assert!(
            check.detail.contains("dmem: unavailable"),
            "{}",
            check.detail
        );
        // Unreadable topology warns.
        let check = hardware_slicing_verdict(None, CacheQos::default(), false);
        assert!(matches!(check.status, Status::Warn));
    }

    #[test]
    fn scheduling_verdict_names_the_default() {
        let check = scheduling_verdict("best-fit");
        assert_eq!(check.name, "scheduling");
        assert!(matches!(check.status, Status::Pass));
        assert!(check.detail.contains("best-fit"), "{}", check.detail);
        assert!(check.detail.contains("policy-*"), "{}", check.detail);
        let check = check_scheduling(&runner_core::config::RunnerConfig::default());
        assert!(check.detail.contains("best-fit"), "{}", check.detail);
    }

    #[test]
    fn kernel_releases_parse() {
        assert_eq!(parse_kernel_release("5.15.0-91-generic\n"), Some((5, 15)));
        assert_eq!(parse_kernel_release("6.8.0"), Some((6, 8)));
        assert_eq!(parse_kernel_release("5.8"), Some((5, 8)));
        assert!(parse_kernel_release("not-a-kernel").is_none());
        assert!(parse_kernel_release("").is_none());
        assert!((5, 15) >= (5, 8));
        assert!((5, 4) < (5, 8));
    }

    #[test]
    fn renderers_cover_all_statuses() {
        let checks = vec![
            Check::pass("a", "fine".to_string()),
            Check::warn("b", "degraded".to_string()),
            Check::fail("c", "broken".to_string()),
        ];
        let text = render_text(&checks);
        assert!(text.contains("[✓]"));
        assert!(text.contains("[!]"));
        assert!(text.contains("[✗]"));
        assert!(text.contains("FAILURES PRESENT"));
        assert!(!overall_ok(&checks));
        let json: serde_json::Value = serde_json::from_str(&render_json(&checks)).unwrap();
        assert_eq!(json["ok"], false);
        assert_eq!(json["checks"][2]["status"], "fail");

        let healthy = vec![Check::pass("a", "fine".to_string())];
        assert!(overall_ok(&healthy));
        assert!(render_text(&healthy).contains("result: healthy"));
    }

    #[test]
    fn nat_class_names_cover_all_paths() {
        use runner_core::mesh::stun::NatClass;
        assert_eq!(nat_class_name(None, true), "direct");
        assert_eq!(nat_class_name(Some(NatClass::Cone), false), "cone");
        assert_eq!(
            nat_class_name(Some(NatClass::Symmetric), false),
            "symmetric"
        );
        assert_eq!(nat_class_name(None, false), "unknown");
    }

    #[test]
    fn nat_verdict_passes_warns_but_never_fails() {
        let addr: std::net::SocketAddr = "198.51.100.7:45001".parse().unwrap();
        // Direct/cone pass with reflexive + class in the detail (the
        // frozen JSON schema carries it via `detail`).
        for class in ["direct", "cone", "unknown"] {
            let check = nat_verdict(&NatFacts {
                reflexive: Some(addr),
                class: Some(class.to_string()),
                error: None,
            });
            assert_eq!(check.name, "nat");
            assert!(matches!(check.status, Status::Pass));
            assert!(
                check.detail.contains("198.51.100.7:45001"),
                "{}",
                check.detail
            );
            assert!(check.detail.contains(class), "{}", check.detail);
        }
        // Symmetric warns with cloud-burst advice.
        let check = nat_verdict(&NatFacts {
            reflexive: Some(addr),
            class: Some("symmetric".to_string()),
            error: None,
        });
        assert!(matches!(check.status, Status::Warn));
        assert!(check.detail.contains("cloud burst"), "{}", check.detail);
        // Silence and disabled STUN warn, keeping overall_ok green.
        for facts in [
            NatFacts {
                reflexive: None,
                class: None,
                error: Some("all STUN servers silent".to_string()),
            },
            NatFacts {
                reflexive: None,
                class: None,
                error: None,
            },
        ] {
            let check = nat_verdict(&facts);
            assert!(matches!(check.status, Status::Warn));
        }
        assert!(overall_ok(&[nat_verdict(&NatFacts {
            reflexive: None,
            class: None,
            error: None,
        })]));
    }

    #[test]
    fn mcp_detection_reads_runner_entry() {
        let dir = runner_core::test_support::TempDir::new("doctor-mcp").unwrap();
        let path = dir.path().join("mcp.json");
        assert!(!mcp_entry_present(&path));
        std::fs::write(&path, r#"{"mcpServers": {"other": {}}}"#).unwrap();
        assert!(!mcp_entry_present(&path));
        std::fs::write(&path, r#"{"mcpServers": {"runner": {"command": "x"}}}"#).unwrap();
        assert!(mcp_entry_present(&path));
        std::fs::write(&path, "{invalid").unwrap();
        assert!(!mcp_entry_present(&path));
    }

    #[test]
    fn egress_verdicts_match_expectation_and_never_fail() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        let blocked = EgressProbe {
            name: "egress:test-block",
            target: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
            allow: false,
        };
        assert_eq!(egress_verdict(&blocked, false).status, Status::Pass);
        // Unexpectedly reachable is a warning, never a failure.
        assert_eq!(egress_verdict(&blocked, true).status, Status::Warn);
        let allowed = EgressProbe {
            name: "egress:test-allow",
            target: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 2),
            allow: true,
        };
        assert_eq!(egress_verdict(&allowed, true).status, Status::Pass);
        assert_eq!(egress_verdict(&allowed, false).status, Status::Warn);
    }

    #[test]
    fn tcp_prober_observes_reachable_and_refused() {
        use std::str::FromStr;
        // Positive control: a bound localhost listener reads reachable.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        assert!(tcp_reachable(addr));
        drop(listener);
        // The closed port now refuses (fast, no timeout burn). Retry
        // briefly: a parallel test binary can reuse the ephemeral port
        // within microseconds of the drop.
        let mut refused = false;
        for _ in 0..20 {
            if !tcp_reachable(addr) {
                refused = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(refused, "closed port stayed reachable: {addr}");
        // Documentation prefix is unroutable; must report unreachable,
        // not hang past the timeout (generous upper bound for CI).
        let dark = std::net::SocketAddr::from_str("192.0.2.1:443").unwrap();
        let start = std::time::Instant::now();
        assert!(!tcp_reachable(dark));
        assert!(start.elapsed() < std::time::Duration::from_secs(10));
    }

    #[test]
    fn ttl_renders_compact_units() {
        assert_eq!(format_ttl(0), "disabled");
        assert_eq!(format_ttl(604_800), "7d");
        assert_eq!(format_ttl(43_200), "12h");
        assert_eq!(format_ttl(90), "90s");
    }

    fn cache_facts() -> CacheFacts {
        CacheFacts {
            listen: "127.0.0.1:8787".to_string(),
            writable: true,
            reachable: true,
            reachable_known: true,
            ttl_secs: 604_800,
        }
    }

    #[test]
    fn cache_verdict_passes_only_when_fully_healthy() {
        let pass = cache_verdict(&cache_facts());
        assert_eq!(pass.status, Status::Pass);
        assert_eq!(pass.name, "cache");
        assert!(pass.detail.contains("TTL 7d active"));

        // Every degraded shape warns; none fails.
        let mut down = cache_facts();
        down.reachable = false;
        let warn = cache_verdict(&down);
        assert_eq!(warn.status, Status::Warn);
        assert!(warn.detail.contains("unreachable"));

        let mut ro = cache_facts();
        ro.writable = false;
        assert_eq!(cache_verdict(&ro).status, Status::Warn);

        let mut no_ttl = cache_facts();
        no_ttl.ttl_secs = 0;
        let warn = cache_verdict(&no_ttl);
        assert_eq!(warn.status, Status::Warn);
        assert!(warn.detail.contains("TTL disabled"));

        let mut bad_listen = cache_facts();
        bad_listen.reachable_known = false;
        assert_eq!(cache_verdict(&bad_listen).status, Status::Warn);
    }

    #[test]
    fn store_probe_creates_dir_and_cleans_up() {
        let dir = runner_core::test_support::TempDir::new("doctor-writable").unwrap();
        let nested = dir.path().join("a").join("b");
        assert!(store_writable(&nested));
        assert!(nested.is_dir());
        assert!(!nested.join(".doctor-write-probe").exists());
        // A path blocked by a regular file is not writable.
        let blocker = dir.path().join("file");
        std::fs::write(&blocker, b"x").unwrap();
        assert!(!store_writable(&blocker.join("sub")));
    }

    #[test]
    fn guards_verdict_reports_temp_power_and_battery_warn() {
        let ac = guards_verdict(&GuardFacts {
            temp_c: Some(51.25),
            discharging: false,
        });
        assert_eq!(ac.status, Status::Pass);
        assert!(ac.detail.contains("51.2°C"));
        assert!(ac.detail.contains("power AC"));

        let batt = guards_verdict(&GuardFacts {
            temp_c: None,
            discharging: true,
        });
        assert_eq!(batt.status, Status::Warn);
        assert!(batt.detail.contains("n/a (no sensor)"));
        assert!(batt.detail.contains("power battery"));
    }

    #[test]
    fn afk_verdict_names_mode_and_detector_state() {
        let ready = afk_verdict(&AfkFacts {
            mode: "auto".to_string(),
            detector: true,
        });
        assert_eq!(ready.status, Status::Pass);
        assert!(ready.detail.contains("mode auto"));
        assert!(ready.detail.contains("idle detector ready"));

        let missing = afk_verdict(&AfkFacts {
            mode: "never".to_string(),
            detector: false,
        });
        assert_eq!(missing.status, Status::Warn);
        assert!(missing.detail.contains("mode never"));
    }

    #[test]
    fn renderers_include_new_checks() {
        let checks = vec![
            cache_verdict(&cache_facts()),
            guards_verdict(&GuardFacts {
                temp_c: Some(60.0),
                discharging: false,
            }),
            afk_verdict(&AfkFacts {
                mode: "always".to_string(),
                detector: true,
            }),
        ];
        let text = render_text(&checks);
        assert!(text.contains("cache"));
        assert!(text.contains("guards"));
        assert!(text.contains("afk"));
        let json: serde_json::Value = serde_json::from_str(&render_json(&checks)).unwrap();
        assert_eq!(json["ok"], true);
        let names: Vec<&str> = json["checks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["cache", "guards", "afk"]);
    }

    #[test]
    fn wsl_verdict_covers_native_ready_and_unready() {
        // Native Linux (or macOS): trivial pass, never noise.
        let native = wsl_verdict(&WslFacts {
            proc_version: "Linux version 6.8.0-91-generic".to_string(),
            distro: None,
            systemd_active: true,
        });
        assert_eq!(native.name, "wsl");
        assert!(matches!(native.status, Status::Pass));

        // WSL2 + systemd: pass naming distro and readiness.
        let ready = wsl_verdict(&WslFacts {
            proc_version: "Linux version 5.15.153.1-microsoft-standard-WSL2".to_string(),
            distro: Some("Ubuntu".to_string()),
            systemd_active: true,
        });
        assert!(matches!(ready.status, Status::Pass));
        assert!(ready.detail.contains("WSL2"), "{}", ready.detail);
        assert!(ready.detail.contains("Ubuntu"), "{}", ready.detail);

        // WSL without systemd: warn with the exact remediation.
        let unready = wsl_verdict(&WslFacts {
            proc_version: "Linux version 5.15.153.1-microsoft-standard-WSL2".to_string(),
            distro: None,
            systemd_active: false,
        });
        assert!(matches!(unready.status, Status::Warn));
        assert!(
            unready.detail.contains("systemd=true"),
            "{}",
            unready.detail
        );

        // Distro env alone (unreadable /proc/version) still detects WSL.
        let env_only = wsl_verdict(&WslFacts {
            proc_version: String::new(),
            distro: Some("Debian".to_string()),
            systemd_active: true,
        });
        assert!(matches!(env_only.status, Status::Pass));
        assert!(env_only.detail.contains("Debian"), "{}", env_only.detail);
    }

    #[test]
    fn seatbelt_verdict_covers_available_and_unavailable() {
        let active = seatbelt_verdict(&SeatbeltFacts { available: true });
        assert_eq!(active.name, "userns");
        assert!(matches!(active.status, Status::Pass));
        assert!(
            active.detail.contains("active (Seatbelt)"),
            "{}",
            active.detail
        );

        let degraded = seatbelt_verdict(&SeatbeltFacts { available: false });
        assert_eq!(degraded.name, "userns");
        assert!(matches!(degraded.status, Status::Warn));
        assert!(
            degraded.detail.contains("governed-direct"),
            "{}",
            degraded.detail
        );
    }

    #[test]
    fn job_verdict_covers_available_and_unavailable() {
        let active = job_verdict(&JobFacts { available: true });
        assert_eq!(active.name, "cgroupsv2");
        assert!(matches!(active.status, Status::Pass));
        assert!(
            active.detail.contains("active (Job Objects)"),
            "{}",
            active.detail
        );

        let degraded = job_verdict(&JobFacts { available: false });
        assert_eq!(degraded.name, "cgroupsv2");
        assert!(matches!(degraded.status, Status::Fail));
        assert!(
            degraded.detail.contains("governed-direct"),
            "{}",
            degraded.detail
        );
    }

    #[test]
    fn strict_escalates_guardrail_warnings_only() {
        let mut checks = vec![
            Check::warn("userns", "no userns".to_string()),
            Check::warn("ebpf", "no ebpf".to_string()),
            Check::warn("cgroupsv2", "no cgroup".to_string()),
            Check::warn("daemon", "down".to_string()),
            Check::pass("kernel", "ok".to_string()),
            Check::fail("kvm", "absent".to_string()),
        ];
        apply_strict(&mut checks);
        for check in &checks[0..3] {
            assert!(
                matches!(check.status, Status::Fail),
                "{} should escalate: {:?}",
                check.name,
                check.status
            );
        }
        assert!(matches!(checks[3].status, Status::Warn));
        assert!(matches!(checks[4].status, Status::Pass));
        assert!(matches!(checks[5].status, Status::Fail));
        assert!(!overall_ok(&checks));
    }

    #[test]
    fn strict_fails_public_relay_and_leaves_loopback_warning() {
        let mut checks = vec![
            check_relay(&runner_core::config::RunnerConfig {
                mesh: runner_core::config::MeshConfig {
                    relay_listen: Some("1.2.3.4:443".to_string()),
                    ..runner_core::config::MeshConfig::default()
                },
                ..runner_core::config::RunnerConfig::default()
            }),
            check_relay(&runner_core::config::RunnerConfig {
                mesh: runner_core::config::MeshConfig {
                    relay_listen: Some("127.0.0.1:48718".to_string()),
                    ..runner_core::config::MeshConfig::default()
                },
                ..runner_core::config::RunnerConfig::default()
            }),
        ];
        assert!(matches!(checks[0].status, Status::Warn));
        assert!(checks[0].detail.contains("public"));
        assert!(matches!(checks[1].status, Status::Warn));
        assert!(checks[1].detail.contains("loopback"));
        apply_strict(&mut checks);
        assert!(matches!(checks[0].status, Status::Fail));
        assert!(matches!(checks[1].status, Status::Warn));
    }

    #[test]
    fn corrupt_existing_policy_fails_the_check() {
        let dir = runner_core::test_support::TempDir::new("doctor-policy").unwrap();
        let missing = dir.path().join("absent.toml");
        let absent = check_policy_at(Some(&missing));
        assert!(matches!(absent.status, Status::Warn), "{}", absent.detail);

        let bad = dir.path().join("fleet-policy.toml");
        std::fs::write(&bad, "[[tenants\n").unwrap();
        let failed = check_policy_at(Some(&bad));
        assert_eq!(failed.name, "policy");
        assert!(matches!(failed.status, Status::Fail), "{}", failed.detail);
        assert!(failed.detail.contains("rejecting"), "{}", failed.detail);
        assert!(!failed.detail.contains("permissive"), "{}", failed.detail);
    }

    // Windows daemon check against an isolated pipe server: pass when
    // the ping lands, warn (never fail or panic) when nothing listens.
    #[cfg(windows)]
    #[tokio::test]
    async fn daemon_check_probes_named_pipe() {
        let dir = runner_core::test_support::TempDir::new("doctor-daemon").unwrap();
        let sock = dir.path().join("daemon.sock");
        let server = std::sync::Arc::new(
            runner_core::ipc::IpcServer::bind(
                &sock,
                runner_core::governor::supervisor::new_shared_state(),
            )
            .await
            .unwrap(),
        );
        let task = tokio::spawn(async move { server.serve().await });
        let up = check_daemon_at(&sock).await;
        assert_eq!(up.name, "daemon");
        assert!(matches!(up.status, Status::Pass));
        task.abort();
        let dead = dir.path().join("absent.sock");
        let down = check_daemon_at(&dead).await;
        assert!(matches!(down.status, Status::Warn));
    }

    #[test]
    fn container_runtime_check_formats() {
        let found = check_container_runtime(&Ok(std::path::PathBuf::from("/usr/bin/crun")));
        assert_eq!(found.name, "container");
        assert!(matches!(found.status, Status::Pass));
        assert_eq!(found.detail, "crun (/usr/bin/crun)");
        let missing: Result<std::path::PathBuf, String> = Err("no OCI runtime found".to_string());
        let absent = check_container_runtime(&missing);
        assert!(matches!(absent.status, Status::Warn));
        assert!(absent.detail.contains("None detected"), "{}", absent.detail);
        assert!(
            absent
                .detail
                .contains(runner_sandbox::oci::install_guidance()),
            "{}",
            absent.detail
        );
        // Renders through both surfaces.
        let text = render_text(&[found.clone(), absent.clone()]);
        assert!(text.contains("crun (/usr/bin/crun)"), "{text}");
        let json: serde_json::Value = serde_json::from_str(&render_json(&[found, absent])).unwrap();
        assert_eq!(json["checks"][0]["status"], "pass");
        assert_eq!(json["checks"][0]["name"], "container");
        assert_eq!(json["checks"][1]["status"], "warn");
    }

    #[test]
    fn container_devices_check_covers_cdi_and_kvm() {
        let full = check_container_devices(&Ok(2), true);
        assert_eq!(full.name, "container-devices");
        assert!(matches!(full.status, Status::Pass));
        assert!(full.detail.contains("2 CDI specs"), "{}", full.detail);
        assert!(full.detail.contains("10:232"), "{}", full.detail);
        let no_kvm = check_container_devices(&Ok(1), false);
        assert!(matches!(no_kvm.status, Status::Warn));
        assert!(
            no_kvm.detail.contains("/dev/kvm unavailable"),
            "{}",
            no_kvm.detail
        );
        let no_cdi: Result<usize, String> = Err("unreadable".to_string());
        let no_cdi = check_container_devices(&no_cdi, true);
        assert!(matches!(no_cdi.status, Status::Warn));
        assert!(
            no_cdi.detail.contains("CDI specs unreadable"),
            "{}",
            no_cdi.detail
        );
        let neither = check_container_devices(&Err("unreadable".to_string()), false);
        assert!(matches!(neither.status, Status::Warn));
        assert!(
            neither.detail.contains("no CDI specs"),
            "{}",
            neither.detail
        );
    }

    #[test]
    fn swarm_verdict_reports_readiness_and_slots() {
        use runner_core::governor::topology::{CpuTopology, SlotReport};

        let report = SlotReport {
            topology: CpuTopology {
                logical: 8,
                physical: 4,
            },
            mem_total_mb: 16384,
            mem_avail_mb: 8192,
            slots: 2,
            afk_boost: false,
        };
        let ready = swarm_verdict(&SwarmFacts {
            spend_cap_usd: 25.0,
            rate_usd: 0.05,
            slots: Ok(report),
        });
        assert_eq!(ready.name, "swarm");
        assert!(matches!(ready.status, Status::Pass));
        assert!(ready.detail.contains("cap $25.00"), "{}", ready.detail);
        assert!(ready.detail.contains("8 cores"), "{}", ready.detail);
        assert!(ready.detail.contains("2 slots"), "{}", ready.detail);
        let unenforced = swarm_verdict(&SwarmFacts {
            spend_cap_usd: 0.0,
            rate_usd: 0.05,
            slots: Ok(report),
        });
        assert!(
            unenforced.detail.contains("cap unenforced"),
            "{}",
            unenforced.detail
        );
        let blind = swarm_verdict(&SwarmFacts {
            spend_cap_usd: 0.0,
            rate_usd: 0.05,
            slots: Err("no sysfs".to_string()),
        });
        assert!(matches!(blind.status, Status::Warn));
        assert!(blind.detail.contains("unreadable"), "{}", blind.detail);
    }

    #[test]
    fn swarm_bus_probe_roundtrips_live_event() {
        let check = check_swarm_bus();
        assert_eq!(check.name, "swarm-events");
        assert!(matches!(check.status, Status::Pass), "{}", check.detail);
        assert!(check.detail.contains("roundtrip ok"), "{}", check.detail);
    }

    #[test]
    fn storage_verdict_reports_pressure_and_relief() {
        use runner_sandbox::oci::gc::VolumeMetrics;

        let calm = storage_verdict(&StorageFacts {
            metrics: Ok(VolumeMetrics {
                total_bytes: 1000,
                free_bytes: 500,
            }),
            high_watermark_pct: 90.0,
        });
        assert_eq!(calm.name, "storage");
        assert!(matches!(calm.status, Status::Pass));
        assert!(calm.detail.contains("50.0% used"), "{}", calm.detail);
        assert!(calm.detail.contains("evict above 90%"), "{}", calm.detail);
        let pressured = storage_verdict(&StorageFacts {
            metrics: Ok(VolumeMetrics {
                total_bytes: 1000,
                free_bytes: 50,
            }),
            high_watermark_pct: 90.0,
        });
        assert!(matches!(pressured.status, Status::Warn));
        assert!(
            pressured.detail.contains("disk pressure"),
            "{}",
            pressured.detail
        );
        assert!(
            pressured.detail.contains("95.0% used"),
            "{}",
            pressured.detail
        );
        let blind = storage_verdict(&StorageFacts {
            metrics: Err("no disk".to_string()),
            high_watermark_pct: 90.0,
        });
        assert!(matches!(blind.status, Status::Warn));
        assert!(blind.detail.contains("unreadable"), "{}", blind.detail);
    }

    #[test]
    fn cow_storage_verdict_reports_capability_and_snapshots() {
        use runner_core::fs::cow::CowCapability;
        use std::path::PathBuf;

        let native = cow_storage_verdict(&CowFacts {
            dir: PathBuf::from("/cache"),
            capability: Ok(CowCapability::Native),
            filesystem: "btrfs".to_string(),
            snapshots: Some((3, PathBuf::from("/repo/.runner/snapshots"))),
        });
        assert_eq!(native.name, "storage-cow");
        assert!(matches!(native.status, Status::Pass));
        assert!(
            native.detail.contains("native block cloning"),
            "{}",
            native.detail
        );
        assert!(native.detail.contains("btrfs"), "{}", native.detail);
        assert!(
            native.detail.contains("3 workspace snapshots"),
            "{}",
            native.detail
        );
        let fallback = cow_storage_verdict(&CowFacts {
            dir: PathBuf::from("/cache"),
            capability: Ok(CowCapability::Unsupported {
                reason: "nope".to_string(),
            }),
            filesystem: "ext".to_string(),
            snapshots: None,
        });
        assert!(matches!(fallback.status, Status::Warn));
        assert!(
            fallback.detail.contains("copy fallback"),
            "{}",
            fallback.detail
        );
        assert!(
            fallback.detail.contains("not inside a git repository"),
            "{}",
            fallback.detail
        );
        assert!(
            fallback.detail.contains(cow_fallback_guidance()),
            "{}",
            fallback.detail
        );
        let blind = cow_storage_verdict(&CowFacts {
            dir: PathBuf::from("/cache"),
            capability: Err("no dir".to_string()),
            filesystem: "unknown".to_string(),
            snapshots: None,
        });
        assert!(matches!(blind.status, Status::Warn));
        assert!(blind.detail.contains("unprobed"), "{}", blind.detail);
    }

    fn storage_facts() -> StorageHealthFacts {
        StorageHealthFacts {
            filesystem: "ext".to_string(),
            cow_native: true,
            d_type_supported: Some(true),
            volume_used_pct: Some(40),
            wsl_cross_mount_warning: None,
            ninep: false,
            refs_volume: false,
            dev_drive: false,
        }
    }

    #[test]
    fn storage_health_classify_table() {
        let (healthy, reasons) = classify_storage_health(&storage_facts());
        assert!(healthy);
        assert!(reasons.is_empty());
        // Proven killers fail; notes never do.
        let (healthy, reasons) = classify_storage_health(&StorageHealthFacts {
            wsl_cross_mount_warning: Some("cross-mount".to_string()),
            ..storage_facts()
        });
        assert!(!healthy);
        assert_eq!(reasons, vec!["cross-mount".to_string()]);
        let (healthy, reasons) = classify_storage_health(&StorageHealthFacts {
            d_type_supported: Some(false),
            ..storage_facts()
        });
        assert!(!healthy);
        assert!(reasons.iter().any(|r| r.contains("d_type")), "{reasons:?}");
        let (healthy, _) = classify_storage_health(&StorageHealthFacts {
            d_type_supported: None,
            ..storage_facts()
        });
        assert!(healthy);
        for (pct, want_healthy) in [(94, true), (95, false), (100, false)] {
            let (healthy, reasons) = classify_storage_health(&StorageHealthFacts {
                volume_used_pct: Some(pct),
                ..storage_facts()
            });
            assert_eq!(healthy, want_healthy, "pct={pct}");
            assert_eq!(reasons.is_empty(), want_healthy, "pct={pct}");
        }
        let (healthy, reasons) = classify_storage_health(&StorageHealthFacts {
            filesystem: "unknown(0x1234)".to_string(),
            cow_native: false,
            ..storage_facts()
        });
        assert!(healthy);
        assert_eq!(reasons.len(), 2);
    }

    #[test]
    fn wsl_cross_mount_warning_table() {
        use std::path::Path;
        let mnt = Path::new("/mnt/c/cache");
        let home = Path::new("/home/user/.cache/runner");
        // Native Linux never warns, even under /mnt.
        assert!(wsl_cross_mount_warning(mnt, "Linux version 6.8", None).is_none());
        // WSL under the Linux filesystem never warns.
        assert!(wsl_cross_mount_warning(
            home,
            "Linux version 5.15.0-microsoft-standard-WSL2",
            Some("Ubuntu"),
        )
        .is_none());
        // Either WSL signal plus /mnt/ warns.
        for (version, distro) in [
            ("Linux version 5.15.0-microsoft-standard-WSL2", None),
            ("Linux version 6.6", Some("Debian")),
        ] {
            let warning = wsl_cross_mount_warning(mnt, version, distro).unwrap();
            assert!(warning.contains("/mnt/"), "{warning}");
            assert!(warning.contains("cross-mount"), "{warning}");
        }
        // Bare /mnt (no subdir) still matches the prefix rule.
        assert!(wsl_cross_mount_warning(Path::new("/mnt"), "microsoft", None,).is_some());
    }

    #[test]
    fn dirent_probe_answers_on_real_dirs() {
        let dir = runner_core::test_support::TempDir::new("doctor-dtype").unwrap();
        std::fs::write(dir.path().join("file"), b"x").unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        #[cfg(target_os = "linux")]
        assert_eq!(probe_dirent_type_supported(dir.path()), Some(true));
        #[cfg(not(target_os = "linux"))]
        assert_eq!(probe_dirent_type_supported(dir.path()), None);
        // Missing dirs answer unknown, never false.
        assert_ne!(
            probe_dirent_type_supported(&dir.path().join("absent")),
            Some(false)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn block_traits_resolve_nvme_and_spinners() {
        use std::os::unix::fs::symlink;
        let dir = runner_core::test_support::TempDir::new("doctor-block").unwrap();
        let sys = dir.path().join("sys");
        // Fake `nvme0n1` (SSD) and `sda` (spinner) with a
        // partition each: the walk must climb to the disk.
        for (disk, rotational) in [("nvme0n1", "0"), ("sda", "1")] {
            let queue = sys.join(format!("devices/pci/block/{disk}/queue"));
            std::fs::create_dir_all(&queue).unwrap();
            std::fs::write(queue.join("rotational"), format!("{rotational}\n")).unwrap();
        }
        let dev_block = sys.join("dev/block");
        std::fs::create_dir_all(&dev_block).unwrap();
        symlink("../../devices/pci/block/nvme0n1", dev_block.join("259:0")).unwrap();
        std::fs::create_dir_all(sys.join("devices/pci/block/sda/sda1")).unwrap();
        symlink("../../devices/pci/block/sda/sda1", dev_block.join("8:1")).unwrap();
        assert_eq!(
            block_traits_for_device(&sys, 259, 0),
            (Some(true), Some(false))
        );
        assert_eq!(
            block_traits_for_device(&sys, 8, 1),
            (Some(false), Some(true))
        );
        // Missing links and queue files answer unknown.
        assert_eq!(block_traits_for_device(&sys, 7, 7), (None, None));
        // The live probe never panics; missing paths answer unknown.
        let _ = probe_block_traits(dir.path());
        assert_eq!(probe_block_traits(&dir.path().join("absent")), (None, None));
    }

    #[test]
    fn storage_report_collects_and_renders_stable_keys() {
        let dir = runner_core::test_support::TempDir::new("doctor-storage").unwrap();
        let mut config = runner_core::config::RunnerConfig::default();
        config.sandbox.container.cache_dir = Some(dir.path().join("cache"));
        let report = collect_storage_report(&config);
        assert_eq!(report.cache_dir, dir.path().join("cache"));
        assert!(!report.filesystem.is_empty());
        assert!(!report.cow_detail.is_empty());
        let value: serde_json::Value = serde_json::from_str(&render_storage_json(&report)).unwrap();
        for key in [
            "cache_dir",
            "filesystem",
            "cow_native",
            "cow_detail",
            "d_type_supported",
            "volume_used_pct",
            "volume_free_bytes",
            "wsl_cross_mount_warning",
            "nvme_backed",
            "rotational",
            "ninep",
            "refs_volume",
            "dev_drive",
            "healthy",
            "reasons",
        ] {
            assert!(value.get(key).is_some(), "missing {key}");
        }
        assert_eq!(value["healthy"], serde_json::Value::Bool(report.healthy));
        assert_eq!(value["ninep"], serde_json::Value::Bool(report.ninep));
        assert_eq!(
            value["refs_volume"],
            serde_json::Value::Bool(report.refs_volume)
        );
        assert_eq!(
            value["dev_drive"],
            serde_json::Value::Bool(report.dev_drive)
        );
    }

    #[test]
    fn ninep_mount_table_and_refs_name_classify() {
        let mounts = "\
sys /sys sysfs rw 0 0
9p /mnt/wsl 9p rw,aname=drvfs 0 0
ext4 / ext4 rw 0 0
";
        assert!(ninep_mount_covers(
            mounts,
            std::path::Path::new("/mnt/wsl/cache")
        ));
        assert!(!ninep_mount_covers(
            mounts,
            std::path::Path::new("/var/cache")
        ));
        let spaced = "drvfs /mnt/c/Program\\040Files 9p rw 0 0\n";
        assert!(ninep_mount_covers(
            spaced,
            std::path::Path::new("/mnt/c/Program Files/cache")
        ));
        let (healthy, reasons) = classify_storage_health(&StorageHealthFacts {
            ninep: true,
            ..storage_facts()
        });
        assert!(!healthy);
        assert!(reasons.iter().any(|r| r.contains("9p")), "{reasons:?}");
        assert_eq!(refs_and_dev_drive("ReFS"), (true, true));
        assert_eq!(refs_and_dev_drive("refs"), (true, true));
        assert_eq!(refs_and_dev_drive("NTFS"), (false, false));
        assert_eq!(refs_and_dev_drive("ext"), (false, false));
    }

    #[test]
    fn cow_fallback_guidance_names_platform_solution() {
        #[cfg(target_os = "linux")]
        assert!(cow_fallback_guidance().contains("Btrfs"));
        #[cfg(target_os = "windows")]
        assert!(cow_fallback_guidance().contains("ReFS"));
        #[cfg(target_os = "macos")]
        assert!(cow_fallback_guidance().contains("APFS"));
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        assert!(!cow_fallback_guidance().is_empty());
    }

    #[test]
    fn workspace_snapshot_summary_counts_inside_repos_only() {
        let dir = runner_core::test_support::TempDir::new("doctor-snaps").unwrap();
        assert!(workspace_snapshot_summary(dir.path()).is_none());
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        let (count, root) = workspace_snapshot_summary(&repo).unwrap();
        assert_eq!(count, 0);
        assert!(root.ends_with(".runner/snapshots"), "{}", root.display());
    }

    #[test]
    fn cow_check_renders_in_text_and_json() {
        use runner_core::fs::cow::CowCapability;
        use std::path::PathBuf;

        let check = cow_storage_verdict(&CowFacts {
            dir: PathBuf::from("/cache"),
            capability: Ok(CowCapability::Native),
            filesystem: "btrfs".to_string(),
            snapshots: Some((1, PathBuf::from("/repo/.runner/snapshots"))),
        });
        let text = render_text(std::slice::from_ref(&check));
        assert!(text.contains("storage-cow"), "{text}");
        assert!(text.contains("native block cloning"), "{text}");
        let json: serde_json::Value = serde_json::from_str(&render_json(&[check])).unwrap();
        let names: Vec<_> = json["checks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["name"].as_str().unwrap().to_string())
            .collect();
        assert!(names.contains(&"storage-cow".to_string()), "{json}");
    }

    fn sample_status(
        verified: bool,
        tier: runner_enterprise::license::LicenseTier,
        source: &str,
        customer: Option<&str>,
        note: &str,
    ) -> runner_enterprise::license::LicenseStatus {
        runner_enterprise::license::LicenseStatus {
            verified,
            tier,
            source: source.to_string(),
            customer: customer.map(str::to_string),
            features: vec!["local".to_string()],
            max_nodes: None,
            expires_at: None,
            note: note.to_string(),
            pubkey_override: false,
        }
    }

    #[test]
    fn license_verdict_passes_community_and_enterprise_and_warns_on_reject() {
        use runner_enterprise::license::LicenseTier;

        let community = license_verdict(&sample_status(
            false,
            LicenseTier::Community,
            "none",
            None,
            "no license; community open-core",
        ));
        assert_eq!(community.name, "license");
        assert!(matches!(community.status, Status::Pass));
        assert!(
            community.detail.contains("community open-core"),
            "{}",
            community.detail
        );
        assert!(
            community.detail.contains("no license"),
            "{}",
            community.detail
        );

        let enterprise = license_verdict(&sample_status(
            true,
            LicenseTier::Enterprise,
            "file",
            Some("acme"),
            "",
        ));
        assert!(matches!(enterprise.status, Status::Pass));
        assert!(
            enterprise.detail.contains("enterprise"),
            "{}",
            enterprise.detail
        );
        assert!(enterprise.detail.contains("acme"), "{}", enterprise.detail);
        assert!(enterprise.detail.contains("file"), "{}", enterprise.detail);
        assert!(!enterprise.detail.contains("eyJ"), "{}", enterprise.detail);

        let rejected = license_verdict(&sample_status(
            false,
            LicenseTier::Community,
            "env",
            None,
            "license expired",
        ));
        assert!(matches!(rejected.status, Status::Warn));
        assert!(
            rejected.detail.contains("license expired"),
            "{}",
            rejected.detail
        );
        assert!(!rejected.detail.contains("eyJhbGci"), "{}", rejected.detail);
        let mut checks = vec![rejected];
        apply_strict(&mut checks);
        assert!(matches!(checks[0].status, Status::Warn));
    }

    #[test]
    fn license_verdict_reports_peer_cap_and_override() {
        use runner_enterprise::license::LicenseTier;

        let community = license_verdict(&sample_status(
            false,
            LicenseTier::Community,
            "none",
            None,
            "no license configured",
        ));
        assert!(matches!(community.status, Status::Pass));
        assert!(
            community.detail.contains("4 remote peers"),
            "{}",
            community.detail
        );
        let capped = license_verdict(&runner_enterprise::license::LicenseStatus {
            verified: true,
            tier: LicenseTier::Team,
            source: "file".to_string(),
            customer: Some("acme".to_string()),
            features: vec!["policy".to_string()],
            max_nodes: Some(20),
            expires_at: None,
            note: String::new(),
            pubkey_override: true,
        });
        assert!(matches!(capped.status, Status::Warn));
        assert!(
            capped.detail.contains("20 remote peers"),
            "{}",
            capped.detail
        );
        assert!(
            capped.detail.contains("RUNNER_LICENSE_PUBKEY override"),
            "{}",
            capped.detail
        );
        let unlimited = license_verdict(&runner_enterprise::license::LicenseStatus {
            verified: true,
            tier: LicenseTier::Enterprise,
            source: "env".to_string(),
            customer: Some("globex".to_string()),
            features: Vec::new(),
            max_nodes: None,
            expires_at: None,
            note: String::new(),
            pubkey_override: false,
        });
        assert!(matches!(unlimited.status, Status::Pass));
        assert!(
            unlimited.detail.contains("unlimited nodes"),
            "{}",
            unlimited.detail
        );
    }

    #[test]
    fn ha_warn_escalates_under_strict_and_override_licenses_stay_warnings() {
        let mut config = runner_core::config::RunnerConfig::default();
        let off = check_ha(&config);
        assert_eq!(off.name, "ha");
        assert!(matches!(off.status, Status::Pass), "{}", off.detail);

        config.ha.enabled = true;
        let warn = check_ha(&config);
        assert!(matches!(warn.status, Status::Warn), "{}", warn.detail);
        assert!(warn.detail.contains("node_id"), "{}", warn.detail);
        let mut checks = vec![warn];
        apply_strict(&mut checks);
        assert_eq!(checks[0].name, "ha");
        assert!(matches!(checks[0].status, Status::Fail));

        config.ha.node_id = "node-a".to_string();
        config.ha.checkpoint_path = Some(std::path::PathBuf::from("/var/lib/runner/ha"));
        let ready = check_ha(&config);
        assert!(matches!(ready.status, Status::Pass), "{}", ready.detail);

        let mut status = sample_status(
            true,
            runner_enterprise::license::LicenseTier::Enterprise,
            "file",
            Some("acme"),
            "",
        );
        status.pubkey_override = true;
        status.expires_at = None;
        let verdict = license_verdict(&status);
        assert!(matches!(verdict.status, Status::Warn), "{}", verdict.detail);
        assert!(
            verdict.detail.contains("perpetual (no exp)"),
            "{}",
            verdict.detail
        );
        assert!(
            verdict.detail.contains("RUNNER_LICENSE_PUBKEY"),
            "{}",
            verdict.detail
        );
        let text = runner_enterprise::license::render_status_text(&status);
        assert!(text.contains("perpetual (no exp)"), "{text}");
    }
}

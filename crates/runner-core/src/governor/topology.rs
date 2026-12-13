//! CPU core/thread topology and parallel-slot calculation.
//!
//! Slot formula (spec section 3.4):
//!
//! ```text
//! S = max(1, min(floor((C_total - C_reserved) / C_job_min),
//!                floor((M_avail - M_reserved) / M_job_min)))
//! ```
//!
//! SMT siblings are detected via
//! `/sys/devices/system/cpu/cpu*/topology/thread_siblings_list`: CPUs
//! sharing a list entry are threads of one physical core.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::Path;

/// Minimum cores per CI job slot (spec default).
pub const JOB_MIN_CORES: f64 = 1.5;
/// Minimum RAM per CI job slot in MiB (spec default 2.0 GiB).
pub const JOB_MIN_MEM_MB: u64 = 2048;
/// Minimum interactive RAM headroom in MiB (spec default 4 GiB).
pub const MIN_RESERVED_MEM_MB: u64 = 4096;
/// Minimum interactive core headroom.
pub const MIN_RESERVED_CORES: f64 = 2.0;

/// Detected CPU topology.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuTopology {
    /// Logical CPUs visible to the kernel (`C_total`).
    pub logical: u32,
    /// Physical cores (distinct `thread_siblings_list` sets).
    pub physical: u32,
}

impl CpuTopology {
    pub fn smt_enabled(&self) -> bool {
        self.logical > self.physical
    }

    /// Threads per physical core (1 without SMT).
    pub fn threads_per_core(&self) -> u32 {
        self.logical.checked_div(self.physical).unwrap_or(0)
    }
}

/// Parse one `thread_siblings_list` entry (`0`, `0,8`, `0-1`) into a
/// canonical sorted CPU id list.
pub fn parse_sibling_list(text: &str) -> Result<Vec<u32>, String> {
    let mut ids = Vec::new();
    for part in text.trim().split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((lo, hi)) = part.split_once('-') {
            let lo: u32 = lo.parse().map_err(|_| format!("bad range: {part}"))?;
            let hi: u32 = hi.parse().map_err(|_| format!("bad range: {part}"))?;
            if hi < lo {
                return Err(format!("bad range: {part}"));
            }
            ids.extend(lo..=hi);
        } else {
            ids.push(part.parse().map_err(|_| format!("bad cpu id: {part}"))?);
        }
    }
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

/// Detect topology from a `/sys/devices/system/cpu`-shaped directory.
pub fn detect_topology_from(sysfs_cpu: &Path) -> io::Result<CpuTopology> {
    let mut logical = 0u32;
    let mut physical_sets: HashSet<Vec<u32>> = HashSet::new();
    let mut index = 0u32;
    loop {
        let siblings = sysfs_cpu
            .join(format!("cpu{index}"))
            .join("topology/thread_siblings_list");
        if !siblings.exists() {
            break;
        }
        let text = fs::read_to_string(&siblings)?;
        let set =
            parse_sibling_list(&text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        physical_sets.insert(set);
        logical += 1;
        index += 1;
    }
    if logical == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no cpuN entries under {}", sysfs_cpu.display()),
        ));
    }
    Ok(CpuTopology {
        logical,
        physical: physical_sets.len() as u32,
    })
}

/// Detect live host CPU topology.
pub fn detect_topology() -> io::Result<CpuTopology> {
    detect_topology_from(Path::new("/sys/devices/system/cpu"))
}

// ============ heterogeneous topology (Candidate W) ============
// Additive extended topology: `CpuTopology` stays frozen while
// these types carry P/E/LP-E classes, cache clusters, and NUMA.
// Every reader takes an injectable sysfs root (or a string), so
// unit tests pin fixtures — no heterogeneous host required.

/// CPU core class for heterogeneous (P/E/LP-E) hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoreClass {
    /// Performance core.
    Performance,
    /// Efficiency core.
    Efficiency,
    /// Low-power efficiency core.
    LowPowerEfficiency,
    /// Homogeneous/unclassified core (or unlisted CPU).
    Standard,
}

/// Extended CPU topology: classes, shared-cache clusters, and
/// NUMA membership alongside the base counts.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExtendedCpuTopology {
    /// Logical CPUs visible to the kernel.
    pub logical: u32,
    /// Physical cores (distinct sibling sets).
    pub physical: u32,
    /// Class per CPU id, sorted by id.
    pub class_by_cpu: Vec<(u32, CoreClass)>,
    /// Sibling-set size per CPU id (from
    /// `thread_siblings_list`), sorted by id: an SMT thread on a
    /// 2-way core records 2, a lone E-core records 1.
    pub sibling_count_by_cpu: Vec<(u32, u32)>,
    /// Capacity (`cpu_capacity`) per CPU id, sorted by id.
    pub capacity_by_cpu: Vec<(u32, u32)>,
    /// Shared L3 / CCD clusters (sorted CPU lists, sorted).
    pub l3_clusters: Vec<Vec<u32>>,
    /// NUMA node id → member CPUs (sorted by node).
    pub numa_nodes: Vec<(u32, Vec<u32>)>,
    /// Windows processor-group sizes (empty off-Windows).
    pub processor_groups: Vec<u32>,
}

/// Classify one CPU id from explicit heterogeneity lists.
/// Precedence: Performance > Efficiency > LowPowerEfficiency;
/// unlisted CPUs are Standard (homogeneous hosts list none).
pub fn classify_cpu(cpu: u32, p_cpus: &[u32], e_cpus: &[u32], lp_cpus: &[u32]) -> CoreClass {
    if p_cpus.contains(&cpu) {
        CoreClass::Performance
    } else if e_cpus.contains(&cpu) {
        CoreClass::Efficiency
    } else if lp_cpus.contains(&cpu) {
        CoreClass::LowPowerEfficiency
    } else {
        CoreClass::Standard
    }
}

/// Read an optional CPU-list file (`0-3,8`), returning an empty
/// vec when the file is absent (homogeneous hosts omit the
/// class lists entirely).
fn read_cpu_list_opt(path: &Path) -> Result<Vec<u32>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => parse_sibling_list(&text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("read {}: {e}", path.display())),
    }
}

/// Detect extended topology from a `/sys`-shaped root: CPU
/// data under `devices/system/cpu`, class lists under
/// `devices/{cpu_core,cpu_atom,cpu_lowpower}/cpus`, NUMA under
/// `devices/system/node`. Missing optional files degrade to
/// empty/Standard; malformed present files fail closed.
pub fn detect_extended_topology_from(sysfs_root: &Path) -> io::Result<ExtendedCpuTopology> {
    let cpu_dir = sysfs_root.join("devices/system/cpu");
    let invalid = |e: String| io::Error::new(io::ErrorKind::InvalidData, e);
    let p_cpus = read_cpu_list_opt(&sysfs_root.join("devices/cpu_core/cpus")).map_err(invalid)?;
    let e_cpus = read_cpu_list_opt(&sysfs_root.join("devices/cpu_atom/cpus")).map_err(invalid)?;
    let lp_cpus =
        read_cpu_list_opt(&sysfs_root.join("devices/cpu_lowpower/cpus")).map_err(invalid)?;
    let mut logical = 0u32;
    let mut physical_sets: HashSet<Vec<u32>> = HashSet::new();
    let mut class_by_cpu = Vec::new();
    let mut sibling_count_by_cpu = Vec::new();
    let mut capacity_by_cpu = Vec::new();
    let mut cluster_sets: HashSet<Vec<u32>> = HashSet::new();
    let mut index = 0u32;
    loop {
        let cpu_path = cpu_dir.join(format!("cpu{index}"));
        let siblings = cpu_path.join("topology/thread_siblings_list");
        if !siblings.exists() {
            break;
        }
        let text = fs::read_to_string(&siblings)?;
        let set = parse_sibling_list(&text).map_err(invalid)?;
        sibling_count_by_cpu.push((index, set.len() as u32));
        physical_sets.insert(set);
        class_by_cpu.push((index, classify_cpu(index, &p_cpus, &e_cpus, &lp_cpus)));
        if let Ok(raw) = fs::read_to_string(cpu_path.join("cpu_capacity")) {
            let cap: u32 = raw
                .trim()
                .parse()
                .map_err(|_| invalid(format!("bad cpu_capacity for cpu{index}")))?;
            capacity_by_cpu.push((index, cap));
        }
        let l3 = cpu_path.join("cache/index3/shared_cpu_list");
        if let Ok(raw) = fs::read_to_string(&l3) {
            let cluster = parse_sibling_list(&raw).map_err(invalid)?;
            cluster_sets.insert(cluster);
        }
        logical += 1;
        index += 1;
    }
    if logical == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no cpuN entries under {}", cpu_dir.display()),
        ));
    }
    let mut l3_clusters: Vec<Vec<u32>> = cluster_sets.into_iter().collect();
    l3_clusters.sort();
    let mut numa_nodes = Vec::new();
    let mut node = 0u32;
    loop {
        let cpulist = sysfs_root
            .join("devices/system/node")
            .join(format!("node{node}/cpulist"));
        if !cpulist.exists() {
            break;
        }
        let raw = fs::read_to_string(&cpulist)?;
        numa_nodes.push((node, parse_sibling_list(&raw).map_err(invalid)?));
        node += 1;
    }
    Ok(ExtendedCpuTopology {
        logical,
        physical: physical_sets.len() as u32,
        class_by_cpu,
        sibling_count_by_cpu,
        capacity_by_cpu,
        l3_clusters,
        numa_nodes,
        processor_groups: Vec::new(),
    })
}

/// Detect live extended host CPU topology (Linux sysfs).
#[cfg(target_os = "linux")]
pub fn detect_extended_topology() -> io::Result<ExtendedCpuTopology> {
    detect_extended_topology_from(Path::new("/sys"))
}

/// Detect live extended host CPU topology (Windows processor
/// groups; per-CPU classes are unknown, so only counts and
/// group sizes populate).
#[cfg(windows)]
pub fn detect_extended_topology() -> io::Result<ExtendedCpuTopology> {
    let groups = super::windows::processor_group_counts().map_err(io::Error::other)?;
    let logical: u32 = groups.iter().sum();
    // `detect_topology` reads sysfs (absent here): take physical
    // when available, else assume no SMT.
    let physical = detect_topology()
        .map(|base| base.physical)
        .unwrap_or(logical);
    Ok(ExtendedCpuTopology {
        logical,
        physical,
        processor_groups: groups,
        ..Default::default()
    })
}

/// Detect live extended host CPU topology (macOS sysctls for
/// P/E counts plus logical/physical CPUs; sysctl failures fall
/// back to [`detect_topology`]).
#[cfg(target_os = "macos")]
pub fn detect_extended_topology() -> io::Result<ExtendedCpuTopology> {
    match detect_extended_topology_macos() {
        Ok(topo) => Ok(topo),
        Err(_) => Ok(extended_from_base(&detect_topology()?)),
    }
}

/// macOS builder behind [`detect_extended_topology`]: perflevel
/// P/E split plus `hw.logicalcpu`/`hw.physicalcpu`. CPU ids
/// 0..P read Performance, P..P+E Efficiency (id-order
/// convention; unit math only sums weights, so order is
/// immaterial), anything beyond reads Standard.
#[cfg(target_os = "macos")]
fn detect_extended_topology_macos() -> Result<ExtendedCpuTopology, String> {
    let (p, e) = read_macos_perflevels()?;
    let logical = macos_sysctl_u32(c"hw.logicalcpu")?;
    let physical = macos_sysctl_u32(c"hw.physicalcpu")?;
    let per_cpu = (logical.max(1) / physical.max(1)).max(1);
    let mut class_by_cpu = Vec::new();
    let mut sibling_count_by_cpu = Vec::new();
    for cpu in 0..logical {
        let class = if cpu < p {
            CoreClass::Performance
        } else if cpu < p.saturating_add(e) {
            CoreClass::Efficiency
        } else {
            CoreClass::Standard
        };
        class_by_cpu.push((cpu, class));
        sibling_count_by_cpu.push((cpu, per_cpu));
    }
    Ok(ExtendedCpuTopology {
        logical,
        physical,
        class_by_cpu,
        sibling_count_by_cpu,
        ..Default::default()
    })
}

/// Detect live extended host CPU topology (fallback platforms:
/// baseline counts, unknown classes).
#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
pub fn detect_extended_topology() -> io::Result<ExtendedCpuTopology> {
    Ok(extended_from_base(&detect_topology()?))
}

/// Baseline extended topology from base counts (classes,
/// siblings, and clusters unknown).
#[cfg(not(target_os = "linux"))]
#[cfg(not(windows))]
fn extended_from_base(base: &CpuTopology) -> ExtendedCpuTopology {
    ExtendedCpuTopology {
        logical: base.logical,
        physical: base.physical,
        ..Default::default()
    }
}

/// Normalized compute units for heterogeneous placement:
/// each CPU contributes its class weight (P = 1.0, Standard =
/// 1.0, E = 0.5, LP-E = 0.25) divided by that CPU's own
/// sibling count (an SMT thread shares its core; a lone E-core
/// keeps its full half unit), plus 0.3 per logical CPU beyond
/// the physical count (SMT bonus). Synthetic topologies that
/// omit a CPU's sibling count fall back to the floating-point
/// logical/physical ratio (never integer division).
/// Deterministic pure arithmetic over the detected topology.
pub fn compute_units(topo: &ExtendedCpuTopology) -> f64 {
    fn weight(class: CoreClass) -> f64 {
        match class {
            CoreClass::Performance | CoreClass::Standard => 1.0,
            CoreClass::Efficiency => 0.5,
            CoreClass::LowPowerEfficiency => 0.25,
        }
    }
    let fallback = (topo.logical as f64 / topo.physical.max(1) as f64).max(1.0);
    let mut units = 0.0;
    for (cpu, class) in &topo.class_by_cpu {
        let siblings = topo
            .sibling_count_by_cpu
            .iter()
            .find(|(id, _)| id == cpu)
            .map(|(_, n)| (*n as f64).max(1.0))
            .unwrap_or(fallback);
        units += weight(*class) / siblings;
    }
    units += 0.3 * topo.logical.saturating_sub(topo.physical) as f64;
    units
}

/// Parse macOS heterogeneity levels from `sysctl` output text:
/// `hw.nperflevels`, `hw.perflevel0.physicalcpu` (P),
/// `hw.perflevel1.physicalcpu` (E). Returns `(p_cores,
/// e_cores)`; single-level hosts report `(0, 0)` E. Pure and
/// unit-tested on every platform; only the live reader below is
/// macOS-gated.
pub fn parse_macos_perflevels(
    nperflevels: &str,
    level0: &str,
    level1: &str,
) -> Result<(u32, u32), String> {
    let levels: u32 = nperflevels
        .trim()
        .parse()
        .map_err(|_| format!("bad hw.nperflevels '{nperflevels}'"))?;
    let p: u32 = level0
        .trim()
        .parse()
        .map_err(|_| format!("bad hw.perflevel0.physicalcpu '{level0}'"))?;
    if levels <= 1 {
        return Ok((p, 0));
    }
    let e: u32 = level1
        .trim()
        .parse()
        .map_err(|_| format!("bad hw.perflevel1.physicalcpu '{level1}'"))?;
    Ok((p, e))
}

/// Read one `u32` sysctl by name (macOS live reader shared by
/// the perflevel and CPU-count probes).
#[cfg(target_os = "macos")]
fn macos_sysctl_u32(name: &std::ffi::CStr) -> Result<u32, String> {
    let mut value: u32 = 0;
    let mut len = std::mem::size_of::<u32>() as libc::size_t;
    // SAFETY: sysctlbyname writes at most `len` bytes of a
    // u32 sysctl into a live u32.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            &mut value as *mut u32 as *mut libc::c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(format!(
            "sysctlbyname {}: {}",
            name.to_string_lossy(),
            io::Error::last_os_error()
        ));
    }
    Ok(value)
}

/// Read live macOS perflevel core counts via `sysctlbyname`.
#[cfg(target_os = "macos")]
pub fn read_macos_perflevels() -> Result<(u32, u32), String> {
    let levels = macos_sysctl_u32(c"hw.nperflevels")?;
    let p = macos_sysctl_u32(c"hw.perflevel0.physicalcpu")?;
    let e = if levels > 1 {
        macos_sysctl_u32(c"hw.perflevel1.physicalcpu")?
    } else {
        0
    };
    parse_macos_perflevels(&levels.to_string(), &p.to_string(), &e.to_string())
}

/// Parse Windows processor-group sizes from a
/// `GetLogicalProcessorInformationEx(RelationGroup)` byte
/// buffer (64-bit `GROUP_RELATIONSHIP` layout). Bounds-checked
/// and fail-closed; the live Win32 probe feeds real bytes
/// while unit tests pin hand-built buffers on every platform.
pub fn parse_processor_group_buffer(buf: &[u8]) -> Result<Vec<u32>, String> {
    // GROUP_RELATIONSHIP (64-bit): Relationship:u32,
    // Size:u32, MaximumGroupCount:u16, ActiveGroupCount:u16,
    // Reserved:[u8; 20], then ActiveGroupCount ×
    // PROCESSOR_GROUP_INFO { Maximum:u8, Active:u8,
    // Reserved:[u8; 38], Mask:u64 } (48 bytes each). Sizes are
    // the per-group active processor counts.
    if buf.len() < 32 {
        return Err(format!(
            "processor group buffer too short: {} bytes",
            buf.len()
        ));
    }
    let active = u16::from_le_bytes([buf[10], buf[11]]) as usize;
    let mut groups = Vec::new();
    for index in 0..active {
        let base = 32 + index * 48;
        if buf.len() < base + 48 {
            return Err(format!("processor group {index} truncated"));
        }
        groups.push(buf[base + 1] as u32);
    }
    Ok(groups)
}

/// Default interactive core headroom: `max(2, 0.25 * C_total)`.
pub fn default_reserved_cores(c_total: u32) -> f64 {
    MIN_RESERVED_CORES.max(0.25 * c_total as f64)
}

/// Default interactive RAM headroom in MiB: `max(4GiB, 0.20 * M_total)`.
pub fn default_reserved_mem_mb(m_total_mb: u64) -> u64 {
    MIN_RESERVED_MEM_MB.max((0.20 * m_total_mb as f64) as u64)
}

/// Inputs to the slot formula.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SlotInputs {
    pub c_total: f64,
    pub c_reserved: f64,
    pub c_job_min: f64,
    pub m_avail_mb: u64,
    pub m_reserved_mb: u64,
    pub m_job_min_mb: u64,
}

/// Safe parallel runner slots `S` (always >= 1).
pub fn calculate_slots(inputs: SlotInputs) -> u32 {
    let cpu_slots = ((inputs.c_total - inputs.c_reserved) / inputs.c_job_min).floor() as i64;
    let mem_slots = inputs
        .m_avail_mb
        .saturating_sub(inputs.m_reserved_mb)
        .checked_div(inputs.m_job_min_mb.max(1))
        .unwrap_or(0) as i64;
    cpu_slots.min(mem_slots).max(1) as u32
}

/// Read `(MemTotal, MemAvailable)` from `/proc/meminfo` in MiB.
pub fn read_meminfo_mb() -> io::Result<(u64, u64)> {
    read_meminfo_mb_from(Path::new("/proc/meminfo"))
}

fn read_meminfo_mb_from(path: &Path) -> io::Result<(u64, u64)> {
    let text = fs::read_to_string(path)?;
    let mut total_kb = None;
    let mut avail_kb = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok());
        }
    }
    match (total_kb, avail_kb) {
        (Some(total), Some(avail)) => Ok((total / 1024, avail / 1024)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing MemTotal/MemAvailable",
        )),
    }
}

/// Full slot report for the live host.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SlotReport {
    pub topology: CpuTopology,
    pub mem_total_mb: u64,
    pub mem_avail_mb: u64,
    pub slots: u32,
    pub afk_boost: bool,
}

/// Detect live slots. Under `afk_boost`, reserved headroom collapses to
/// near-zero (spec section 3.4).
pub fn detect_slots(afk_boost: bool) -> io::Result<SlotReport> {
    #[cfg(target_os = "macos")]
    {
        mac_slots(afk_boost)
    }
    #[cfg(windows)]
    {
        windows_slots(afk_boost)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let topology = detect_topology()?;
        let (mem_total_mb, mem_avail_mb) = read_meminfo_mb()?;
        Ok(slots_from_counts(
            topology,
            mem_total_mb,
            mem_avail_mb,
            afk_boost,
        ))
    }
}

/// Windows topology via Win32: logical CPUs from `GetSystemInfo`,
/// physical cores by counting `RelationProcessorCore` entries, memory
/// from the governor sensor. Assembled by the shared helper, so slot
/// math matches every other platform.
#[cfg(windows)]
fn windows_slots(afk_boost: bool) -> io::Result<SlotReport> {
    let topology = detect_windows_topology()?;
    let (_, total, avail) = super::windows::read_memory()?;
    Ok(slots_from_counts(
        topology,
        total / 1024 / 1024,
        avail / 1024 / 1024,
        afk_boost,
    ))
}

/// Logical + physical core counts: `SYSTEM_INFO.dwNumberOfProcessors`
/// plus one `PROCESSOR_RELATIONSHIP` entry per core. The two-call
/// buffer dance is the documented pattern; a zero/failed probe fails
/// closed (callers already degrade on `Err`).
#[cfg(windows)]
fn detect_windows_topology() -> io::Result<CpuTopology> {
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows_sys::Win32::System::SystemInformation::{
        GetLogicalProcessorInformationEx, GetSystemInfo, RelationProcessorCore, SYSTEM_INFO,
    };
    // SAFETY: plain out-struct; the call cannot fail.
    let mut sysinfo: SYSTEM_INFO = unsafe { std::mem::zeroed() };
    unsafe { GetSystemInfo(&mut sysinfo) };
    let logical = sysinfo.dwNumberOfProcessors;
    // Size probe: success-with-null-buffer is impossible, anything but
    // INSUFFICIENT_BUFFER (or an empty length) is a real failure.
    let mut len = 0u32;
    // SAFETY: null buffer + valid length out-word is the documented probe.
    let ok = unsafe {
        GetLogicalProcessorInformationEx(RelationProcessorCore, std::ptr::null_mut(), &mut len)
    };
    if ok != 0 || len == 0 {
        return Err(super::windows::last_error(
            "GetLogicalProcessorInformationEx(size)",
        ));
    }
    // SAFETY: GetLastError has no arguments.
    if unsafe { windows_sys::Win32::Foundation::GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
        return Err(super::windows::last_error(
            "GetLogicalProcessorInformationEx(size)",
        ));
    }
    let mut buf = vec![0u8; len as usize];
    // SAFETY: buffer sized by the probe above.
    let ok = unsafe {
        GetLogicalProcessorInformationEx(RelationProcessorCore, buf.as_mut_ptr() as _, &mut len)
    };
    if ok == 0 {
        return Err(super::windows::last_error(
            "GetLogicalProcessorInformationEx",
        ));
    }
    // Walk variable-length entries by their Size fields.
    let mut physical = 0u32;
    let mut offset = 0usize;
    while offset + 8 <= buf.len() {
        let rel = i32::from_ne_bytes(buf[offset..offset + 4].try_into().unwrap());
        let size = u32::from_ne_bytes(buf[offset + 4..offset + 8].try_into().unwrap()) as usize;
        if size < 8 || offset + size > buf.len() {
            break;
        }
        if rel == RelationProcessorCore {
            physical += 1;
        }
        offset += size;
    }
    if physical == 0 || logical == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows topology probe returned no cores",
        ));
    }
    Ok(CpuTopology { logical, physical })
}

/// Assemble a slot report from explicit counts (shared by the Linux
/// sysfs, macOS sysconf, and Windows Win32 paths).
fn slots_from_counts(
    topology: CpuTopology,
    mem_total_mb: u64,
    mem_avail_mb: u64,
    afk_boost: bool,
) -> SlotReport {
    let (c_reserved, m_reserved_mb) = if afk_boost {
        (0.5, 512)
    } else {
        (
            default_reserved_cores(topology.logical),
            default_reserved_mem_mb(mem_total_mb),
        )
    };
    let slots = calculate_slots(SlotInputs {
        c_total: topology.logical as f64,
        c_reserved,
        c_job_min: JOB_MIN_CORES,
        m_avail_mb: mem_avail_mb,
        m_reserved_mb,
        m_job_min_mb: JOB_MIN_MEM_MB,
    });
    SlotReport {
        topology,
        mem_total_mb,
        mem_avail_mb,
        slots,
        afk_boost,
    }
}

/// macOS slot detection: logical CPUs from the stdlib, total RAM from
/// sysconf. Available memory approximates as total (no pressure
/// feedback on macOS v1); the static reserve headroom still applies.
#[cfg(target_os = "macos")]
fn mac_slots(afk_boost: bool) -> io::Result<SlotReport> {
    let logical = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(4)
        .max(1);
    // SAFETY: sysconf with valid names is pure.
    let pages = unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) };
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGE_SIZE) };
    let mem_total_mb = if pages > 0 && page_size > 0 {
        ((pages as u64) * (page_size as u64)) / (1024 * 1024)
    } else {
        8192
    };
    Ok(slots_from_counts(
        CpuTopology {
            logical,
            physical: logical,
        },
        mem_total_mb,
        mem_total_mb,
        afk_boost,
    ))
}

/// `nproc`-trap clamps injected into every job sandbox (spec section 3.6).
pub fn sandbox_env_clamps() -> [(&'static str, &'static str); 4] {
    [
        ("CMAKE_BUILD_PARALLEL_LEVEL", "2"),
        ("UV_CONCURRENT_DOWNLOADS", "4"),
        ("MKL_NUM_THREADS", "2"),
        ("OPENBLAS_NUM_THREADS", "2"),
    ]
}

#[cfg(test)]
mod tests {
    #[test]
    fn slots_from_counts_matches_detect_contract() {
        // 8 logical CPUs, 16 GiB: sane multi-slot report, AFK boosts.
        let plain = slots_from_counts(
            CpuTopology {
                logical: 8,
                physical: 8,
            },
            16384,
            16384,
            false,
        );
        assert!(plain.slots >= 2, "slots: {}", plain.slots);
        assert_eq!(plain.mem_total_mb, 16384);
        assert!(!plain.afk_boost);
        let boosted = slots_from_counts(
            CpuTopology {
                logical: 8,
                physical: 8,
            },
            16384,
            16384,
            true,
        );
        assert!(boosted.slots >= plain.slots);
        // Degenerate inputs still yield a usable report (never zero slots).
        let tiny = slots_from_counts(
            CpuTopology {
                logical: 1,
                physical: 1,
            },
            512,
            512,
            false,
        );
        assert!(tiny.slots >= 1);
    }

    use super::*;

    #[test]
    fn parses_sibling_lists() {
        assert_eq!(parse_sibling_list("0\n").unwrap(), vec![0]);
        assert_eq!(parse_sibling_list("0,8\n").unwrap(), vec![0, 8]);
        assert_eq!(parse_sibling_list("0-3\n").unwrap(), vec![0, 1, 2, 3]);
        assert!(parse_sibling_list("3-0").is_err());
    }

    #[test]
    fn four_cores_no_smt_yields_one_slot() {
        // 4c/4t interactive: (4 - 2) / 1.5 = 1 slot.
        let slots = calculate_slots(SlotInputs {
            c_total: 4.0,
            c_reserved: 2.0,
            c_job_min: JOB_MIN_CORES,
            m_avail_mb: 12_288,
            m_reserved_mb: 4096,
            m_job_min_mb: JOB_MIN_MEM_MB,
        });
        assert_eq!(slots, 1);
    }

    #[test]
    fn four_cores_smt_yields_four_slots() {
        // 4c/8t interactive: (8 - 2) / 1.5 = 4 slots (RAM permitting).
        let slots = calculate_slots(SlotInputs {
            c_total: 8.0,
            c_reserved: 2.0,
            c_job_min: JOB_MIN_CORES,
            m_avail_mb: 12_288,
            m_reserved_mb: 4096,
            m_job_min_mb: JOB_MIN_MEM_MB,
        });
        assert_eq!(slots, 4);
    }

    #[test]
    fn memory_can_bound_slots() {
        let slots = calculate_slots(SlotInputs {
            c_total: 16.0,
            c_reserved: 4.0,
            c_job_min: JOB_MIN_CORES,
            m_avail_mb: 8192,
            m_reserved_mb: 4096,
            m_job_min_mb: JOB_MIN_MEM_MB,
        });
        assert_eq!(slots, 2);
    }

    #[test]
    fn slots_never_drop_below_one() {
        let slots = calculate_slots(SlotInputs {
            c_total: 2.0,
            c_reserved: 4.0,
            c_job_min: JOB_MIN_CORES,
            m_avail_mb: 1024,
            m_reserved_mb: 4096,
            m_job_min_mb: JOB_MIN_MEM_MB,
        });
        assert_eq!(slots, 1);
    }

    #[test]
    fn detects_topology_from_fixture() {
        let dir = crate::test_support::TempDir::new("topo").unwrap();
        // Simulate 2c/4t: cpu0+cpu1 share core 0, cpu2+cpu3 share core 1.
        for (cpu, siblings) in [(0, "0-1"), (1, "0-1"), (2, "2-3"), (3, "2-3")] {
            let path = dir.path().join(format!("cpu{cpu}/topology"));
            fs::create_dir_all(&path).unwrap();
            fs::write(path.join("thread_siblings_list"), siblings).unwrap();
        }
        let topo = detect_topology_from(dir.path()).unwrap();
        assert_eq!(
            topo,
            CpuTopology {
                logical: 4,
                physical: 2
            }
        );
        assert!(topo.smt_enabled());
        assert_eq!(topo.threads_per_core(), 2);
    }

    #[test]
    fn extended_topology_classifies_clusters_and_numa() {
        use super::{compute_units, detect_extended_topology_from, CoreClass};
        let dir = crate::test_support::TempDir::new("topo-ext").unwrap();
        let root = dir.path();
        // 2 P threads (one SMT core) + 2 E cores, distinct L3s.
        for (cpu, siblings, cap, l3) in [
            (0, "0-1", "1024", "0-1"),
            (1, "0-1", "1024", "0-1"),
            (2, "2", "512", "2-3"),
            (3, "3", "512", "2-3"),
        ] {
            let base = root.join(format!("devices/system/cpu/cpu{cpu}"));
            fs::create_dir_all(base.join("topology")).unwrap();
            fs::create_dir_all(base.join("cache/index3")).unwrap();
            fs::write(base.join("topology/thread_siblings_list"), siblings).unwrap();
            fs::write(base.join("cpu_capacity"), cap).unwrap();
            fs::write(base.join("cache/index3/shared_cpu_list"), l3).unwrap();
        }
        fs::create_dir_all(root.join("devices/cpu_core")).unwrap();
        fs::write(root.join("devices/cpu_core/cpus"), "0-1").unwrap();
        fs::create_dir_all(root.join("devices/cpu_atom")).unwrap();
        fs::write(root.join("devices/cpu_atom/cpus"), "2-3").unwrap();
        fs::create_dir_all(root.join("devices/system/node/node0")).unwrap();
        fs::write(root.join("devices/system/node/node0/cpulist"), "0-3").unwrap();
        let topo = detect_extended_topology_from(root).unwrap();
        assert_eq!((topo.logical, topo.physical), (4, 3));
        assert_eq!(
            topo.class_by_cpu,
            vec![
                (0, CoreClass::Performance),
                (1, CoreClass::Performance),
                (2, CoreClass::Efficiency),
                (3, CoreClass::Efficiency),
            ]
        );
        assert_eq!(
            topo.capacity_by_cpu,
            vec![(0, 1024), (1, 1024), (2, 512), (3, 512)]
        );
        assert_eq!(topo.l3_clusters, vec![vec![0, 1], vec![2, 3]]);
        assert_eq!(topo.numa_nodes, vec![(0, vec![0, 1, 2, 3])]);
        assert_eq!(
            topo.sibling_count_by_cpu,
            vec![(0, 2), (1, 2), (2, 1), (3, 1)]
        );
        // (1.0/2 + 1.0/2 + 0.5/1 + 0.5/1) + 0.3 * 1 == 2.3.
        assert!((compute_units(&topo) - 2.3).abs() < 1e-9);
    }

    #[test]
    fn compute_units_handles_asymmetric_p_and_e_layout() {
        use super::{compute_units, CoreClass, ExtendedCpuTopology};
        // 8 P-cores with SMT (16 threads) + 16 lone E-cores:
        // 16 * (1.0/2) + 16 * (0.5/1) + 0.3 * (32 - 24) == 18.4.
        let mut class_by_cpu = Vec::new();
        let mut sibling_count_by_cpu = Vec::new();
        for cpu in 0..16u32 {
            class_by_cpu.push((cpu, CoreClass::Performance));
            sibling_count_by_cpu.push((cpu, 2));
        }
        for cpu in 16..32u32 {
            class_by_cpu.push((cpu, CoreClass::Efficiency));
            sibling_count_by_cpu.push((cpu, 1));
        }
        let topo = ExtendedCpuTopology {
            logical: 32,
            physical: 24,
            class_by_cpu,
            sibling_count_by_cpu,
            ..Default::default()
        };
        assert!((compute_units(&topo) - 18.4).abs() < 1e-9);
    }

    #[test]
    fn compute_units_handles_homogeneous_smt_layout() {
        use super::{compute_units, CoreClass, ExtendedCpuTopology};
        // 4 cores / 8 threads, all standard class:
        // 8 * (1.0/2) + 0.3 * (8 - 4) == 5.2.
        let mut class_by_cpu = Vec::new();
        let mut sibling_count_by_cpu = Vec::new();
        for cpu in 0..8u32 {
            class_by_cpu.push((cpu, CoreClass::Standard));
            sibling_count_by_cpu.push((cpu, 2));
        }
        let topo = ExtendedCpuTopology {
            logical: 8,
            physical: 4,
            class_by_cpu,
            sibling_count_by_cpu,
            ..Default::default()
        };
        assert!((compute_units(&topo) - 5.2).abs() < 1e-9);
        // Synthetic topologies omitting sibling counts fall back
        // to the float logical/physical ratio (8/4 = 2.0 here, so
        // the same 5.2 — never integer division).
        let bare = ExtendedCpuTopology {
            logical: 8,
            physical: 4,
            class_by_cpu: topo.class_by_cpu.clone(),
            ..Default::default()
        };
        assert!(bare.sibling_count_by_cpu.is_empty());
        assert!((compute_units(&bare) - 5.2).abs() < 1e-9);
    }

    #[test]
    fn live_extended_topology_reports_cpus() {
        // Smoke only (values are host-shaped): every CI platform
        // must return a positive logical count.
        let topo = super::detect_extended_topology().unwrap();
        assert!(topo.logical > 0, "{topo:?}");
        assert!(topo.physical > 0, "{topo:?}");
    }

    #[test]
    fn extended_topology_degrades_on_homogeneous_hosts() {
        use super::{detect_extended_topology_from, CoreClass};
        let dir = crate::test_support::TempDir::new("topo-homo").unwrap();
        for cpu in 0..2 {
            let base = dir.path().join(format!("devices/system/cpu/cpu{cpu}"));
            fs::create_dir_all(base.join("topology")).unwrap();
            fs::write(base.join("topology/thread_siblings_list"), cpu.to_string()).unwrap();
        }
        let topo = detect_extended_topology_from(dir.path()).unwrap();
        assert!(topo
            .class_by_cpu
            .iter()
            .all(|(_, c)| *c == CoreClass::Standard));
        assert!(topo.l3_clusters.is_empty());
        assert!(topo.numa_nodes.is_empty());
        assert!(detect_extended_topology_from(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn macos_perflevel_parser_covers_dual_and_single_level() {
        use super::parse_macos_perflevels;
        assert_eq!(parse_macos_perflevels("2\n", "8\n", "4\n").unwrap(), (8, 4));
        assert_eq!(parse_macos_perflevels("1", "8", "ignored").unwrap(), (8, 0));
        assert!(parse_macos_perflevels("two", "8", "4").is_err());
        assert!(parse_macos_perflevels("2", "8", "x").is_err());
    }

    #[test]
    fn processor_group_buffer_parses_and_rejects_truncation() {
        use super::parse_processor_group_buffer;
        // Header (12) + reserved (20) + 2 × 48-byte entries.
        let mut buf = vec![0u8; 32 + 96];
        buf[10] = 2; // ActiveGroupCount
        buf[32 + 1] = 64; // group 0 active
        buf[80 + 1] = 32; // group 1 active
        assert_eq!(parse_processor_group_buffer(&buf).unwrap(), vec![64, 32]);
        assert!(parse_processor_group_buffer(&buf[..40]).is_err());
        assert!(parse_processor_group_buffer(&[]).is_err());
    }
}

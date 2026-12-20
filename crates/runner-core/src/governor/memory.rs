//! Cross-platform host memory telemetry: capacity, NUMA split,
//! compressed swap, DIMM inventory, and a deterministic fleet tier.
//!
//! Sensing fails open: every reader degrades to zeros/empty when
//! its source is missing, malformed, or unprivileged (`EACCES` on
//! SMBIOS tables), so diagnostics never fail a diagnostic.

use std::path::Path;

/// DDR generation of one DIMM (SMBIOS Type 17 memory-type byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DdrGeneration {
    Ddr2,
    Ddr3,
    Ddr4,
    Ddr5,
    LpDdr,
    Hbm,
    /// Anything else (ROM, NVDIMM, future types): raw byte kept.
    #[default]
    Unknown,
}

/// Parse the SMBIOS memory-device type byte (`0x18` = DDR3,
/// `0x1A` = DDR4, `0x22` = DDR5, …). Pure.
pub fn parse_ddr_generation(raw: u8) -> DdrGeneration {
    match raw {
        0x12..=0x14 => DdrGeneration::Ddr2,
        0x18 | 0x19 => DdrGeneration::Ddr3,
        0x1A => DdrGeneration::Ddr4,
        0x1B | 0x1C | 0x1D | 0x1E | 0x23 => DdrGeneration::LpDdr,
        0x20 | 0x21 => DdrGeneration::Hbm,
        0x22 => DdrGeneration::Ddr5,
        _ => DdrGeneration::Unknown,
    }
}

/// One SMBIOS Type 17 memory device (populated slots only).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DimmInfo {
    pub locator: String,
    pub manufacturer: String,
    pub ddr_generation: DdrGeneration,
    /// Configured speed in MT/s (`0` = unknown).
    pub speed_mts: u16,
    /// Size in MiB (`0` = unknown).
    pub size_mb: u64,
    /// Rank (low nibble of the Type 17 attributes byte).
    pub rank: u8,
    /// Array-level ECC (from the Type 16 error-correction field).
    pub ecc: bool,
}

/// Swap + compressed-swap posture.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SwapZramInfo {
    pub swap_total_mb: u64,
    pub swap_free_mb: u64,
    /// Live `/sys/block/zram*` device names.
    pub zram_devices: Vec<String>,
    pub zswap_enabled: bool,
}

/// One NUMA node's memory split.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NumaNodeMem {
    pub node_id: u32,
    pub total_mb: u64,
    pub free_mb: u64,
}

/// Deterministic fleet/node memory tier for placement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MemoryTier {
    /// High-bandwidth memory present, healthy headroom.
    HighBandwidth,
    /// Healthy general-purpose node.
    #[default]
    Balanced,
    /// Swap/compressed-swap engaged: latency risk for bound jobs.
    LatencySensitive,
    /// Unknown capacity or critically low headroom.
    Constrained,
}

impl MemoryTier {
    /// Stable lowercase name for CLI text, JSON legs, and fleet
    /// placement labels (`high-bandwidth`, `balanced`,
    /// `latency-sensitive`, `constrained`).
    pub fn name(self) -> &'static str {
        match self {
            MemoryTier::HighBandwidth => "high-bandwidth",
            MemoryTier::Balanced => "balanced",
            MemoryTier::LatencySensitive => "latency-sensitive",
            MemoryTier::Constrained => "constrained",
        }
    }
}

/// Committed share of `total_mb` (`0..=100`, saturating; zero
/// totals report zero instead of dividing by zero).
pub fn commit_pct_used(total_mb: u64, available_mb: u64) -> u64 {
    total_mb
        .saturating_sub(available_mb)
        .saturating_mul(100)
        .checked_div(total_mb)
        .unwrap_or(0)
}

/// Whole-host memory telemetry. All sizes in MiB; every field
/// fails open to zero/empty/false when its source is unreadable.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct MemoryTelemetry {
    pub total_mb: u64,
    pub available_mb: u64,
    pub free_mb: u64,
    pub buffers_mb: u64,
    pub cached_mb: u64,
    pub swap: SwapZramInfo,
    pub numa: Vec<NumaNodeMem>,
    pub dimms: Vec<DimmInfo>,
    /// ECC-capable memory controller (EDAC `mc` populated).
    pub ecc_available: bool,
    /// Memory PSI `some avg10`, when `/proc/pressure` exists.
    pub psi_some_avg10: Option<f64>,
}

/// Classify a node for fleet placement. Deterministic and total:
/// unknown capacity or <10% headroom constrains; engaged swap
/// (used swap, zram, or zswap) marks latency risk; HBM with
/// headroom is high-bandwidth; everything else balances.
pub fn classify_memory_tier(t: &MemoryTelemetry) -> MemoryTier {
    if t.total_mb == 0 {
        return MemoryTier::Constrained;
    }
    if t.available_mb * 10 < t.total_mb {
        return MemoryTier::Constrained;
    }
    let swap_used = t.swap.swap_total_mb.saturating_sub(t.swap.swap_free_mb);
    if swap_used > 0 || !t.swap.zram_devices.is_empty() || t.swap.zswap_enabled {
        return MemoryTier::LatencySensitive;
    }
    if t.dimms
        .iter()
        .any(|dimm| dimm.ddr_generation == DdrGeneration::Hbm)
    {
        return MemoryTier::HighBandwidth;
    }
    MemoryTier::Balanced
}

/// Commit-charge parts from raw pagefile bytes: `(committed_mb,
/// limit_mb, pct_0_to_100)`. Pure and cross-platform (backs the
/// Windows `CommitChargeInfo` reader): zero limits degrade to
/// `0%`, never divide by zero; overcommit saturates at 100.
pub fn commit_charge_parts(
    total_pagefile_bytes: u64,
    avail_pagefile_bytes: u64,
) -> (u64, u64, u32) {
    let committed = total_pagefile_bytes.saturating_sub(avail_pagefile_bytes);
    let pct = committed
        .saturating_mul(100)
        .checked_div(total_pagefile_bytes)
        .unwrap_or(0)
        .min(100) as u32;
    (
        committed / (1024 * 1024),
        total_pagefile_bytes / (1024 * 1024),
        pct,
    )
}

/// Classify Windows-style commit charge into a pressure band.
/// `< 80` is normal, `80..=92` warns, `>= 93` is critical.
pub fn classify_commit_pressure(commit_pct: u32) -> crate::governor::psi::PressureLevel {
    if commit_pct >= 93 {
        crate::governor::psi::PressureLevel::Critical
    } else if commit_pct >= 80 {
        crate::governor::psi::PressureLevel::Warning
    } else {
        crate::governor::psi::PressureLevel::Normal
    }
}

/// Live host telemetry from `/proc`, `/sys`, and the SMBIOS table dir.
pub fn detect_memory_telemetry() -> MemoryTelemetry {
    detect_memory_telemetry_from(
        Path::new("/proc"),
        Path::new("/sys"),
        Path::new("/sys/firmware/dmi/tables"),
    )
}

/// [`detect_memory_telemetry`] with injectable roots (hermetic
/// tests pin fixtures — no live `/proc` required).
pub fn detect_memory_telemetry_from(
    proc_root: &Path,
    sys_root: &Path,
    dmi_root: &Path,
) -> MemoryTelemetry {
    let meminfo = std::fs::read_to_string(proc_root.join("meminfo")).unwrap_or_default();
    let kb = |key: &str| parse_meminfo_kb(&meminfo, key);
    let mut telemetry = MemoryTelemetry {
        total_mb: kb("MemTotal") / 1024,
        available_mb: kb("MemAvailable") / 1024,
        free_mb: kb("MemFree") / 1024,
        buffers_mb: kb("Buffers") / 1024,
        cached_mb: kb("Cached") / 1024,
        swap: SwapZramInfo {
            swap_total_mb: kb("SwapTotal") / 1024,
            swap_free_mb: kb("SwapFree") / 1024,
            zram_devices: zram_devices_from(sys_root),
            zswap_enabled: zswap_enabled_from(sys_root),
        },
        numa: numa_mem_from(sys_root),
        dimms: dimms_from_dmi_root(dmi_root),
        ecc_available: edac_ecc_from(sys_root),
        psi_some_avg10: super::psi::memory_psi_some_avg10(proc_root),
    };
    telemetry.numa.sort_by_key(|node| node.node_id);
    telemetry.swap.zram_devices.sort();
    telemetry.dimms.sort_by(|a, b| a.locator.cmp(&b.locator));
    telemetry
}

/// Parse one `MemTotal: 16384000 kB` line value (kB). Pure;
/// missing/malformed keys read zero.
fn parse_meminfo_kb(meminfo: &str, key: &str) -> u64 {
    for line in meminfo.lines() {
        let mut parts = line.split_whitespace();
        if parts
            .next()
            .is_some_and(|field| field.strip_suffix(':').is_some_and(|name| name == key))
        {
            return parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
        }
    }
    0
}

/// Live `zram*` block devices under `<sys>/block`. Pure over fs.
fn zram_devices_from(sys_root: &Path) -> Vec<String> {
    let mut devices = Vec::new();
    if let Ok(entries) = std::fs::read_dir(sys_root.join("block")) {
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("zram"))
            {
                devices.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
    }
    devices
}

/// `<sys>/module/zswap/parameters/enabled` (`Y`/`1`, also `N`/`0`).
fn zswap_enabled_from(sys_root: &Path) -> bool {
    std::fs::read_to_string(sys_root.join("module/zswap/parameters/enabled"))
        .map(|raw| matches!(raw.trim(), "Y" | "y" | "1"))
        .unwrap_or(false)
}

/// EDAC memory controllers populated => ECC-capable platform.
fn edac_ecc_from(sys_root: &Path) -> bool {
    std::fs::read_dir(sys_root.join("devices/system/edac/mc"))
        .map(|mut entries| entries.any(|entry| entry.is_ok()))
        .unwrap_or(false)
}

/// Per-node `MemTotal`/`MemFree` from
/// `<sys>/devices/system/node/node*/meminfo`.
fn numa_mem_from(sys_root: &Path) -> Vec<NumaNodeMem> {
    let mut nodes = Vec::new();
    let Ok(entries) = std::fs::read_dir(sys_root.join("devices/system/node")) else {
        return nodes;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(suffix) = name.strip_prefix("node") else {
            continue;
        };
        let Ok(node_id) = suffix.parse::<u32>() else {
            continue;
        };
        // Node meminfo lines look like `Node 0 MemTotal: 8192000 kB`.
        let text = std::fs::read_to_string(entry.path().join("meminfo")).unwrap_or_default();
        let kb = |key: &str| {
            text.lines()
                .filter_map(|line| {
                    let mut parts = line.split_whitespace();
                    let field = parts.nth(2)?;
                    if field.strip_suffix(':').is_some_and(|name| name == key) {
                        parts.next()?.parse::<u64>().ok()
                    } else {
                        None
                    }
                })
                .next()
                .unwrap_or(0)
        };
        nodes.push(NumaNodeMem {
            node_id,
            total_mb: kb("MemTotal") / 1024,
            free_mb: kb("MemFree") / 1024,
        });
    }
    nodes
}

/// DIMM inventory from the raw SMBIOS table (`<dmi>/DMI`).
/// Absent files, `EACCES`, and malformed tables yield no DIMMs.
fn dimms_from_dmi_root(dmi_root: &Path) -> Vec<DimmInfo> {
    let raw = match std::fs::read(dmi_root.join("DMI")) {
        Ok(raw) => raw,
        Err(_) => return Vec::new(),
    };
    parse_dmi_type17(&raw)
}

/// Minimal SMBIOS structure walker collecting Type 17 memory
/// devices (plus the Type 16 array ECC flag). Pure, fully
/// bounds-checked: truncated tables stop the walk, never panic.
fn parse_dmi_type17(table: &[u8]) -> Vec<DimmInfo> {
    let mut dimms = Vec::new();
    let mut array_ecc = false;
    let mut offset = 0usize;
    while offset + 4 <= table.len() {
        let kind = table[offset];
        let len = usize::from(table[offset + 1]);
        if len < 4 || offset + len > table.len() {
            break;
        }
        // String area: NUL-terminated strings ending in double NUL.
        let mut strings = Vec::new();
        let mut pos = offset + len;
        let mut start = pos;
        let end = loop {
            if pos + 1 >= table.len() {
                break table.len();
            }
            if table[pos] == 0 {
                if pos == start {
                    break pos + 1;
                }
                strings.push(String::from_utf8_lossy(&table[start..pos]).into_owned());
                start = pos + 1;
            }
            pos += 1;
        };
        let string_at = |index: u8| -> String {
            if index == 0 {
                return String::new();
            }
            strings
                .get(usize::from(index) - 1)
                .cloned()
                .unwrap_or_default()
        };
        let body = &table[offset..offset + len];
        match kind {
            // Type 16: physical memory array; byte 3 is the
            // error-correction field (4..=7 = parity/ECC/CRC).
            16 if len > 3 => {
                array_ecc = matches!(body[3], 4..=7);
            }
            // Type 17: memory device. Unpopulated slots (size 0)
            // are skipped.
            17 if len > 0x1E => {
                let size = u16::from_le_bytes([body[0x0C], body[0x0D]]);
                let size_mb = if size == 0x7FFF && len > 0x1F {
                    // Extended Size DWORD; bit 31 is MBZ per DSP0134.
                    u64::from(
                        u32::from_le_bytes([body[0x1C], body[0x1D], body[0x1E], body[0x1F]])
                            & 0x7FFF_FFFF,
                    )
                } else if size == 0 || size == 0xFFFF {
                    0
                } else {
                    // Bit 15 set => KiB units, else MiB.
                    u64::from(size & 0x7FFF) / if size & 0x8000 == 0 { 1 } else { 1024 }
                };
                if size_mb > 0 {
                    let speed = u16::from_le_bytes([body[0x15], body[0x16]]);
                    dimms.push(DimmInfo {
                        locator: string_at(body[0x10]),
                        manufacturer: string_at(body[0x17]),
                        ddr_generation: parse_ddr_generation(body[0x12]),
                        speed_mts: if speed == 0xFFFF { 0 } else { speed },
                        size_mb,
                        // Attributes byte; bits [3:0] are the rank.
                        rank: body[0x1B] & 0x0F,
                        ecc: array_ecc,
                    });
                }
            }
            // Type 127 ends the table.
            127 => break,
            _ => {}
        }
        if end >= table.len() {
            break;
        }
        offset = end;
    }
    dimms
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_roots(
        tag: &str,
    ) -> (
        crate::test_support::TempDir,
        std::path::PathBuf,
        std::path::PathBuf,
        std::path::PathBuf,
    ) {
        let dir = crate::test_support::TempDir::new(tag).unwrap();
        let proc = dir.path().join("proc");
        let sys = dir.path().join("sys");
        let dmi = dir.path().join("dmi");
        std::fs::create_dir_all(&proc).unwrap();
        std::fs::create_dir_all(&sys).unwrap();
        std::fs::create_dir_all(&dmi).unwrap();
        (dir, proc, sys, dmi)
    }

    /// One Type 16 (ECC array) + one populated DDR4 Type 17 + end marker.
    fn dmi_fixture() -> Vec<u8> {
        let mut table = Vec::new();
        // Type 16, len 0x0F, error correction 0x06 (multi-bit ECC).
        let mut t16 = vec![0u8; 0x0F];
        t16[0] = 16;
        t16[1] = 0x0F;
        t16[3] = 0x06;
        table.extend_from_slice(&t16);
        table.extend_from_slice(b"Array\0\0");
        // Type 17, len 0x28: 8 GiB DDR4-3200, rank 2, loc/man strings.
        let mut t17 = vec![0u8; 0x28];
        t17[0] = 17;
        t17[1] = 0x28;
        t17[0x0C] = 0x00;
        t17[0x0D] = 0x20; // 0x2000 MiB
        t17[0x10] = 1; // locator
        t17[0x12] = 0x1A; // DDR4
        t17[0x15] = 0x80;
        t17[0x16] = 0x0C; // 3200 MT/s
        t17[0x17] = 2; // manufacturer
        t17[0x1B] = 0x02; // Attributes: rank 2
        table.extend_from_slice(&t17);
        table.extend_from_slice(b"DIMM_A1\0ACME\0\0");
        // Type 127 end-of-table.
        table.extend_from_slice(&[127, 4, 0, 0, 0, 0]);
        table
    }

    #[test]
    fn telemetry_reads_meminfo_numa_swap_and_dmi() {
        let (_dir, proc, sys, dmi) = fixture_roots("mem-full");
        std::fs::write(
            proc.join("meminfo"),
            "MemTotal:       16384000 kB\nMemFree:         8192000 kB\nMemAvailable:   12288000 kB\nBuffers:           512000 kB\nCached:           2048000 kB\nSwapTotal:       2097152 kB\nSwapFree:        2097152 kB\n",
        )
        .unwrap();
        std::fs::create_dir_all(proc.join("pressure")).unwrap();
        std::fs::write(
            proc.join("pressure/memory"),
            "some avg10=1.50 avg60=0.50 avg300=0.10 total=12345\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
        )
        .unwrap();
        std::fs::create_dir_all(sys.join("block/zram0")).unwrap();
        std::fs::create_dir_all(sys.join("module/zswap/parameters")).unwrap();
        std::fs::write(sys.join("module/zswap/parameters/enabled"), "Y\n").unwrap();
        std::fs::create_dir_all(sys.join("devices/system/edac/mc/mc0")).unwrap();
        std::fs::create_dir_all(sys.join("devices/system/node/node0")).unwrap();
        std::fs::write(
            sys.join("devices/system/node/node0/meminfo"),
            "Node 0 MemTotal:       8192000 kB\nNode 0 MemFree:        4096000 kB\n",
        )
        .unwrap();
        std::fs::write(dmi.join("DMI"), dmi_fixture()).unwrap();
        let t = detect_memory_telemetry_from(&proc, &sys, &dmi);
        assert_eq!(t.total_mb, 16000);
        assert_eq!(t.available_mb, 12000);
        assert_eq!(t.free_mb, 8000);
        assert_eq!(t.buffers_mb, 500);
        assert_eq!(t.cached_mb, 2000);
        assert_eq!(t.swap.swap_total_mb, 2048);
        assert_eq!(t.swap.swap_free_mb, 2048);
        assert_eq!(t.swap.zram_devices, vec!["zram0".to_string()]);
        assert!(t.swap.zswap_enabled);
        assert!(t.ecc_available);
        assert_eq!(t.psi_some_avg10, Some(1.5));
        assert_eq!(
            t.numa,
            vec![NumaNodeMem {
                node_id: 0,
                total_mb: 8000,
                free_mb: 4000,
            }]
        );
        assert_eq!(t.dimms.len(), 1);
        let dimm = &t.dimms[0];
        assert_eq!(dimm.locator, "DIMM_A1");
        assert_eq!(dimm.manufacturer, "ACME");
        assert_eq!(dimm.ddr_generation, DdrGeneration::Ddr4);
        assert_eq!(dimm.speed_mts, 3200);
        assert_eq!(dimm.size_mb, 8192);
        assert_eq!(dimm.rank, 2);
        assert!(dimm.ecc);
    }

    #[test]
    fn type17_extended_size_and_rank_stay_independent() {
        // 64 GiB DIMM via Extended Size: size field 0x7FFF, DWORD
        // 0x0001_0000 at 0x1C..=0x1F (so body[0x1E] == 0x01),
        // Attributes rank 2 at 0x1B. Rank must read 2 even
        // though 0x1E is nonzero for size reasons.
        let mut table = Vec::new();
        let mut t17 = vec![0u8; 0x28];
        t17[0] = 17;
        t17[1] = 0x28;
        t17[0x0C] = 0xFF;
        t17[0x0D] = 0x7F;
        t17[0x1B] = 0x02;
        t17[0x1C] = 0x00;
        t17[0x1D] = 0x00;
        t17[0x1E] = 0x01;
        t17[0x1F] = 0x00;
        table.extend_from_slice(&t17);
        table.extend_from_slice(b"\0\0");
        table.extend_from_slice(&[127, 4, 0, 0, 0, 0]);
        let dimms = parse_dmi_type17(&table);
        assert_eq!(dimms.len(), 1);
        assert_eq!(dimms[0].size_mb, 65_536);
        assert_eq!(dimms[0].rank, 2);
        // Reserved bit 31 set: masked out, size unchanged.
        let mut table = Vec::new();
        let mut t17 = vec![0u8; 0x28];
        t17[0] = 17;
        t17[1] = 0x28;
        t17[0x0C] = 0xFF;
        t17[0x0D] = 0x7F;
        t17[0x1B] = 0x02;
        t17[0x1C] = 0x00;
        t17[0x1D] = 0x00;
        t17[0x1E] = 0x01;
        t17[0x1F] = 0x80;
        table.extend_from_slice(&t17);
        table.extend_from_slice(b"\0\0");
        table.extend_from_slice(&[127, 4, 0, 0, 0, 0]);
        let dimms = parse_dmi_type17(&table);
        assert_eq!(dimms.len(), 1);
        assert_eq!(dimms[0].size_mb, 65_536);
        assert_eq!(dimms[0].rank, 2);
    }

    #[test]
    fn telemetry_degrades_on_missing_sources() {
        let (_dir, proc, sys, dmi) = fixture_roots("mem-bare");
        let t = detect_memory_telemetry_from(&proc, &sys, &dmi);
        assert_eq!(t, MemoryTelemetry::default());
        // Truncated DMI never panics, yields no DIMMs.
        std::fs::write(dmi.join("DMI"), vec![17u8, 0x28, 0, 1]).unwrap();
        let t = detect_memory_telemetry_from(&proc, &sys, &dmi);
        assert!(t.dimms.is_empty());
        assert_eq!(classify_memory_tier(&t), MemoryTier::Constrained);
    }

    #[test]
    fn commit_charge_parts_saturate_and_degrade() {
        let mib = 1024 * 1024;
        assert_eq!(commit_charge_parts(16 * mib, 4 * mib), (12, 16, 75));
        assert_eq!(commit_charge_parts(0, 0), (0, 0, 0));
        // Overcommit (avail underflowed): saturates at 100%.
        assert_eq!(commit_charge_parts(mib, 0), (1, 1, 100));
    }

    #[test]
    fn commit_pressure_bands_hold() {
        use super::classify_commit_pressure;
        use crate::governor::psi::PressureLevel;
        assert_eq!(classify_commit_pressure(0), PressureLevel::Normal);
        assert_eq!(classify_commit_pressure(79), PressureLevel::Normal);
        assert_eq!(classify_commit_pressure(80), PressureLevel::Warning);
        assert_eq!(classify_commit_pressure(92), PressureLevel::Warning);
        assert_eq!(classify_commit_pressure(93), PressureLevel::Critical);
        assert_eq!(classify_commit_pressure(100), PressureLevel::Critical);
    }

    #[test]
    fn ddr_generations_and_tiers_classify() {
        assert_eq!(parse_ddr_generation(0x1A), DdrGeneration::Ddr4);
        assert_eq!(parse_ddr_generation(0x22), DdrGeneration::Ddr5);
        assert_eq!(parse_ddr_generation(0x18), DdrGeneration::Ddr3);
        assert_eq!(parse_ddr_generation(0x1E), DdrGeneration::LpDdr);
        assert_eq!(parse_ddr_generation(0x20), DdrGeneration::Hbm);
        assert_eq!(parse_ddr_generation(0xFF), DdrGeneration::Unknown);
        let healthy = MemoryTelemetry {
            total_mb: 16000,
            available_mb: 12000,
            ..MemoryTelemetry::default()
        };
        assert_eq!(classify_memory_tier(&healthy), MemoryTier::Balanced);
        let hbm = MemoryTelemetry {
            dimms: vec![DimmInfo {
                ddr_generation: DdrGeneration::Hbm,
                ..DimmInfo::default()
            }],
            ..healthy.clone()
        };
        assert_eq!(classify_memory_tier(&hbm), MemoryTier::HighBandwidth);
        let swapped = MemoryTelemetry {
            swap: SwapZramInfo {
                swap_total_mb: 2048,
                swap_free_mb: 1024,
                ..SwapZramInfo::default()
            },
            ..healthy.clone()
        };
        assert_eq!(classify_memory_tier(&swapped), MemoryTier::LatencySensitive);
        let tight = MemoryTelemetry {
            available_mb: 800,
            ..healthy.clone()
        };
        assert_eq!(classify_memory_tier(&tight), MemoryTier::Constrained);
    }

    #[test]
    fn tier_names_are_stable_labels() {
        assert_eq!(MemoryTier::HighBandwidth.name(), "high-bandwidth");
        assert_eq!(MemoryTier::Balanced.name(), "balanced");
        assert_eq!(MemoryTier::LatencySensitive.name(), "latency-sensitive");
        assert_eq!(MemoryTier::Constrained.name(), "constrained");
    }

    #[test]
    fn commit_pct_saturates_and_skips_zero_totals() {
        assert_eq!(commit_pct_used(16000, 12000), 25);
        assert_eq!(commit_pct_used(0, 0), 0);
        assert_eq!(commit_pct_used(100, 200), 0);
        assert_eq!(commit_pct_used(1_000_000, 0), 100);
    }
}

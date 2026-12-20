//! cgroups v2 slice management for `runner` workloads.
//!
//! Slice: `/sys/fs/cgroup/runner.slice/` with baseline `cpu.weight = 100`
//! against the interactive `user.slice` default of `1000`.
//!
//! # Timer safety
//!
//! This module deliberately exposes **no** freeze/thaw API. `cgroup.freeze`
//! suspends processes while `CLOCK_MONOTONIC` keeps advancing, which kills
//! database keepalives and test timers. Under pressure the governor drops
//! `cpu.weight` to [`WEIGHT_TRICKLE`] instead, keeping tasks runnable on
//! ~0.5% CPU while yielding >99% throughput to foreground apps.

use std::env;
#[cfg(unix)]
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::psi::{cpu_level, cpu_level_with, PressureLevel};

/// cgroup slice name for all runner workloads.
pub const SLICE_NAME: &str = "runner.slice";
/// Baseline weight: interactive `user.slice` (1000) gets 10x our share.
pub const WEIGHT_NORMAL: u32 = 100;
/// Warning weight under moderate CPU pressure (PSI 20-40%).
pub const WEIGHT_WARNING: u32 = 25;
/// Minimum CFS weight: trickle throttle under critical pressure (>40%).
pub const WEIGHT_TRICKLE: u32 = 1;
/// Kernel-valid `cpu.weight` range.
pub const WEIGHT_MIN: u32 = 1;
pub const WEIGHT_MAX: u32 = 10_000;
/// Default fork-bomb ceiling: max processes per job slice/span.
/// Generous for build/test fan-out, fatal to exponential forks.
pub const DEFAULT_PIDS_MAX: u64 = 512;

/// Env override for the cgroup root (used by tests to avoid touching the host).
pub const CGROUP_ROOT_ENV: &str = "RUNNER_CGROUP_ROOT";
/// Default cgroups v2 mount point.
pub const CGROUP_ROOT_DEFAULT: &str = "/sys/fs/cgroup";

/// `memory.stat` working set split, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CgroupMemoryStat {
    pub anon: u64,
    pub file: u64,
    pub shmem: u64,
    pub kernel: u64,
}

/// `memory.events` counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CgroupMemoryEvents {
    pub low: u64,
    pub high: u64,
    pub max: u64,
    pub oom: u64,
    pub oom_kill: u64,
}

/// Parse `key value` cgroup stat lines (`memory.stat`,
/// `memory.events` shape). Pure and cross-platform: unknown
/// keys are ignored, malformed values read zero.
fn stat_value(text: &str, key: &str) -> u64 {
    text.lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            if parts.next() == Some(key) {
                parts.next()?.parse::<u64>().ok()
            } else {
                None
            }
        })
        .next()
        .unwrap_or(0)
}

/// Parse the `anon`/`file`/`shmem`/`kernel` lines of `memory.stat`. Pure.
pub fn parse_memory_stat(text: &str) -> CgroupMemoryStat {
    CgroupMemoryStat {
        anon: stat_value(text, "anon"),
        file: stat_value(text, "file"),
        shmem: stat_value(text, "shmem"),
        kernel: stat_value(text, "kernel"),
    }
}

/// Parse `memory.events` counters. Pure.
pub fn parse_memory_events(text: &str) -> CgroupMemoryEvents {
    CgroupMemoryEvents {
        low: stat_value(text, "low"),
        high: stat_value(text, "high"),
        max: stat_value(text, "max"),
        oom: stat_value(text, "oom"),
        oom_kill: stat_value(text, "oom_kill"),
    }
}

/// Map a CPU pressure level to its CFS weight.
pub fn weight_for_level(level: PressureLevel) -> u32 {
    match level {
        PressureLevel::Normal => WEIGHT_NORMAL,
        PressureLevel::Warning => WEIGHT_WARNING,
        PressureLevel::Critical => WEIGHT_TRICKLE,
    }
}

/// Map a CPU PSI `some avg10` percentage directly to its CFS weight.
pub fn weight_for_cpu_psi(some_avg10: f64) -> u32 {
    weight_for_level(cpu_level(some_avg10))
}

/// Pressure-driven weight with operator-configured thresholds.
pub fn weight_for_cpu_psi_with(some_avg10: f64, warn: f64, crit: f64) -> u32 {
    weight_for_level(cpu_level_with(some_avg10, warn, crit))
}

/// Handle to the `runner.slice` cgroup.
#[derive(Debug, Clone)]
pub struct CgroupSlice {
    path: PathBuf,
}

impl CgroupSlice {
    /// Open the system slice (`$RUNNER_CGROUP_ROOT/runner.slice`,
    /// default `/sys/fs/cgroup/runner.slice`).
    pub fn system_default() -> Self {
        let root = env::var(CGROUP_ROOT_ENV).unwrap_or_else(|_| CGROUP_ROOT_DEFAULT.to_string());
        Self::new(Path::new(&root).join(SLICE_NAME))
    }

    /// Open a slice at an explicit path (tests, custom roots).
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Slice directory path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Open the cgroup v2 slice holding `pid`, resolved from
    /// `/proc/<pid>/cgroup` (`0::/...` line) under the system
    /// cgroup root. Missing procs, non-v2 hierarchies, and
    /// escaping paths fail closed.
    pub fn for_pid(pid: u32) -> Result<Self, String> {
        let root = env::var(CGROUP_ROOT_ENV).unwrap_or_else(|_| CGROUP_ROOT_DEFAULT.to_string());
        Self::for_pid_from(Path::new("/proc"), Path::new(&root), pid)
    }

    /// [`for_pid`](Self::for_pid) with injectable roots
    /// (hermetic tests pin fixtures — no live `/proc`
    /// required). Windows has no `/proc`: always fails closed.
    #[cfg(unix)]
    pub fn for_pid_from(proc_root: &Path, cgroup_root: &Path, pid: u32) -> Result<Self, String> {
        if pid == 0 {
            return Err("cannot resolve the cgroup of pid 0".to_string());
        }
        let raw = fs::read_to_string(proc_root.join(pid.to_string()).join("cgroup"))
            .map_err(|e| format!("read cgroup of pid {pid}: {e}"))?;
        for line in raw.lines() {
            let mut parts = line.splitn(2, ':');
            let (hierarchy, rest) = (parts.next(), parts.next());
            if hierarchy != Some("0") {
                continue;
            }
            let path = rest.unwrap_or("").strip_prefix(':').unwrap_or("");
            if path.is_empty() {
                continue;
            }
            let relative = path.trim_start_matches('/');
            if relative.is_empty()
                || relative
                    .split('/')
                    .any(|seg| seg.is_empty() || seg == "." || seg == "..")
            {
                return Err(format!(
                    "cgroup of pid {pid} escapes the hierarchy: {path:?}"
                ));
            }
            return Ok(Self::new(cgroup_root.join(relative)));
        }
        Err(format!("pid {pid} has no cgroup v2 entry"))
    }

    /// Windows has no `/proc`: pid-to-slice resolution always
    /// fails closed (callers degrade to unenforced starts).
    #[cfg(windows)]
    pub fn for_pid_from(_proc_root: &Path, _cgroup_root: &Path, pid: u32) -> Result<Self, String> {
        Err(format!("cannot resolve the cgroup of pid {pid} on Windows"))
    }

    /// Create the slice if missing. Does not touch weights.
    #[cfg(unix)]
    pub fn ensure(&self) -> io::Result<()> {
        fs::create_dir_all(&self.path)
    }

    /// Windows has no cgroups; every mutating/querying method fails
    /// loudly and callers degrade (best-effort `.ok()` / fallbacks).
    #[cfg(windows)]
    pub fn ensure(&self) -> io::Result<()> {
        eprintln!("cgroups unavailable on Windows");
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Read the current `cpu.weight` value.
    #[cfg(unix)]
    pub fn weight(&self) -> io::Result<u32> {
        let raw = fs::read_to_string(self.path.join("cpu.weight"))?;
        raw.trim()
            .parse::<u32>()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    #[cfg(windows)]
    pub fn weight(&self) -> io::Result<u32> {
        eprintln!("cgroups unavailable on Windows");
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Write a `cpu.weight` value (kernel range 1-10000).
    #[cfg(unix)]
    pub fn set_weight(&self, weight: u32) -> io::Result<()> {
        if !(WEIGHT_MIN..=WEIGHT_MAX).contains(&weight) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("cpu.weight {weight} outside [{WEIGHT_MIN},{WEIGHT_MAX}]"),
            ));
        }
        fs::write(self.path.join("cpu.weight"), weight.to_string())
    }

    #[cfg(windows)]
    pub fn set_weight(&self, _weight: u32) -> io::Result<()> {
        eprintln!("cgroups unavailable on Windows");
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Read the current `pids.max` value (`"max"` parses as
    /// `u64::MAX`, matching kernel semantics for "unlimited").
    #[cfg(unix)]
    pub fn pids_max(&self) -> io::Result<u64> {
        let raw = fs::read_to_string(self.path.join("pids.max"))?;
        let trimmed = raw.trim();
        if trimmed == "max" {
            return Ok(u64::MAX);
        }
        trimmed
            .parse::<u64>()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    #[cfg(windows)]
    pub fn pids_max(&self) -> io::Result<u64> {
        eprintln!("cgroups unavailable on Windows");
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Write a `pids.max` fork-bomb ceiling (must be positive).
    #[cfg(unix)]
    pub fn set_pids_max(&self, max: u64) -> io::Result<()> {
        if max == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pids.max must be positive",
            ));
        }
        fs::write(self.path.join("pids.max"), max.to_string())
    }

    #[cfg(windows)]
    pub fn set_pids_max(&self, _max: u64) -> io::Result<()> {
        eprintln!("cgroups unavailable on Windows");
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Write `memory.max` in bytes from a mebibyte cap.
    #[cfg(unix)]
    pub fn set_memory_max_mb(&self, mb: u64) -> io::Result<()> {
        if mb < 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "memory.max must be at least 1 MiB",
            ));
        }
        let bytes = mb.saturating_mul(1024 * 1024);
        fs::write(self.path.join("memory.max"), bytes.to_string())
    }

    #[cfg(windows)]
    pub fn set_memory_max_mb(&self, _mb: u64) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Read `memory.max` (`"max"` is `u64::MAX`).
    #[cfg(unix)]
    pub fn memory_max(&self) -> io::Result<u64> {
        let raw = fs::read_to_string(self.path.join("memory.max"))?;
        let trimmed = raw.trim();
        if trimmed == "max" {
            return Ok(u64::MAX);
        }
        trimmed
            .parse::<u64>()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
    }

    #[cfg(windows)]
    pub fn memory_max(&self) -> io::Result<u64> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Write `memory.high` in bytes (soft reclaim throttle knee).
    #[cfg(unix)]
    pub fn set_memory_high_bytes(&self, bytes: u64) -> io::Result<()> {
        fs::write(self.path.join("memory.high"), bytes.to_string())
    }

    #[cfg(windows)]
    pub fn set_memory_high_bytes(&self, _bytes: u64) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Write `memory.high` from a mebibyte value.
    #[cfg(unix)]
    pub fn set_memory_high_mb(&self, mb: u64) -> io::Result<()> {
        self.set_memory_high_bytes(mb.saturating_mul(1024 * 1024))
    }

    #[cfg(windows)]
    pub fn set_memory_high_mb(&self, _mb: u64) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Write `memory.low` in bytes (soft protection floor).
    #[cfg(unix)]
    pub fn set_memory_low_bytes(&self, bytes: u64) -> io::Result<()> {
        fs::write(self.path.join("memory.low"), bytes.to_string())
    }

    #[cfg(windows)]
    pub fn set_memory_low_bytes(&self, _bytes: u64) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Write `memory.low` from a mebibyte value.
    #[cfg(unix)]
    pub fn set_memory_low_mb(&self, mb: u64) -> io::Result<()> {
        self.set_memory_low_bytes(mb.saturating_mul(1024 * 1024))
    }

    #[cfg(windows)]
    pub fn set_memory_low_mb(&self, _mb: u64) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Write `memory.swap.max` from a mebibyte value (`0`
    /// disables swap for latency-bound jobs).
    #[cfg(unix)]
    pub fn set_memory_swap_max_mb(&self, mb: u64) -> io::Result<()> {
        fs::write(
            self.path.join("memory.swap.max"),
            mb.saturating_mul(1024 * 1024).to_string(),
        )
    }

    #[cfg(windows)]
    pub fn set_memory_swap_max_mb(&self, _mb: u64) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Write `memory.zswap.max` from a mebibyte value.
    #[cfg(unix)]
    pub fn set_memory_zswap_max_mb(&self, mb: u64) -> io::Result<()> {
        fs::write(
            self.path.join("memory.zswap.max"),
            mb.saturating_mul(1024 * 1024).to_string(),
        )
    }

    #[cfg(windows)]
    pub fn set_memory_zswap_max_mb(&self, _mb: u64) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Write `memory.oom.group` (`"1"` = atomic tree kill on OOM).
    #[cfg(unix)]
    pub fn set_memory_oom_group(&self, enabled: bool) -> io::Result<()> {
        fs::write(
            self.path.join("memory.oom.group"),
            if enabled { "1" } else { "0" },
        )
    }

    #[cfg(windows)]
    pub fn set_memory_oom_group(&self, _enabled: bool) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Read `memory.current` in bytes.
    #[cfg(unix)]
    pub fn read_memory_current(&self) -> io::Result<u64> {
        let raw = fs::read_to_string(self.path.join("memory.current"))?;
        raw.trim()
            .parse::<u64>()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
    }

    #[cfg(windows)]
    pub fn read_memory_current(&self) -> io::Result<u64> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Parse the `anon`/`file`/`kernel`/`shmem` lines of `memory.stat`.
    #[cfg(unix)]
    pub fn read_memory_stat(&self) -> io::Result<CgroupMemoryStat> {
        let raw = fs::read_to_string(self.path.join("memory.stat"))?;
        Ok(parse_memory_stat(&raw))
    }

    #[cfg(windows)]
    pub fn read_memory_stat(&self) -> io::Result<CgroupMemoryStat> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Parse `memory.events` (`low`, `high`, `max`, `oom`, `oom_kill`).
    #[cfg(unix)]
    pub fn read_memory_events(&self) -> io::Result<CgroupMemoryEvents> {
        let raw = fs::read_to_string(self.path.join("memory.events"))?;
        Ok(parse_memory_events(&raw))
    }

    #[cfg(windows)]
    pub fn read_memory_events(&self) -> io::Result<CgroupMemoryEvents> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// One-line OOM triage: exact `anon` vs `file` vs `shmem` vs
    /// `current` bytes plus `oom_kill` counts. Never fails: unreadable
    /// knobs render as `?`.
    pub fn format_oom_diagnostic(&self) -> String {
        let stat = self.read_memory_stat().unwrap_or_default();
        let current = self
            .read_memory_current()
            .map_or("?".to_string(), |v| v.to_string());
        let oom_kill = self
            .read_memory_events()
            .map_or("?".to_string(), |e| e.oom_kill.to_string());
        format!(
            "oom: anon={} file={} shmem={} kernel={} current={} oom_kill={}",
            stat.anon, stat.file, stat.shmem, stat.kernel, current, oom_kill
        )
    }

    /// Write `cpu.max` as `{pct * 1000} 100000`.
    #[cfg(unix)]
    pub fn set_cpu_max_percent(&self, pct: u32) -> io::Result<()> {
        if !(1..=1000).contains(&pct) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("cpu.max percent {pct} must be 1..=1000"),
            ));
        }
        let quota = u64::from(pct).saturating_mul(1000);
        fs::write(self.path.join("cpu.max"), format!("{quota} 100000"))
    }

    #[cfg(windows)]
    pub fn set_cpu_max_percent(&self, _pct: u32) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Read the `cpu.max` quota and period text.
    #[cfg(unix)]
    pub fn cpu_max(&self) -> io::Result<String> {
        let raw = fs::read_to_string(self.path.join("cpu.max"))?;
        Ok(raw.trim().to_string())
    }

    #[cfg(windows)]
    pub fn cpu_max(&self) -> io::Result<String> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Create the slice, set the baseline weight, and apply optional caps.
    pub fn ensure_baseline_with_caps(
        &self,
        governor: &crate::config::GovernorConfig,
    ) -> io::Result<()> {
        self.ensure()?;
        self.set_weight(WEIGHT_NORMAL)?;
        if let Some(mb) = governor.memory_max_mb {
            self.set_memory_max_mb(mb)?;
        }
        if let Some(pct) = governor.cpu_max_percent {
            self.set_cpu_max_percent(pct)?;
        }
        // Optional memory QoS: unset knobs leave the existing
        // defaults untouched. `memory.high` scales against the
        // validated `memory_max_mb` (validate() refuses a
        // percent without it); a hand-built config that skipped
        // validation degrades to no `memory.high` write.
        if let (Some(pct), Some(max_mb)) = (governor.memory_high_pct, governor.memory_max_mb) {
            // Byte precision: MiB-first scaling would quantize
            // sub-100 MiB caps (1 MiB * 80% must be 838860, not 1 MiB).
            let high_bytes = max_mb
                .saturating_mul(1024 * 1024)
                .saturating_mul(u64::from(pct.min(99)))
                / 100;
            self.set_memory_high_bytes(high_bytes.max(1))?;
        }
        if let Some(mb) = governor.memory_low_mb {
            self.set_memory_low_mb(mb)?;
        }
        if let Some(mb) = governor.memory_swap_max_mb {
            self.set_memory_swap_max_mb(mb)?;
        }
        if governor.memory_oom_group {
            self.set_memory_oom_group(true)?;
        }
        Ok(())
    }

    /// Ensure the slice exists and reset it to the baseline weight.
    #[cfg(unix)]
    pub fn ensure_baseline(&self) -> io::Result<()> {
        self.ensure()?;
        self.set_weight(WEIGHT_NORMAL)
    }

    #[cfg(windows)]
    pub fn ensure_baseline(&self) -> io::Result<()> {
        eprintln!("cgroups unavailable on Windows");
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Apply the pressure-driven weight for a CPU PSI `some avg10` reading.
    /// Returns the weight that was written.
    #[cfg(unix)]
    pub fn apply_pressure(&self, cpu_some_avg10: f64) -> io::Result<u32> {
        let weight = weight_for_cpu_psi(cpu_some_avg10);
        self.set_weight(weight)?;
        Ok(weight)
    }

    #[cfg(windows)]
    pub fn apply_pressure(&self, _cpu_some_avg10: f64) -> io::Result<u32> {
        eprintln!("cgroups unavailable on Windows");
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Whether the `dmem` device-memory controller is usable on
    /// this slice (the `dmem.max` knob exists).
    #[cfg(unix)]
    pub fn dmem_available(&self) -> bool {
        self.path.join("dmem.max").exists()
    }

    #[cfg(windows)]
    pub fn dmem_available(&self) -> bool {
        false
    }

    /// Cap one `dmem` region (`dmem.max` line `<region>
    /// <limit>`; `limit` is `max` or decimal bytes). Blank or
    /// whitespace-bearing regions and malformed limits fail
    /// closed before any write.
    #[cfg(unix)]
    pub fn set_dmem_max(&self, region: &str, limit: &str) -> io::Result<()> {
        if region.trim().is_empty() || region.chars().any(char::is_whitespace) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("dmem region '{region}' must be a single token"),
            ));
        }
        if limit != "max" && (limit.is_empty() || !limit.bytes().all(|b| b.is_ascii_digit())) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("dmem limit '{limit}' must be 'max' or decimal bytes"),
            ));
        }
        fs::write(self.path.join("dmem.max"), format!("{region} {limit}"))
    }

    #[cfg(windows)]
    pub fn set_dmem_max(&self, _region: &str, _limit: &str) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Read one region's current `dmem` usage in bytes from the
    /// `dmem.current` `<region> <bytes>` lines. Missing regions
    /// and malformed values fail closed.
    #[cfg(unix)]
    pub fn read_dmem_current(&self, region: &str) -> io::Result<u64> {
        let raw = fs::read_to_string(self.path.join("dmem.current"))?;
        for line in raw.lines() {
            let mut parts = line.split_whitespace();
            if parts.next() == Some(region) {
                let value = parts.next().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("dmem.current line '{line}' lacks a value"),
                    )
                })?;
                return value.parse::<u64>().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("dmem.current line '{line}' is not decimal"),
                    )
                });
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("dmem region '{region}' missing from dmem.current"),
        ))
    }

    #[cfg(windows)]
    pub fn read_dmem_current(&self, _region: &str) -> io::Result<u64> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Controllers enabled on this slice, from
    /// `cgroup.controllers` (space-separated).
    #[cfg(unix)]
    pub fn controllers_available(&self) -> io::Result<Vec<String>> {
        let raw = fs::read_to_string(self.path.join("cgroup.controllers"))?;
        Ok(raw.split_whitespace().map(str::to_string).collect())
    }

    #[cfg(windows)]
    pub fn controllers_available(&self) -> io::Result<Vec<String>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Pin the slice to `cpuset.cpus`. Empty masks, masks with
    /// characters outside `[0-9,-]`, and inverted ranges fail
    /// closed; a slice without the `cpuset` knob refuses too.
    #[cfg(unix)]
    pub fn set_cpuset_cpus(&self, mask: &str) -> io::Result<()> {
        validate_cpuset_mask(mask)?;
        if !self.path.join("cpuset.cpus").exists() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "cpuset.cpus missing: cpuset controller not enabled here",
            ));
        }
        fs::write(self.path.join("cpuset.cpus"), mask.trim())
    }

    #[cfg(windows)]
    pub fn set_cpuset_cpus(&self, _mask: &str) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Pin the slice to `cpuset.mems` (same validation as CPUs).
    #[cfg(unix)]
    pub fn set_cpuset_mems(&self, mask: &str) -> io::Result<()> {
        validate_cpuset_mask(mask)?;
        if !self.path.join("cpuset.mems").exists() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "cpuset.mems missing: cpuset controller not enabled here",
            ));
        }
        fs::write(self.path.join("cpuset.mems"), mask.trim())
    }

    #[cfg(windows)]
    pub fn set_cpuset_mems(&self, _mask: &str) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Write `cpu.max` as `{quota} {period}` with an explicit
    /// period: `100_000` us (default) or `10_000` us for
    /// low-latency slices. `pct` follows
    /// [`CgroupSlice::set_cpu_max_percent`] (1..=1000, 100 =
    /// one CPU); anything else fails closed.
    #[cfg(unix)]
    pub fn set_cpu_max_period_us(&self, pct: u32, period_us: u64) -> io::Result<()> {
        if !(1..=1000).contains(&pct) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("cpu.max percent {pct} must be 1..=1000"),
            ));
        }
        if period_us != 10_000 && period_us != 100_000 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("cpu.max period {period_us} must be 10000 or 100000 us"),
            ));
        }
        let quota = u64::from(pct).saturating_mul(period_us) / 100;
        fs::write(self.path.join("cpu.max"), format!("{quota} {period_us}"))
    }

    #[cfg(windows)]
    pub fn set_cpu_max_period_us(&self, _pct: u32, _period_us: u64) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }

    /// Write `cpu.max.burst` (burst allowance in us).
    #[cfg(unix)]
    pub fn set_cpu_max_burst_us(&self, burst_us: u64) -> io::Result<()> {
        fs::write(self.path.join("cpu.max.burst"), burst_us.to_string())
    }

    #[cfg(windows)]
    pub fn set_cpu_max_burst_us(&self, _burst_us: u64) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroups unavailable on Windows",
        ))
    }
}

/// Validate a cpuset mask (`0-3,8`): non-empty, digits with
/// `,`/`-` separators only, no inverted ranges. Pure.
#[cfg(unix)]
fn validate_cpuset_mask(mask: &str) -> io::Result<()> {
    let trimmed = mask.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cpuset mask must not be empty",
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_digit() || b == b',' || b == b'-')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("cpuset mask '{mask}' has escaped characters"),
        ));
    }
    for part in trimmed.split(',') {
        if part.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("cpuset mask '{mask}' has an empty range"),
            ));
        }
        if let Some((lo, hi)) = part.split_once('-') {
            let (lo, hi): (u32, u32) = match (lo.parse(), hi.parse()) {
                (Ok(lo), Ok(hi)) => (lo, hi),
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("cpuset mask '{mask}' has a malformed range"),
                    ));
                }
            };
            if lo > hi {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("cpuset mask '{mask}' has an inverted range"),
                ));
            }
        } else if part.parse::<u32>().is_err() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("cpuset mask '{mask}' has a malformed cpu"),
            ));
        }
    }
    Ok(())
}

/// Hardware cache-QoS availability: Intel RDT (`resctrl`),
/// ARM MPAM (ACPI table), AMD PQOS (resctrl + `amd-pstate`
/// driver marker).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CacheQos {
    pub intel_rdt: bool,
    pub arm_mpam: bool,
    pub amd_pqos: bool,
}

impl CacheQos {
    /// Whether any cache-QoS mechanism is available.
    pub fn any(self) -> bool {
        self.intel_rdt || self.arm_mpam || self.amd_pqos
    }
}

/// Probe cache-QoS availability from a `/sys`-shaped root.
/// Read-only and fail-open (missing files read `false`).
pub fn probe_hw_cache_qos_from(sysfs_root: &Path) -> CacheQos {
    let resctrl = sysfs_root.join("fs/resctrl/info").exists();
    let mpam = sysfs_root.join("firmware/acpi/tables/MPAM").exists();
    // AMD PQOS rides resctrl; the amd-pstate scaling driver
    // tells AMD hosts apart from Intel ones.
    let amd_driver = (0..256).any(|cpu: u32| {
        std::fs::read_to_string(sysfs_root.join(format!(
            "devices/system/cpu/cpu{cpu}/cpufreq/scaling_driver"
        )))
        .is_ok_and(|text| text.contains("amd"))
    });
    CacheQos {
        intel_rdt: resctrl && !amd_driver,
        arm_mpam: mpam,
        amd_pqos: resctrl && amd_driver,
    }
}

/// Requested cache/memory-bandwidth QoS plan. `mpam_partid` is
/// validated metadata only; this helper does not invent an MPAM
/// sysfs ABI path.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CacheQosPlan {
    pub l3_cbm_hex: Option<String>,
    pub mba_pct: Option<u8>,
    pub mpam_partid: Option<u16>,
}

fn validate_cache_qos_plan(plan: &CacheQosPlan) -> Result<(), String> {
    if plan.l3_cbm_hex.is_none() && plan.mba_pct.is_none() && plan.mpam_partid.is_none() {
        return Err("cache QoS plan is empty".to_string());
    }
    if let Some(mask) = plan.l3_cbm_hex.as_deref() {
        if mask.is_empty() || mask.len() > 16 || !mask.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err("l3_cbm_hex must be 1..=16 ASCII hex digits".to_string());
        }
        let bits = u64::from_str_radix(mask, 16)
            .map_err(|_| "l3_cbm_hex must be 1..=16 ASCII hex digits".to_string())?;
        if bits == 0 {
            return Err("l3_cbm_hex must set at least one bit".to_string());
        }
    }
    if let Some(pct) = plan.mba_pct {
        if !(10..=100).contains(&pct) {
            return Err("mba_pct must be in 10..=100".to_string());
        }
    }
    Ok(())
}

/// Render resctrl `schemata` text for `domains` L3/MB domains.
pub fn render_resctrl_schemata(plan: &CacheQosPlan, domains: usize) -> Result<String, String> {
    validate_cache_qos_plan(plan)?;
    if domains == 0 {
        return Err("resctrl domains must be at least 1".to_string());
    }
    if plan.l3_cbm_hex.is_none() && plan.mba_pct.is_none() {
        return Err("resctrl schemata requires l3_cbm_hex or mba_pct".to_string());
    }
    let mut lines = Vec::new();
    if let Some(mask) = plan.l3_cbm_hex.as_deref() {
        let parts: Vec<String> = (0..domains)
            .map(|domain| format!("{domain}={mask}"))
            .collect();
        lines.push(format!("L3:{}", parts.join(";")));
    }
    if let Some(pct) = plan.mba_pct {
        let parts: Vec<String> = (0..domains)
            .map(|domain| format!("{domain}={pct}"))
            .collect();
        lines.push(format!("MB:{}", parts.join(";")));
    }
    Ok(lines.join("\n"))
}

fn resctrl_apply_degrades(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::NotFound
            | io::ErrorKind::PermissionDenied
            | io::ErrorKind::ReadOnlyFilesystem
    ) || {
        #[cfg(unix)]
        {
            matches!(
                err.raw_os_error(),
                Some(libc::ENOSYS) | Some(libc::EOPNOTSUPP)
            )
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
}

/// Write rendered schemata into `resctrl_group/schemata`.
///
/// Invalid plans fail closed. Missing permissions or an absent
/// resctrl mount degrade to `Ok(false)` so unprivileged hosts stay
/// runnable. Unexpected errors propagate.
pub fn apply_resctrl_schemata_at(
    resctrl_group: &Path,
    plan: &CacheQosPlan,
    domains: usize,
) -> io::Result<bool> {
    let rendered = render_resctrl_schemata(plan, domains)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    let schemata = resctrl_group.join("schemata");
    match std::fs::symlink_metadata(&schemata) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "resctrl schemata must be a regular file",
            ));
        }
        Ok(_) | Err(_) => {}
    }
    match std::fs::write(&schemata, rendered.as_bytes()) {
        Ok(()) => Ok(true),
        Err(err) if resctrl_apply_degrades(&err) => Ok(false),
        Err(err) => Err(err),
    }
}

// Linux `PR_SCHED_CORE` UAPI (stable kernel ABI; libc 0.2
// only ships these for Android, so Linux defines them here).
#[cfg(target_os = "linux")]
const PR_SCHED_CORE: libc::c_int = 62;
#[cfg(target_os = "linux")]
const PR_SCHED_CORE_CREATE: libc::c_int = 1;
#[cfg(target_os = "linux")]
const PIDTYPE_PID: libc::c_ulong = 0;

/// Assign `pid` a fresh core-scheduling cookie
/// (`PR_SCHED_CORE_CREATE`): SMT siblings without a shared
/// cookie never run the target's threads. Returns `Ok(true)`
/// when the cookie lands, `Ok(false)` when the kernel or
/// policy refuses (`ENOSYS`/`ENOTSUP`/`EPERM` — old kernels
/// and unprivileged callers degrade cleanly); only unexpected
/// errnos become errors.
#[cfg(target_os = "linux")]
pub fn assign_core_sched_cookie(pid: u32) -> Result<bool, String> {
    // SAFETY: numeric prctl args only; no pointers cross.
    let rc = unsafe {
        libc::prctl(
            PR_SCHED_CORE,
            PR_SCHED_CORE_CREATE as libc::c_ulong,
            pid as libc::c_ulong,
            PIDTYPE_PID,
            0 as libc::c_ulong,
        )
    };
    if rc == 0 {
        return Ok(true);
    }
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
    if errno == libc::ENOSYS || errno == libc::ENOTSUP || errno == libc::EPERM {
        return Ok(false);
    }
    Err(format!("PR_SCHED_CORE_CREATE for pid {pid}: errno {errno}"))
}

/// Core scheduling is Linux-only: always cleanly unsupported
/// elsewhere.
#[cfg(not(target_os = "linux"))]
pub fn assign_core_sched_cookie(_pid: u32) -> Result<bool, String> {
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[cfg(unix)]
    #[test]
    fn for_pid_resolves_v2_slice_and_rejects_escapes() {
        let dir = crate::test_support::TempDir::new("cgroup-pid").unwrap();
        let proc = dir.path().join("proc");
        let root = dir.path().join("cgroup");
        fs::create_dir_all(proc.join("4242")).unwrap();
        fs::write(
            proc.join("4242/cgroup"),
            "2:cpu,cpuacct:/docker/xyz\n0::/runner.slice/runner-mach-web\n",
        )
        .unwrap();
        let slice = CgroupSlice::for_pid_from(&proc, &root, 4242).unwrap();
        assert_eq!(
            slice.path(),
            root.join("runner.slice/runner-mach-web").as_path()
        );
        assert!(CgroupSlice::for_pid_from(&proc, &root, 0).is_err());
        assert!(CgroupSlice::for_pid_from(&proc, &root, 9999).is_err());
        fs::create_dir_all(proc.join("1")).unwrap();
        fs::write(proc.join("1/cgroup"), "2:cpu:/init\n").unwrap();
        assert!(CgroupSlice::for_pid_from(&proc, &root, 1).is_err());
        fs::create_dir_all(proc.join("2")).unwrap();
        fs::write(proc.join("2/cgroup"), "0::/../../etc\n").unwrap();
        assert!(CgroupSlice::for_pid_from(&proc, &root, 2).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn memory_qos_writes_reads_and_diagnoses_hermetically() {
        let dir = crate::test_support::TempDir::new("cgroup-memqos").unwrap();
        let slice = CgroupSlice::new(dir.path().join("slice"));
        std::fs::create_dir_all(slice.path()).unwrap();
        slice.set_memory_high_mb(800).unwrap();
        slice.set_memory_low_bytes(128 * 1024 * 1024).unwrap();
        slice.set_memory_swap_max_mb(0).unwrap();
        slice.set_memory_zswap_max_mb(64).unwrap();
        slice.set_memory_oom_group(true).unwrap();
        assert_eq!(
            std::fs::read_to_string(slice.path().join("memory.high")).unwrap(),
            (800u64 * 1024 * 1024).to_string()
        );
        assert_eq!(
            std::fs::read_to_string(slice.path().join("memory.low")).unwrap(),
            (128u64 * 1024 * 1024).to_string()
        );
        assert_eq!(
            std::fs::read_to_string(slice.path().join("memory.swap.max")).unwrap(),
            "0"
        );
        assert_eq!(
            std::fs::read_to_string(slice.path().join("memory.zswap.max")).unwrap(),
            (64u64 * 1024 * 1024).to_string()
        );
        assert_eq!(
            std::fs::read_to_string(slice.path().join("memory.oom.group")).unwrap(),
            "1"
        );
        std::fs::write(slice.path().join("memory.current"), "1048576\n").unwrap();
        assert_eq!(slice.read_memory_current().unwrap(), 1048576);
        std::fs::write(
            slice.path().join("memory.stat"),
            "anon 100\nfile 200\nkernel 30\nshmem 40\nslab 10\n",
        )
        .unwrap();
        assert_eq!(
            slice.read_memory_stat().unwrap(),
            CgroupMemoryStat {
                anon: 100,
                file: 200,
                shmem: 40,
                kernel: 30,
            }
        );
        std::fs::write(
            slice.path().join("memory.events"),
            "low 1\nhigh 2\nmax 3\noom 4\noom_kill 5\n",
        )
        .unwrap();
        assert_eq!(
            slice.read_memory_events().unwrap(),
            CgroupMemoryEvents {
                low: 1,
                high: 2,
                max: 3,
                oom: 4,
                oom_kill: 5,
            }
        );
        assert_eq!(
            slice.format_oom_diagnostic(),
            "oom: anon=100 file=200 shmem=40 kernel=30 current=1048576 oom_kill=5"
        );
        // Missing knobs render `?`, never fail.
        let bare = CgroupSlice::new(dir.path().join("bare"));
        assert!(bare.format_oom_diagnostic().contains("current=?"));
    }

    #[cfg(unix)]
    #[test]
    fn baseline_applies_memory_qos_only_when_set() {
        use crate::config::GovernorConfig;
        let dir = crate::test_support::TempDir::new("cgroup-memqos-base").unwrap();
        let slice = CgroupSlice::new(dir.path().join("slice"));
        slice
            .ensure_baseline_with_caps(&GovernorConfig::default())
            .unwrap();
        assert!(!slice.path().join("memory.high").exists());
        assert!(!slice.path().join("memory.oom.group").exists());
        let config = GovernorConfig {
            memory_max_mb: Some(1000),
            memory_high_pct: Some(80),
            memory_low_mb: Some(100),
            memory_swap_max_mb: Some(0),
            memory_oom_group: true,
            ..GovernorConfig::default()
        };
        slice.ensure_baseline_with_caps(&config).unwrap();
        assert_eq!(
            std::fs::read_to_string(slice.path().join("memory.high")).unwrap(),
            (800u64 * 1024 * 1024).to_string()
        );
        assert_eq!(
            std::fs::read_to_string(slice.path().join("memory.low")).unwrap(),
            (100u64 * 1024 * 1024).to_string()
        );
        assert_eq!(
            std::fs::read_to_string(slice.path().join("memory.swap.max")).unwrap(),
            "0"
        );
        assert_eq!(
            std::fs::read_to_string(slice.path().join("memory.oom.group")).unwrap(),
            "1"
        );
        // Sub-100 MiB caps keep byte precision instead of
        // quantizing up to whole MiB: 1 MiB * 80% == 838860.
        let tiny = GovernorConfig {
            memory_max_mb: Some(1),
            memory_high_pct: Some(80),
            ..GovernorConfig::default()
        };
        slice.ensure_baseline_with_caps(&tiny).unwrap();
        assert_eq!(
            std::fs::read_to_string(slice.path().join("memory.high")).unwrap(),
            "838860"
        );
    }

    #[test]
    fn memory_stat_parsers_ignore_unknown_keys() {
        assert_eq!(
            parse_memory_stat("anon 1\nbogus x\nfile 2\n"),
            CgroupMemoryStat {
                anon: 1,
                file: 2,
                shmem: 0,
                kernel: 0,
            }
        );
        assert_eq!(
            parse_memory_events("oom_kill 9\n"),
            CgroupMemoryEvents {
                oom_kill: 9,
                ..CgroupMemoryEvents::default()
            }
        );
    }

    #[test]
    fn weight_ladder_matches_spec() {
        assert_eq!(weight_for_cpu_psi(0.0), 100);
        assert_eq!(weight_for_cpu_psi(19.9), 100);
        assert_eq!(weight_for_cpu_psi(20.0), 25);
        assert_eq!(weight_for_cpu_psi(40.0), 25);
        assert_eq!(weight_for_cpu_psi(40.1), 1);
        assert_eq!(weight_for_cpu_psi(100.0), 1);
    }

    #[test]
    fn slice_roundtrip_in_tempdir() {
        let dir = crate::test_support::TempDir::new("cgroup").unwrap();
        let slice = CgroupSlice::new(dir.path().join(SLICE_NAME));
        if cfg!(windows) {
            // No cgroups on Windows: every stub refuses loudly.
            for err in [
                slice.ensure().unwrap_err(),
                slice.apply_pressure(50.0).unwrap_err(),
                slice.weight().unwrap_err(),
            ] {
                assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
            }
        } else {
            // Simulate a cgroupfs weight file.
            slice.ensure().unwrap();
            fs::write(slice.path().join("cpu.weight"), "100").unwrap();
            assert_eq!(slice.weight().unwrap(), 100);
            assert_eq!(slice.apply_pressure(50.0).unwrap(), 1);
            assert_eq!(slice.weight().unwrap(), 1);
            assert_eq!(slice.apply_pressure(10.0).unwrap(), 100);
        }
    }

    #[test]
    fn rejects_out_of_range_weights() {
        let dir = crate::test_support::TempDir::new("cgroup-range").unwrap();
        let slice = CgroupSlice::new(dir.path().join(SLICE_NAME));
        if cfg!(windows) {
            // The range check is unreachable: the stub refuses first.
            assert_eq!(
                slice.ensure().unwrap_err().kind(),
                std::io::ErrorKind::Unsupported
            );
            assert!(slice.set_weight(100).is_err());
        } else {
            slice.ensure().unwrap();
            assert!(slice.set_weight(0).is_err());
            assert!(slice.set_weight(10_001).is_err());
        }
    }

    #[test]
    fn memory_and_cpu_caps_roundtrip_in_tempdir() {
        let dir = crate::test_support::TempDir::new("cgroup-caps").unwrap();
        let slice = CgroupSlice::new(dir.path().join(SLICE_NAME));
        if cfg!(windows) {
            assert_eq!(
                slice.set_memory_max_mb(64).unwrap_err().kind(),
                std::io::ErrorKind::Unsupported
            );
            assert_eq!(
                slice.set_cpu_max_percent(100).unwrap_err().kind(),
                std::io::ErrorKind::Unsupported
            );
            assert_eq!(
                slice.memory_max().unwrap_err().kind(),
                std::io::ErrorKind::Unsupported
            );
            assert_eq!(
                slice.cpu_max().unwrap_err().kind(),
                std::io::ErrorKind::Unsupported
            );
        } else {
            slice.ensure().unwrap();
            assert_eq!(
                slice.set_memory_max_mb(0).unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput
            );
            slice.set_memory_max_mb(64).unwrap();
            assert_eq!(slice.memory_max().unwrap(), 64 * 1024 * 1024);
            fs::write(slice.path().join("memory.max"), "max\n").unwrap();
            assert_eq!(slice.memory_max().unwrap(), u64::MAX);
            assert!(slice.set_cpu_max_percent(0).is_err());
            assert!(slice.set_cpu_max_percent(1001).is_err());
            slice.set_cpu_max_percent(100).unwrap();
            assert_eq!(slice.cpu_max().unwrap(), "100000 100000");
            slice.set_cpu_max_percent(1000).unwrap();
            assert_eq!(slice.cpu_max().unwrap(), "1000000 100000");
            let governor = crate::config::GovernorConfig {
                memory_max_mb: Some(32),
                cpu_max_percent: Some(50),
                ..crate::config::GovernorConfig::default()
            };
            slice.ensure_baseline_with_caps(&governor).unwrap();
            assert_eq!(slice.memory_max().unwrap(), 32 * 1024 * 1024);
            assert_eq!(slice.cpu_max().unwrap(), "50000 100000");
            assert_eq!(slice.weight().unwrap(), WEIGHT_NORMAL);
        }
    }

    #[test]
    fn pids_max_roundtrip_in_tempdir() {
        let dir = crate::test_support::TempDir::new("cgroup-pids").unwrap();
        let slice = CgroupSlice::new(dir.path().join(SLICE_NAME));
        if cfg!(windows) {
            assert_eq!(
                slice.set_pids_max(512).unwrap_err().kind(),
                std::io::ErrorKind::Unsupported
            );
            assert_eq!(
                slice.pids_max().unwrap_err().kind(),
                std::io::ErrorKind::Unsupported
            );
        } else {
            slice.ensure().unwrap();
            assert_eq!(
                slice.set_pids_max(0).unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput
            );
            slice.set_pids_max(DEFAULT_PIDS_MAX).unwrap();
            assert_eq!(slice.pids_max().unwrap(), DEFAULT_PIDS_MAX);
            fs::write(slice.path().join("pids.max"), "max\n").unwrap();
            assert_eq!(slice.pids_max().unwrap(), u64::MAX);
        }
    }

    #[test]
    fn dmem_roundtrip_in_tempdir() {
        let dir = crate::test_support::TempDir::new("cgroup-dmem").unwrap();
        let slice = CgroupSlice::new(dir.path().join(SLICE_NAME));
        if cfg!(windows) {
            assert!(!slice.dmem_available());
            assert_eq!(
                slice.set_dmem_max("tier0", "max").unwrap_err().kind(),
                std::io::ErrorKind::Unsupported
            );
            assert_eq!(
                slice.read_dmem_current("tier0").unwrap_err().kind(),
                std::io::ErrorKind::Unsupported
            );
        } else {
            slice.ensure().unwrap();
            assert!(!slice.dmem_available());
            fs::write(slice.path().join("dmem.max"), "").unwrap();
            assert!(slice.dmem_available());
            assert!(slice.set_dmem_max("", "max").is_err());
            assert!(slice.set_dmem_max("tier 0", "max").is_err());
            assert!(slice.set_dmem_max("tier0", "lots").is_err());
            slice.set_dmem_max("tier0", "1073741824").unwrap();
            assert_eq!(
                fs::read_to_string(slice.path().join("dmem.max")).unwrap(),
                "tier0 1073741824"
            );
            fs::write(slice.path().join("dmem.current"), "tier0 4096\ntier1 8\n").unwrap();
            assert_eq!(slice.read_dmem_current("tier1").unwrap(), 8);
            assert_eq!(
                slice.read_dmem_current("tier9").unwrap_err().kind(),
                std::io::ErrorKind::NotFound
            );
            fs::write(slice.path().join("dmem.current"), "tier0 nope\n").unwrap();
            assert_eq!(
                slice.read_dmem_current("tier0").unwrap_err().kind(),
                std::io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn cpuset_and_controllers_roundtrip_in_tempdir() {
        let dir = crate::test_support::TempDir::new("cgroup-cpuset").unwrap();
        let slice = CgroupSlice::new(dir.path().join(SLICE_NAME));
        if cfg!(windows) {
            assert!(slice.set_cpuset_cpus("0-1").is_err());
            assert!(slice.set_cpuset_mems("0").is_err());
            assert!(slice.controllers_available().is_err());
        } else {
            slice.ensure().unwrap();
            // Mask validation fires before the presence check.
            for bad in ["", "  ", "0-3;8", "3-1", "0,,1", "a-b"] {
                assert!(slice.set_cpuset_cpus(bad).is_err(), "mask {bad}");
            }
            // Present masks refuse without the knob, then write.
            assert_eq!(
                slice.set_cpuset_cpus("0-1").unwrap_err().kind(),
                std::io::ErrorKind::Unsupported
            );
            fs::write(slice.path().join("cpuset.cpus"), "").unwrap();
            fs::write(slice.path().join("cpuset.mems"), "").unwrap();
            slice.set_cpuset_cpus("0-3,8").unwrap();
            slice.set_cpuset_mems("0").unwrap();
            assert_eq!(
                fs::read_to_string(slice.path().join("cpuset.cpus")).unwrap(),
                "0-3,8"
            );
            fs::write(
                slice.path().join("cgroup.controllers"),
                "cpu memory cpuset\n",
            )
            .unwrap();
            assert_eq!(
                slice.controllers_available().unwrap(),
                vec![
                    "cpu".to_string(),
                    "memory".to_string(),
                    "cpuset".to_string()
                ]
            );
        }
    }

    #[test]
    fn cpu_period_and_burst_roundtrip_in_tempdir() {
        let dir = crate::test_support::TempDir::new("cgroup-period").unwrap();
        let slice = CgroupSlice::new(dir.path().join(SLICE_NAME));
        if cfg!(windows) {
            assert!(slice.set_cpu_max_period_us(100, 100_000).is_err());
            assert!(slice.set_cpu_max_burst_us(1000).is_err());
        } else {
            slice.ensure().unwrap();
            assert!(slice.set_cpu_max_period_us(0, 100_000).is_err());
            assert!(slice.set_cpu_max_period_us(100, 50_000).is_err());
            slice.set_cpu_max_period_us(100, 100_000).unwrap();
            assert_eq!(slice.cpu_max().unwrap(), "100000 100000");
            slice.set_cpu_max_period_us(50, 10_000).unwrap();
            assert_eq!(slice.cpu_max().unwrap(), "5000 10000");
            slice.set_cpu_max_burst_us(20_000).unwrap();
            assert_eq!(
                fs::read_to_string(slice.path().join("cpu.max.burst")).unwrap(),
                "20000"
            );
        }
    }

    #[test]
    fn cache_qos_probe_reads_vendor_markers() {
        use super::{probe_hw_cache_qos_from, CacheQos};
        let bare = crate::test_support::TempDir::new("qos-bare").unwrap();
        assert_eq!(probe_hw_cache_qos_from(bare.path()), CacheQos::default());
        assert!(!probe_hw_cache_qos_from(bare.path()).any());
        let intel = crate::test_support::TempDir::new("qos-intel").unwrap();
        fs::create_dir_all(intel.path().join("fs/resctrl/info")).unwrap();
        let qos = probe_hw_cache_qos_from(intel.path());
        assert!(qos.intel_rdt && !qos.amd_pqos && !qos.arm_mpam);
        let mpam = crate::test_support::TempDir::new("qos-mpam").unwrap();
        fs::create_dir_all(mpam.path().join("firmware/acpi/tables")).unwrap();
        fs::write(mpam.path().join("firmware/acpi/tables/MPAM"), [0u8; 4]).unwrap();
        assert!(probe_hw_cache_qos_from(mpam.path()).arm_mpam);
        let amd = crate::test_support::TempDir::new("qos-amd").unwrap();
        fs::create_dir_all(amd.path().join("fs/resctrl/info")).unwrap();
        fs::create_dir_all(amd.path().join("devices/system/cpu/cpu0/cpufreq")).unwrap();
        fs::write(
            amd.path()
                .join("devices/system/cpu/cpu0/cpufreq/scaling_driver"),
            "amd-pstate\n",
        )
        .unwrap();
        let qos = probe_hw_cache_qos_from(amd.path());
        assert!(qos.amd_pqos && !qos.intel_rdt);
    }

    #[test]
    fn resctrl_schemata_renders_and_rejects_invalid_plans() {
        use super::{render_resctrl_schemata, CacheQosPlan};
        let plan = CacheQosPlan {
            l3_cbm_hex: Some("7ff".to_string()),
            mba_pct: Some(50),
            mpam_partid: Some(1),
        };
        let rendered = render_resctrl_schemata(&plan, 2).unwrap();
        assert_eq!(rendered, "L3:0=7ff;1=7ff\nMB:0=50;1=50");
        assert!(render_resctrl_schemata(
            &CacheQosPlan {
                mba_pct: Some(5),
                ..CacheQosPlan::default()
            },
            1
        )
        .is_err());
        assert!(render_resctrl_schemata(
            &CacheQosPlan {
                l3_cbm_hex: Some("0".to_string()),
                ..CacheQosPlan::default()
            },
            1
        )
        .is_err());
        assert!(render_resctrl_schemata(&plan, 0).is_err());
        assert!(render_resctrl_schemata(
            &CacheQosPlan {
                l3_cbm_hex: Some("7ff\nMB:0=10".to_string()),
                ..CacheQosPlan::default()
            },
            1
        )
        .is_err());
    }

    #[test]
    fn resctrl_apply_writes_degrades_and_refuses_symlink() {
        use super::{apply_resctrl_schemata_at, CacheQosPlan};
        let plan = CacheQosPlan {
            l3_cbm_hex: Some("f".to_string()),
            mba_pct: Some(20),
            mpam_partid: None,
        };
        let dir = crate::test_support::TempDir::new("resctrl-apply").unwrap();
        std::fs::write(dir.path().join("schemata"), b"").unwrap();
        assert!(apply_resctrl_schemata_at(dir.path(), &plan, 1).unwrap());
        let written = std::fs::read_to_string(dir.path().join("schemata")).unwrap();
        assert_eq!(written, "L3:0=f\nMB:0=20");
        let missing = dir.path().join("no-such-group");
        assert!(!apply_resctrl_schemata_at(&missing, &plan, 1).unwrap());
        #[cfg(unix)]
        {
            let link_dir = crate::test_support::TempDir::new("resctrl-link").unwrap();
            let target = link_dir.path().join("real-schemata");
            std::fs::write(&target, b"").unwrap();
            std::os::unix::fs::symlink(&target, link_dir.path().join("schemata")).unwrap();
            let err = apply_resctrl_schemata_at(link_dir.path(), &plan, 1).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
        let bad = CacheQosPlan {
            mba_pct: Some(5),
            ..CacheQosPlan::default()
        };
        let err = apply_resctrl_schemata_at(dir.path(), &bad, 1).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn core_sched_cookie_degrades_cleanly() {
        // Own pid never errors (lands true on cooperating
        // kernels, false where refused/unsupported); off-Linux
        // it is always false.
        let mine = std::process::id();
        let landed = super::assign_core_sched_cookie(mine).unwrap();
        if cfg!(target_os = "linux") {
            let _ = landed;
        } else {
            assert!(!landed);
        }
    }
}

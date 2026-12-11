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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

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
}

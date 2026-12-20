//! macOS governor backend: background-QoS pinning (Apple Silicon E-cores).
//!
//! CI workloads run at background QoS so the XNU scheduler places them
//! on Efficiency cores, leaving Performance cores to interactive apps
//! (spec §3.5). Constants below are verbatim from the Apple SDK
//! (`sys/qos.h`, `pthread/qos.h`); scheduling effects are confirmed on
//! first Mac CI run.

use std::io;

/// `QOS_CLASS_BACKGROUND` from sys/qos.h (0x09, macos 10.10+).
pub const QOS_CLASS_BACKGROUND: u32 = 0x09;

#[cfg(target_os = "macos")]
mod ffi {
    // pthread/qos.h (macos 10.10+): zero on success, errno value
    // otherwise. libc omits this binding, hence the raw declaration.
    extern "C" {
        pub fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
    }
}

/// QoS application seam: real syscalls on macOS, [`MockQos`] in tests.
pub trait QosBackend: Send + Sync {
    /// Background the calling process (E-core scheduling for it and,
    /// on Darwin, its subsequently spawned children by default).
    fn background_process(&self) -> io::Result<()>;
    /// Background the calling thread.
    fn background_thread(&self) -> io::Result<()>;
}

/// Production backend: libc `setpriority` + pthread QoS FFI on macOS,
/// silent no-op elsewhere (keeps all call sites cfg-free).
#[derive(Debug, Default, Clone, Copy)]
pub struct DarwinQos;

impl QosBackend for DarwinQos {
    fn background_process(&self) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        {
            // SAFETY: setpriority(2) is async-signal-safe (safe in
            // pre_exec); constants from libc (PRIO_DARWIN_*).
            let rc =
                unsafe { libc::setpriority(libc::PRIO_DARWIN_PROCESS, 0, libc::PRIO_DARWIN_BG) };
            if rc == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            Ok(())
        }
    }

    fn background_thread(&self) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        {
            // SAFETY: trivial FFI; signature + constant verified
            // against Apple SDK headers (pthread/qos.h, sys/qos.h).
            let rc = unsafe { ffi::pthread_set_qos_class_self_np(QOS_CLASS_BACKGROUND, 0) };
            if rc == 0 {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(rc))
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            Ok(())
        }
    }
}

/// Recording mock backend for hook-placement tests. Poison-tolerant
/// locks (never panics, like all shipped code).
#[derive(Debug, Default)]
pub struct MockQos {
    calls: std::sync::Mutex<Vec<&'static str>>,
    fail: std::sync::Mutex<bool>,
    log_file: std::sync::Mutex<Option<std::path::PathBuf>>,
}

impl MockQos {
    pub fn new() -> Self {
        Self::default()
    }

    /// File-backed mode: appends every call to `path`, so `pre_exec`
    /// invocations (which run post-fork, invisible to in-memory
    /// recording) stay observable to the spawning test.
    pub fn with_log(path: std::path::PathBuf) -> Self {
        Self {
            log_file: std::sync::Mutex::new(Some(path)),
            ..Self::default()
        }
    }

    /// Fail all subsequent calls (pins best-effort spawn semantics).
    pub fn set_failing(&self) {
        *self.fail.lock().unwrap_or_else(|e| e.into_inner()) = true;
    }

    /// Recorded call names, in order (same-process calls only; use the
    /// log file across `pre_exec` forks).
    pub fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn record(&self, what: &'static str) -> io::Result<()> {
        self.calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(what);
        if let Some(path) = self
            .log_file
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            // Best-effort by design (test support; mirrors the
            // can't-fail posture of the hook itself).
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
            {
                use std::io::Write;
                let _ = writeln!(file, "{what}");
            }
        }
        if *self.fail.lock().unwrap_or_else(|e| e.into_inner()) {
            return Err(io::Error::other("mock QoS failure"));
        }
        Ok(())
    }
}

impl QosBackend for MockQos {
    fn background_process(&self) -> io::Result<()> {
        self.record("process")
    }

    fn background_thread(&self) -> io::Result<()> {
        self.record("thread")
    }
}

/// Install the platform child hook on a Tokio command: background QoS
/// (best-effort: never fails a spawn, unloggable post-fork) followed
/// by the optional sandbox setup. The single choke point every spawn
/// path uses instead of hand-rolling `pre_exec`.
#[cfg(unix)]
pub fn install_child_hook<F>(
    cmd: &mut tokio::process::Command,
    qos: std::sync::Arc<dyn QosBackend>,
    sandbox: Option<F>,
) where
    F: FnOnce() -> io::Result<()> + Send + Sync + 'static,
{
    let mut sandbox = sandbox;
    // SAFETY: pre_exec runs after fork in the child only.
    unsafe {
        cmd.pre_exec(move || {
            let _ = qos.background_process();
            match sandbox.take() {
                Some(setup) => setup(),
                None => Ok(()),
            }
        });
    }
}

/// Windows has no `pre_exec` (no fork); spawns proceed without the
/// child hook. Loud by design: every stub names its v2.0 placeholder.
#[cfg(windows)]
pub fn install_child_hook<F>(
    _cmd: &mut tokio::process::Command,
    _qos: std::sync::Arc<dyn QosBackend>,
    _sandbox: Option<F>,
) where
    F: FnOnce() -> io::Result<()> + Send + Sync + 'static,
{
    eprintln!("[runner] unsupported on Windows: pre_exec child hook");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdk_constants_are_pinned() {
        // sys/qos.h: QOS_CLASS_BACKGROUND = 0x09. Any drift breaks
        // E-core scheduling silently, so the value is tested.
        assert_eq!(QOS_CLASS_BACKGROUND, 0x09);
    }

    #[test]
    fn mock_records_calls_and_failure_mode() {
        let mock = MockQos::new();
        mock.background_process().unwrap();
        mock.background_thread().unwrap();
        assert_eq!(mock.calls(), vec!["process", "thread"]);
        mock.set_failing();
        assert!(mock.background_process().is_err());
        assert!(mock.background_thread().is_err());
        // Failures are recorded too (the call happened).
        assert_eq!(mock.calls().len(), 4);
    }

    #[test]
    fn real_backend_is_noop_off_macos() {
        // On Linux CI the production backend must succeed silently.
        assert!(DarwinQos.background_process().is_ok());
        assert!(DarwinQos.background_thread().is_ok());
    }

    // Spawns `true` through the unix pre_exec hook (a no-op on Windows).
    #[cfg(unix)]
    #[tokio::test]
    async fn child_hook_calls_backend_before_sandbox_setup() {
        // End-to-end hook placement through a real spawn: the mock log
        // is file-backed because pre_exec runs post-fork (in-memory
        // recording would be invisible across the fork).
        let dir = crate::test_support::TempDir::new("qos-hook").unwrap();
        let log = dir.path().join("calls.log");
        let mock = std::sync::Arc::new(MockQos::with_log(log.clone()));
        let mut cmd = tokio::process::Command::new("true");
        install_child_hook(&mut cmd, mock, None::<fn() -> io::Result<()>>);
        assert!(cmd.status().await.unwrap().success());
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "process\n");
    }

    // Spawns `true` through the unix pre_exec hook (a no-op on Windows).
    #[cfg(unix)]
    #[tokio::test]
    async fn child_hook_best_effort_never_fails_spawn() {
        let mock = std::sync::Arc::new(MockQos::new());
        mock.set_failing();
        let mut cmd = tokio::process::Command::new("true");
        install_child_hook(&mut cmd, mock, None::<fn() -> io::Result<()>>);
        assert!(cmd.status().await.unwrap().success());
    }

    /// Live syscalls on a real Mac (runs only on the macOS CI job's
    /// darwin-filtered test run; compiled out everywhere else).
    #[cfg(target_os = "macos")]
    #[test]
    fn real_syscalls_succeed_on_macos() {
        DarwinQos.background_process().unwrap();
        DarwinQos.background_thread().unwrap();
    }
}

// ============ Apple UMA sensing (Candidate W) ============

/// Apple unified-memory budget hint: the IOGPU wired limit
/// plus the recommended host-RAM reserve. UMA has no
/// per-sandbox VRAM isolation, so this scales a reserve —
/// never a cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UmaBudgetHint {
    /// `iogpu.wired_limit_mb` in MiB.
    pub wired_limit_mib: u64,
    /// Recommended host-RAM reserve in MiB.
    pub recommended_reserve_mib: u64,
}

/// Parse `iogpu.wired_limit_mb` from `sysctl` text output
/// (`iogpu.wired_limit_mb: 12345`). Pure and unit-tested on
/// every platform; only the live reader below is macOS-gated.
pub fn parse_iogpu_wired_limit_mb(text: &str) -> Result<u64, String> {
    for line in text.lines() {
        let (key, value) = match line.split_once(':') {
            Some(pair) => pair,
            None => continue,
        };
        if key.trim() == "iogpu.wired_limit_mb" {
            return value
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("bad iogpu.wired_limit_mb value '{line}'"));
        }
    }
    Err("iogpu.wired_limit_mb missing from sysctl output".to_string())
}

/// Scale the recommended host-RAM reserve from the wired
/// limit: the limit itself, clamped to [1/8, 1/2] of total
/// host RAM so tiny and huge limits stay sane. Pure.
pub fn uma_budget_hint(total_ram_mib: u64, wired_limit_mib: u64) -> UmaBudgetHint {
    let lo = total_ram_mib / 8;
    let hi = total_ram_mib / 2;
    UmaBudgetHint {
        wired_limit_mib,
        recommended_reserve_mib: wired_limit_mib.clamp(lo, hi),
    }
}

/// macOS memory pressure band: swap churn derates the usable
/// headroom even when free pages look healthy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MacMemoryPressure {
    #[default]
    Normal,
    Warn,
    Critical,
}

/// Classify pressure from the swap-used ratio (`0.0..=1.0`).
/// Pure and cross-platform: <50% is normal, <85% warns,
/// beyond that the compressor/swap churn is critical.
pub fn classify_darwin_memory_pressure(swap_used_ratio: f64) -> MacMemoryPressure {
    // NaN fails both comparisons => Normal (fail-open sensing).
    if swap_used_ratio >= 0.85 {
        MacMemoryPressure::Critical
    } else if swap_used_ratio >= 0.5 {
        MacMemoryPressure::Warn
    } else {
        MacMemoryPressure::Normal
    }
}

/// Derate available headroom by pressure band: Warn keeps 75%,
/// Critical keeps 25% (the rest is assumed lost to churn).
pub fn pressure_derated_headroom_mb(available_mb: u64, pressure: MacMemoryPressure) -> u64 {
    match pressure {
        MacMemoryPressure::Normal => available_mb,
        MacMemoryPressure::Warn => available_mb * 3 / 4,
        MacMemoryPressure::Critical => available_mb / 4,
    }
}

/// Parse `sysctl -n vm.swapusage` (`total = 1024.00M  used =
/// 123.00M  free = 901.00M  (encrypted)`): returns
/// `(used_mb, total_mb)`. Pure.
pub fn parse_vm_swapusage(text: &str) -> Result<(u64, u64), String> {
    let mut used = None;
    let mut total = None;
    let tokens: Vec<&str> = text.split_whitespace().collect();
    for window in tokens.windows(3) {
        if window[1] != "=" {
            continue;
        }
        let raw = match window[2].strip_suffix('M') {
            Some(raw) => raw,
            None => continue,
        };
        let mb = match raw.parse::<f64>() {
            Ok(mb) => mb as u64,
            Err(_) => continue,
        };
        match window[0] {
            "total" => total = Some(mb),
            "used" => used = Some(mb),
            _ => {}
        }
    }
    match (used, total) {
        (Some(used), Some(total)) if total > 0 => Ok((used, total)),
        _ => Err(format!("bad vm.swapusage line: {text:?}")),
    }
}

/// Live pressure band from `vm.swapusage` (macOS only, no
/// private entitlements: plain sysctl). Any failure degrades
/// to `Normal` — sensing never fails a diagnostic.
#[cfg(target_os = "macos")]
pub fn read_mac_memory_pressure() -> MacMemoryPressure {
    let ratio = std::process::Command::new("/usr/sbin/sysctl")
        .arg("-n")
        .arg("vm.swapusage")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| parse_vm_swapusage(&String::from_utf8_lossy(&output.stdout)).ok())
        .map(|(used, total)| used as f64 / total as f64)
        .unwrap_or(0.0);
    classify_darwin_memory_pressure(ratio)
}

/// Combine the swap band with optional memorystatus notes.
/// Notes never downgrade the swap band: `note_crit` forces
/// Critical, and `note_warn` raises Normal to Warn.
pub fn combine_darwin_memory_pressure(
    swap_band: MacMemoryPressure,
    note_warn: bool,
    note_crit: bool,
) -> MacMemoryPressure {
    if note_crit || swap_band == MacMemoryPressure::Critical {
        MacMemoryPressure::Critical
    } else if note_warn || swap_band == MacMemoryPressure::Warn {
        MacMemoryPressure::Warn
    } else {
        MacMemoryPressure::Normal
    }
}

/// Map a Darwin memory band onto the shared governor pressure level.
pub fn mac_pressure_level(band: MacMemoryPressure) -> crate::governor::psi::PressureLevel {
    match band {
        MacMemoryPressure::Normal => crate::governor::psi::PressureLevel::Normal,
        MacMemoryPressure::Warn => crate::governor::psi::PressureLevel::Warning,
        MacMemoryPressure::Critical => crate::governor::psi::PressureLevel::Critical,
    }
}

/// Read the live `iogpu.wired_limit_mb` sysctl (macOS only).
#[cfg(target_os = "macos")]
pub fn read_iogpu_wired_limit_mb() -> Result<u64, String> {
    let output = std::process::Command::new("/usr/sbin/sysctl")
        .arg("iogpu.wired_limit_mb")
        .output()
        .map_err(|e| format!("sysctl iogpu.wired_limit_mb: {e}"))?;
    if !output.status.success() {
        return Err("sysctl iogpu.wired_limit_mb failed".to_string());
    }
    parse_iogpu_wired_limit_mb(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(test)]
mod pressure_tests {
    use super::{
        classify_darwin_memory_pressure, combine_darwin_memory_pressure, mac_pressure_level,
        parse_vm_swapusage, pressure_derated_headroom_mb, MacMemoryPressure,
    };
    use crate::governor::psi::PressureLevel;

    #[test]
    fn swapusage_parses_and_bands_hold() {
        let text = "total = 1024.00M  used = 123.00M  free = 901.00M  (encrypted)";
        assert_eq!(parse_vm_swapusage(text).unwrap(), (123, 1024));
        assert!(parse_vm_swapusage("total = 0.00M  used = 0.00M").is_err());
        assert!(parse_vm_swapusage("nope").is_err());
        assert_eq!(
            classify_darwin_memory_pressure(123.0 / 1024.0),
            MacMemoryPressure::Normal
        );
        assert_eq!(
            classify_darwin_memory_pressure(0.5),
            MacMemoryPressure::Warn
        );
        assert_eq!(
            classify_darwin_memory_pressure(0.9),
            MacMemoryPressure::Critical
        );
        assert_eq!(
            classify_darwin_memory_pressure(f64::NAN),
            MacMemoryPressure::Normal
        );
        assert_eq!(
            pressure_derated_headroom_mb(1000, MacMemoryPressure::Normal),
            1000
        );
        assert_eq!(
            pressure_derated_headroom_mb(1000, MacMemoryPressure::Warn),
            750
        );
        assert_eq!(
            pressure_derated_headroom_mb(1000, MacMemoryPressure::Critical),
            250
        );
    }

    #[test]
    fn darwin_notes_never_downgrade_and_map_to_pressure_level() {
        assert_eq!(
            combine_darwin_memory_pressure(MacMemoryPressure::Normal, false, false),
            MacMemoryPressure::Normal
        );
        assert_eq!(
            combine_darwin_memory_pressure(MacMemoryPressure::Normal, true, false),
            MacMemoryPressure::Warn
        );
        assert_eq!(
            combine_darwin_memory_pressure(MacMemoryPressure::Warn, false, true),
            MacMemoryPressure::Critical
        );
        assert_eq!(
            combine_darwin_memory_pressure(MacMemoryPressure::Critical, false, false),
            MacMemoryPressure::Critical
        );
        assert_eq!(
            mac_pressure_level(MacMemoryPressure::Normal),
            PressureLevel::Normal
        );
        assert_eq!(
            mac_pressure_level(MacMemoryPressure::Warn),
            PressureLevel::Warning
        );
        assert_eq!(
            mac_pressure_level(MacMemoryPressure::Critical),
            PressureLevel::Critical
        );
    }
}

#[cfg(test)]
mod uma_tests {
    #[test]
    fn iogpu_wired_limit_parses_sysctl_output() {
        use super::{parse_iogpu_wired_limit_mb, uma_budget_hint};
        let text = "kern.ostype: Darwin\niogpu.wired_limit_mb: 12288\n";
        assert_eq!(parse_iogpu_wired_limit_mb(text).unwrap(), 12288);
        assert!(parse_iogpu_wired_limit_mb("iogpu.wired_limit_mb: lots").is_err());
        assert!(parse_iogpu_wired_limit_mb("hw.memsize: 1\n").is_err());
        let hint = uma_budget_hint(32768, 12288);
        assert_eq!(hint.recommended_reserve_mib, 12288);
        // Clamp both directions.
        assert_eq!(uma_budget_hint(32768, 100).recommended_reserve_mib, 4096);
        assert_eq!(uma_budget_hint(32768, 99999).recommended_reserve_mib, 16384);
    }
}

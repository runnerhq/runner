//! Daemon PID file tracking (`runner stop`).
//!
//! Records the supervisor PID in `/run/runner.pid`, falling back to
//! `~/.runner/runner.pid` when unprivileged (on Windows:
//! `%LOCALAPPDATA%\runner\runner.pid`, falling back to the temp dir).

use std::io;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use nix::sys::signal::{kill, Signal};
#[cfg(unix)]
use nix::unistd::Pid;

/// Privileged PID file path.
pub const PID_PATH: &str = "/run/runner.pid";

/// Unprivileged fallback PID file path.
pub fn fallback_pid_path() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".runner").join("runner.pid"))
}

/// Pick the privileged path when its parent is writable, else the fallback.
#[cfg(not(windows))]
pub fn resolve_pid_path() -> PathBuf {
    let primary = PathBuf::from(PID_PATH);
    if let Some(parent) = primary.parent() {
        let probe = parent.join(".runner-write-probe");
        if std::fs::create_dir_all(parent).is_ok() && std::fs::write(&probe, b"").is_ok() {
            let _ = std::fs::remove_file(&probe);
            return primary;
        }
    }
    fallback_pid_path().unwrap_or(primary)
}

/// Windows PID file: `%LOCALAPPDATA%\runner\runner.pid` (always
/// writable), falling back to the temp dir only if unset.
#[cfg(windows)]
pub fn resolve_pid_path() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(|dir| PathBuf::from(dir).join("runner").join("runner.pid"))
        .unwrap_or_else(|| std::env::temp_dir().join("runner.pid"))
}

/// Write the current process id.
pub fn write_current_pid(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, std::process::id().to_string())
}

/// Read a PID file.
pub fn read_pid(path: &Path) -> io::Result<u32> {
    let text = std::fs::read_to_string(path)?;
    text.trim()
        .parse::<u32>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// True if the process exists (signal 0 probe; EPERM counts as alive).
#[cfg(unix)]
pub fn process_alive(pid: u32) -> bool {
    match kill(Pid::from_raw(pid as i32), None) {
        Ok(()) => true,
        Err(nix::errno::Errno::EPERM) => true,
        Err(_) => false,
    }
}

/// True if the process exists: open with query rights and check for
/// `STILL_ACTIVE`. Access-denied counts as alive (exists but
/// unqueryable), mirroring the unix EPERM rule. (A foreign process
/// that exited with code 259 would misread as alive; our own kills
/// use exit code 1, and daemon exits are 0/1, so this never bites.)
#[cfg(windows)]
pub fn process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, STILL_ACTIVE};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    let handle =
        match crate::governor::windows::open_process_with(pid, PROCESS_QUERY_LIMITED_INFORMATION) {
            Ok(handle) => handle,
            // Access-denied means the pid exists but is unqueryable
            // (same rule as the unix EPERM branch).
            Err(e) => return e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32),
        };
    let mut code = 0u32;
    use std::os::windows::io::AsRawHandle;
    // SAFETY: live handle plus a valid out-word.
    let ok = unsafe { GetExitCodeProcess(handle.as_raw_handle() as _, &mut code) };
    ok != 0 && code == STILL_ACTIVE as u32
}

/// Opaque process start identity for PID-reuse-safe liveness
/// (the workspace reaper's second factor): equal values mean the
/// same boot of the pid. `None` is Unknown — callers MUST treat
/// alive-but-unknown as live (never reap). Units differ per
/// platform (ticks / FILETIME / microseconds); only equality
/// within one boot matters, so values never persist across boots.
#[cfg(target_os = "linux")]
pub fn process_start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Comm may contain spaces/parens: field 22 (starttime) follows
    // the LAST ')'. Index 19 — index 20 is field 23 (vsize), which
    // drifts with allocation and would false-positive pid reuse.
    let after = stat.rsplit(')').next()?.trim_start();
    after.split_whitespace().nth(19)?.parse::<u64>().ok()
}

/// Start identity via process creation time (100ns FILETIME).
#[cfg(windows)]
pub fn process_start_time(pid: u32) -> Option<u64> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    let handle =
        crate::governor::windows::open_process_with(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()?;
    use std::os::windows::io::AsRawHandle;
    let mut creation = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut discard = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    // SAFETY: live handle plus valid out-words.
    let ok = unsafe {
        GetProcessTimes(
            handle.as_raw_handle() as _,
            &mut creation,
            &mut discard,
            &mut discard,
            &mut discard,
        )
    };
    if ok == 0 {
        return None;
    }
    Some((creation.dwHighDateTime as u64) << 32 | creation.dwLowDateTime as u64)
}

/// Start identity via `proc_pidinfo(PROC_PIDTBSDINFO)` boot-time
/// microseconds since the epoch.
#[cfg(target_os = "macos")]
pub fn process_start_time(pid: u32) -> Option<u64> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a valid out-buffer of exactly its size.
    let ret = unsafe {
        libc::proc_pidinfo(
            pid as libc::pid_t,
            libc::PROC_PIDTBSDINFO,
            0,
            &mut info as *mut _ as *mut libc::c_void,
            std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int,
        )
    };
    if ret <= 0 {
        return None;
    }
    Some(
        info.pbi_start_tvsec
            .saturating_mul(1_000_000)
            .saturating_add(info.pbi_start_tvusec),
    )
}

/// Other platforms cannot vouch start identity: always Unknown.
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn process_start_time(_pid: u32) -> Option<u64> {
    None
}

/// Send SIGTERM (or SIGKILL when `force`) to the recorded daemon.
#[cfg(unix)]
pub fn signal_daemon(pid: u32, force: bool) -> Result<(), String> {
    let signal = if force {
        Signal::SIGKILL
    } else {
        Signal::SIGTERM
    };
    kill(Pid::from_raw(pid as i32), signal)
        .map_err(|e| format!("failed to signal daemon pid {pid}: {e}"))
}

/// Terminate the recorded daemon. Windows has no TERM/KILL
/// distinction, so `force` is accepted and ignored: every stop is an
/// unconditional terminate with exit code 1.
#[cfg(windows)]
pub fn signal_daemon(pid: u32, _force: bool) -> Result<(), String> {
    use windows_sys::Win32::System::Threading::{TerminateProcess, PROCESS_TERMINATE};
    let handle = crate::governor::windows::open_process_with(pid, PROCESS_TERMINATE)
        .map_err(|e| format!("failed to open daemon pid {pid}: {e}"))?;
    use std::os::windows::io::AsRawHandle;
    // SAFETY: live handle; exit code 1 (never STILL_ACTIVE, so the
    // alive probe can never misread our own kills).
    let ok = unsafe { TerminateProcess(handle.as_raw_handle() as _, 1) };
    if ok == 0 {
        return Err(format!("failed to terminate daemon pid {pid}"));
    }
    Ok(())
}

/// Wait up to `timeout` for the process to exit.
pub fn wait_for_exit(pid: u32, timeout: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    while process_alive(pid) {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    true
}

/// Remove a PID file, ignoring missing files.
pub fn remove(path: &Path) {
    let _ = std::fs::remove_file(path);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pid_roundtrip_and_self_alive() {
        let dir = crate::test_support::TempDir::new("pid").unwrap();
        let path = dir.path().join("runner.pid");
        write_current_pid(&path).unwrap();
        let pid = read_pid(&path).unwrap();
        assert_eq!(pid, std::process::id());
        assert!(process_alive(pid));
        assert!(!process_alive(u32::MAX - 100));
    }

    #[test]
    fn own_start_time_is_stable_when_known() {
        let pid = std::process::id();
        match process_start_time(pid) {
            Some(first) => {
                // Grow the address space between reads: vsize
                // drifts, starttime must not (catches an off-by-one
                // field index loudly).
                let mut buf = vec![0u8; 8 * 1024 * 1024];
                for (i, slot) in buf.iter_mut().enumerate() {
                    *slot = (i & 0xFF) as u8;
                }
                std::hint::black_box(&buf);
                assert_eq!(process_start_time(pid), Some(first));
                std::hint::black_box(buf);
            }
            // Unknown-start platforms (or EPERM sandboxes) report
            // None consistently instead of fabricating identity.
            None => assert_eq!(process_start_time(pid), None),
        }
    }

    // Windows stop path end to end: a live sleeper reports alive,
    // terminates on signal, and the exit poll observes it.
    #[cfg(windows)]
    #[test]
    fn signal_daemon_terminates_and_wait_observes_exit() {
        let mut child = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", "Start-Sleep -Seconds 60"])
            .spawn()
            .expect("spawn sleeper");
        let pid = child.id();
        assert!(process_alive(pid));
        signal_daemon(pid, false).expect("terminate sleeper");
        assert!(wait_for_exit(pid, std::time::Duration::from_secs(10)));
        let _ = child.wait();
    }
}

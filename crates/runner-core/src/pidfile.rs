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

/// Cap on PID file reads: a decimal pid plus whitespace, never more.
pub const MAX_PID_FILE_BYTES: usize = 128;

/// Guard for PID paths: symlinks and non-regular files fail closed
/// with `InvalidInput`. `Ok(false)` is the missing-path case the
/// callers treat as their normal empty state. Only the leaf is
/// inspected, so symlinked ancestors keep working.
fn refuse_symlink_or_non_regular(path: &Path, context: &str) -> io::Result<bool> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{context} is a symlink, refusing: {}", path.display()),
        ));
    }
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{context} is not a regular file: {}", path.display()),
        ));
    }
    Ok(true)
}

/// Unprivileged fallback PID file path.
pub fn fallback_pid_path() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".runner").join("runner.pid"))
}

/// Pick the privileged path when its parent is writable, else the fallback.
#[cfg(not(windows))]
pub fn resolve_pid_path() -> PathBuf {
    // A user-scoped IPC override must not share the system daemon's PID.
    if std::env::var("RUNNER_SOCK").is_ok_and(|s| !s.trim().is_empty()) {
        if let Some(path) = fallback_pid_path() {
            return path;
        }
    }
    let primary = PathBuf::from(PID_PATH);
    if let Some(parent) = primary.parent() {
        if std::fs::create_dir_all(parent).is_ok() && write_probe_succeeds(parent) {
            return primary;
        }
    }
    fallback_pid_path().unwrap_or(primary)
}

/// Pid-scoped exclusive writability probe: a planted probe link
/// fails closed instead of clobbering a target, and concurrent
/// resolvers never share a probe name.
#[cfg(not(windows))]
fn write_probe_succeeds(parent: &Path) -> bool {
    let probe = parent.join(format!(".runner-write-probe.{}", std::process::id()));
    // A planted link refuses the probe outright (fall back); a
    // stale regular probe from a crashed run is cleared so it
    // cannot wedge the privileged path.
    match refuse_symlink_or_non_regular(&probe, "write probe") {
        Err(_) => return false,
        Ok(true) => {
            if std::fs::remove_file(&probe).is_err() {
                return false;
            }
        }
        Ok(false) => {}
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let probed = options.open(&probe).is_ok();
    let _ = std::fs::remove_file(&probe);
    probed
}

/// Windows PID file: `%LOCALAPPDATA%\runner\runner.pid` (always
/// writable), falling back to the temp dir only if unset.
#[cfg(windows)]
pub fn resolve_pid_path() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(|dir| PathBuf::from(dir).join("runner").join("runner.pid"))
        .unwrap_or_else(|| std::env::temp_dir().join("runner.pid"))
}

/// Write the current process id through an exclusive sibling
/// temp plus atomic rename. A planted link at the destination
/// fails closed instead of steering the pid into a target.
pub fn write_current_pid(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    refuse_symlink_or_non_regular(path, "pid file")?;
    static WRITE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = path.with_extension(format!(
        "tmp-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
        WRITE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let staged = (|| -> io::Result<()> {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)?
        };
        #[cfg(not(unix))]
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)?;
        use std::io::Write as _;
        file.write_all(std::process::id().to_string().as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if staged.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    staged
}

/// Read a PID file: the symlink guard, then an `O_NOFOLLOW` open
/// on Unix plus an `is_file` re-verification, then at most
/// `MAX_PID_FILE_BYTES + 1` bytes (past the cap fails with
/// `InvalidData`). Missing files report `NotFound` as before.
pub fn read_pid(path: &Path) -> io::Result<u32> {
    if !refuse_symlink_or_non_regular(path, "pid file")? {
        return Err(io::Error::from(io::ErrorKind::NotFound));
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("pid file is not a regular file: {}", path.display()),
        ));
    }
    use std::io::Read as _;
    let mut bytes = Vec::new();
    file.take(MAX_PID_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_PID_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("pid file exceeds {MAX_PID_FILE_BYTES} bytes"),
        ));
    }
    let text =
        String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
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

/// Sibling lock path: `runner.lock` next to the pid file.
pub fn lock_path_for(pid_path: &Path) -> PathBuf {
    pid_path.with_file_name("runner.lock")
}

/// Exclusive lock held for the daemon's lifetime.
///
/// Drop closes the file. The kernel releases the lock on close,
/// process exit, and `SIGKILL`. The lock file itself is never
/// unlinked, so a recycled inode cannot be mistaken for a live lock.
#[derive(Debug)]
pub struct DaemonLock {
    _file: std::fs::File,
}

impl DaemonLock {
    /// Take a non-blocking exclusive lock. `Ok(None)` means another
    /// live daemon holds it. A symlink or non-regular leaf is
    /// `InvalidInput`.
    pub fn try_acquire(lock_path: &Path) -> io::Result<Option<Self>> {
        if let Some(parent) = lock_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        refuse_symlink_or_non_regular(lock_path, "lock file")?;
        #[cfg(unix)]
        {
            unix_lock(lock_path)
        }
        #[cfg(windows)]
        {
            windows_lock(lock_path)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = lock_path;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "daemon lock is unavailable on this platform",
            ))
        }
    }
}

#[cfg(unix)]
fn unix_lock(lock_path: &Path) -> io::Result<Option<DaemonLock>> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(lock_path)?;
    // SAFETY: `file` is a live descriptor. LOCK_NB never blocks.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        return Ok(Some(DaemonLock { _file: file }));
    }
    let err = io::Error::last_os_error();
    let busy = err.raw_os_error();
    // On Linux `EWOULDBLOCK` and `EAGAIN` are the same value.
    if busy == Some(libc::EAGAIN) || busy == Some(libc::EWOULDBLOCK) {
        Ok(None)
    } else {
        Err(err)
    }
}

#[cfg(windows)]
fn windows_lock(lock_path: &Path) -> io::Result<Option<DaemonLock>> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::ERROR_LOCK_VIOLATION;
    use windows_sys::Win32::Storage::FileSystem::{
        LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;

    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)?;
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    // SAFETY: `file` is live and `overlapped` is a zeroed out-struct.
    // One byte at offset 0 is the whole lock.
    let ok = unsafe {
        LockFileEx(
            file.as_raw_handle() as _,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut overlapped,
        )
    };
    if ok != 0 {
        return Ok(Some(DaemonLock { _file: file }));
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32) {
        Ok(None)
    } else {
        Err(err)
    }
}

/// Remove a PID file, ignoring missing files. Symlinks and
/// non-regular files are left untouched: only a regular file is
/// ever unlinked.
pub fn remove(path: &Path) {
    let regular = std::fs::symlink_metadata(path)
        .map(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file())
        .unwrap_or(false);
    if regular {
        let _ = std::fs::remove_file(path);
    }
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

    #[cfg(unix)]
    #[test]
    fn pid_read_and_write_refuse_symlinks_without_touching_targets() {
        let tmp = crate::test_support::TempDir::new("pid-link").unwrap();
        let dir = tmp.path();
        let target = dir.join("target");
        std::fs::write(&target, b"4242").unwrap();
        let link = dir.join("runner.pid");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        // Reads refuse instead of following the link ...
        let err = read_pid(&link).expect_err("link must refuse");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("symlink"), "{err}");
        // ... writes refuse instead of steering the pid into it ...
        let err = write_current_pid(&link).expect_err("link must refuse");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("symlink"), "{err}");
        // ... removals leave the link (and target) untouched ...
        remove(&link);
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read(&target).unwrap(), b"4242");
        // ... and a real file still round-trips through the atomic path.
        std::fs::remove_file(&link).unwrap();
        write_current_pid(&link).unwrap();
        assert_eq!(read_pid(&link).unwrap(), std::process::id());
        remove(&link);
        assert!(!link.exists());
    }

    #[test]
    fn pid_files_refuse_non_regular_and_oversize() {
        let tmp = crate::test_support::TempDir::new("pid-dir").unwrap();
        let dir = tmp.path();
        // A directory at the pid path fails closed on both legs.
        let sub = dir.join("runner.pid");
        std::fs::create_dir(&sub).unwrap();
        let err = read_pid(&sub).expect_err("dir must refuse");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let err = write_current_pid(&sub).expect_err("dir must refuse");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        remove(&sub);
        assert!(sub.is_dir());
        // Past the cap fails with InvalidData, not a huge allocation.
        let big = dir.join("big.pid");
        std::fs::write(&big, vec![b'9'; MAX_PID_FILE_BYTES + 1]).unwrap();
        let err = read_pid(&big).expect_err("oversize must refuse");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        // Missing files still report NotFound.
        let err = read_pid(&dir.join("absent.pid")).expect_err("missing must err");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn lock_path_sits_beside_the_pid_file() {
        assert_eq!(
            lock_path_for(Path::new("/run/runner.pid")),
            PathBuf::from("/run/runner.lock")
        );
        assert_eq!(
            lock_path_for(Path::new("runner.pid")),
            PathBuf::from("runner.lock")
        );
    }

    #[test]
    fn daemon_lock_is_exclusive_until_drop() {
        let dir = crate::test_support::TempDir::new("daemon-lock").unwrap();
        let lock_path = lock_path_for(&dir.path().join("runner.pid"));
        let held = DaemonLock::try_acquire(&lock_path)
            .unwrap()
            .expect("first acquire");
        assert!(DaemonLock::try_acquire(&lock_path).unwrap().is_none());
        drop(held);
        assert!(DaemonLock::try_acquire(&lock_path).unwrap().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn daemon_lock_refuses_a_planted_symlink() {
        let dir = crate::test_support::TempDir::new("daemon-lock-link").unwrap();
        let target = dir.path().join("real");
        std::fs::write(&target, b"x").unwrap();
        let link = lock_path_for(&dir.path().join("runner.pid"));
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = DaemonLock::try_acquire(&link).expect_err("symlink must refuse");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
    }
}

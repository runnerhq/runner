//! Unprivileged Landlock LSM for the process-tier child.
//!
//! ABI v1–v6 is probed with `landlock_create_ruleset` (syscall 444).
//! Missing kernel support (`ENOSYS` / `EOPNOTSUPP`, or a zero version)
//! skips the domain unless the caller is strict. Rules are applied
//! with syscalls 445 and 446. No new crates and no user namespace.

use std::io;
use std::path::Path;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use std::path::PathBuf;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const SYS_CREATE: libc::c_long = 444;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const SYS_ADD_RULE: libc::c_long = 445;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const SYS_RESTRICT: libc::c_long = 446;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const CREATE_VERSION: u32 = 1;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const RULE_PATH_BENEATH: u32 = 1;

pub const FS_EXECUTE: u64 = 1 << 0;
pub const FS_WRITE_FILE: u64 = 1 << 1;
pub const FS_READ_FILE: u64 = 1 << 2;
pub const FS_READ_DIR: u64 = 1 << 3;
pub const FS_REMOVE_DIR: u64 = 1 << 4;
pub const FS_REMOVE_FILE: u64 = 1 << 5;
pub const FS_MAKE_CHAR: u64 = 1 << 6;
pub const FS_MAKE_DIR: u64 = 1 << 7;
pub const FS_MAKE_REG: u64 = 1 << 8;
pub const FS_MAKE_SOCK: u64 = 1 << 9;
pub const FS_MAKE_FIFO: u64 = 1 << 10;
pub const FS_MAKE_BLOCK: u64 = 1 << 11;
pub const FS_MAKE_SYM: u64 = 1 << 12;
pub const FS_REFER: u64 = 1 << 13;
pub const FS_TRUNCATE: u64 = 1 << 14;
pub const FS_IOCTL_DEV: u64 = 1 << 15;

pub const NET_BIND_TCP: u64 = 1 << 0;
pub const NET_CONNECT_TCP: u64 = 1 << 1;
pub const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
pub const SCOPE_SIGNAL: u64 = 1 << 1;

const FS_V1: u64 = FS_EXECUTE
    | FS_WRITE_FILE
    | FS_READ_FILE
    | FS_READ_DIR
    | FS_REMOVE_DIR
    | FS_REMOVE_FILE
    | FS_MAKE_CHAR
    | FS_MAKE_DIR
    | FS_MAKE_REG
    | FS_MAKE_SOCK
    | FS_MAKE_FIFO
    | FS_MAKE_BLOCK
    | FS_MAKE_SYM;

/// Host trees the child may read and execute (`true`, `/bin/sh`, git, Cargo).
pub const TOOLCHAIN: &[&str] = &[
    "/bin", "/sbin", "/usr", "/lib", "/lib64", "/etc", "/nix", "/opt",
];

/// Filesystem rights handled at this ABI (unknown bits stay off).
pub fn handled_fs(abi: i32) -> u64 {
    if abi <= 0 {
        return 0;
    }
    let mut mask = FS_V1;
    if abi >= 2 {
        mask |= FS_REFER;
    }
    if abi >= 3 {
        mask |= FS_TRUNCATE;
    }
    if abi >= 5 {
        mask |= FS_IOCTL_DEV;
    }
    mask
}

/// Network rights. Always empty: Landlock TCP handling is default-deny
/// without port rules, so packet egress stays with nftables and WFP.
pub fn handled_net(abi: i32, filter_tcp: bool) -> u64 {
    let _ = (abi, filter_tcp);
    0
}

/// IPC scope bits. Empty before ABI v6.
pub fn scoped(abi: i32) -> u64 {
    if abi >= 6 {
        SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
    } else {
        0
    }
}

/// Prefix of `landlock_ruleset_attr` the probed kernel will read.
pub fn attr_size(abi: i32, filter_tcp: bool) -> usize {
    let _ = filter_tcp;
    if abi <= 0 {
        0
    } else if abi >= 6 {
        24
    } else {
        8
    }
}

fn mask(desired: u64, abi: i32) -> u64 {
    desired & handled_fs(abi)
}

/// Read/write/create plus execute, without device creation or ioctl.
pub fn workspace_access(abi: i32) -> u64 {
    mask(
        FS_EXECUTE
            | FS_WRITE_FILE
            | FS_READ_FILE
            | FS_READ_DIR
            | FS_REMOVE_DIR
            | FS_REMOVE_FILE
            | FS_MAKE_DIR
            | FS_MAKE_REG
            | FS_MAKE_SOCK
            | FS_MAKE_FIFO
            | FS_MAKE_SYM
            | FS_REFER
            | FS_TRUNCATE,
        abi,
    )
}

/// Private job tmp: same write set as the workspace.
pub fn tmp_access(abi: i32) -> u64 {
    workspace_access(abi)
}

/// True when `path` is a private temp directory inside `workspace`.
/// Host `/tmp`, `/var/tmp`, and any path outside the workspace stay
/// denied so sibling jobs cannot share a writable temp tree.
pub fn private_job_tmp(workspace: &Path, path: &Path) -> bool {
    let workspace = path_key(workspace);
    let path = path_key(path);
    if path.as_os_str().is_empty() || path == workspace {
        return false;
    }
    if path == Path::new("/tmp")
        || path == Path::new("/var/tmp")
        || path == Path::new("/private/tmp")
        || path == Path::new("/private/var/tmp")
    {
        return false;
    }
    path.starts_with(&workspace)
}

fn path_key(path: &Path) -> std::path::PathBuf {
    path.components().collect()
}

/// Character devices the runtime already has (`null`, `zero`, `urandom`, tty).
pub fn dev_access(abi: i32) -> u64 {
    mask(
        FS_READ_FILE | FS_WRITE_FILE | FS_READ_DIR | FS_IOCTL_DEV,
        abi,
    )
}

/// Read and execute, no write.
pub fn toolchain_access(abi: i32) -> u64 {
    mask(FS_EXECUTE | FS_READ_FILE | FS_READ_DIR, abi)
}

/// Highest Landlock ABI, or 0 when the kernel has none.
pub fn abi() -> i32 {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        // SAFETY: the version probe passes a null attribute and a zero
        // size; the kernel does not read userspace for this flag.
        let rc =
            unsafe { libc::syscall(SYS_CREATE, std::ptr::null::<u8>(), 0usize, CREATE_VERSION) };
        if rc < 0 {
            0
        } else {
            rc as i32
        }
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        0
    }
}

/// Restrict the calling thread. Soft-skips an absent LSM unless `strict`.
///
/// `workspace` is required when it still exists. Toolchain paths that
/// are absent are skipped. Host `/tmp` is never granted. Call after
/// `close_range` so the `O_PATH` fds opened here are the ones closed
/// before return.
pub fn install(workspace: &Path, filter_tcp: bool, strict: bool) -> io::Result<()> {
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        let _ = (workspace, filter_tcp, strict);
        Ok(())
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        install_linux(workspace, filter_tcp, strict)
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn install_linux(workspace: &Path, filter_tcp: bool, strict: bool) -> io::Result<()> {
    let abi = abi();
    if abi <= 0 {
        return if strict {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "landlock: ABI unavailable",
            ))
        } else {
            Ok(())
        };
    }
    let handled_fs = handled_fs(abi);
    let handled_net = handled_net(abi, filter_tcp);
    let scoped = scoped(abi);
    let size = attr_size(abi, filter_tcp);
    #[repr(C)]
    struct RulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
        scoped: u64,
    }
    let attr = RulesetAttr {
        handled_access_fs: handled_fs,
        handled_access_net: handled_net,
        scoped,
    };
    // SAFETY: `attr` is live and `size` is the prefix the probed ABI reads.
    let ruleset = unsafe { libc::syscall(SYS_CREATE, &attr, size, 0u32) };
    if ruleset < 0 {
        return soften(io::Error::last_os_error(), strict);
    }
    let ruleset = ruleset as i32;
    let result = apply_rules(ruleset, workspace, abi);
    if result.is_ok() {
        // SAFETY: `ruleset` is a fresh ruleset fd. Restrict applies it
        // to the calling thread only.
        let rc = unsafe { libc::syscall(SYS_RESTRICT, ruleset, 0u32) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(ruleset) };
            return soften(err, strict);
        }
    }
    unsafe { libc::close(ruleset) };
    result
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn apply_rules(ruleset: i32, workspace: &Path, abi: i32) -> io::Result<()> {
    add_path(ruleset, workspace, workspace_access(abi), true)?;
    let private_tmp = workspace.join("tmp");
    if private_job_tmp(workspace, &private_tmp) {
        add_path(ruleset, &private_tmp, tmp_access(abi), false)?;
    }
    if let Some(tmp) = std::env::var_os("TMPDIR") {
        let tmp = PathBuf::from(tmp);
        if private_job_tmp(workspace, &tmp) && normalize(&tmp) != normalize(&private_tmp) {
            add_path(ruleset, &tmp, tmp_access(abi), false)?;
        }
    }
    add_path(ruleset, Path::new("/dev"), dev_access(abi), false)?;
    for path in TOOLCHAIN {
        add_path(ruleset, Path::new(path), toolchain_access(abi), false)?;
    }
    Ok(())
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn normalize(path: &Path) -> PathBuf {
    path.components().collect()
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn add_path(ruleset: i32, path: &Path, access: u64, required: bool) -> io::Result<()> {
    if access == 0 {
        return Ok(());
    }
    let bytes = std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str());
    let c_path = match std::ffi::CString::new(bytes) {
        Ok(c) => c,
        Err(_) => {
            return if required {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "landlock path contains an interior nul",
                ))
            } else {
                Ok(())
            };
        }
    };
    // SAFETY: `c_path` is a nul-terminated path. O_PATH does not open
    // the inode for I/O; O_CLOEXEC keeps it out of the exec'd image.
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        let err = io::Error::last_os_error();
        return if !required && err.kind() == io::ErrorKind::NotFound {
            Ok(())
        } else {
            Err(err)
        };
    }
    #[repr(C, packed)]
    struct PathBeneath {
        allowed_access: u64,
        parent_fd: i32,
    }
    let attr = PathBeneath {
        allowed_access: access,
        parent_fd: fd,
    };
    // SAFETY: `attr` is packed to match the UAPI and lives for the call.
    // The kernel copies it. The fd is closed immediately after.
    let rc = unsafe { libc::syscall(SYS_ADD_RULE, ruleset, RULE_PATH_BENEATH, &attr, 0u32) };
    unsafe { libc::close(fd) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn soften(err: io::Error, strict: bool) -> io::Result<()> {
    if !strict && is_soft(&err) {
        Ok(())
    } else {
        Err(err)
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn is_soft(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::ENOSYS) | Some(libc::EPERM) | Some(libc::EOPNOTSUPP)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_downgrade_across_abi_versions() {
        assert_eq!(handled_fs(0), 0);
        assert_eq!(attr_size(0, false), 0);
        let v1 = handled_fs(1);
        assert_eq!(v1 & FS_REFER, 0);
        assert_eq!(v1 & FS_TRUNCATE, 0);
        assert_eq!(v1 & FS_IOCTL_DEV, 0);
        assert_eq!(workspace_access(1) & FS_TRUNCATE, 0);
        assert_ne!(workspace_access(1) & FS_WRITE_FILE, 0);
        assert_ne!(workspace_access(1) & FS_EXECUTE, 0);
        assert_eq!(workspace_access(3) & FS_TRUNCATE, FS_TRUNCATE);
        assert_eq!(workspace_access(3) & FS_MAKE_CHAR, 0);
        assert_eq!(dev_access(5) & FS_IOCTL_DEV, FS_IOCTL_DEV);
        assert_eq!(dev_access(3) & FS_IOCTL_DEV, 0);
        assert_eq!(toolchain_access(1) & FS_WRITE_FILE, 0);
        assert_ne!(toolchain_access(1) & FS_EXECUTE, 0);
    }

    #[test]
    fn tcp_and_scope_follow_the_abi() {
        assert_eq!(handled_net(3, true), 0);
        assert_eq!(handled_net(4, false), 0);
        // Landlock must not handle TCP: without port rules that would
        // deny public TCP 443 by default on ABI 4+ kernels.
        assert_eq!(handled_net(4, true), 0);
        assert_eq!(attr_size(4, false), 8);
        assert_eq!(attr_size(4, true), 8);
        assert_eq!(scoped(5), 0);
        assert_eq!(scoped(6), SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL);
        assert_eq!(attr_size(6, false), 24);
        assert_eq!(attr_size(6, true), 24);
        assert_eq!(handled_net(6, false), 0);
        assert_eq!(handled_net(6, true), 0);
        // With no handled TCP rights, Landlock cannot deny public
        // TCP 443 when the ruleset has no port rules.
        assert_eq!(handled_net(7, true) & NET_CONNECT_TCP, 0);
    }

    #[test]
    fn toolchain_list_covers_host_exec_prefixes() {
        assert!(TOOLCHAIN.contains(&"/usr"));
        assert!(TOOLCHAIN.contains(&"/bin"));
        assert!(TOOLCHAIN.contains(&"/lib"));
        assert!(TOOLCHAIN.contains(&"/lib64"));
    }

    #[test]
    fn private_tmp_stays_inside_the_workspace() {
        let workspace = Path::new("/tmp/runner-jobs/job-a");
        assert!(private_job_tmp(workspace, &workspace.join("tmp")));
        assert!(private_job_tmp(
            workspace,
            Path::new("/tmp/runner-jobs/job-a/cache")
        ));
        assert!(!private_job_tmp(workspace, Path::new("/tmp")));
        assert!(!private_job_tmp(workspace, Path::new("/var/tmp")));
        assert!(!private_job_tmp(
            workspace,
            Path::new("/tmp/runner-jobs/job-b")
        ));
        assert!(!private_job_tmp(workspace, workspace));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_domain_runs_without_userns() {
        if abi() == 0 {
            return;
        }
        let dir = std::env::temp_dir().join(format!("runner-landlock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ws = dir.clone();
        let mut cmd = std::process::Command::new("true");
        // SAFETY: pre_exec runs in the child only.
        unsafe {
            use std::os::unix::process::CommandExt;
            cmd.pre_exec(move || install(&ws, false, false));
        }
        let status = cmd.status().expect("spawn true");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(status.success(), "{status:?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_domain_denies_sibling_tmp_files() {
        if abi() == 0 {
            return;
        }
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("runner-landlock-ws-{pid}"));
        let sibling = std::env::temp_dir().join(format!("runner-landlock-sib-{pid}"));
        std::fs::create_dir_all(dir.join("tmp")).unwrap();
        std::fs::write(&sibling, b"secret").unwrap();
        let ws = dir.clone();
        let script = format!(
            "echo ok > '{dir}/tmp/probe' && ! cat '{sib}' >/dev/null 2>&1 && ! echo leak > '{sib}'",
            dir = dir.display(),
            sib = sibling.display()
        );
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.arg("-c").arg(script).env("TMPDIR", dir.join("tmp"));
        // SAFETY: pre_exec runs in the child only. Landlock
        // `restrict_self` requires `no_new_privs`, matching
        // `sandbox_pre_exec`.
        unsafe {
            use std::os::unix::process::CommandExt;
            cmd.pre_exec(move || {
                let rc = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                if rc != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                install(&ws, false, true)
            });
        }
        let status = cmd.status().expect("spawn confined sh");
        let probe = std::fs::read_to_string(dir.join("tmp/probe")).unwrap_or_default();
        let leaked = std::fs::read_to_string(&sibling).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&sibling);
        assert!(status.success(), "{status:?}");
        assert_eq!(probe, "ok\n");
        assert_eq!(leaked, "secret");
    }
}

//! Classic seccomp-BPF filter for the process-tier child.
//!
//! The program is a stack array: `pre_exec` must not allocate. It
//! checks the syscall architecture first, rejects the x32 number
//! alias on x86_64, returns `EPERM` for a fixed dangerous set, and
//! allows every other number so glibc, musl, Tokio, and CI tools
//! keep running. No new crates.

use std::io;

/// `AUDIT_ARCH_X86_64`.
pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
/// `AUDIT_ARCH_AARCH64`.
pub const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
/// x32 syscall numbers set this bit on `seccomp_data.nr`.
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const EPERM: u32 = 1;
const RET_EPERM: u32 = SECCOMP_RET_ERRNO | EPERM;

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;

const MAX_INSNS: usize = 96;

/// One classic BPF instruction (`struct sock_filter`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Insn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

impl Insn {
    const fn ld_abs(offset: u32) -> Self {
        Self {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: offset,
        }
    }

    const fn jeq(value: u32, jt: u8, jf: u8) -> Self {
        Self {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt,
            jf,
            k: value,
        }
    }

    const fn jset(value: u32, jt: u8, jf: u8) -> Self {
        Self {
            code: BPF_JMP | BPF_JSET | BPF_K,
            jt,
            jf,
            k: value,
        }
    }

    const fn ret(value: u32) -> Self {
        Self {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: value,
        }
    }
}

/// Architecture the filter's syscall numbers belong to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostArch {
    X86_64,
    Aarch64,
}

impl HostArch {
    fn audit(self) -> u32 {
        match self {
            Self::X86_64 => AUDIT_ARCH_X86_64,
            Self::Aarch64 => AUDIT_ARCH_AARCH64,
        }
    }

    fn denied(self) -> &'static [u32] {
        match self {
            // linux/asm/unistd_64.h
            Self::X86_64 => &[
                425, // io_uring_setup
                427, // io_uring_register
                426, // io_uring_enter
                246, // kexec_load
                320, // kexec_file_load
                250, // keyctl
                248, // add_key
                249, // request_key
                304, // open_by_handle_at
                303, // name_to_handle_at
                101, // ptrace
                310, // process_vm_readv
                311, // process_vm_writev
                135, // personality
                321, // bpf
                298, // perf_event_open
                323, // userfaultfd
                175, // init_module
                313, // finit_module
                176, // delete_module
                165, // mount
                166, // umount2
                155, // pivot_root
                167, // swapon
                168, // swapoff
                169, // reboot
            ],
            // asm-generic/unistd.h (aarch64)
            Self::Aarch64 => &[
                425, // io_uring_setup
                427, // io_uring_register
                426, // io_uring_enter
                104, // kexec_load
                294, // kexec_file_load
                219, // keyctl
                217, // add_key
                218, // request_key
                265, // open_by_handle_at
                264, // name_to_handle_at
                117, // ptrace
                270, // process_vm_readv
                271, // process_vm_writev
                92,  // personality
                280, // bpf
                241, // perf_event_open
                282, // userfaultfd
                105, // init_module
                273, // finit_module
                106, // delete_module
                40,  // mount
                39,  // umount2
                41,  // pivot_root
                224, // swapon
                225, // swapoff
                142, // reboot
            ],
        }
    }

    #[cfg(test)]
    fn execve(self) -> u32 {
        match self {
            Self::X86_64 => 59,
            Self::Aarch64 => 221,
        }
    }

    #[cfg(test)]
    fn read(self) -> u32 {
        match self {
            Self::X86_64 => 0,
            Self::Aarch64 => 63,
        }
    }
}

/// Stack-resident filter. `len` is the live prefix of `insns`.
pub struct Program {
    pub insns: [Insn; MAX_INSNS],
    pub len: u16,
}

impl Program {
    fn new() -> Self {
        Self {
            insns: [Insn::ret(0); MAX_INSNS],
            len: 0,
        }
    }

    fn push(&mut self, insn: Insn) {
        self.insns[self.len as usize] = insn;
        self.len += 1;
    }
}

/// Build the filter for `arch`. Both tables are always referenced so
/// cross-compiling does not warn about the other architecture.
pub fn build_for(arch: HostArch) -> Program {
    let mut prog = Program::new();
    // Arch check first. Equal falls through past the errno return.
    prog.push(Insn::ld_abs(OFF_ARCH));
    prog.push(Insn::jeq(arch.audit(), 1, 0));
    prog.push(Insn::ret(RET_EPERM));
    prog.push(Insn::ld_abs(OFF_NR));
    if arch == HostArch::X86_64 {
        // Bit set: next insn returns EPERM. Clear: skip that return.
        prog.push(Insn::jset(X32_SYSCALL_BIT, 0, 1));
        prog.push(Insn::ret(RET_EPERM));
    }
    for nr in arch.denied() {
        prog.push(Insn::jeq(*nr, 0, 1));
        prog.push(Insn::ret(RET_EPERM));
    }
    prog.push(Insn::ret(SECCOMP_RET_ALLOW));
    prog
}

/// Run the subset of cBPF this module emits (`LD ABS`, `JEQ`, `JSET`, `RET`).
pub fn eval(prog: &Program, arch: u32, nr: u32) -> u32 {
    let insns = &prog.insns[..prog.len as usize];
    let mut pc = 0usize;
    let mut acc = 0u32;
    for _ in 0..=insns.len() {
        let insn = insns[pc];
        let class = insn.code & 0x07;
        match class {
            BPF_LD => {
                acc = match insn.k {
                    OFF_NR => nr,
                    OFF_ARCH => arch,
                    _ => 0,
                };
                pc += 1;
            }
            BPF_JMP => {
                let op = insn.code & 0xf0;
                let take = match op {
                    BPF_JEQ => acc == insn.k,
                    BPF_JSET => acc & insn.k != 0,
                    _ => false,
                };
                let skip = if take { insn.jt } else { insn.jf };
                pc += 1 + skip as usize;
            }
            BPF_RET => return insn.k,
            _ => return RET_EPERM,
        }
    }
    RET_EPERM
}

/// Install the native filter. Soft-skips `ENOSYS` / `EPERM` /
/// `EOPNOTSUPP` unless `strict`. A no-op off Linux.
pub fn install(strict: bool) -> io::Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = strict;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        install_linux(strict)
    }
}

#[cfg(target_os = "linux")]
fn install_linux(strict: bool) -> io::Result<()> {
    let arch = match native_arch() {
        Some(arch) => arch,
        None => {
            return if strict {
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "seccomp: unsupported linux architecture",
                ))
            } else {
                Ok(())
            };
        }
    };
    if let Err(err) = set_no_new_privs() {
        return soften(err, strict);
    }
    let mut prog = build_for(arch);
    #[repr(C)]
    struct Fprog {
        len: u16,
        filter: *mut Insn,
    }
    let fprog = Fprog {
        len: prog.len,
        filter: prog.insns.as_mut_ptr(),
    };
    // SAFETY: `fprog` and `prog.insns` stay live for the duration of
    // the prctl, which copies the filter before returning. The child
    // is single-threaded here (`pre_exec`).
    let rc = unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &fprog) };
    if rc == 0 {
        return Ok(());
    }
    soften(io::Error::last_os_error(), strict)
}

#[cfg(target_os = "linux")]
fn native_arch() -> Option<HostArch> {
    #[cfg(target_arch = "x86_64")]
    {
        Some(HostArch::X86_64)
    }
    #[cfg(target_arch = "aarch64")]
    {
        Some(HostArch::Aarch64)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        None
    }
}

#[cfg(target_os = "linux")]
fn set_no_new_privs() -> io::Result<()> {
    // SAFETY: no-new-privs is a process-local flag with no pointers.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn soften(err: io::Error, strict: bool) -> io::Result<()> {
    if !strict && is_soft(&err) {
        Ok(())
    } else {
        Err(err)
    }
}

#[cfg(target_os = "linux")]
fn is_soft(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::ENOSYS) | Some(libc::EPERM) | Some(libc::EOPNOTSUPP)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn errno_data(action: u32) -> u32 {
        action & 0xffff
    }

    #[test]
    fn x86_64_rejects_foreign_arch_x32_and_blocked_calls() {
        let prog = build_for(HostArch::X86_64);
        let bad = eval(&prog, AUDIT_ARCH_AARCH64, 59);
        assert_eq!(bad & 0x7fff_0000, SECCOMP_RET_ERRNO);
        assert_eq!(errno_data(bad), EPERM);
        let x32 = eval(&prog, AUDIT_ARCH_X86_64, 59 | X32_SYSCALL_BIT);
        assert_eq!(errno_data(x32), EPERM);
        for nr in HostArch::X86_64.denied() {
            assert_eq!(
                errno_data(eval(&prog, AUDIT_ARCH_X86_64, *nr)),
                EPERM,
                "nr {nr} must be EPERM"
            );
        }
        assert_eq!(
            eval(&prog, AUDIT_ARCH_X86_64, HostArch::X86_64.execve()),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval(&prog, AUDIT_ARCH_X86_64, HostArch::X86_64.read()),
            SECCOMP_RET_ALLOW
        );
    }

    #[test]
    fn aarch64_rejects_foreign_arch_and_allows_execve() {
        let prog = build_for(HostArch::Aarch64);
        let bad = eval(&prog, AUDIT_ARCH_X86_64, 221);
        assert_eq!(errno_data(bad), EPERM);
        for nr in HostArch::Aarch64.denied() {
            assert_eq!(
                errno_data(eval(&prog, AUDIT_ARCH_AARCH64, *nr)),
                EPERM,
                "nr {nr} must be EPERM"
            );
        }
        assert_eq!(
            eval(&prog, AUDIT_ARCH_AARCH64, HostArch::Aarch64.execve()),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval(&prog, AUDIT_ARCH_AARCH64, HostArch::Aarch64.read()),
            SECCOMP_RET_ALLOW
        );
        // No x32 alias on this ABI: a high bit that is not a denied
        // number stays allowed.
        assert_eq!(
            eval(&prog, AUDIT_ARCH_AARCH64, 221 | X32_SYSCALL_BIT),
            SECCOMP_RET_ALLOW
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_filter_lets_true_run() {
        let mut cmd = std::process::Command::new("true");
        // SAFETY: pre_exec runs in the child only.
        unsafe {
            use std::os::unix::process::CommandExt;
            cmd.pre_exec(|| install(false));
        }
        let status = cmd.status().expect("spawn true");
        assert!(status.success(), "{status:?}");
    }
}

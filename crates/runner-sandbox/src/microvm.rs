//! Tier-1 Firecracker microVM sandboxing over the REST socket API.
//!
//! Hardware-isolated execution for database/nested-container workloads:
//! the supervisor spawns Firecracker, configures boot/rootfs/vsock over
//! its Unix domain socket API, and starts the instance — all with
//! graceful degradation when `/dev/kvm` is unavailable (no panics).

use std::path::{Path, PathBuf};

/// MicroVM instance configuration.
#[derive(Debug, Clone)]
pub struct MicroVmConfig {
    /// Firecracker API Unix socket path.
    pub socket_path: PathBuf,
    /// Uncompressed `vmlinux` guest kernel.
    pub kernel_path: PathBuf,
    /// ext4 rootfs image.
    pub rootfs_path: PathBuf,
    /// Guest vCPUs.
    pub vcpu_count: u8,
    /// Guest RAM in MiB.
    pub mem_size_mib: usize,
    /// vsock context id for host/guest calls.
    pub vsock_cid: u32,
    /// Host UDS path backing vsock.
    pub vsock_path: PathBuf,
    /// Firecracker stdout/stderr sink (carries the guest serial
    /// console). `None` discards (production default); the live
    /// harness points at a TempDir file for failure triage.
    pub fc_log_path: Option<PathBuf>,
    /// Firecracker CPU template name (`T2`, `C3`, `V1N1`,
    /// ...). `None` takes Firecracker's default.
    pub cpu_template: Option<String>,
    /// Host CPUs pinning the Firecracker process (vCPU
    /// threads inherit the process mask). Empty means
    /// unpinned; otherwise one entry per vCPU, validated by
    /// [`validate_vcpu_pins`] before boot.
    pub vcpu_pin_cpus: Vec<usize>,
}

impl MicroVmConfig {
    pub fn new(
        socket_path: PathBuf,
        kernel_path: PathBuf,
        rootfs_path: PathBuf,
        vsock_path: PathBuf,
    ) -> Self {
        Self {
            socket_path,
            kernel_path,
            rootfs_path,
            vcpu_count: 2,
            mem_size_mib: 1024,
            vsock_cid: 3,
            vsock_path,
            fc_log_path: None,
            cpu_template: None,
            vcpu_pin_cpus: Vec::new(),
        }
    }

    /// Capture Firecracker's stdout/stderr (guest serial console)
    /// into `path` instead of discarding it.
    pub fn with_fc_log(mut self, path: PathBuf) -> Self {
        self.fc_log_path = Some(path);
        self
    }

    /// Request a Firecracker CPU template (validated at
    /// [`machine_config_payload`], never passed blind).
    pub fn with_cpu_template(mut self, template: &str) -> Self {
        self.cpu_template = Some(template.to_string());
        self
    }

    /// Pin the Firecracker process (and its vCPU threads) to
    /// `cpus` (validated at boot by [`validate_vcpu_pins`]).
    pub fn with_vcpu_pins(mut self, cpus: Vec<usize>) -> Self {
        self.vcpu_pin_cpus = cpus;
        self
    }
}

/// Longest accepted CPU template token (Firecracker names are
/// short tags like `T2`/`V1N1`; anything longer is a typo or
/// an injection attempt, never a real template).
const MAX_CPU_TEMPLATE_LEN: usize = 64;

/// Validate a Firecracker CPU template token: non-empty
/// ASCII `[A-Za-z0-9_-]`, at most 64 bytes. Rejects
/// empty/whitespace/slashed/control values
/// fail-closed (they would only die later inside
/// Firecracker's PUT with a worse error).
pub fn validate_cpu_template(template: &str) -> Result<(), String> {
    if template.is_empty() || template.len() > MAX_CPU_TEMPLATE_LEN {
        return Err(format!(
            "cpu_template has invalid length {} (want 1..={MAX_CPU_TEMPLATE_LEN})",
            template.len()
        ));
    }
    if !template
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "cpu_template '{template}' uses characters outside [A-Za-z0-9_-]"
        ));
    }
    Ok(())
}

/// Validate vCPU pinning: empty means unpinned (`Ok`); otherwise
/// the pin list must carry exactly one host CPU per vCPU, each
/// below `host_cpus`, with no duplicates (two vCPUs sharing a
/// host CPU silently halves throughput — refuse, never guess).
/// `host_cpus == 0` means the host count is unknown: refuse.
pub fn validate_vcpu_pins(pins: &[usize], vcpu_count: u8, host_cpus: usize) -> Result<(), String> {
    if pins.is_empty() {
        return Ok(());
    }
    if host_cpus == 0 {
        return Err("vcpu pins need a known host CPU count".to_string());
    }
    if pins.len() != usize::from(vcpu_count) {
        return Err(format!(
            "vcpu pins carry {} entries for {vcpu_count} vCPUs (want one per vCPU)",
            pins.len()
        ));
    }
    let mut seen = Vec::with_capacity(pins.len());
    for (i, cpu) in pins.iter().enumerate() {
        if *cpu >= host_cpus {
            return Err(format!(
                "vcpu {i} pins host CPU {cpu}, beyond {host_cpus} host CPUs"
            ));
        }
        if seen.contains(cpu) {
            return Err(format!("host CPU {cpu} is pinned to more than one vCPU"));
        }
        seen.push(*cpu);
    }
    Ok(())
}

/// `PUT /machine-config` payload (pure; unit-tested). Always
/// carries the configured vCPU/RAM pair (both must be
/// nonzero); the CPU template rides along only when set (and
/// validated — see [`validate_cpu_template`]). vCPU pins are
/// NOT part of this payload (Firecracker has no such field):
/// the supervisor applies them via [`pin_process_cpus`].
pub fn machine_config_payload(config: &MicroVmConfig) -> Result<serde_json::Value, String> {
    if config.vcpu_count == 0 {
        return Err("machine-config refuses vcpu_count 0".to_string());
    }
    if config.mem_size_mib == 0 {
        return Err("machine-config refuses mem_size_mib 0".to_string());
    }
    let mut payload = serde_json::json!({
        "vcpu_count": config.vcpu_count,
        "mem_size_mib": config.mem_size_mib,
    });
    if let Some(template) = &config.cpu_template {
        validate_cpu_template(template)?;
        payload["cpu_template"] = serde_json::Value::String(template.clone());
    }
    Ok(payload)
}

/// Pin process `pid` (the Firecracker supervisor child; vCPU
/// threads inherit the mask) to `cpus` via
/// `sched_setaffinity`. Empty means unpinned (`Ok`, no
/// syscall). Entries at or above `CPU_SETSIZE` never reach
/// the kernel bitset (out-of-range `CPU_SET` is memory
/// corruption, not an error return). Linux-only: other
/// kernels fail closed (Firecracker is KVM-bound anyway).
#[cfg(target_os = "linux")]
pub fn pin_process_cpus(pid: u32, cpus: &[usize]) -> Result<(), String> {
    if cpus.is_empty() {
        return Ok(());
    }
    const CPU_SETSIZE: usize = 1024;
    for cpu in cpus {
        if *cpu >= CPU_SETSIZE {
            return Err(format!(
                "refusing to pin pid {pid} to CPU {cpu} (beyond CPU_SETSIZE {CPU_SETSIZE})"
            ));
        }
    }
    // SAFETY: zeroed set, in-range indices only (checked
    // above), size matches `cpu_set_t`; no pointers escape.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        for cpu in cpus {
            libc::CPU_SET(*cpu, &mut set);
        }
        let rc = libc::sched_setaffinity(
            pid as libc::pid_t,
            std::mem::size_of::<libc::cpu_set_t>(),
            &set,
        );
        if rc != 0 {
            let errno = std::io::Error::last_os_error();
            return Err(format!("sched_setaffinity for pid {pid}: {errno}"));
        }
    }
    Ok(())
}

/// vCPU pinning is Linux-only: explicit pins off-Linux fail
/// closed (silently ignoring a placement request would run
/// the VM on the wrong cores); empty pins stay a no-op.
#[cfg(not(target_os = "linux"))]
pub fn pin_process_cpus(pid: u32, cpus: &[usize]) -> Result<(), String> {
    if cpus.is_empty() {
        return Ok(());
    }
    Err(format!(
        "vcpu pinning for pid {pid} needs Linux (sched_setaffinity)"
    ))
}

/// Host CPU count for pin validation (`available_parallelism`;
/// 0 when unknown, which makes [`validate_vcpu_pins`] refuse
/// explicit pins fail-closed rather than guessing).
fn host_cpu_count() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(0)
}

/// Pre-spawn gate: vCPU pins (and, for fresh boots, the whole
/// machine-config payload — template token, nonzero vCPU/RAM)
/// validate before any process exists, so bad configs refuse
/// with zero side effects: no spawn, no socket, no reap needed.
/// Runs before the KVM probe — pure config errors beat
/// environment errors, and stay testable on KVM-less hosts.
fn validate_pre_spawn(config: &MicroVmConfig, with_machine_config: bool) -> Result<(), String> {
    validate_vcpu_pins(&config.vcpu_pin_cpus, config.vcpu_count, host_cpu_count())?;
    if with_machine_config {
        machine_config_payload(config).map(|_| ())?;
    }
    Ok(())
}

/// `PUT /boot-source` payload (pure; unit-tested).
pub fn boot_source_payload(kernel_path: &Path, boot_args: &str) -> serde_json::Value {
    serde_json::json!({
        "kernel_image_path": kernel_path.to_string_lossy(),
        "boot_args": boot_args,
    })
}

/// `PUT /drives/rootfs` payload (pure; unit-tested).
pub fn drive_payload(rootfs_path: &Path) -> serde_json::Value {
    serde_json::json!({
        "drive_id": "rootfs",
        "path_on_host": rootfs_path.to_string_lossy(),
        "is_root_device": true,
        "is_read_only": false,
    })
}

/// `PUT /vsock` payload (pure; unit-tested).
pub fn vsock_payload(cid: u32, uds_path: &Path) -> serde_json::Value {
    serde_json::json!({
        "guest_cid": cid,
        "uds_path": uds_path.to_string_lossy(),
    })
}

/// `PUT /actions` payload (pure; unit-tested).
pub fn action_payload(action_type: &str) -> serde_json::Value {
    serde_json::json!({ "action_type": action_type })
}

/// `PATCH /vm` payload. `state` is `Paused` or `Resumed`.
pub fn vm_state_payload(state: &str) -> serde_json::Value {
    serde_json::json!({ "state": state })
}

/// `PUT /snapshot/create` payload. Full snapshots only. Firecracker
/// has no drive override on load, so the drive path recorded here
/// must stay the relative name used at restore.
pub fn snapshot_create_payload(snapshot_path: &Path, mem_file_path: &Path) -> serde_json::Value {
    serde_json::json!({
        "snapshot_type": "Full",
        "snapshot_path": snapshot_path.to_string_lossy(),
        "mem_file_path": mem_file_path.to_string_lossy(),
    })
}

/// Snapshot memory backend for `PUT /snapshot/load`: a per-VM
/// file copy, or a lazily served `userfaultfd` handler UDS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemBackend<'a> {
    /// `backend_type: "File"` at a per-VM `vm.mem` copy.
    File(&'a Path),
    /// `backend_type: "Uffd"` at a handler UDS (see
    /// [`UFFD_HANDSHAKE_MAGIC`]).
    Uffd(&'a Path),
}

/// `PUT /snapshot/load` payload. `mem_backend` is a file copy of the
/// golden memory image. `vsock_override` points at this job's UDS.
/// There is no `drive_overrides` field in SnapshotLoadParams.
pub fn snapshot_load_payload(
    snapshot_path: &Path,
    mem_file_path: &Path,
    vsock_uds_path: &Path,
    resume_vm: bool,
) -> serde_json::Value {
    serde_json::json!({
        "snapshot_path": snapshot_path.to_string_lossy(),
        "mem_backend": {
            "backend_path": mem_file_path.to_string_lossy(),
            "backend_type": "File",
        },
        "resume_vm": resume_vm,
        "vsock_override": {
            "uds_path": vsock_uds_path.to_string_lossy(),
        },
    })
}

/// `PUT /snapshot/load` payload with a lazily served memory
/// backend: `backend_type: "Uffd"` at `handler_uds_path`, where
/// the handshake server passes page faults. No `vm.mem` copy is
/// staged. There is no `drive_overrides` field in
/// SnapshotLoadParams.
pub fn snapshot_load_payload_uffd(
    snapshot_path: &Path,
    handler_uds_path: &Path,
    vsock_uds_path: &Path,
    resume_vm: bool,
) -> serde_json::Value {
    serde_json::json!({
        "snapshot_path": snapshot_path.to_string_lossy(),
        "mem_backend": {
            "backend_path": handler_uds_path.to_string_lossy(),
            "backend_type": "Uffd",
        },
        "resume_vm": resume_vm,
        "vsock_override": {
            "uds_path": vsock_uds_path.to_string_lossy(),
        },
    })
}

/// How long a restore waits for the resumed guest to dial its
/// reseed session. Generous: slow resumes still reseed, while a
/// dead guest fails the restore (instead of failing a later,
/// longer exec wait).
pub const POST_RESUME_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Fresh VM-generation id: 16 CSRNG bytes as lowercase
/// `8-4-4-4-12` hex. Every snapshot restore and every live fork
/// mints one (a new generation); it travels in the reseed frame
/// and the fork artifacts for lineage correlation.
pub fn fresh_vmgenid() -> String {
    use rand::RngCore;
    let mut id = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut id);
    let hex: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Fresh resume reseed: a 32-byte CSRNG seed (heap-boxed and
/// `WIPEONFORK`-marked before filling, so forked children never
/// inherit guest entropy) plus the host resume clock and a
/// fresh [`fresh_vmgenid`] generation id.
pub fn fresh_post_resume() -> runner_guest_agent::PostResume {
    use rand::RngCore;
    let mut seed = Box::new([0u8; 32]);
    // SAFETY: heap allocation, exact length, writable.
    unsafe { mark_wipe_on_fork(seed.as_mut_ptr(), seed.len()) };
    rand::rngs::OsRng.fill_bytes(seed.as_mut_slice());
    let encoded =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, seed.as_slice());
    let resumed_at_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    runner_guest_agent::PostResume {
        kind: runner_guest_agent::POST_RESUME_KIND.to_string(),
        entropy_seed_b64: encoded,
        resumed_at_unix,
        vmgenid: Some(fresh_vmgenid()),
    }
}

/// Best-effort OOM protection for this process: write `score`
/// to `/proc/self/oom_score_adj`. `EPERM`/`EACCES` (locked-down
/// containers) are ignored — the launch proceeds unprotected
/// rather than failing a diagnostic. Out-of-range scores fail
/// closed. No-op off Linux.
pub fn set_oom_score_adj(score: i32) -> Result<(), String> {
    set_oom_score_adj_inner(None, score)
}

/// Best-effort OOM protection for `pid` (the Firecracker child):
/// same policy as [`set_oom_score_adj`], plus a raced child exit
/// (`NotFound`) is ignored — there is nothing to protect.
pub fn set_oom_score_adj_for_pid(pid: u32, score: i32) -> Result<(), String> {
    set_oom_score_adj_inner(Some(pid), score)
}

#[cfg(target_os = "linux")]
fn set_oom_score_adj_inner(target: Option<u32>, score: i32) -> Result<(), String> {
    if !(-1000..=1000).contains(&score) {
        return Err(format!("oom_score_adj {score} out of range -1000..=1000"));
    }
    let path = match target {
        Some(pid) => format!("/proc/{pid}/oom_score_adj"),
        None => "/proc/self/oom_score_adj".to_string(),
    };
    match std::fs::write(&path, score.to_string()) {
        Ok(()) => Ok(()),
        Err(err) => match err.kind() {
            std::io::ErrorKind::PermissionDenied => Ok(()),
            std::io::ErrorKind::NotFound if target.is_some() => Ok(()),
            _ => Err(format!("oom_score_adj {path}: {err}")),
        },
    }
}

#[cfg(not(target_os = "linux"))]
fn set_oom_score_adj_inner(_target: Option<u32>, score: i32) -> Result<(), String> {
    // Same fail-closed range everywhere; the write is Linux-only.
    if !(-1000..=1000).contains(&score) {
        return Err(format!("oom_score_adj {score} out of range -1000..=1000"));
    }
    Ok(())
}

/// Mark `[ptr, ptr + len)` wipe-on-fork (`MADV_WIPEONFORK`):
/// forked children see zeros instead of inherited secrets.
/// Best-effort (old kernels `EINVAL`, ignored); no-op off
/// Linux, where the advice does not exist.
///
/// # Safety
/// `ptr` must be valid and writable for `len` bytes. Null and
/// empty ranges return without a syscall.
pub unsafe fn mark_wipe_on_fork(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: upheld by the caller contract; the kernel
        // validates the range and failures are ignored.
        unsafe {
            libc::madvise(ptr as *mut libc::c_void, len, libc::MADV_WIPEONFORK);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ptr, len);
    }
}

/// Relative rootfs name inside a per-VM run directory.
pub const RELATIVE_ROOTFS: &str = "rootfs.ext4";
/// Relative vsock device name inside a per-VM run directory.
pub const RELATIVE_VSOCK: &str = "v.sock";

/// Default guest kernel cmdline. `init=/init` is required: the kernel's
/// built-in init search does not include `/init`, where the injected
/// guest agent lives. (`root=/dev/vda` is appended by Firecracker.)
pub const DEFAULT_BOOT_ARGS: &str = "console=ttyS0 reboot=k panic=1 pci=off init=/init";

/// Minimal HTTP/1.1 client over a Unix socket for the Firecracker API.
pub struct FirecrackerClient {
    // Unread on Windows (`put` fails before dialing); kept so the
    // public shape stays identical across platforms.
    #[cfg_attr(windows, allow(dead_code))]
    socket_path: PathBuf,
}

impl FirecrackerClient {
    pub fn new(socket_path: PathBuf) -> Self {
        Self { socket_path }
    }

    /// Raw `PUT <path>` with a JSON body; Ok on 2xx, Err otherwise.
    #[cfg(unix)]
    pub async fn put(&self, path: &str, body: &serde_json::Value) -> Result<(), String> {
        self.exchange("PUT", path, body).await
    }

    /// Raw `PATCH <path>` with a JSON body; Ok on 2xx, Err otherwise.
    #[cfg(unix)]
    pub async fn patch(&self, path: &str, body: &serde_json::Value) -> Result<(), String> {
        self.exchange("PATCH", path, body).await
    }

    /// Windows has no Firecracker/KVM; Tier-1 calls fail loudly at the
    /// single choke point every setter delegates through.
    #[cfg(windows)]
    pub async fn put(&self, _path: &str, _body: &serde_json::Value) -> Result<(), String> {
        self.unsupported()
    }

    /// Windows has no Firecracker/KVM.
    #[cfg(windows)]
    pub async fn patch(&self, _path: &str, _body: &serde_json::Value) -> Result<(), String> {
        self.unsupported()
    }

    #[cfg(windows)]
    fn unsupported(&self) -> Result<(), String> {
        eprintln!("[runner] unsupported on Windows: Tier-1 microVM (Firecracker)");
        Err("unsupported on Windows: Tier-1 microVM (Firecracker)".to_string())
    }

    #[cfg(unix)]
    async fn exchange(
        &self,
        method: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<(), String> {
        use tokio::io::AsyncWriteExt;
        let body = serde_json::to_vec(body).map_err(|e| format!("encode: {e}"))?;
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let mut stream = tokio::net::UnixStream::connect(&self.socket_path)
            .await
            .map_err(|e| format!("firecracker socket: {e}"))?;
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|e| format!("write: {e}"))?;
        stream
            .write_all(&body)
            .await
            .map_err(|e| format!("write: {e}"))?;
        let code = tokio::time::timeout(API_READ_TIMEOUT, read_response_code(&mut stream))
            .await
            .map_err(|_| format!("firecracker {path}: response timed out"))??;
        if (200..300).contains(&code) {
            Ok(())
        } else {
            Err(format!("firecracker {path}: HTTP {code}"))
        }
    }

    /// `PUT /machine-config` ahead of boot (vCPU/RAM always;
    /// CPU template when configured). Payload validation runs
    /// first so a bad template refuses before any PUT lands.
    pub async fn set_machine_config(&self, config: &MicroVmConfig) -> Result<(), String> {
        let payload = machine_config_payload(config)?;
        self.put("/machine-config", &payload).await
    }

    pub async fn set_boot_source(&self, kernel_path: &Path, boot_args: &str) -> Result<(), String> {
        self.put("/boot-source", &boot_source_payload(kernel_path, boot_args))
            .await
    }

    pub async fn set_rootfs(&self, drive_path: &Path) -> Result<(), String> {
        self.put("/drives/rootfs", &drive_payload(drive_path)).await
    }

    pub async fn set_vsock(&self, cid: u32, uds_path: &Path) -> Result<(), String> {
        self.put("/vsock", &vsock_payload(cid, uds_path)).await
    }

    pub async fn start_instance(&self) -> Result<(), String> {
        self.put("/actions", &action_payload("InstanceStart")).await
    }

    pub async fn send_ctrl_alt_del(&self) -> Result<(), String> {
        self.put("/actions", &action_payload("SendCtrlAltDel"))
            .await
    }

    /// Pause or resume the VM (`Paused` / `Resumed`).
    pub async fn patch_vm_state(&self, state: &str) -> Result<(), String> {
        self.patch("/vm", &vm_state_payload(state)).await
    }

    /// Write a full VM snapshot. Paths are host paths Firecracker
    /// can create (absolute cache paths, not the shared baseline).
    pub async fn create_snapshot(
        &self,
        snapshot_path: &Path,
        mem_file_path: &Path,
    ) -> Result<(), String> {
        self.put(
            "/snapshot/create",
            &snapshot_create_payload(snapshot_path, mem_file_path),
        )
        .await
    }

    /// Load a full snapshot and resume. `vsock_uds_path` replaces the
    /// UDS recorded at capture. The root drive stays the relative
    /// `rootfs.ext4` from the snapshot, resolved in the process cwd.
    pub async fn load_snapshot(
        &self,
        snapshot_path: &Path,
        mem_file_path: &Path,
        vsock_uds_path: &Path,
        resume_vm: bool,
    ) -> Result<(), String> {
        self.put(
            "/snapshot/load",
            &snapshot_load_payload(snapshot_path, mem_file_path, vsock_uds_path, resume_vm),
        )
        .await
    }

    /// Load a full snapshot with lazily served memory
    /// (`backend_type: "Uffd"` at `handler_uds_path`): no
    /// `vm.mem` copy is staged; the handshake server faults
    /// pages in from the golden backing.
    pub async fn load_snapshot_uffd(
        &self,
        snapshot_path: &Path,
        handler_uds_path: &Path,
        vsock_uds_path: &Path,
        resume_vm: bool,
    ) -> Result<(), String> {
        self.put(
            "/snapshot/load",
            &snapshot_load_payload_uffd(snapshot_path, handler_uds_path, vsock_uds_path, resume_vm),
        )
        .await
    }

    /// Pause a running VM (`PATCH /vm { "state": "Paused" }`).
    pub async fn pause(&self) -> Result<(), String> {
        self.patch_vm_state("Paused").await
    }

    /// Resume a paused VM (`PATCH /vm { "state": "Resumed" }`).
    pub async fn resume(&self) -> Result<(), String> {
        self.patch_vm_state("Resumed").await
    }

    /// Snapshot a running VM for a live fork: pause, capture a full
    /// snapshot into `<staging_dir>/capture/`, CoW-clone the state,
    /// memory, and optional rootfs files into `staging_dir`, drop
    /// the `capture/` originals, then resume the source. The resume
    /// is attempted on both the success and snapshot-error paths so
    /// the source VM is never left stranded paused; only a failed
    /// pause itself returns without a resume (the VM was never
    /// confirmed paused, and a blind resume would mask the real
    /// error).
    pub async fn live_fork_snapshot(
        &self,
        staging_dir: &Path,
        src_rootfs: Option<&Path>,
    ) -> Result<ForkSnapshotArtifacts, String> {
        let capture = staging_dir.join("capture");
        std::fs::create_dir_all(&capture)
            .map_err(|e| format!("fork staging {}: {e}", staging_dir.display()))?;
        let capture_snapshot = capture.join("snapshot.json");
        let capture_mem = capture.join("vm.mem");
        self.pause().await.map_err(|e| format!("fork pause: {e}"))?;
        let snapshot_result = self
            .create_snapshot(&capture_snapshot, &capture_mem)
            .await
            .map_err(|e| format!("fork snapshot: {e}"));
        if let Err(snapshot_err) = snapshot_result {
            // Best-effort: the runtime rolls back staging anyway,
            // but a failed snapshot must not leave capture debris
            // for a retry to trip over. Resume still attempted.
            let _ = std::fs::remove_dir_all(&capture);
            return Err(self.with_resume_note(snapshot_err).await);
        }
        let artifacts = ForkSnapshotArtifacts {
            snapshot_path: staging_dir.join("snapshot.json"),
            mem_path: staging_dir.join("vm.mem"),
            rootfs_path: src_rootfs.map(|_| staging_dir.join(RELATIVE_ROOTFS)),
            // A live fork is a new VM generation: mint its
            // correlation id with the artifacts.
            vmgenid: Some(fresh_vmgenid()),
        };
        let copy_result = (|| -> Result<(), String> {
            materialize_private_file(&capture_snapshot, &artifacts.snapshot_path)?;
            materialize_private_file(&capture_mem, &artifacts.mem_path)?;
            if let (Some(src), Some(dst)) = (src_rootfs, artifacts.rootfs_path.as_ref()) {
                materialize_private_file(src, dst)?;
            }
            Ok(())
        })();
        if let Err(copy_err) = copy_result {
            let _ = std::fs::remove_dir_all(&capture);
            return Err(self.with_resume_note(copy_err).await);
        }
        // The capture originals served their purpose: only the
        // staging clones commit into the fork slot.
        let _ = std::fs::remove_dir_all(&capture);
        self.resume()
            .await
            .map_err(|e| format!("fork resume source: {e}"))?;
        Ok(artifacts)
    }

    /// Best-effort resume that folds the outcome into `primary`:
    /// callers always learn whether the source VM is running again.
    async fn with_resume_note(&self, primary: String) -> String {
        match self.resume().await {
            Ok(()) => format!("{primary} (source resumed)"),
            Err(resume_err) => format!("{primary} (source resume also failed: {resume_err})"),
        }
    }
}

/// Fork-ready snapshot artifacts inside a staging directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkSnapshotArtifacts {
    pub snapshot_path: PathBuf,
    pub mem_path: PathBuf,
    /// Present exactly when the fork carries its own rootfs copy.
    pub rootfs_path: Option<PathBuf>,
    /// VM-generation correlation id minted with the fork (see
    /// [`fresh_vmgenid`]); `None` for legacy artifact sets.
    pub vmgenid: Option<String>,
}

/// Bound for one API response read (local UDS; milliseconds normally).
#[cfg(unix)]
const API_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Fail-closed caps: Firecracker answers tiny headers and small JSON
/// error bodies; anything larger is a runaway or hostile peer.
#[cfg(unix)]
const MAX_HEADER_BYTES: usize = 64 * 1024;
#[cfg(unix)]
const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Read one framed HTTP/1.1 response and return its status code.
/// Firecracker answers `Connection: keep-alive` and never closes, so
/// EOF-framed reads hang forever — frame on headers + Content-Length
/// instead, and never wait past the caller's timeout.
#[cfg(unix)]
async fn read_response_code(stream: &mut tokio::net::UnixStream) -> Result<u16, String> {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            return Err("firecracker closed connection mid-response".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_HEADER_BYTES {
            return Err("firecracker response headers too large".to_string());
        }
        if let Some(end) = find_headers_end(&buf) {
            break end;
        }
    };
    let code = parse_status_code(&buf[..head_end]);
    let mut body = buf[head_end..].to_vec();
    // A declared body is drained exactly; without Content-Length the
    // response is whatever already arrived (204s carry nothing) and
    // waiting longer would reintroduce the keep-alive hang.
    if let Some(len) = parse_content_length(&buf[..head_end])? {
        if len > MAX_BODY_BYTES {
            return Err("firecracker response body too large".to_string());
        }
        while body.len() < len {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| format!("read: {e}"))?;
            if n == 0 {
                return Err("firecracker truncated response body".to_string());
            }
            body.extend_from_slice(&chunk[..n]);
            if body.len() > MAX_BODY_BYTES {
                return Err("firecracker response body too large".to_string());
            }
        }
        body.truncate(len);
    }
    let _ = body;
    Ok(code)
}

/// Parsed HTTP/1 response head: status and optional body length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpResponseHead {
    pub status: u16,
    pub content_length: Option<usize>,
}

/// Split one buffered HTTP/1 response into status and
/// `Content-Length`. Incomplete headers and a malformed length
/// fail closed. Status `0` means the status line was unparseable.
pub fn parse_http_response_head(bytes: &[u8]) -> Result<HttpResponseHead, String> {
    let end = find_headers_end(bytes)
        .ok_or_else(|| "http response headers are incomplete".to_string())?;
    let head = &bytes[..end];
    Ok(HttpResponseHead {
        status: parse_status_code(head),
        content_length: parse_content_length(head)?,
    })
}

/// Offset just past the `\r\n\r\n` headers delimiter, if present.
fn find_headers_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

/// Status code from a response head; 0 when unparseable (fails the
/// caller's 2xx check loudly rather than panicking).
fn parse_status_code(head: &[u8]) -> u16 {
    let line = head.split(|b| *b == b'\n').next().unwrap_or(b"");
    let line = std::str::from_utf8(line).unwrap_or("");
    line.split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0)
}

/// Declared body length, if any. A malformed value fails closed:
/// without a trustworthy length there is no safe way to frame.
fn parse_content_length(head: &[u8]) -> Result<Option<usize>, String> {
    for raw in head.split(|b| *b == b'\n') {
        let line = std::str::from_utf8(raw).unwrap_or("").trim();
        let Some(value) = line
            .get(..15)
            .filter(|name| name.eq_ignore_ascii_case("content-length:"))
            .map(|_| &line[15..])
        else {
            continue;
        };
        let len: usize = value
            .trim()
            .parse()
            .map_err(|_| "firecracker sent malformed Content-Length".to_string())?;
        return Ok(Some(len));
    }
    Ok(None)
}

/// True when KVM is present and this process can open it read/write.
pub fn probe_kvm() -> bool {
    let path = Path::new("/dev/kvm");
    if !path.exists() {
        return false;
    }
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .is_ok()
}

/// MicroVM hypervisor backend selected for a launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HypervisorBackend {
    /// Firecracker over `/dev/kvm` (needs [`VmCapabilities::kvm`]).
    Firecracker,
    /// Cloud Hypervisor probe-only backend; launches stay fail-closed.
    CloudHypervisor,
    /// Windows Host Compute System probe-only backend; launches stay fail-closed.
    WindowsHcs,
    /// No hypervisor: microVM launches fail closed before spawn.
    #[default]
    Disabled,
}

/// Firecracker is the only launchable backend. Probe-only variants
/// fail closed with a descriptive error before any spawn.
pub fn require_launchable_backend(backend: HypervisorBackend) -> Result<(), String> {
    match backend {
        HypervisorBackend::Firecracker => Ok(()),
        HypervisorBackend::Disabled => {
            Err("microVM launch refused: hypervisor backend is disabled".to_string())
        }
        HypervisorBackend::CloudHypervisor => Err(
            "microVM launch refused: Cloud Hypervisor is probe-only and unsupported for launch"
                .to_string(),
        ),
        HypervisorBackend::WindowsHcs => Err(
            "microVM launch refused: Windows HCS is probe-only and unsupported for launch"
                .to_string(),
        ),
    }
}

/// Host virtualization capabilities for Tier-1 launches. Every
/// leg fails open to `false` off Linux or without the device —
/// probes never error, launches decide.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VmCapabilities {
    /// `/dev/kvm` opens read/write ([`probe_kvm`]).
    pub kvm: bool,
    /// A `userfaultfd` object can be created (lazy snapshots).
    pub userfaultfd: bool,
    /// `memfd_create` succeeds (anonymous snapshot backing).
    pub memfd: bool,
    /// The guest VMGenID device is expected (host correlation
    /// metadata; recorded, not emulated).
    pub vmgenid: bool,
    /// A `cloud-hypervisor` executable is on PATH and KVM is usable.
    pub cloud_hypervisor: bool,
    /// Windows `vmcompute.dll` exports `HcsEnumerateComputeSystems`.
    pub windows_hcs: bool,
}

/// Probe host virtualization capabilities. Linux tests each leg
/// live; other platforms report all `false` without errors.
pub fn probe_vm_capabilities() -> VmCapabilities {
    #[cfg(target_os = "linux")]
    {
        VmCapabilities {
            kvm: probe_kvm(),
            userfaultfd: probe_userfaultfd(),
            memfd: probe_memfd(),
            // Firecracker exposes no VMGenID device; the host
            // mints correlation ids (see `fresh_vmgenid`) that
            // travel in the reseed frame and fork artifacts.
            vmgenid: false,
            cloud_hypervisor: probe_cloud_hypervisor(),
            windows_hcs: false,
        }
    }
    #[cfg(windows)]
    {
        VmCapabilities {
            windows_hcs: probe_windows_hcs(),
            ..VmCapabilities::default()
        }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        VmCapabilities::default()
    }
}

/// True when both a Cloud Hypervisor binary and KVM are available.
pub fn probe_cloud_hypervisor_with(bin_found: bool, kvm_ok: bool) -> bool {
    bin_found && kvm_ok
}

/// Scan PATH for a regular executable named `cloud-hypervisor`.
pub fn probe_cloud_hypervisor() -> bool {
    #[cfg(target_os = "linux")]
    {
        probe_cloud_hypervisor_with(cloud_hypervisor_on_path(), probe_kvm())
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(target_os = "linux")]
fn cloud_hypervisor_on_path() -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join("cloud-hypervisor");
        let Ok(meta) = std::fs::symlink_metadata(&candidate) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o111 != 0 {
                return true;
            }
        }
    }
    false
}

/// True when Windows HCS exports `HcsEnumerateComputeSystems`.
pub fn probe_windows_hcs() -> bool {
    #[cfg(windows)]
    {
        probe_windows_hcs_live()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
fn probe_windows_hcs_live() -> bool {
    use std::sync::OnceLock;
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    static HCS_AVAILABLE: OnceLock<bool> = OnceLock::new();
    *HCS_AVAILABLE.get_or_init(|| {
        let wide: Vec<u16> = "vmcompute.dll\0".encode_utf16().collect();
        // SAFETY: System32-only search avoids CWD DLL hijacking;
        // handle is null-checked before resolving the symbol.
        let module = unsafe {
            LoadLibraryExW(
                wide.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return false;
        }
        let name = b"HcsEnumerateComputeSystems\0";
        // SAFETY: `module` is a live library handle; `name` is NUL-terminated.
        let proc = unsafe { GetProcAddress(module, name.as_ptr()) };
        proc.is_some()
    })
}

/// True when a `userfaultfd` object can be created
/// (`SYS_userfaultfd`, `O_CLOEXEC`). `EPERM` (locked-down
/// `unprivileged_userfaultfd`) and `ENOSYS` (old kernels) both
/// report incapable — the lazy loader maps them to its
/// [`LazyMemPolicy`] fallback instead.
#[cfg(target_os = "linux")]
pub fn probe_userfaultfd() -> bool {
    // SAFETY: direct syscall, no retained state; the fd (if any)
    // closes immediately.
    let fd = unsafe { libc::syscall(libc::SYS_userfaultfd, libc::O_CLOEXEC as libc::c_long) };
    if fd < 0 {
        return false;
    }
    // SAFETY: freshly returned owned fd.
    unsafe { libc::close(fd as libc::c_int) };
    true
}

/// No `userfaultfd` off Linux; always degrade.
#[cfg(not(target_os = "linux"))]
pub fn probe_userfaultfd() -> bool {
    false
}

/// True when `memfd_create` succeeds. Linux-only; elsewhere false.
#[cfg(target_os = "linux")]
fn probe_memfd() -> bool {
    use std::ffi::CString;
    let name = CString::new("runner-probe").expect("static name");
    // SAFETY: valid name pointer, close-on-exec anonymous file.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            name.as_ptr() as libc::c_long,
            libc::MFD_CLOEXEC as libc::c_long,
        )
    };
    if fd < 0 {
        return false;
    }
    // SAFETY: freshly returned owned fd.
    unsafe { libc::close(fd as libc::c_int) };
    true
}

/// Lazy snapshot-memory policy for [`open_restored_vm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LazyMemPolicy {
    /// Copy the golden `vm.mem` (historical behavior).
    #[default]
    Disabled,
    /// Serve lazily over `userfaultfd` when setup succeeds;
    /// fall back to the standard CoW `vm.mem` mapping on
    /// `EPERM`/`ENOSYS` (recording `fallback_reason`).
    PreferUffd,
    /// Serve lazily or refuse the restore fail-closed.
    RequireUffd,
}

/// Fault statistics from one lazy-memory handler.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UffdStats {
    /// Pages served from golden backing (`UFFDIO_COPY`).
    pub faults_served: u64,
    /// Zero pages served (`UFFDIO_ZEROPAGE`).
    pub zeropages_served: u64,
    /// Bytes mapped into the faulting region so far.
    pub bytes_mapped: u64,
    /// Why lazy setup fell back (or refused), if it did.
    pub fallback_reason: Option<String>,
    /// Last handler error, if the thread stopped early.
    pub error: Option<String>,
}

/// One served guest-memory region: fault addresses in
/// `[guest_base, guest_base + len)` map to
/// `backing[file_offset + (addr - guest_base) ..]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UffdRegion {
    /// Fault-address base (host virtual, in the faulting mm).
    pub guest_base: u64,
    /// Byte offset into the golden backing file.
    pub file_offset: u64,
    /// Region length in bytes.
    pub len: u64,
}

/// Magic heading every UFFD handler handshake (`"RUFFD001"`).
/// Runner-local fd-passing convention: the faulting side
/// connects to the handler UDS, passes its `userfaultfd` fd via
/// `SCM_RIGHTS`, and sends `magic + region-count + regions`
/// (all little-endian `u64`). Verify byte-compatibility
/// against a live Firecracker `Uffd` backend before relying on
/// cross-process restores; the in-process loader and the
/// synthetic-peer tests below prove the mechanism, not the
/// vendor handshake.
pub const UFFD_HANDSHAKE_MAGIC: u64 = 0x3130_3044_4646_5552;
/// Cap on regions per handshake (bounds the header parse).
pub const UFFD_HANDSHAKE_MAX_REGIONS: u64 = 16;

/// Parse a handshake header: `magic + count + count * {base,
/// offset, len}`. The `backing_len` bound keeps sparse tails
/// out of cross-process restores — guest RAM must be fully
/// backed, never silently zero-filled (the in-process mapping
/// documents its own sparse-tail rule separately).
pub fn parse_uffd_handshake(data: &[u8], backing_len: u64) -> Result<Vec<UffdRegion>, String> {
    if data.len() < 16 {
        return Err(format!(
            "uffd handshake carries {} bytes, need a 16-byte header",
            data.len()
        ));
    }
    let magic = u64::from_le_bytes(data[0..8].try_into().expect("sliced"));
    if magic != UFFD_HANDSHAKE_MAGIC {
        return Err("uffd handshake has a bad magic".to_string());
    }
    let count = u64::from_le_bytes(data[8..16].try_into().expect("sliced"));
    if count == 0 || count > UFFD_HANDSHAKE_MAX_REGIONS {
        return Err(format!(
            "uffd handshake wants {count} regions (1..={})",
            UFFD_HANDSHAKE_MAX_REGIONS
        ));
    }
    let want = 16usize + count as usize * 24;
    if data.len() != want {
        return Err(format!(
            "uffd handshake carries {} bytes for {count} regions, need {want}",
            data.len()
        ));
    }
    let mut regions = Vec::with_capacity(count as usize);
    for i in 0..count as usize {
        let off = 16 + i * 24;
        let load = |at: usize| u64::from_le_bytes(data[at..at + 8].try_into().expect("sliced"));
        let region = UffdRegion {
            guest_base: load(off),
            file_offset: load(off + 8),
            len: load(off + 16),
        };
        if region.len == 0 {
            return Err(format!("uffd region {i} has zero length"));
        }
        region
            .guest_base
            .checked_add(region.len)
            .ok_or_else(|| format!("uffd region {i} address range overflows"))?;
        let end = region
            .file_offset
            .checked_add(region.len)
            .ok_or_else(|| format!("uffd region {i} file range overflows"))?;
        if end > backing_len {
            return Err(format!(
                "uffd region {i} reaches past the {backing_len}-byte backing"
            ));
        }
        regions.push(region);
    }
    Ok(regions)
}

/// Outcome of [`prepare_lazy_mem`]: a live mapping when lazy
/// setup won, plus the stats (which carry `fallback_reason` on
/// eager fallback so callers can log why).
#[derive(Debug)]
pub struct LazyMemSetup {
    pub mapping: Option<LazyMemMapping>,
    pub stats: UffdStats,
}

/// Lazy-mapping setup failure: capability gaps fall back under
/// [`LazyMemPolicy::PreferUffd`], everything else fails closed.
#[derive(Debug)]
enum LazyMemError {
    /// Kernel facility missing (`EPERM`/`ENOSYS`, old kernels).
    Incapable(String),
    /// Bad inputs or host resources: never silently eager.
    /// Only the Linux UFFD backend constructs it; the
    /// non-Linux stub only reports [`LazyMemError::Incapable`].
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Fatal(String),
}

/// Fail-closed golden-backing check, shared by every host:
/// the backing must exist and must cover `len`, so a missing
/// or truncated snapshot refuses under both lazy policies on
/// Linux and on hosts without `userfaultfd` alike. The Linux
/// backend re-checks after mapping as TOCTOU defense.
fn validate_lazy_backing(backing_file: &Path, len: u64) -> Result<(), String> {
    let meta = std::fs::metadata(backing_file)
        .map_err(|err| format!("open lazy backing {}: {err}", backing_file.display()))?;
    if len > meta.len() {
        return Err(format!(
            "lazy length {len} exceeds the {}-byte golden backing",
            meta.len()
        ));
    }
    Ok(())
}

/// Prepare lazy snapshot memory under `policy`: `Disabled`
/// stays eager; `PreferUffd` serves lazily when setup succeeds
/// and falls back to the standard CoW `vm.mem` mapping on
/// capability gaps (recording `fallback_reason`); `RequireUffd`
/// refuses the restore fail-closed instead of falling back.
/// Both lazy policies validate the golden backing up front, so
/// missing or truncated snapshots refuse on every host.
pub fn prepare_lazy_mem(
    backing_file: &Path,
    len: u64,
    policy: LazyMemPolicy,
) -> Result<LazyMemSetup, String> {
    if len == 0 {
        return Err("lazy memory needs a nonzero length".to_string());
    }
    if policy == LazyMemPolicy::Disabled {
        return Ok(LazyMemSetup {
            mapping: None,
            stats: UffdStats::default(),
        });
    }
    validate_lazy_backing(backing_file, len)?;
    match try_spawn_lazy_mapping(backing_file, len) {
        Ok(mapping) => {
            let stats = mapping.stats();
            Ok(LazyMemSetup {
                mapping: Some(mapping),
                stats,
            })
        }
        Err(LazyMemError::Incapable(reason)) => {
            if policy == LazyMemPolicy::RequireUffd {
                return Err(format!("lazy memory required but unavailable: {reason}"));
            }
            Ok(LazyMemSetup {
                mapping: None,
                stats: UffdStats {
                    fallback_reason: Some(reason),
                    ..UffdStats::default()
                },
            })
        }
        Err(LazyMemError::Fatal(err)) => Err(err),
    }
}

#[cfg(not(target_os = "linux"))]
fn try_spawn_lazy_mapping(_backing_file: &Path, _len: u64) -> Result<LazyMemMapping, LazyMemError> {
    Err(LazyMemError::Incapable(
        "userfaultfd needs Linux".to_string(),
    ))
}

#[cfg(target_os = "linux")]
fn try_spawn_lazy_mapping(backing_file: &Path, len: u64) -> Result<LazyMemMapping, LazyMemError> {
    uffd_impl::try_spawn_mapping(backing_file, len)
}

/// In-process lazy snapshot memory: an anonymous `memfd_create`
/// file, `MAP_SHARED` into this process, registered with
/// `userfaultfd` (`UFFDIO_API` + `UFFDIO_REGISTER`), with a
/// background thread serving page faults from the golden
/// backing (`UFFDIO_COPY`) or zeros (`UFFDIO_ZEROPAGE`).
/// Dropping stops the thread, unmaps, and closes both fds.
///
/// Sparse-tail rule: reads past the golden backing serve as
/// zeros, so [`prepare_lazy_mem`] refuses lengths beyond the
/// backing fail-closed — only a sub-page rounding sliver may
/// zero-fill, never a truncated snapshot.
#[derive(Debug)]
pub struct LazyMemMapping {
    #[cfg(target_os = "linux")]
    inner: Box<uffd_impl::Mapping>,
    #[cfg(not(target_os = "linux"))]
    _private: (),
}

impl LazyMemMapping {
    /// Current fault statistics (cheap clone under a
    /// poison-tolerant lock).
    pub fn stats(&self) -> UffdStats {
        #[cfg(target_os = "linux")]
        {
            self.inner.stats()
        }
        #[cfg(not(target_os = "linux"))]
        {
            UffdStats::default()
        }
    }

    /// Base address of the served region.
    pub fn base_addr(&self) -> u64 {
        #[cfg(target_os = "linux")]
        {
            self.inner.base_addr()
        }
        #[cfg(not(target_os = "linux"))]
        {
            0
        }
    }

    /// Served length in bytes (page-rounded).
    pub fn len(&self) -> u64 {
        #[cfg(target_os = "linux")]
        {
            self.inner.len()
        }
        #[cfg(not(target_os = "linux"))]
        {
            0
        }
    }

    /// True when the region serves nothing (only the shell).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Linux `userfaultfd` engine. Every `unsafe` block names its
/// invariant; every kernel failure maps to [`LazyMemError`] (or
/// a fail-closed serve error) — the policy layer above decides
/// fallback vs refusal.
#[cfg(target_os = "linux")]
mod uffd_impl {
    use super::{LazyMemError, LazyMemMapping, UffdRegion, UffdStats};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;

    const UFFD_API: u64 = 0xAA;
    const UFFDIO_REGISTER_MODE_MISSING: u64 = 0x01;
    const UFFD_EVENT_PAGEFAULT: u8 = 0x12;
    /// `UFFDIO_REGISTER | UFFDIO_COPY | UFFDIO_ZEROPAGE` ioctl bits.
    const UFFD_REQUIRED_IOCTLS: u64 = (1 << 0) | (1 << 3) | (1 << 4);
    /// Serve granularity ceiling per fault (one host page).
    const POLL_TIMEOUT_MS: libc::c_int = 100;

    /// `_IOWR(0xAA, nr, size)` for `userfaultfd` ioctls.
    const fn uffd_iowr(nr: u64, size: usize) -> libc::c_ulong {
        ((3u64 << 30) | ((size as u64) << 16) | (0xAA << 8) | nr) as libc::c_ulong
    }

    #[repr(C)]
    struct UffdioApi {
        api: u64,
        features: u64,
        ioctls: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct UffdioRange {
        start: u64,
        len: u64,
    }

    #[repr(C)]
    struct UffdioRegister {
        range: UffdioRange,
        mode: u64,
        ioctls: u64,
    }

    #[repr(C)]
    struct UffdioCopy {
        dst: u64,
        src: u64,
        len: u64,
        mode: u64,
        copy: i64,
    }

    #[repr(C)]
    struct UffdioZeropage {
        range: UffdioRange,
        mode: u64,
        zeropage: i64,
    }

    pub(super) fn host_page_size() -> Result<u64, LazyMemError> {
        // SAFETY: pure sysconf query.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page <= 0 {
            return Err(LazyMemError::Fatal(
                "sysconf(_SC_PAGESIZE) failed".to_string(),
            ));
        }
        Ok(page as u64)
    }

    fn errno_name(errno: i32) -> String {
        if errno == libc::EPERM {
            "EPERM".to_string()
        } else if errno == libc::ENOSYS {
            "ENOSYS".to_string()
        } else {
            format!("errno {errno}")
        }
    }

    fn lock_stats(stats: &Mutex<UffdStats>) -> std::sync::MutexGuard<'_, UffdStats> {
        stats.lock().unwrap_or_else(|poison| poison.into_inner())
    }

    /// Read-only private mapping of the golden backing file.
    /// `Send + Sync`: the bytes are never mutated through this
    /// handle (the kernel writes fault copies elsewhere).
    #[derive(Debug)]
    pub(super) struct MmapReadOnly {
        ptr: *mut u8,
        len: usize,
        _file: std::fs::File,
    }

    // SAFETY: read-only mapping; no mutation through `ptr`.
    unsafe impl Send for MmapReadOnly {}
    // SAFETY: read-only mapping; no mutation through `ptr`.
    unsafe impl Sync for MmapReadOnly {}

    impl MmapReadOnly {
        pub(super) fn open(path: &std::path::Path) -> Result<Self, String> {
            let file = std::fs::File::open(path)
                .map_err(|e| format!("lazy backing {}: {e}", path.display()))?;
            let len = file
                .metadata()
                .map_err(|e| format!("lazy backing {}: {e}", path.display()))?
                .len();
            if len == 0 {
                return Err(format!("lazy backing {} is empty", path.display()));
            }
            if len > isize::MAX as u64 {
                return Err(format!(
                    "lazy backing {} is too large ({len} bytes)",
                    path.display()
                ));
            }
            // SAFETY:live borrowed fd, private read-only mapping.
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len as usize,
                    libc::PROT_READ,
                    libc::MAP_PRIVATE,
                    file.as_raw_fd(),
                    0,
                )
            };
            if ptr == libc::MAP_FAILED {
                return Err(format!(
                    "lazy backing {}: mmap: {}",
                    path.display(),
                    std::io::Error::last_os_error()
                ));
            }
            Ok(Self {
                ptr: ptr as *mut u8,
                len: len as usize,
                _file: file,
            })
        }

        pub(super) fn len(&self) -> u64 {
            self.len as u64
        }

        /// Whole backing as a byte slice.
        ///
        /// # Safety
        /// The mapping outlives the borrow (owned `File` + `Drop`
        /// unmap); callers must bound reads by [`len`](Self::len).
        unsafe fn as_slice(&self) -> &[u8] {
            // SAFETY: upheld by the caller bound.
            unsafe { std::slice::from_raw_parts(self.ptr as *const u8, self.len) }
        }
    }

    impl Drop for MmapReadOnly {
        fn drop(&mut self) {
            // SAFETY: the exact range this handle mapped.
            unsafe { libc::munmap(self.ptr as *mut libc::c_void, self.len) };
        }
    }

    /// Create a `userfaultfd` object. `EPERM`/`ENOSYS` report
    /// incapability (policy fallback); any other errno fails
    /// closed — an unexpected error must not silently degrade.
    pub(super) fn uffd_create() -> Result<OwnedFd, LazyMemError> {
        // SAFETY: direct syscall; the fd (if any) is owned below.
        let fd = unsafe { libc::syscall(libc::SYS_userfaultfd, libc::O_CLOEXEC as libc::c_long) };
        if fd < 0 {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            let reason = format!("userfaultfd: {}", errno_name(errno));
            if errno == libc::EPERM || errno == libc::ENOSYS {
                return Err(LazyMemError::Incapable(reason));
            }
            return Err(LazyMemError::Fatal(reason));
        }
        // SAFETY: freshly returned owned fd.
        Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
    }

    /// Run the `UFFDIO_API` handshake and require the
    /// register/copy/zeropage ioctls. Failures mean the kernel
    /// cannot serve — incapability, not a host fault.
    pub(super) fn uffd_api(uffd: &OwnedFd) -> Result<(), LazyMemError> {
        let mut api = UffdioApi {
            api: UFFD_API,
            features: 0,
            ioctls: 0,
        };
        // SAFETY: valid uffd fd, valid out-struct.
        let rc = unsafe {
            libc::ioctl(
                uffd.as_raw_fd(),
                uffd_iowr(0x3F, std::mem::size_of::<UffdioApi>()),
                &mut api,
            )
        };
        if rc != 0 {
            return Err(LazyMemError::Incapable(format!(
                "UFFDIO_API: {}",
                std::io::Error::last_os_error()
            )));
        }
        if api.ioctls & UFFD_REQUIRED_IOCTLS != UFFD_REQUIRED_IOCTLS {
            return Err(LazyMemError::Incapable(
                "kernel lacks UFFDIO_REGISTER/COPY/ZEROPAGE".to_string(),
            ));
        }
        Ok(())
    }

    /// Register `[start, start + len)` for missing-page faults.
    /// Failures (unaligned ranges, wrong mm state) report
    /// incapability: the kernel refused to serve this mapping.
    pub(super) fn uffd_register(uffd: &OwnedFd, start: u64, len: u64) -> Result<(), LazyMemError> {
        let mut reg = UffdioRegister {
            range: UffdioRange { start, len },
            mode: UFFDIO_REGISTER_MODE_MISSING,
            ioctls: 0,
        };
        // SAFETY: valid uffd fd, valid register struct.
        let rc = unsafe {
            libc::ioctl(
                uffd.as_raw_fd(),
                uffd_iowr(0x00, std::mem::size_of::<UffdioRegister>()),
                &mut reg,
            )
        };
        if rc != 0 {
            return Err(LazyMemError::Incapable(format!(
                "UFFDIO_REGISTER: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    /// Serve one faulting page: `UFFDIO_COPY` from `src` (which
    /// must hold `page` readable bytes) or `UFFDIO_ZEROPAGE`
    /// when `src` is `None`. Short copies fail closed.
    fn uffd_serve_page(
        uffd: libc::c_int,
        dst_page: u64,
        src: Option<*const u8>,
        page: u64,
    ) -> Result<bool, String> {
        if let Some(src) = src {
            let mut copy = UffdioCopy {
                dst: dst_page,
                src: src as u64,
                len: page,
                mode: 0,
                copy: 0,
            };
            // SAFETY: valid uffd fd; `src` holds `page` bytes
            // (upheld by the caller bounds); `dst_page` lies in
            // a registered range.
            let rc = unsafe {
                libc::ioctl(
                    uffd,
                    uffd_iowr(0x03, std::mem::size_of::<UffdioCopy>()),
                    &mut copy,
                )
            };
            if rc != 0 || copy.copy != page as i64 {
                return Err(format!("UFFDIO_COPY: {}", std::io::Error::last_os_error()));
            }
            return Ok(true);
        }
        let mut zero = UffdioZeropage {
            range: UffdioRange {
                start: dst_page,
                len: page,
            },
            mode: 0,
            zeropage: 0,
        };
        // SAFETY: valid uffd fd; `dst_page` lies in a registered range.
        let rc = unsafe {
            libc::ioctl(
                uffd,
                uffd_iowr(0x04, std::mem::size_of::<UffdioZeropage>()),
                &mut zero,
            )
        };
        if rc != 0 || zero.zeropage != page as i64 {
            return Err(format!(
                "UFFDIO_ZEROPAGE: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(false)
    }

    /// Fault-handler loop shared by the in-process mapping and
    /// the cross-process handshake server: poll the uffd fd,
    /// map each fault address into `regions`, and serve one
    /// page per fault from `backing` (zero-filling only the
    /// agreed sparse tail). Faults outside every region, short
    /// reads, and unexpected events fail closed.
    pub(super) fn serve_uffd_fd(
        uffd: libc::c_int,
        regions: &[UffdRegion],
        backing: &MmapReadOnly,
        stats: &Mutex<UffdStats>,
        stop: &AtomicBool,
        page: u64,
    ) -> Result<(), String> {
        // Region bases must be page-aligned or the aligned-down
        // fault page could precede the region (underflow).
        for (i, region) in regions.iter().enumerate() {
            if region.guest_base % page != 0 {
                return Err(format!("uffd region {i} base is not page-aligned"));
            }
        }
        let backing_len = backing.len();
        // SAFETY: reads below stay within `backing_len`.
        let bytes = unsafe { backing.as_slice() };
        let mut msg = [0u8; 32];
        while !stop.load(Ordering::Relaxed) {
            let mut pfd = libc::pollfd {
                fd: uffd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: valid one-entry poll set.
            let ready = unsafe { libc::poll(&mut pfd, 1, POLL_TIMEOUT_MS) };
            if ready < 0 {
                let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if errno == libc::EINTR {
                    continue;
                }
                return Err(format!("uffd poll: {}", errno_name(errno)));
            }
            if ready == 0 {
                continue;
            }
            // SAFETY: valid fd, valid 32-byte buffer.
            let n = unsafe { libc::read(uffd, msg.as_mut_ptr() as *mut libc::c_void, 32) };
            if n < 0 {
                let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if errno == libc::EINTR || errno == libc::EAGAIN {
                    continue;
                }
                return Err(format!("uffd read: {}", errno_name(errno)));
            }
            if n != 32 {
                return Err(format!("uffd short message ({n} bytes)"));
            }
            if msg[0] != UFFD_EVENT_PAGEFAULT {
                return Err(format!("unexpected uffd event {:#x}", msg[0]));
            }
            let addr = u64::from_le_bytes(msg[16..24].try_into().expect("sliced"));
            let region = regions
                .iter()
                .find(|r| addr >= r.guest_base && addr.wrapping_sub(r.guest_base) < r.len)
                .ok_or_else(|| format!("uffd fault {addr:#x} is outside served regions"))?;
            let fault_page = addr & !(page - 1);
            let page_off = fault_page - region.guest_base + region.file_offset;
            // Full page inside the backing: all-zero pages
            // take `UFFDIO_ZEROPAGE` (golden images are full of
            // them), the rest copy straight from the mapping.
            // Partial/overhanging tails stage through a zeroed
            // page so no uninitialized bytes ever reach the
            // guest, with the same zero fast path.
            let mut stage = Vec::new();
            let src = if page_off + page <= backing_len {
                let window = &bytes[page_off as usize..(page_off + page) as usize];
                if window.iter().all(|byte| *byte == 0) {
                    None
                } else {
                    // SAFETY: `page_off + page <= backing_len`.
                    Some(unsafe { bytes.as_ptr().add(page_off as usize) })
                }
            } else if page_off < backing_len {
                stage.resize(page as usize, 0u8);
                let have = (backing_len - page_off) as usize;
                stage[..have].copy_from_slice(&bytes[page_off as usize..]);
                if stage.iter().all(|byte| *byte == 0) {
                    None
                } else {
                    Some(stage.as_ptr())
                }
            } else {
                None
            };
            let copied = uffd_serve_page(uffd, fault_page, src, page)?;
            let mut stats = lock_stats(stats);
            if copied {
                stats.faults_served += 1;
            } else {
                stats.zeropages_served += 1;
            }
            stats.bytes_mapped += page;
        }
        Ok(())
    }

    /// Live in-process lazy mapping: the memfd file, the shared
    /// mapping, the uffd object, and the serving thread. Drop
    /// order stops the thread first so no fault outlives the
    /// unmap (a fault after unmap would be a use-after-free).
    #[derive(Debug)]
    pub(super) struct Mapping {
        base: u64,
        len: u64,
        map_ptr: *mut u8,
        _memfd: OwnedFd,
        _uffd: OwnedFd,
        stop: Arc<AtomicBool>,
        stats: Arc<Mutex<UffdStats>>,
        thread: Option<JoinHandle<()>>,
        _backing: Arc<MmapReadOnly>,
    }

    // SAFETY: the mapping/thread/stats move as one unit; the raw
    // pointer is only dereferenced by the faulting process.
    unsafe impl Send for Mapping {}

    impl Mapping {
        pub(super) fn stats(&self) -> UffdStats {
            lock_stats(&self.stats).clone()
        }

        pub(super) fn base_addr(&self) -> u64 {
            self.base
        }

        pub(super) fn len(&self) -> u64 {
            self.len
        }
    }

    impl Drop for Mapping {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
            // SAFETY: the exact range this handle mapped; the
            // serving thread is gone so no fault can race it.
            unsafe { libc::munmap(self.map_ptr as *mut libc::c_void, self.len as usize) };
        }
    }

    fn memfd_create(name: &std::ffi::CStr) -> Result<OwnedFd, String> {
        // SAFETY: valid name pointer, close-on-exec anonymous file.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                name.as_ptr() as libc::c_long,
                libc::MFD_CLOEXEC as libc::c_long,
            )
        };
        if fd < 0 {
            return Err(format!("memfd_create: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: freshly returned owned fd.
        Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
    }

    /// Build the in-process lazy mapping: capability checks
    /// (`userfaultfd` + `UFFDIO_API`) run before any resource is
    /// committed, so their failures leave nothing to clean up.
    pub(super) fn try_spawn_mapping(
        backing_file: &std::path::Path,
        len: u64,
    ) -> Result<LazyMemMapping, LazyMemError> {
        let backing = Arc::new(MmapReadOnly::open(backing_file).map_err(LazyMemError::Fatal)?);
        if len > backing.len() {
            return Err(LazyMemError::Fatal(format!(
                "lazy length {len} exceeds the {}-byte golden backing",
                backing.len()
            )));
        }
        let page = host_page_size()?;
        let map_len = len.next_multiple_of(page);
        let uffd = uffd_create()?;
        uffd_api(&uffd)?;
        let name = std::ffi::CString::new("runner-uffd").expect("static name");
        let memfd = memfd_create(&name).map_err(LazyMemError::Fatal)?;
        // SAFETY: valid owned fd, non-negative length.
        if unsafe { libc::ftruncate(memfd.as_raw_fd(), map_len as libc::off_t) } != 0 {
            return Err(LazyMemError::Fatal(format!(
                "memfd ftruncate: {}",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: valid fd/length; shared so the kernel faults
        // (not present pages) reach the handler.
        let map_ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                map_len as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                memfd.as_raw_fd(),
                0,
            )
        };
        if map_ptr == libc::MAP_FAILED {
            return Err(LazyMemError::Fatal(format!(
                "memfd mmap: {}",
                std::io::Error::last_os_error()
            )));
        }
        let base = map_ptr as u64;
        uffd_register(&uffd, base, map_len)?;
        let thread_uffd = uffd
            .try_clone()
            .map_err(|e| LazyMemError::Fatal(format!("uffd dup: {e}")))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(Mutex::new(UffdStats::default()));
        let regions = vec![UffdRegion {
            guest_base: base,
            file_offset: 0,
            len: map_len,
        }];
        let thread_backing = Arc::clone(&backing);
        let thread_stats = Arc::clone(&stats);
        let thread_stop = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("runner-uffd".to_string())
            .spawn(move || {
                let raw = thread_uffd.as_raw_fd();
                if let Err(err) = serve_uffd_fd(
                    raw,
                    &regions,
                    &thread_backing,
                    &thread_stats,
                    &thread_stop,
                    page,
                ) {
                    lock_stats(&thread_stats).error = Some(err);
                }
            })
            .map_err(|e| {
                // SAFETY: exact range just mapped; no thread serves it.
                unsafe { libc::munmap(map_ptr, map_len as usize) };
                LazyMemError::Fatal(format!("uffd handler spawn: {e}"))
            })?;
        Ok(LazyMemMapping {
            inner: Box::new(Mapping {
                base,
                len: map_len,
                map_ptr: map_ptr as *mut u8,
                _memfd: memfd,
                _uffd: uffd,
                stop,
                stats,
                thread: Some(thread),
                _backing: backing,
            }),
        })
    }

    /// One-shot cross-process UFFD handler: binds `uds_path`,
    /// accepts a single fd-passing handshake (see
    /// [`super::UFFD_HANDSHAKE_MAGIC`]), serves its faults from
    /// the golden backing, and exits. Dropping stops a pending
    /// accept and removes the socket.
    pub(super) struct HandshakeServer {
        path: std::path::PathBuf,
        stop: Arc<AtomicBool>,
        stats: Arc<Mutex<UffdStats>>,
        thread: Option<JoinHandle<()>>,
    }

    impl HandshakeServer {
        pub(super) fn stats(&self) -> UffdStats {
            lock_stats(&self.stats).clone()
        }
    }

    impl Drop for HandshakeServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
            let _ = std::fs::remove_file(&self.path);
        }
    }

    /// Budget for one handshake accept + fd/region transfer.
    const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

    pub(super) fn spawn_handshake_server(
        uds_path: &std::path::Path,
        backing_file: &std::path::Path,
    ) -> Result<HandshakeServer, String> {
        let backing = Arc::new(MmapReadOnly::open(backing_file)?);
        let page = host_page_size().map_err(|e| match e {
            LazyMemError::Incapable(reason) | LazyMemError::Fatal(reason) => reason,
        })?;
        let listener = std::os::unix::net::UnixListener::bind(uds_path)
            .map_err(|e| format!("uffd handshake bind {}: {e}", uds_path.display()))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("uffd handshake nonblocking: {e}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(Mutex::new(UffdStats::default()));
        let thread_stats = Arc::clone(&stats);
        let thread_stop = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("runner-uffd-handshake".to_string())
            .spawn(move || {
                if let Err(err) =
                    serve_handshake_once(&listener, &backing, &thread_stats, &thread_stop, page)
                {
                    lock_stats(&thread_stats).error = Some(err);
                }
            })
            .map_err(|e| format!("uffd handshake spawn: {e}"))?;
        Ok(HandshakeServer {
            path: uds_path.to_path_buf(),
            stop,
            stats,
            thread: Some(thread),
        })
    }

    /// Accept one connection and serve its handshake. Any
    /// failure fails the restore closed (recorded in stats):
    /// half-served guest memory is worse than none.
    fn serve_handshake_once(
        listener: &std::os::unix::net::UnixListener,
        backing: &MmapReadOnly,
        stats: &Mutex<UffdStats>,
        stop: &AtomicBool,
        page: u64,
    ) -> Result<(), String> {
        let deadline = std::time::Instant::now() + HANDSHAKE_TIMEOUT;
        let stream = loop {
            if stop.load(Ordering::Relaxed) {
                return Err("uffd handshake stopped".to_string());
            }
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= deadline {
                        return Err("uffd handshake accept timed out".to_string());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(e) => return Err(format!("uffd handshake accept: {e}")),
            }
        };
        stream
            .set_nonblocking(true)
            .map_err(|e| format!("uffd handshake stream: {e}"))?;
        let (uffd, regions) = recv_handshake_fd(&stream, backing.len())?;
        // `recv_handshake_fd` guarantees full backing coverage,
        // so the serve loop only sees in-range faults.
        serve_uffd_fd(uffd.as_raw_fd(), &regions, backing, stats, stop, page)
    }

    /// Receive one fd plus the region header over `stream`
    /// (nonblocking, poll-bounded by [`HANDSHAKE_TIMEOUT`]).
    /// Control and data may split across `recvmsg` calls; the fd
    /// is harvested whenever its control message lands.
    fn recv_handshake_fd(
        stream: &std::os::unix::net::UnixStream,
        backing_len: u64,
    ) -> Result<(OwnedFd, Vec<UffdRegion>), String> {
        use std::os::fd::AsRawFd;
        let fd = stream.as_raw_fd();
        let deadline = std::time::Instant::now() + HANDSHAKE_TIMEOUT;
        let mut data = Vec::new();
        let mut got_fd: Option<OwnedFd> = None;
        // Ancillary room for one fd (16 used on 64-bit).
        let mut control = [0u8; 64];
        while std::time::Instant::now() < deadline {
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: valid one-entry poll set.
            let ready = unsafe { libc::poll(&mut pfd, 1, 250) };
            if ready < 0 {
                let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if errno == libc::EINTR {
                    continue;
                }
                return Err(format!("uffd handshake poll: {}", errno_name(errno)));
            }
            if ready == 0 {
                continue;
            }
            let mut payload = [0u8; 1024];
            let mut iov = libc::iovec {
                iov_base: payload.as_mut_ptr() as *mut libc::c_void,
                iov_len: payload.len(),
            };
            let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
            hdr.msg_iov = &mut iov;
            hdr.msg_iovlen = 1;
            hdr.msg_control = control.as_mut_ptr() as *mut libc::c_void;
            hdr.msg_controllen = control.len();
            // SAFETY: valid stream fd, valid iovec + control space.
            let n = unsafe { libc::recvmsg(fd, &mut hdr, 0) };
            if n < 0 {
                let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if errno == libc::EINTR || errno == libc::EAGAIN {
                    continue;
                }
                return Err(format!("uffd handshake recv: {}", errno_name(errno)));
            }
            if n == 0 {
                return Err("uffd handshake peer closed".to_string());
            }
            data.extend_from_slice(&payload[..n as usize]);
            if got_fd.is_none() {
                // SAFETY: `hdr` just came back from `recvmsg`.
                let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&hdr) };
                while !cmsg.is_null() {
                    // SAFETY: `cmsg` walks kernel-written control data.
                    let (level, ctype, clen) = unsafe {
                        (
                            (*cmsg).cmsg_level,
                            (*cmsg).cmsg_type,
                            (*cmsg).cmsg_len as usize,
                        )
                    };
                    if level == libc::SOL_SOCKET
                        && ctype == libc::SCM_RIGHTS
                        && clen
                            >= unsafe { libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) }
                                as usize
                    {
                        // SAFETY: length-checked above; aligned copy.
                        let raw = unsafe {
                            let src = libc::CMSG_DATA(cmsg) as *const libc::c_int;
                            std::ptr::read_unaligned(src)
                        };
                        if raw >= 0 {
                            // SAFETY: fd just received via SCM_RIGHTS.
                            got_fd = Some(unsafe { OwnedFd::from_raw_fd(raw) });
                        }
                        break;
                    }
                    // SAFETY: same walk as above.
                    cmsg = unsafe { libc::CMSG_NXTHDR(&hdr, cmsg) };
                }
            }
            if data.len() > 16 + super::UFFD_HANDSHAKE_MAX_REGIONS as usize * 24 {
                return Err("uffd handshake header too large".to_string());
            }
            if data.len() >= 16 {
                let count = u64::from_le_bytes(data[8..16].try_into().expect("sliced"));
                if count == 0 || count > super::UFFD_HANDSHAKE_MAX_REGIONS {
                    return Err(format!(
                        "uffd handshake wants {count} regions (1..={})",
                        super::UFFD_HANDSHAKE_MAX_REGIONS
                    ));
                }
                let want = 16 + count as usize * 24;
                if data.len() >= want {
                    let regions = super::parse_uffd_handshake(&data[..want], backing_len)?;
                    let fd = got_fd.ok_or_else(|| "uffd handshake carried no fd".to_string())?;
                    return Ok((fd, regions));
                }
            }
        }
        Err("uffd handshake timed out".to_string())
    }
}

/// Wait for a UDS path to accept connections (readiness polling).
#[cfg(unix)]
pub async fn wait_for_socket(path: &Path, timeout: std::time::Duration) -> Result<(), String> {
    let deadline = std::time::Instant::now() + timeout;
    let mut pause = std::time::Duration::from_millis(1);
    loop {
        if tokio::net::UnixStream::connect(path).await.is_ok() {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!("timed out waiting for {}", path.display()));
        }
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(std::time::Duration::from_millis(10));
    }
}

/// Windows has no Unix domain sockets; readiness polling fails loudly.
#[cfg(windows)]
pub async fn wait_for_socket(_path: &Path, _timeout: std::time::Duration) -> Result<(), String> {
    eprintln!("[runner] unsupported on Windows: Tier-1 microVM (Firecracker)");
    Err("unsupported on Windows: Tier-1 microVM (Firecracker)".to_string())
}

/// Firecracker stdio: both streams share one sink file when a log
/// path is configured (it carries the guest serial console), else
/// both discard. Logging must never fail a launch, so file errors
/// fall back to discard with a loud note.
fn fc_stdio(path: Option<&std::path::Path>) -> (std::process::Stdio, std::process::Stdio) {
    use std::process::Stdio;
    let Some(path) = path else {
        return (Stdio::null(), Stdio::null());
    };
    let out = match std::fs::File::create(path) {
        Ok(out) => out,
        Err(e) => {
            eprintln!("runner: fc log unavailable ({e}); discarding console");
            return (Stdio::null(), Stdio::null());
        }
    };
    match out.try_clone() {
        Ok(err) => (Stdio::from(out), Stdio::from(err)),
        Err(e) => {
            eprintln!("runner: fc log clone failed ({e}); discarding console");
            (Stdio::null(), Stdio::null())
        }
    }
}

/// Private directory for one Firecracker process. Dropped after the
/// child so a live VM is not unlinked out from under the process.
#[derive(Debug)]
pub struct VmRunDir {
    path: PathBuf,
}

impl VmRunDir {
    /// Create a private directory under the process temp dir.
    pub fn create() -> Result<Self, String> {
        Self::create_in(&std::env::temp_dir())
    }

    /// Create `fc-<nonce>` under `root` on that volume. The leaf is
    /// an atomic `create_dir` (retried when the nonce collides). A
    /// symlink at `root` or at the new leaf is refused.
    pub fn create_in(root: &Path) -> Result<Self, String> {
        use rand::RngCore;
        refuse_symlink(root)?;
        std::fs::create_dir_all(root).map_err(|e| format!("microvm run root: {e}"))?;
        refuse_symlink(root)?;
        for _ in 0..4 {
            let mut nonce = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut nonce);
            let path = root.join(format!("fc-{}", hex_encode(&nonce)));
            refuse_symlink(&path)?;
            match std::fs::create_dir(&path) {
                Ok(()) => {
                    refuse_symlink(&path)?;
                    return Ok(Self { path });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(format!("microvm run dir: {err}")),
            }
        }
        Err("microvm run dir: nonce collision".to_string())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

impl Drop for VmRunDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Copy `src` onto `dst`. Probes the destination directory once.
/// The source bytes are never opened for write.
pub fn materialize_private_file(src: &Path, dst: &Path) -> Result<(), String> {
    materialize_private_file_with(src, dst, None)
}

/// Copy `src` onto `dst` using a capability already probed for the
/// destination directory. `None` probes that directory itself.
pub fn materialize_private_file_with(
    src: &Path,
    dst: &Path,
    cow: Option<&runner_core::fs::cow::CowCapability>,
) -> Result<(), String> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("microvm clone dir: {e}"))?;
        let probed = match cow {
            Some(capability) => Some(capability.clone()),
            None => probe_dest_cow(parent),
        };
        if let Some(runner_core::fs::cow::CowCapability::Native) = probed {
            return runner_core::fs::cow::cow_clone_file(src, dst)
                .map_err(|e| format!("microvm cow clone: {e}"));
        }
    }
    eprintln!("runner: CoW unavailable for {}; copying", dst.display());
    std::fs::copy(src, dst)
        .map(|_| ())
        .map_err(|e| format!("microvm copy {}: {e}", dst.display()))
}

#[cfg(test)]
thread_local! {
    /// `Some` while a test is counting probes on this thread.
    static DEST_COW_PROBES: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// One empirical CoW probe for a destination directory.
fn probe_dest_cow(dir: &Path) -> Option<runner_core::fs::cow::CowCapability> {
    #[cfg(test)]
    DEST_COW_PROBES.with(|probes| {
        if let Some(count) = probes.get() {
            probes.set(Some(count + 1));
        }
    });
    runner_core::fs::cow::probe_cow_capability(dir).ok()
}

/// Resolve a kernel path before Firecracker `chdir`s into the run
/// directory. Absolute paths pass through. Relative paths join the
/// process cwd.
pub fn absolute_kernel_path(path: &Path) -> Result<PathBuf, String> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let cwd = std::env::current_dir().map_err(|e| format!("microvm kernel cwd: {e}"))?;
    Ok(cwd.join(path))
}

/// MicroVM lifecycle supervisor: spawn, configure, start, stop, clean.
pub struct MicroVmSupervisor {
    config: MicroVmConfig,
    child: Option<tokio::process::Child>,
    /// Set when this process owns a private run directory.
    run_dir: Option<VmRunDir>,
    /// Persistent working directory (machine slots): used as the
    /// child cwd exactly like `run_dir` but never deleted, since
    /// the slot outlives the supervisor.
    persistent_dir: Option<PathBuf>,
    /// Lazy-memory handshake server for `Uffd` restores (Linux):
    /// held for the VM's lifetime so faults keep serving.
    #[cfg(target_os = "linux")]
    uffd_server: Option<uffd_impl::HandshakeServer>,
}

impl MicroVmSupervisor {
    pub fn new(config: MicroVmConfig) -> Self {
        Self {
            config,
            child: None,
            run_dir: None,
            persistent_dir: None,
            #[cfg(target_os = "linux")]
            uffd_server: None,
        }
    }

    /// Own `dir` and use it as Firecracker's working directory.
    pub fn with_run_dir(mut self, dir: VmRunDir) -> Self {
        self.run_dir = Some(dir);
        self
    }

    /// Use `dir` as Firecracker's working directory without taking
    /// ownership: the directory is never removed on drop. For
    /// persistent machine slots, where `rootfs.ext4` resolves
    /// relative to the slot.
    pub fn with_persistent_run_dir(mut self, dir: PathBuf) -> Self {
        self.persistent_dir = Some(dir);
        self
    }

    pub fn client(&self) -> FirecrackerClient {
        FirecrackerClient::new(self.config.socket_path.clone())
    }

    /// Lazy-memory fault statistics for a `Uffd` restore (`None`
    /// for file-backed restores and off Linux).
    pub fn uffd_stats(&self) -> Option<UffdStats> {
        #[cfg(target_os = "linux")]
        {
            self.uffd_server.as_ref().map(|server| server.stats())
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    /// Launch Firecracker, wait for the API socket, and configure
    /// machine/boot/rootfs/vsock. Fails gracefully (Err, never panic) without KVM
    /// or when the binary is missing.
    pub async fn launch(&mut self, firecracker_bin: &Path) -> Result<(), String> {
        validate_pre_spawn(&self.config, true)?;
        if !probe_kvm() {
            return Err("/dev/kvm unavailable: Tier-1 microVMs need KVM".to_string());
        }
        self.config.kernel_path = absolute_kernel_path(&self.config.kernel_path)?;
        let _ = std::fs::remove_file(&self.config.socket_path);
        let mut child = self.spawn_firecracker(firecracker_bin)?;
        if let Err(e) = self.pin_spawned_child(&child) {
            // Pinning failed after spawn: reap explicitly so no
            // orphaned child or zombie lingers past this error.
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(e);
        }
        // Fail fast if the process exits during socket wait.
        let socket_path = self.config.socket_path.clone();
        let ready =
            async { wait_for_socket(&socket_path, std::time::Duration::from_secs(10)).await };
        tokio::select! {
            result = ready => result?,
            status = child.wait() => {
                return Err(format!("firecracker exited during boot: {:?}", status.map(|s| s.code())));
            }
        }
        let client = self.client();
        client.set_machine_config(&self.config).await?;
        client
            .set_boot_source(&self.config.kernel_path, DEFAULT_BOOT_ARGS)
            .await?;
        client.set_rootfs(&self.config.rootfs_path).await?;
        client
            .set_vsock(self.config.vsock_cid, &self.config.vsock_path)
            .await?;
        client.start_instance().await?;
        self.child = Some(child);
        Ok(())
    }

    /// Spawn Firecracker in the run directory (when set) and load a
    /// snapshot. Does not configure boot or drives: those are inside
    /// the snapshot, with the root drive resolved as `rootfs.ext4`
    /// relative to the process cwd.
    pub async fn launch_restored(
        &mut self,
        firecracker_bin: &Path,
        snapshot_path: &Path,
        mem_file_path: &Path,
        vsock_uds_path: &Path,
    ) -> Result<(), String> {
        self.launch_restored_inner(
            firecracker_bin,
            snapshot_path,
            &MemBackend::File(mem_file_path),
            vsock_uds_path,
        )
        .await
    }

    /// Restore with lazily served memory (`backend_type: "Uffd"`):
    /// `server` is held for the VM's lifetime on success (and
    /// dropped, removing its socket, on failure). Linux only.
    #[cfg(target_os = "linux")]
    async fn launch_restored_uffd(
        &mut self,
        firecracker_bin: &Path,
        snapshot_path: &Path,
        handler_uds_path: &Path,
        vsock_uds_path: &Path,
        server: uffd_impl::HandshakeServer,
    ) -> Result<(), String> {
        let outcome = self
            .launch_restored_inner(
                firecracker_bin,
                snapshot_path,
                &MemBackend::Uffd(handler_uds_path),
                vsock_uds_path,
            )
            .await;
        if outcome.is_ok() {
            self.uffd_server = Some(server);
        }
        outcome
    }

    async fn launch_restored_inner(
        &mut self,
        firecracker_bin: &Path,
        snapshot_path: &Path,
        backend: &MemBackend<'_>,
        vsock_uds_path: &Path,
    ) -> Result<(), String> {
        validate_pre_spawn(&self.config, false)?;
        if !probe_kvm() {
            return Err("/dev/kvm unavailable: Tier-1 microVMs need KVM".to_string());
        }
        let _ = std::fs::remove_file(&self.config.socket_path);
        let mut child = self.spawn_firecracker(firecracker_bin)?;
        if let Err(e) = self.pin_spawned_child(&child) {
            // Pinning failed after spawn: reap explicitly so no
            // orphaned child or zombie lingers past this error.
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(e);
        }
        let socket_path = self.config.socket_path.clone();
        let ready =
            async { wait_for_socket(&socket_path, std::time::Duration::from_secs(10)).await };
        tokio::select! {
            result = ready => result?,
            status = child.wait() => {
                return Err(format!(
                    "firecracker exited during restore: {:?}",
                    status.map(|s| s.code())
                ));
            }
        }
        match backend {
            MemBackend::File(mem_file_path) => {
                self.client()
                    .load_snapshot(snapshot_path, mem_file_path, vsock_uds_path, true)
                    .await?;
            }
            MemBackend::Uffd(handler_uds_path) => {
                self.client()
                    .load_snapshot_uffd(snapshot_path, handler_uds_path, vsock_uds_path, true)
                    .await?;
            }
        }
        // Every restore is a new VM generation: reseed the guest
        // CRNG before any user command runs. The dial mirrors the
        // exec path's assumption (a resumed golden agent redials),
        // and a reseed failure reaps the child fail-closed —
        // unreseeded clones must never serve.
        let resume = fresh_post_resume();
        if let Err(err) =
            crate::vsock::send_post_resume(vsock_uds_path, &resume, POST_RESUME_TIMEOUT).await
        {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(format!("post_resume reseed: {err}"));
        }
        self.child = Some(child);
        Ok(())
    }

    /// Pin the freshly spawned Firecracker child to the
    /// configured vCPUs (threads inherit the process mask).
    /// Validation ran pre-spawn; this is pid lookup plus the
    /// affinity call. Callers reap the child on error.
    fn pin_spawned_child(&self, child: &tokio::process::Child) -> Result<(), String> {
        if self.config.vcpu_pin_cpus.is_empty() {
            return Ok(());
        }
        let pid = child
            .id()
            .ok_or_else(|| "firecracker child has no pid yet".to_string())?;
        pin_process_cpus(pid, &self.config.vcpu_pin_cpus)
    }

    fn spawn_firecracker(&self, firecracker_bin: &Path) -> Result<tokio::process::Child, String> {
        let (log_out, log_err) = fc_stdio(self.config.fc_log_path.as_deref());
        let mut cmd = tokio::process::Command::new(firecracker_bin);
        cmd.arg("--api-sock")
            .arg(&self.config.socket_path)
            .stdin(std::process::Stdio::null())
            .stdout(log_out)
            .stderr(log_err)
            .kill_on_drop(true);
        if let Some(dir) = &self.run_dir {
            cmd.current_dir(dir.path());
        } else if let Some(dir) = &self.persistent_dir {
            cmd.current_dir(dir);
        }
        let child = cmd.spawn().map_err(|e| format!("firecracker spawn: {e}"))?;
        // Best-effort OOM shield for the VMM: the kernel must
        // rather kill a runaway guest payload than the
        // hypervisor holding the vsock channel.
        if let Some(pid) = child.id() {
            let _ = set_oom_score_adj_for_pid(pid, -1000);
        }
        Ok(child)
    }

    /// Graceful stop (CtrlAltDel + SIGKILL fallback) and socket cleanup.
    pub async fn shutdown(&mut self) {
        let _ = self.client().send_ctrl_alt_del().await;
        if let Some(mut child) = self.child.take() {
            tokio::select! {
                _ = child.wait() => {},
                _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {
                    child.kill().await.ok();
                }
            }
        }
        let _ = std::fs::remove_file(&self.config.socket_path);
        // Drop the run directory only after the process is gone.
        self.run_dir.take();
    }
}

const SNAPSHOT_COMPLETE: &str = ".complete";

/// Abandoned capture directories older than this are removed on the
/// next publish. A live capture refreshes the directory mtime when
/// it creates entries, so this stays well above a normal snapshot.
pub const STALE_SNAPSHOT_GRACE: std::time::Duration = std::time::Duration::from_secs(30 * 60);

/// Content-addressed Firecracker golden snapshots. The key is the
/// SHA-256 of the kernel bytes, the rootfs bytes, the host arch, and
/// the guest warmup sentinel, so an image change cannot reuse a
/// stale snapshot.
pub struct MicrovmSnapshotCache {
    root: PathBuf,
}

impl MicrovmSnapshotCache {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// Default store: `$XDG_CACHE_HOME/runner/microvm-snapshots`, else
    /// `~/.cache/runner/microvm-snapshots`.
    pub fn default_dir() -> PathBuf {
        if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|dir| !dir.is_empty()) {
            return PathBuf::from(xdg).join("runner").join("microvm-snapshots");
        }
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            return PathBuf::from(home)
                .join(".cache")
                .join("runner")
                .join("microvm-snapshots");
        }
        PathBuf::from(".runner-microvm-snapshots")
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Hash kernel and rootfs contents. A changed byte changes the key.
    pub fn key_for(kernel: &Path, rootfs: &Path) -> Result<String, String> {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hash_file(&mut hasher, kernel)?;
        hash_file(&mut hasher, rootfs)?;
        hasher.update(std::env::consts::ARCH.as_bytes());
        hasher.update(b"\0");
        hasher.update(runner_guest_agent::SNAPSHOT_WARMUP_SENTINEL.as_bytes());
        Ok(format!("{:x}", hasher.finalize()))
    }

    fn slot(&self, key: &str) -> Result<PathBuf, String> {
        if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("microvm snapshot key is not hex: {key}"));
        }
        let dir = self.root.join(key);
        refuse_symlink(&self.root)?;
        refuse_symlink(&dir)?;
        Ok(dir)
    }

    pub fn is_complete(&self, key: &str) -> bool {
        self.slot(key)
            .map(|dir| {
                let marker = dir.join(SNAPSHOT_COMPLETE);
                marker.is_file() && !is_symlink(&marker)
            })
            .unwrap_or(false)
    }

    pub fn snapshot_file(&self, key: &str) -> Result<PathBuf, String> {
        Ok(self.slot(key)?.join("snapshot.json"))
    }

    pub fn mem_file(&self, key: &str) -> Result<PathBuf, String> {
        Ok(self.slot(key)?.join("vm.mem"))
    }

    pub fn rootfs_file(&self, key: &str) -> Result<PathBuf, String> {
        Ok(self.slot(key)?.join(RELATIVE_ROOTFS))
    }

    /// Fresh staging directory `.{key}.tmp.{pid}.{nonce}`. `None`
    /// when the snapshot is already complete. Abandoned staging
    /// directories older than [`STALE_SNAPSHOT_GRACE`] are removed
    /// first so a killed capture cannot wedge the next one.
    pub fn begin_publish(&self, key: &str) -> Result<Option<PathBuf>, String> {
        use rand::RngCore;
        self.slot(key)?;
        if self.is_complete(key) {
            return Ok(None);
        }
        std::fs::create_dir_all(&self.root).map_err(|e| format!("microvm snapshot root: {e}"))?;
        refuse_symlink(&self.root)?;
        self.reap_stale_staging()?;
        if self.is_complete(key) {
            return Ok(None);
        }
        let mut nonce = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let staging = self.root.join(format!(
            ".{key}.tmp.{}.{}",
            std::process::id(),
            hex_encode(&nonce)
        ));
        refuse_symlink(&staging)?;
        match std::fs::create_dir(&staging) {
            Ok(()) => Ok(Some(staging)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Err(format!(
                "microvm snapshot staging collided: {}",
                staging.display()
            )),
            Err(err) => Err(format!("microvm snapshot staging: {err}")),
        }
    }

    /// Delete staging directories whose mtime is older than
    /// [`STALE_SNAPSHOT_GRACE`]. Symlinks are unlinked, not followed.
    fn reap_stale_staging(&self) -> Result<(), String> {
        let entries = match std::fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(format!("microvm snapshot reap: {err}")),
        };
        let cutoff = std::time::SystemTime::now()
            .checked_sub(STALE_SNAPSHOT_GRACE)
            .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if !is_staging_name(name) {
                continue;
            }
            let path = entry.path();
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(_) => continue,
            };
            if meta.file_type().is_symlink() {
                let _ = std::fs::remove_file(&path);
                continue;
            }
            if !meta.is_dir() {
                continue;
            }
            let modified = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            if modified <= cutoff {
                let _ = std::fs::remove_dir_all(&path);
            }
        }
        Ok(())
    }

    /// Publish `staging` under `key`. `.complete` must already exist
    /// inside staging so a crash cannot expose a partial tree.
    pub fn commit_publish(&self, key: &str, staging: &Path) -> Result<PathBuf, String> {
        let marker = staging.join(SNAPSHOT_COMPLETE);
        if !marker.is_file() {
            return Err("microvm snapshot staging is missing .complete".to_string());
        }
        let dest = self.slot(key)?;
        std::fs::rename(staging, &dest).map_err(|e| format!("microvm snapshot publish: {e}"))?;
        Ok(dest)
    }

    pub fn abandon(&self, staging: &Path) {
        let _ = std::fs::remove_dir_all(staging);
    }
}

/// `.{64 hex}.tmp` (legacy) or `.{64 hex}.tmp.{pid}.{nonce}`.
fn is_staging_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix('.') else {
        return false;
    };
    let Some((key, tail)) = rest.split_once(".tmp") else {
        return false;
    };
    key.len() == 64
        && key.bytes().all(|byte| byte.is_ascii_hexdigit())
        && (tail.is_empty() || tail.starts_with('.'))
}

fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
}

fn refuse_symlink(path: &Path) -> Result<(), String> {
    if is_symlink(path) {
        return Err(format!(
            "microvm snapshot path is a symlink, refusing: {}",
            path.display()
        ));
    }
    Ok(())
}

fn hash_file(hasher: &mut sha2::Sha256, path: &Path) -> Result<(), String> {
    use sha2::Digest;
    let mut file = std::fs::File::open(path)
        .map_err(|e| format!("microvm snapshot hash {}: {e}", path.display()))?;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = std::io::Read::read(&mut file, &mut buf)
            .map_err(|e| format!("microvm snapshot hash {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(())
}

/// `true` when a snapshot load error should fall back to cold boot.
/// Every load or capture failure qualifies: a bad snapshot must not
/// fail a job that can still boot.
pub fn cold_boot_after_snapshot_error(err: &str) -> bool {
    !err.is_empty()
}

/// Boot a private VM, accept only the warmup sentinel, and publish a
/// golden snapshot. The user command is not run here.
pub async fn capture_golden_snapshot(
    cache: &MicrovmSnapshotCache,
    key: &str,
    kernel: &Path,
    rootfs_image: &Path,
    firecracker_bin: &Path,
) -> Result<(), String> {
    let Some(staging) = cache.begin_publish(key)? else {
        return Ok(());
    };
    if let Err(err) = capture_into(kernel, rootfs_image, firecracker_bin, &staging).await {
        cache.abandon(&staging);
        return Err(err);
    }
    if let Err(err) = cache.commit_publish(key, &staging) {
        cache.abandon(&staging);
        return Err(err);
    }
    Ok(())
}

async fn capture_into(
    kernel: &Path,
    rootfs_image: &Path,
    firecracker_bin: &Path,
    staging: &Path,
) -> Result<(), String> {
    let kernel = absolute_kernel_path(kernel)?;
    let run = VmRunDir::create()?;
    let rootfs = run.path().join(RELATIVE_ROOTFS);
    let vsock = run.path().join(RELATIVE_VSOCK);
    materialize_private_file(rootfs_image, &rootfs)?;
    let config = MicroVmConfig::new(
        run.path().join("api.sock"),
        kernel,
        PathBuf::from(RELATIVE_ROOTFS),
        PathBuf::from(RELATIVE_VSOCK),
    );
    let mut supervisor = MicroVmSupervisor::new(config).with_run_dir(run);
    let launched = supervisor.launch(firecracker_bin).await;
    if let Err(err) = launched {
        supervisor.shutdown().await;
        return Err(err);
    }
    let request = runner_guest_agent::ExecRequest {
        pty: None,
        stdin_b64: None,
        argv: vec![runner_guest_agent::SNAPSHOT_WARMUP_SENTINEL.to_string()],
        cwd: "/".to_string(),
        env: Vec::new(),
        timeout_secs: 30,
        entropy_seed_b64: None,
        instance_hostname: None,
        keep_alive: None,
        services: Vec::new(),
        stream_stdin: None,
        secret_proxy: None,
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = crate::vsock::dispatch(
        &vsock,
        &request,
        std::time::Duration::from_secs(30),
        &mut stdout,
        &mut stderr,
    )
    .await;
    let code = match code {
        Ok(code) => code,
        Err(err) => {
            supervisor.shutdown().await;
            return Err(err);
        }
    };
    if code != 0 {
        supervisor.shutdown().await;
        return Err(format!("snapshot warmup exited {code}"));
    }
    if let Err(err) = supervisor.client().patch_vm_state("Paused").await {
        supervisor.shutdown().await;
        return Err(err);
    }
    let snapshot = staging.join("snapshot.json");
    let mem = staging.join("vm.mem");
    if let Err(err) = supervisor.client().create_snapshot(&snapshot, &mem).await {
        supervisor.shutdown().await;
        return Err(err);
    }
    if let Err(err) = materialize_private_file(&rootfs, &staging.join(RELATIVE_ROOTFS)) {
        supervisor.shutdown().await;
        return Err(err);
    }
    if let Err(err) = std::fs::write(staging.join(SNAPSHOT_COMPLETE), b"ok") {
        supervisor.shutdown().await;
        return Err(format!("microvm snapshot marker: {err}"));
    }
    supervisor.shutdown().await;
    Ok(())
}

/// CoW the golden drive and memory into a fresh run directory and
/// load the snapshot. The returned vsock path is absolute so the
/// host listener does not depend on process cwd.
pub async fn open_restored_vm(
    cache: &MicrovmSnapshotCache,
    key: &str,
    kernel: &Path,
    firecracker_bin: &Path,
) -> Result<(MicroVmSupervisor, PathBuf), String> {
    // Eager `vm.mem` copies until a live Firecracker `Uffd`
    // backend verifies the handshake byte-compatibility (see
    // `UFFD_HANDSHAKE_MAGIC`).
    open_restored_vm_with_policy(cache, key, kernel, firecracker_bin, LazyMemPolicy::Disabled).await
}

/// Restore a golden snapshot under `policy`: `Disabled` copies
/// the golden `vm.mem` (historical behavior); `PreferUffd`
/// serves it lazily when the handshake server starts and falls
/// back to the copy otherwise; `RequireUffd` refuses the
/// restore fail-closed instead of falling back.
pub async fn open_restored_vm_with_policy(
    cache: &MicrovmSnapshotCache,
    key: &str,
    kernel: &Path,
    firecracker_bin: &Path,
    policy: LazyMemPolicy,
) -> Result<(MicroVmSupervisor, PathBuf), String> {
    // Fail fast before touching the cache: a required facility
    // that cannot exist here refuses immediately.
    #[cfg(target_os = "linux")]
    if policy == LazyMemPolicy::RequireUffd && !probe_userfaultfd() {
        return Err(
            "lazy memory required but unavailable: userfaultfd cannot be created".to_string(),
        );
    }
    #[cfg(not(target_os = "linux"))]
    if policy == LazyMemPolicy::RequireUffd {
        return Err("lazy memory required but unavailable: userfaultfd needs Linux".to_string());
    }
    let runs = cache.root().join(".runs");
    let run = match VmRunDir::create_in(&runs) {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("runner: microvm run dir on snapshot volume failed ({err}); using temp");
            VmRunDir::create()?
        }
    };
    let rootfs = run.path().join(RELATIVE_ROOTFS);
    let mem = run.path().join("vm.mem");
    let vsock = run.path().join(RELATIVE_VSOCK);
    let cow = probe_dest_cow(run.path());
    materialize_private_file_with(&cache.rootfs_file(key)?, &rootfs, cow.as_ref())?;
    let config = MicroVmConfig::new(
        run.path().join("api.sock"),
        kernel.to_path_buf(),
        PathBuf::from(RELATIVE_ROOTFS),
        PathBuf::from(RELATIVE_VSOCK),
    );
    let mut supervisor = MicroVmSupervisor::new(config).with_run_dir(run);
    // Lazy attempt (Linux): no `vm.mem` copy is staged — the
    // server faults pages straight from the golden backing.
    #[cfg(target_os = "linux")]
    if policy != LazyMemPolicy::Disabled {
        let handshake = supervisor
            .run_dir
            .as_ref()
            .map(|dir| dir.path().join("uffd.sock"))
            .expect("run dir just attached");
        match uffd_impl::spawn_handshake_server(&handshake, &cache.mem_file(key)?) {
            Ok(server) => {
                let snapshot = cache.snapshot_file(key)?;
                if let Err(err) = supervisor
                    .launch_restored_uffd(firecracker_bin, &snapshot, &handshake, &vsock, server)
                    .await
                {
                    supervisor.shutdown().await;
                    return Err(err);
                }
                return Ok((supervisor, vsock));
            }
            Err(err) => {
                if policy == LazyMemPolicy::RequireUffd {
                    supervisor.shutdown().await;
                    return Err(format!("lazy memory required but unavailable: {err}"));
                }
                eprintln!("runner: uffd restore unavailable ({err}); using CoW vm.mem");
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    if policy != LazyMemPolicy::Disabled {
        eprintln!("runner: uffd restore unavailable (userfaultfd needs Linux); using CoW vm.mem");
    }
    materialize_private_file_with(&cache.mem_file(key)?, &mem, cow.as_ref())?;
    if let Err(err) = supervisor
        .launch_restored(firecracker_bin, &cache.snapshot_file(key)?, &mem, &vsock)
        .await
    {
        supervisor.shutdown().await;
        return Err(err);
    }
    Ok((supervisor, vsock))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_shapes_match_firecracker_api() {
        let boot = boot_source_payload(Path::new("/k/vmlinux"), "console=ttyS0");
        assert_eq!(boot["kernel_image_path"], "/k/vmlinux");
        let drive = drive_payload(Path::new("/r/rootfs.ext4"));
        assert_eq!(drive["drive_id"], "rootfs");
        assert_eq!(drive["is_root_device"], true);
        let vsock = vsock_payload(3, Path::new("/tmp/v.sock"));
        assert_eq!(vsock["guest_cid"], 3);
        assert_eq!(
            action_payload("InstanceStart")["action_type"],
            "InstanceStart"
        );
        let paused = vm_state_payload("Paused");
        assert_eq!(paused["state"], "Paused");
        assert!(paused.get("drive_overrides").is_none());
        let created =
            snapshot_create_payload(Path::new("/snap/vm.json"), Path::new("/snap/vm.mem"));
        assert_eq!(created["snapshot_type"], "Full");
        assert_eq!(created["snapshot_path"], "/snap/vm.json");
        assert_eq!(created["mem_file_path"], "/snap/vm.mem");
        let loaded = snapshot_load_payload(
            Path::new("/snap/vm.json"),
            Path::new("/run/vm.mem"),
            Path::new("/run/v.sock"),
            true,
        );
        assert_eq!(loaded["resume_vm"], true);
        assert_eq!(loaded["mem_backend"]["backend_type"], "File");
        assert_eq!(loaded["mem_backend"]["backend_path"], "/run/vm.mem");
        assert_eq!(loaded["vsock_override"]["uds_path"], "/run/v.sock");
        assert!(loaded.get("drive_overrides").is_none());
    }

    #[test]
    fn uffd_payload_shape_matches_firecracker_api() {
        let loaded = snapshot_load_payload_uffd(
            Path::new("/snap/vm.json"),
            Path::new("/run/uffd.sock"),
            Path::new("/run/v.sock"),
            true,
        );
        assert_eq!(loaded["resume_vm"], true);
        assert_eq!(loaded["mem_backend"]["backend_type"], "Uffd");
        assert_eq!(loaded["mem_backend"]["backend_path"], "/run/uffd.sock");
        assert_eq!(loaded["vsock_override"]["uds_path"], "/run/v.sock");
        assert!(loaded.get("drive_overrides").is_none());
        assert!(matches!(
            MemBackend::File(Path::new("/run/vm.mem")),
            MemBackend::File(_)
        ));
    }

    #[test]
    fn vm_capabilities_probe_consistently_without_panic() {
        let caps = probe_vm_capabilities();
        assert_eq!(caps.kvm, probe_kvm());
        assert_eq!(caps.userfaultfd, probe_userfaultfd());
        assert!(!caps.vmgenid);
        assert_eq!(HypervisorBackend::default(), HypervisorBackend::Disabled);
        assert!(!VmCapabilities::default().cloud_hypervisor);
        assert!(!VmCapabilities::default().windows_hcs);
        assert_eq!(caps.cloud_hypervisor, probe_cloud_hypervisor());
        assert_eq!(caps.windows_hcs, probe_windows_hcs());
        #[cfg(not(any(target_os = "linux", windows)))]
        assert_eq!(caps, VmCapabilities::default());
    }

    #[test]
    fn cloud_hypervisor_probe_truth_table_and_backends_fail_closed() {
        assert!(!probe_cloud_hypervisor_with(false, false));
        assert!(!probe_cloud_hypervisor_with(true, false));
        assert!(!probe_cloud_hypervisor_with(false, true));
        assert!(probe_cloud_hypervisor_with(true, true));
        assert!(require_launchable_backend(HypervisorBackend::Firecracker).is_ok());
        let cloud = require_launchable_backend(HypervisorBackend::CloudHypervisor).unwrap_err();
        assert!(cloud.contains("Cloud Hypervisor"), "{cloud}");
        assert!(cloud.contains("probe-only"), "{cloud}");
        let hcs = require_launchable_backend(HypervisorBackend::WindowsHcs).unwrap_err();
        assert!(hcs.contains("Windows HCS"), "{hcs}");
        assert!(hcs.contains("probe-only"), "{hcs}");
        assert!(require_launchable_backend(HypervisorBackend::Disabled).is_err());
    }

    #[test]
    fn fresh_vmgenid_and_resume_have_valid_shapes() {
        let first = fresh_vmgenid();
        let second = fresh_vmgenid();
        assert_ne!(first, second);
        runner_guest_agent::validate_vmgenid(&first).unwrap();
        assert_eq!(first.len(), 36);
        let resume = fresh_post_resume();
        assert_eq!(resume.kind, runner_guest_agent::POST_RESUME_KIND);
        assert!(resume.resumed_at_unix > 0);
        let seed = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &resume.entropy_seed_b64,
        )
        .unwrap();
        assert_eq!(seed.len(), 32);
        runner_guest_agent::validate_vmgenid(resume.vmgenid.as_deref().unwrap()).unwrap();
        let line = runner_guest_agent::encode_line(&resume).unwrap();
        assert!(runner_guest_agent::is_post_resume_hello(&line));
        assert_eq!(
            runner_guest_agent::decode_post_resume(&line).unwrap(),
            resume
        );
    }

    #[test]
    fn oom_score_adj_policy_is_best_effort_with_range_gate() {
        assert!(set_oom_score_adj(0).is_ok());
        assert!(set_oom_score_adj(1001).is_err());
        assert!(set_oom_score_adj(-1001).is_err());
        // A dead pid has nothing to protect (NotFound ignored).
        assert!(set_oom_score_adj_for_pid(u32::MAX, 0).is_ok());
        assert!(set_oom_score_adj_for_pid(u32::MAX, 1001).is_err());
    }

    #[test]
    fn wipe_on_fork_marks_without_clobbering() {
        let mut secret = vec![0x5Au8; 64];
        // SAFETY: heap allocation, exact length, writable.
        unsafe { mark_wipe_on_fork(secret.as_mut_ptr(), secret.len()) };
        assert!(secret.iter().all(|byte| *byte == 0x5A));
        // SAFETY: null/empty ranges return without a syscall.
        unsafe { mark_wipe_on_fork(std::ptr::null_mut(), 0) };
    }

    #[test]
    fn fork_artifacts_carry_optional_vmgenid() {
        let legacy = ForkSnapshotArtifacts {
            snapshot_path: PathBuf::from("s"),
            mem_path: PathBuf::from("m"),
            rootfs_path: None,
            vmgenid: None,
        };
        let minted = ForkSnapshotArtifacts {
            vmgenid: Some(fresh_vmgenid()),
            ..legacy.clone()
        };
        assert_ne!(legacy, minted);
        assert!(format!("{minted:?}").contains("vmgenid"));
    }

    fn handshake_header(regions: &[(u64, u64, u64)]) -> Vec<u8> {
        let mut header = Vec::new();
        header.extend_from_slice(&UFFD_HANDSHAKE_MAGIC.to_le_bytes());
        header.extend_from_slice(&(regions.len() as u64).to_le_bytes());
        for (base, offset, len) in regions {
            header.extend_from_slice(&base.to_le_bytes());
            header.extend_from_slice(&offset.to_le_bytes());
            header.extend_from_slice(&len.to_le_bytes());
        }
        header
    }

    #[test]
    fn uffd_handshake_parse_table() {
        let one = handshake_header(&[(0x1000, 0, 0x2000)]);
        let regions = parse_uffd_handshake(&one, 0x2000).unwrap();
        assert_eq!(
            regions,
            vec![UffdRegion {
                guest_base: 0x1000,
                file_offset: 0,
                len: 0x2000,
            }]
        );
        let two = handshake_header(&[(0x1000, 0, 0x1000), (0x3000, 0x1000, 0x1000)]);
        assert_eq!(parse_uffd_handshake(&two, 0x2000).unwrap().len(), 2);
        // Short header.
        assert!(parse_uffd_handshake(&[0u8; 15], 0x2000).is_err());
        // Bad magic.
        let mut bad_magic = one.clone();
        bad_magic[0] ^= 0xff;
        let err = parse_uffd_handshake(&bad_magic, 0x2000).unwrap_err();
        assert!(err.contains("magic"), "{err}");
        // Zero and over-max counts.
        let err = parse_uffd_handshake(&handshake_header(&[]), 0x2000).unwrap_err();
        assert!(err.contains("regions"), "{err}");
        let many = vec![(0x1000u64, 0u64, 0x1000u64); 17];
        let err = parse_uffd_handshake(&handshake_header(&many), 0x100000).unwrap_err();
        assert!(err.contains("regions"), "{err}");
        // Truncated region.
        let mut short = one.clone();
        short.truncate(one.len() - 1);
        assert!(parse_uffd_handshake(&short, 0x2000).is_err());
        // Trailing bytes.
        let mut long = one.clone();
        long.push(0);
        assert!(parse_uffd_handshake(&long, 0x2000).is_err());
        // Zero length, address overflow, file overrun.
        assert!(parse_uffd_handshake(&handshake_header(&[(0x1000, 0, 0)]), 0x2000).is_err());
        let err = parse_uffd_handshake(&handshake_header(&[(u64::MAX, 0, 2)]), 0x2000).unwrap_err();
        assert!(err.contains("overflows"), "{err}");
        let err = parse_uffd_handshake(&handshake_header(&[(0x1000, 0x1000, 0x2000)]), 0x2000)
            .unwrap_err();
        assert!(err.contains("past"), "{err}");
    }

    fn golden_backing(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn prepare_lazy_mem_policy_table() {
        let dir = runner_core::test_support::TempDir::new("uffd-policy").unwrap();
        let backing = golden_backing(dir.path(), "golden.mem", &[0xABu8; 8192]);
        // Disabled never touches the kernel (missing backings
        // included — eagerness is the caller's path to fail).
        let setup = prepare_lazy_mem(&backing, 8192, LazyMemPolicy::Disabled).unwrap();
        assert!(setup.mapping.is_none());
        assert_eq!(setup.stats, UffdStats::default());
        // Zero lengths fail closed under every policy; missing
        // and oversize backings fail closed under the lazy ones.
        for policy in [
            LazyMemPolicy::Disabled,
            LazyMemPolicy::PreferUffd,
            LazyMemPolicy::RequireUffd,
        ] {
            assert!(prepare_lazy_mem(&backing, 0, policy).is_err());
        }
        for policy in [LazyMemPolicy::PreferUffd, LazyMemPolicy::RequireUffd] {
            let missing = dir.path().join("absent.mem");
            let err = prepare_lazy_mem(&missing, 8192, policy).unwrap_err();
            assert!(err.contains("lazy backing"), "{err}");
            let err = prepare_lazy_mem(&backing, 8193, policy).unwrap_err();
            assert!(err.contains("exceeds"), "{err}");
        }
        // PreferUffd: lazy wins on capable hosts, eager-with-a-
        // reason everywhere else. Either outcome is asserted.
        let setup = prepare_lazy_mem(&backing, 8192, LazyMemPolicy::PreferUffd).unwrap();
        if setup.mapping.is_none() {
            let reason = setup.stats.fallback_reason.as_deref().unwrap_or_default();
            let lowered = reason.to_ascii_lowercase();
            assert!(
                lowered.contains("userfaultfd")
                    || lowered.contains("eperm")
                    || lowered.contains("enosys")
                    || lowered.contains("linux"),
                "{reason}"
            );
        }
        // RequireUffd without the facility refuses (missing
        // backing refuses regardless of host capability).
        let missing = dir.path().join("absent.mem");
        assert!(prepare_lazy_mem(&missing, 8192, LazyMemPolicy::RequireUffd).is_err());
        match prepare_lazy_mem(&backing, 8192, LazyMemPolicy::RequireUffd) {
            Ok(_) => assert!(probe_userfaultfd(), "lazy without the facility?"),
            Err(err) => assert!(err.contains("required but unavailable"), "{err}"),
        }
    }

    /// Live fault serving: two patterned pages copy, one zero
    /// page zero-fills, and the sub-page tail reads zeros. On
    /// hosts without `userfaultfd` the fallback reason is
    /// asserted instead of serving.
    #[cfg(target_os = "linux")]
    #[test]
    fn lazy_mapping_serves_faults_live() {
        let dir = runner_core::test_support::TempDir::new("uffd-live").unwrap();
        let page = uffd_impl::host_page_size().unwrap() as usize;
        let mut golden = vec![0u8; 2 * page + 100];
        for (i, byte) in golden[..page].iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        // Second page stays all zeros (the ZEROPAGE path); the
        // partial tail carries a nonzero marker.
        golden[2 * page] = 0x42;
        let backing = golden_backing(dir.path(), "golden.mem", &golden);
        let setup =
            prepare_lazy_mem(&backing, golden.len() as u64, LazyMemPolicy::PreferUffd).unwrap();
        let Some(mapping) = setup.mapping else {
            let reason = setup.stats.fallback_reason.as_deref().unwrap_or_default();
            let lowered = reason.to_ascii_lowercase();
            assert!(
                lowered.contains("userfaultfd")
                    || lowered.contains("eperm")
                    || lowered.contains("enosys"),
                "incapable hosts must say why: {reason}"
            );
            return;
        };
        assert_eq!(mapping.len(), (3 * page) as u64);
        let base = mapping.base_addr();
        // SAFETY: the mapping serves `[base, base + len)`; reads
        // block until the handler serves each fault.
        let byte_at =
            |off: usize| unsafe { std::ptr::read_volatile((base + off as u64) as *const u8) };
        for i in 0..page {
            assert_eq!(byte_at(i), (i % 251) as u8, "page 0 offset {i}");
        }
        for i in 0..page {
            assert_eq!(byte_at(page + i), 0, "zero page offset {i}");
        }
        assert_eq!(byte_at(2 * page), 0x42);
        for i in 1..100 {
            assert_eq!(byte_at(2 * page + i), 0);
        }
        // The rounding sliver past EOF reads zeros too.
        assert_eq!(byte_at(2 * page + 100), 0);
        let stats = mapping.stats();
        assert_eq!(stats.faults_served, 2, "{stats:?}");
        assert_eq!(stats.zeropages_served, 1, "{stats:?}");
        assert_eq!(stats.bytes_mapped, (3 * page) as u64, "{stats:?}");
        assert!(stats.error.is_none(), "{stats:?}");
    }

    /// Pass `fd` plus `header` over `stream` in one `sendmsg`
    /// (the synthetic peer side of the handshake convention).
    #[cfg(target_os = "linux")]
    fn send_handshake_fd(
        stream: &std::os::unix::net::UnixStream,
        fd: std::os::fd::RawFd,
        header: &[u8],
    ) {
        use std::os::fd::AsRawFd;
        let mut iov = libc::iovec {
            iov_base: header.as_ptr() as *mut libc::c_void,
            iov_len: header.len(),
        };
        let mut control = [0u8; 64];
        let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
        hdr.msg_iov = &mut iov;
        hdr.msg_iovlen = 1;
        hdr.msg_control = control.as_mut_ptr() as *mut libc::c_void;
        hdr.msg_controllen = control.len();
        // SAFETY: valid control space for one fd.
        let cmsg = unsafe { libc::CMSG_FIRSTHDR(&hdr) };
        assert!(!cmsg.is_null());
        // SAFETY: `cmsg` points into the 64-byte control space.
        unsafe {
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as usize;
            let dst = libc::CMSG_DATA(cmsg) as *mut libc::c_int;
            std::ptr::write_unaligned(dst, fd as libc::c_int);
            hdr.msg_controllen = (*cmsg).cmsg_len;
        }
        // SAFETY: valid stream fd, valid iovec + control message.
        let n = unsafe { libc::sendmsg(stream.as_raw_fd(), &hdr, 0) };
        assert_eq!(n as usize, header.len());
    }

    /// End-to-end handshake: a synthetic peer registers its own
    /// anonymous mapping, passes the uffd fd, faults, and reads
    /// golden bytes back. Incapable hosts assert the reason.
    #[cfg(target_os = "linux")]
    #[test]
    fn handshake_server_serves_synthetic_peer() {
        use std::os::fd::AsRawFd;
        let dir = runner_core::test_support::TempDir::new("uffd-peer").unwrap();
        let page = uffd_impl::host_page_size().unwrap() as usize;
        let mut golden = vec![0u8; 2 * page];
        for (i, byte) in golden.iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        let backing = golden_backing(dir.path(), "golden.mem", &golden);
        let sock = dir.path().join("uffd.sock");
        let server = uffd_impl::spawn_handshake_server(&sock, &backing).unwrap();
        // The peer owns an unserved uffd over anonymous memory.
        let peer_uffd = match uffd_impl::uffd_create() {
            Ok(uffd) => uffd,
            Err(_) => {
                assert!(
                    !probe_userfaultfd(),
                    "uffd_create failed on a capable host?"
                );
                drop(server);
                assert!(!sock.exists(), "server must remove its socket");
                return;
            }
        };
        uffd_impl::uffd_api(&peer_uffd).unwrap();
        // SAFETY: anonymous private mapping, checked below.
        let peer_map = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                golden.len(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(peer_map, libc::MAP_FAILED);
        let peer_base = peer_map as u64;
        uffd_impl::uffd_register(&peer_uffd, peer_base, golden.len() as u64).unwrap();
        let stream = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        send_handshake_fd(
            &stream,
            peer_uffd.as_raw_fd(),
            &handshake_header(&[(peer_base, 0, golden.len() as u64)]),
        );
        // SAFETY: faulting reads block until the server serves.
        for (i, want) in golden.iter().enumerate().step_by(977) {
            let got = unsafe { std::ptr::read_volatile((peer_base + i as u64) as *const u8) };
            assert_eq!(got, *want, "peer offset {i}");
        }
        // The counters land asynchronously; the bytes above are
        // the real assertion (they cannot arrive unserved).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let stats = server.stats();
            assert!(stats.error.is_none(), "{stats:?}");
            if stats.faults_served >= 2 {
                assert_eq!(stats.bytes_mapped, (2 * page) as u64, "{stats:?}");
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "server never served: {stats:?}"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        drop(peer_uffd);
        // SAFETY: the exact range mapped above.
        unsafe { libc::munmap(peer_map, golden.len()) };
        drop(server);
        assert!(!sock.exists(), "server must remove its socket");
    }

    /// Bad magic and fd-less handshakes fail closed in
    /// `stats.error` (and the socket still cleans up).
    #[cfg(target_os = "linux")]
    #[test]
    fn handshake_rejects_bad_magic_and_missing_fd() {
        use std::io::Write;
        let dir = runner_core::test_support::TempDir::new("uffd-reject").unwrap();
        let backing = golden_backing(dir.path(), "golden.mem", &[0xABu8; 8192]);
        for (tag, header, needle) in [
            (
                "magic",
                {
                    let mut header = handshake_header(&[(0x1000, 0, 0x1000)]);
                    header[0] ^= 0xff;
                    header
                },
                "magic",
            ),
            ("no-fd", handshake_header(&[(0x1000, 0, 0x1000)]), "no fd"),
        ] {
            let sock = dir.path().join(format!("uffd-{tag}.sock"));
            let server = uffd_impl::spawn_handshake_server(&sock, &backing).unwrap();
            let mut stream = std::os::unix::net::UnixStream::connect(&sock).unwrap();
            stream.write_all(&header).unwrap();
            stream.flush().unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                let stats = server.stats();
                if let Some(err) = stats.error.as_deref() {
                    assert!(err.contains(needle), "{tag}: {err}");
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "{tag}: server never refused: {stats:?}"
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            drop(server);
            assert!(!sock.exists(), "{tag}: socket must be removed");
        }
    }

    /// Policy routing without KVM: `RequireUffd` refuses fast
    /// where the facility cannot exist, while `PreferUffd` and
    /// `Disabled` proceed down the eager path (which then fails
    /// on the missing cache slot, before any launch).
    #[tokio::test]
    async fn with_policy_routes_without_kvm() {
        let dir = runner_core::test_support::TempDir::new("uffd-route").unwrap();
        let cache = MicrovmSnapshotCache::new(dir.path().to_path_buf());
        let key = "ab".repeat(32);
        let kernel = dir.path().join("vmlinux");
        let bin = dir.path().join("firecracker");
        let err =
            open_restored_vm_with_policy(&cache, &key, &kernel, &bin, LazyMemPolicy::RequireUffd)
                .await
                .err()
                .expect("restore without cache or facility must fail");
        #[cfg(target_os = "linux")]
        if probe_userfaultfd() {
            // Capable host: the fail-fast passes, then the
            // missing cache slot fails the rootfs stage before
            // any lazy attempt runs.
            assert!(err.contains("microvm copy"), "{err}");
        } else {
            assert!(err.contains("required but unavailable"), "{err}");
        }
        #[cfg(not(target_os = "linux"))]
        assert!(err.contains("needs Linux"), "{err}");
        for policy in [LazyMemPolicy::PreferUffd, LazyMemPolicy::Disabled] {
            let err = open_restored_vm_with_policy(&cache, &key, &kernel, &bin, policy)
                .await
                .err()
                .expect("restore without cache must fail");
            assert!(err.contains("microvm copy"), "{policy:?}: {err}");
        }
    }

    #[test]
    fn snapshot_key_changes_when_rootfs_bytes_change() {
        let dir = runner_core::test_support::TempDir::new("fc-key").unwrap();
        let kernel = dir.path().join("vmlinux");
        let rootfs = dir.path().join("rootfs.ext4");
        std::fs::write(&kernel, b"kernel-v1").unwrap();
        std::fs::write(&rootfs, b"root-v1").unwrap();
        let first = MicrovmSnapshotCache::key_for(&kernel, &rootfs).unwrap();
        std::fs::write(&rootfs, b"root-v2").unwrap();
        let second = MicrovmSnapshotCache::key_for(&kernel, &rootfs).unwrap();
        assert_ne!(first, second);
        assert_eq!(first.len(), 64);
    }

    #[test]
    fn snapshot_cache_refuses_a_symlink_slot() {
        let dir = runner_core::test_support::TempDir::new("fc-symlink").unwrap();
        let cache = MicrovmSnapshotCache::new(dir.path().to_path_buf());
        let key = "ab".repeat(32);
        let slot = dir.path().join(&key);
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, &slot).unwrap();
            let err = cache.begin_publish(&key).unwrap_err();
            assert!(err.contains("symlink"), "{err}");
        }
        #[cfg(not(unix))]
        {
            let _ = (cache, slot, outside);
        }
        assert!(cold_boot_after_snapshot_error(
            "firecracker /snapshot/load: HTTP 400"
        ));
    }

    #[test]
    fn private_file_clone_does_not_mutate_the_source() {
        let dir = runner_core::test_support::TempDir::new("fc-cow").unwrap();
        let src = dir.path().join("golden.ext4");
        std::fs::write(&src, b"golden-bytes").unwrap();
        let dst = dir.path().join("run").join(RELATIVE_ROOTFS);
        materialize_private_file(&src, &dst).unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), b"golden-bytes");
        std::fs::write(&dst, b"job-bytes").unwrap();
        assert_eq!(std::fs::read(&src).unwrap(), b"golden-bytes");
    }

    #[cfg(windows)]
    fn set_dir_modified(
        path: &std::path::Path,
        time: std::time::SystemTime,
    ) -> std::io::Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .access_mode(windows_sys::Win32::Storage::FileSystem::FILE_WRITE_ATTRIBUTES)
            .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?
            .set_modified(time)
    }

    #[cfg(not(windows))]
    fn set_dir_modified(
        path: &std::path::Path,
        time: std::time::SystemTime,
    ) -> std::io::Result<()> {
        std::fs::File::open(path)?.set_modified(time)
    }

    #[test]
    fn begin_publish_reaps_stale_staging_and_keeps_a_fresh_one() {
        let dir = runner_core::test_support::TempDir::new("fc-stale").unwrap();
        let cache = MicrovmSnapshotCache::new(dir.path().to_path_buf());
        let key = "ab".repeat(32);
        std::fs::create_dir_all(dir.path()).unwrap();
        let stale = dir.path().join(format!(".{key}.tmp.1.deadbeef"));
        std::fs::create_dir(&stale).unwrap();
        std::fs::write(stale.join("partial"), b"x").unwrap();
        let old = std::time::SystemTime::now()
            .checked_sub(STALE_SNAPSHOT_GRACE + std::time::Duration::from_secs(60))
            .unwrap();
        set_dir_modified(&stale, old).unwrap();
        let fresh = dir
            .path()
            .join(format!(".{key}.tmp.{}.fresh", std::process::id()));
        std::fs::create_dir(&fresh).unwrap();
        let staging = cache.begin_publish(&key).unwrap().expect("staging");
        assert!(!stale.exists(), "stale staging directory was kept");
        assert!(fresh.exists(), "in-progress staging directory was reaped");
        assert!(staging.exists());
        assert_ne!(staging, fresh);
        cache.abandon(&staging);
    }

    #[cfg(unix)]
    #[test]
    fn run_dir_refuses_a_symlink_root() {
        let dir = runner_core::test_support::TempDir::new("fc-rundir").unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = VmRunDir::create_in(&link).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        let created = VmRunDir::create_in(&real).unwrap();
        let name = created.path().file_name().unwrap().to_string_lossy();
        assert!(name.starts_with("fc-"), "{name}");
        assert!(!name.starts_with("runner-fc-"), "{name}");
    }

    #[test]
    fn relative_kernel_path_is_joined_to_the_cwd() {
        let cwd = std::env::current_dir().unwrap();
        let abs = cwd.join("vmlinux");
        assert_eq!(absolute_kernel_path(&abs).unwrap(), abs);
        let rel = absolute_kernel_path(Path::new("images/vmlinux")).unwrap();
        assert!(rel.is_absolute());
        assert_eq!(rel, cwd.join("images/vmlinux"));
    }

    #[test]
    fn restore_probes_cow_once_for_two_files() {
        let dir = runner_core::test_support::TempDir::new("fc-probe").unwrap();
        let src_a = dir.path().join("rootfs.ext4");
        let src_b = dir.path().join("vm.mem");
        std::fs::write(&src_a, b"rootfs").unwrap();
        std::fs::write(&src_b, b"memory").unwrap();
        let run = dir.path().join("run");
        std::fs::create_dir(&run).unwrap();
        DEST_COW_PROBES.with(|probes| probes.set(Some(0)));
        let cow = probe_dest_cow(&run);
        materialize_private_file_with(&src_a, &run.join(RELATIVE_ROOTFS), cow.as_ref()).unwrap();
        materialize_private_file_with(&src_b, &run.join("vm.mem"), cow.as_ref()).unwrap();
        assert_eq!(DEST_COW_PROBES.with(|probes| probes.get()), Some(1));
        DEST_COW_PROBES.with(|probes| probes.set(None));
        assert_eq!(std::fs::read(run.join(RELATIVE_ROOTFS)).unwrap(), b"rootfs");
        assert_eq!(std::fs::read(run.join("vm.mem")).unwrap(), b"memory");
        std::fs::write(run.join("vm.mem"), b"dirty").unwrap();
        assert_eq!(std::fs::read(&src_b).unwrap(), b"memory");
    }

    #[test]
    fn config_defaults_match_spec() {
        let config = MicroVmConfig::new("a".into(), "k".into(), "r".into(), "v".into());
        assert_eq!(config.vcpu_count, 2);
        assert_eq!(config.mem_size_mib, 1024);
        assert_eq!(config.vsock_cid, 3);
        assert!(config.cpu_template.is_none());
        assert!(config.vcpu_pin_cpus.is_empty());
    }

    #[test]
    fn machine_config_payload_carries_pair_and_template() {
        let config = MicroVmConfig::new("a".into(), "k".into(), "r".into(), "v".into());
        let payload = machine_config_payload(&config).unwrap();
        assert_eq!(payload["vcpu_count"], 2);
        assert_eq!(payload["mem_size_mib"], 1024);
        assert!(payload.get("cpu_template").is_none(), "{payload}");
        // Template rides along only when configured.
        let config = config.with_cpu_template("T2");
        let payload = machine_config_payload(&config).unwrap();
        assert_eq!(payload["cpu_template"], "T2");
        // Zero vCPU/RAM refuse (Firecracker would too, later).
        let mut bad = MicroVmConfig::new("a".into(), "k".into(), "r".into(), "v".into());
        bad.vcpu_count = 0;
        assert!(machine_config_payload(&bad).is_err());
        bad.vcpu_count = 2;
        bad.mem_size_mib = 0;
        assert!(machine_config_payload(&bad).is_err());
    }

    #[test]
    fn cpu_template_tokens_validate_fail_closed() {
        for good in ["T2", "C3", "V1N1", "T2S", "a-_0"] {
            assert!(validate_cpu_template(good).is_ok(), "{good}");
        }
        assert!(validate_cpu_template("").is_err());
        assert!(validate_cpu_template("T2;x").is_err());
        assert!(validate_cpu_template("T 2").is_err());
        assert!(validate_cpu_template("../T2").is_err());
        assert!(validate_cpu_template("T2\n").is_err());
        assert!(validate_cpu_template(&"T".repeat(65)).is_err());
        assert!(validate_cpu_template(&"T".repeat(64)).is_ok());
        // Bad templates refuse at payload build, not at PUT.
        let config = MicroVmConfig::new("a".into(), "k".into(), "r".into(), "v".into())
            .with_cpu_template("T2;evil");
        let err = machine_config_payload(&config).unwrap_err();
        assert!(err.contains("cpu_template"), "{err}");
    }

    #[test]
    fn vcpu_pins_validate_per_vcpu_unique_and_in_range() {
        assert!(validate_vcpu_pins(&[], 2, 8).is_ok());
        assert!(validate_vcpu_pins(&[0, 1], 2, 8).is_ok());
        // One entry per vCPU: short, long, and unknown-host refuse.
        assert!(validate_vcpu_pins(&[0], 2, 8).is_err());
        assert!(validate_vcpu_pins(&[0, 1, 2], 2, 8).is_err());
        assert!(validate_vcpu_pins(&[0, 1], 2, 0).is_err());
        // Out-of-range and shared CPUs refuse.
        let err = validate_vcpu_pins(&[0, 8], 2, 8).unwrap_err();
        assert!(err.contains("beyond 8"), "{err}");
        let err = validate_vcpu_pins(&[3, 3], 2, 8).unwrap_err();
        assert!(err.contains("more than one vCPU"), "{err}");
    }

    #[test]
    fn pre_spawn_gate_refuses_bad_configs() {
        let good = MicroVmConfig::new("a".into(), "k".into(), "r".into(), "v".into());
        assert!(validate_pre_spawn(&good, true).is_ok());
        assert!(validate_pre_spawn(&good, false).is_ok());
        // Bad pins refuse on both paths (pure check: no process).
        let bad_pins = good.clone().with_vcpu_pins(vec![0]);
        assert!(validate_pre_spawn(&bad_pins, true).is_err());
        assert!(validate_pre_spawn(&bad_pins, false).is_err());
        // Bad template and zero counts refuse on fresh boots, where
        // the gate checks the whole machine-config payload.
        let bad_template = good.clone().with_cpu_template("T2;evil");
        assert!(validate_pre_spawn(&bad_template, true).is_err());
        let mut zero_vcpu = good.clone();
        zero_vcpu.vcpu_count = 0;
        assert!(validate_pre_spawn(&zero_vcpu, true).is_err());
        let mut zero_mem = good.clone();
        zero_mem.mem_size_mib = 0;
        assert!(validate_pre_spawn(&zero_mem, true).is_err());
        // Restores skip machine-config (the snapshot owns vCPU/RAM
        // and template) but still gate pins.
        assert!(validate_pre_spawn(&bad_template, false).is_ok());
    }

    // Both launch paths refuse invalid pins before spawning: the
    // binary path is bogus, so a spawn attempt would fail with a
    // spawn error instead — the pins error proves the gate runs
    // first, with no process created.
    #[tokio::test]
    async fn launch_paths_refuse_invalid_pins_before_spawning() {
        let config = MicroVmConfig::new("a".into(), "k".into(), "r".into(), "v".into())
            .with_vcpu_pins(vec![0]);
        let mut supervisor = MicroVmSupervisor::new(config.clone());
        let err = supervisor
            .launch(Path::new("/nonexistent/firecracker"))
            .await
            .unwrap_err();
        assert!(err.contains("pins"), "{err}");
        let mut restored = MicroVmSupervisor::new(config);
        let err = restored
            .launch_restored(
                Path::new("/nonexistent/firecracker"),
                Path::new("/nonexistent/snap"),
                Path::new("/nonexistent/mem"),
                Path::new("/nonexistent/vsock"),
            )
            .await
            .unwrap_err();
        assert!(err.contains("pins"), "{err}");
    }

    #[test]
    fn pin_process_cpus_guards_empty_range_and_errno() {
        // Empty pins never touch the kernel.
        assert!(pin_process_cpus(1, &[]).is_ok());
        // Out-of-range indices refuse before any syscall.
        assert!(pin_process_cpus(1, &[1024]).is_err());
        assert!(pin_process_cpus(1, &[usize::MAX]).is_err());
        #[cfg(target_os = "linux")]
        {
            // Bogus pid surfaces the kernel errno (ESRCH).
            let err = pin_process_cpus(i32::MAX as u32, &[0]).unwrap_err();
            assert!(err.contains("sched_setaffinity"), "{err}");
            // Re-pinning self to its own live mask is a
            // behavior-preserving roundtrip through the real
            // syscall (proves the success path end to end).
            let me = std::process::id();
            let live = current_affinity(me);
            pin_process_cpus(me, &live).unwrap();
            assert_eq!(current_affinity(me), live);
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert!(pin_process_cpus(1, &[0]).is_err());
        }
    }

    /// Read back a process affinity mask (test helper; Linux-only).
    #[cfg(target_os = "linux")]
    fn current_affinity(pid: u32) -> Vec<usize> {
        // SAFETY: zeroed set sized for the call; read-only query.
        unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            let rc = libc::sched_getaffinity(
                pid as libc::pid_t,
                std::mem::size_of::<libc::cpu_set_t>(),
                &mut set,
            );
            assert_eq!(rc, 0);
            (0..1024)
                .filter(|cpu| libc::CPU_ISSET(*cpu, &set))
                .collect()
        }
    }

    #[cfg(unix)]
    #[test]
    fn response_framing_parses_firecracker_shapes() {
        // Observed live: 204, keep-alive, no Content-Length, no body.
        let keepalive =
            b"HTTP/1.1 204 \r\nServer: Firecracker API\r\nConnection: keep-alive\r\n\r\n";
        assert_eq!(find_headers_end(keepalive), Some(keepalive.len()));
        assert_eq!(parse_status_code(keepalive), 204);
        assert_eq!(parse_content_length(keepalive).unwrap(), None);

        // Error shape: status + declared JSON body.
        let err = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 31\r\nConnection: keep-alive\r\n\r\n{\"error\":\"bad drive config...\"}";
        let end = find_headers_end(err).unwrap();
        assert_eq!(parse_status_code(&err[..end]), 400);
        assert_eq!(parse_content_length(&err[..end]).unwrap(), Some(31));
        assert_eq!(&err[end..], b"{\"error\":\"bad drive config...\"}");

        // Header names are case-insensitive; values tolerate padding.
        let mixed = b"HTTP/1.1 200 OK\r\ncontent-length:   5  \r\n\r\nhello";
        let end = find_headers_end(mixed).unwrap();
        assert_eq!(parse_status_code(&mixed[..end]), 200);
        assert_eq!(parse_content_length(&mixed[..end]).unwrap(), Some(5));

        // Degenerate input fails closed, never panics.
        assert_eq!(find_headers_end(b"HTTP/1.1 204"), None);
        assert_eq!(parse_status_code(b""), 0);
        assert_eq!(parse_status_code(b"garbage"), 0);
        assert_eq!(parse_content_length(b"HTTP/1.1 204\r\n\r\n").unwrap(), None);
        assert!(parse_content_length(b"Content-Length: many\r\n\r\n").is_err());
    }

    #[tokio::test]
    async fn socket_wait_times_out_cleanly() {
        let missing = PathBuf::from("/tmp/runner-no-such-socket-12345.sock");
        let err = wait_for_socket(&missing, std::time::Duration::from_millis(120))
            .await
            .unwrap_err();
        // No Unix domain sockets on Windows: the loud stub fires
        // instead of the timeout.
        if cfg!(windows) {
            assert!(err.contains("unsupported on Windows"), "{err}");
        } else {
            assert!(err.contains("timed out"), "{err}");
        }
    }
}

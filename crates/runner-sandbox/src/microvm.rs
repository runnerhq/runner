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
}

impl MicroVmSupervisor {
    pub fn new(config: MicroVmConfig) -> Self {
        Self {
            config,
            child: None,
            run_dir: None,
            persistent_dir: None,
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
        self.client()
            .load_snapshot(snapshot_path, mem_file_path, vsock_uds_path, true)
            .await?;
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
        cmd.spawn().map_err(|e| format!("firecracker spawn: {e}"))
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
    materialize_private_file_with(&cache.mem_file(key)?, &mem, cow.as_ref())?;
    let config = MicroVmConfig::new(
        run.path().join("api.sock"),
        kernel.to_path_buf(),
        PathBuf::from(RELATIVE_ROOTFS),
        PathBuf::from(RELATIVE_VSOCK),
    );
    let mut supervisor = MicroVmSupervisor::new(config).with_run_dir(run);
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

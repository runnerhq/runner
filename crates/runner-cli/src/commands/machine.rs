//! `runner machine`: persistent named sandbox machines for
//! agents. Thin layer over [`MachineRuntime`] (slots, forks, and
//! lifecycle live there); parsing and rendering are pure for
//! tests.

use std::path::{Component, Path, PathBuf};

use runner_core::config::RunnerConfig;
use runner_core::fs::machine::{
    check_control_transition, parse_control_action, validate_machine_exec, validate_machine_name,
    MachineBackend, MachineControlAction, MachineRecord, MachineState, WorkloadProfile,
};
use runner_sandbox::machine_runtime::MachineRuntime;

// Single source of truth for create-spec parsing/validation,
// shared with the control plane (re-exported for CLI callers).
pub use runner_sandbox::machine_runtime::{
    build_create_spec, parse_backend, parse_profile, parse_root_mode, resolve_backend,
    MachineCreateOptions,
};

/// Default `machine exec` timeout when `--timeout-secs` is omitted.
pub const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 300;

/// Validate a `machine port` forward request fail-closed: the
/// bind must be loopback (`127.0.0.1` / `::1`, plus any
/// `127.0.0.0/8` or `::ffff:127.0.0.0/104` loopback alias)
/// unless `allow_non_loopback` is explicitly set, and the guest
/// port must be nonzero. Returns the loopback socket to bind.
/// Hostnames refuse — only IP literals bind, so a resolver can
/// never smuggle a LAN address in.
pub fn validate_port_forward_request(
    bind: &str,
    local_port: u16,
    guest_port: u16,
    allow_non_loopback: bool,
) -> Result<std::net::SocketAddr, String> {
    use std::net::IpAddr;
    use std::str::FromStr;
    if guest_port == 0 {
        return Err("machine port needs a nonzero guest port".to_string());
    }
    if local_port == 0 {
        return Err("machine port needs a nonzero local port".to_string());
    }
    let ip = IpAddr::from_str(bind.trim())
        .map_err(|_| format!("machine port --bind must be an IP literal, got {bind:?}"))?;
    if !allow_non_loopback && !is_loopback_ip(ip) {
        return Err(format!(
            "machine port --bind {bind:?} is not loopback; refusing to expose the guest channel off-host"
        ));
    }
    Ok(std::net::SocketAddr::new(ip, local_port))
}

/// Loopback test covering `127.0.0.0/8`, `::1`, and the
/// IPv4-mapped loopback range.
fn is_loopback_ip(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| mapped.is_loopback())
        }
    }
}

/// Open the machine runtime from `[sandbox.machines]`.
pub fn open_machine_runtime(config: &RunnerConfig) -> Result<MachineRuntime, String> {
    MachineRuntime::open(&config.sandbox.machines)
}

/// Resolve a `machine exec --cwd` against the machine workspace.
/// Lexical confinement first (`.`/`..`/absolute paths fail
/// closed), then a canonical prefix check when the target
/// exists (both sides canonicalized, so symlinked parents like
/// macOS `/tmp` compare correctly).
pub fn resolve_machine_cwd(workspace: &Path, cwd: Option<&str>) -> Result<PathBuf, String> {
    let Some(cwd) = cwd else {
        return Ok(workspace.to_path_buf());
    };
    if cwd.trim().is_empty() {
        return Err("machine exec --cwd must not be blank".to_string());
    }
    let mut resolved = workspace.to_path_buf();
    let mut depth = 0u32;
    for component in Path::new(cwd).components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                return Err(format!(
                    "machine exec --cwd must be workspace-relative: {cwd:?}"
                ));
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if depth == 0 {
                    return Err(format!("machine exec --cwd escapes the workspace: {cwd:?}"));
                }
                resolved.pop();
                depth -= 1;
            }
            Component::Normal(part) => {
                resolved.push(part);
                depth += 1;
            }
        }
    }
    if resolved.exists() {
        let canonical = resolved
            .canonicalize()
            .map_err(|e| format!("machine exec --cwd not usable: {e}"))?;
        let base = workspace
            .canonicalize()
            .unwrap_or_else(|_| workspace.to_path_buf());
        if !canonical.starts_with(&base) {
            return Err(format!("machine exec --cwd escapes the workspace: {cwd:?}"));
        }
        return Ok(canonical);
    }
    Ok(resolved)
}

/// Validate a full machine exec request (name, timeout, argv).
pub fn validate_exec_request(name: &str, timeout_secs: u64, argv: &[String]) -> Result<(), String> {
    validate_machine_name(name)?;
    validate_machine_exec(timeout_secs, argv)
}

/// Apply one lifecycle control action to a loaded record,
/// returning the transitioned record. `Remove` is rejected here
/// (it deletes the slot instead of transitioning state).
pub fn apply_control_action(
    runtime: &MachineRuntime,
    record: &MachineRecord,
    action: MachineControlAction,
) -> Result<MachineRecord, String> {
    let target = check_control_transition(record.state, action)?;
    runtime.store().update_state(&record.name, target)
}

/// Lowercase state for text rendering.
pub fn format_state(state: MachineState) -> &'static str {
    match state {
        MachineState::Created => "created",
        MachineState::Running => "running",
        MachineState::Paused => "paused",
        MachineState::Stopped => "stopped",
        MachineState::Failed => "failed",
    }
}

fn backend_name(backend: MachineBackend) -> &'static str {
    match backend {
        MachineBackend::Microvm => "microvm",
        MachineBackend::Container => "container",
        MachineBackend::Process => "process",
    }
}

fn profile_name(profile: WorkloadProfile) -> &'static str {
    match profile {
        WorkloadProfile::AgentWorkspace => "agent-workspace",
        WorkloadProfile::CudaDev => "cuda-dev",
        WorkloadProfile::LlmInference => "llm-inference",
        WorkloadProfile::MediaPipeline => "media-pipeline",
        WorkloadProfile::NestedDocker => "nested-docker",
    }
}

/// Human-readable machine listing (sorted by the store, one per line).
pub fn render_list_text(records: &[MachineRecord]) -> String {
    if records.is_empty() {
        return "no machines\n".to_string();
    }
    let mut out = String::new();
    for record in records {
        out.push_str(&format!(
            "{} {}/{} {} (vcpus {} mem {}MiB gpus {})\n",
            record.name,
            backend_name(record.backend),
            profile_name(record.profile),
            format_state(record.state),
            record.vcpu_count,
            record.mem_size_mib,
            record.gpu_count,
        ));
    }
    out
}

/// Machine-readable machine listing.
pub fn render_list_json(records: &[MachineRecord]) -> String {
    serde_json::to_string_pretty(records).unwrap_or_else(|_| "[]".to_string())
}

/// Human-readable single-machine detail.
pub fn render_inspect_text(record: &MachineRecord) -> String {
    let mut out = format!(
        "machine '{}' ({}).\n  backend: {}\n  profile: {}\n  state: {}\n  vcpus: {}\n  mem: {}MiB\n  gpus: {}",
        record.name,
        record.id,
        backend_name(record.backend),
        profile_name(record.profile),
        format_state(record.state),
        record.vcpu_count,
        record.mem_size_mib,
        record.gpu_count,
    );
    if let Some(sku) = &record.gpu_sku {
        out.push_str(&format!("\n  gpu_sku: {sku}"));
    }
    if let Some(parent) = &record.parent_machine {
        out.push_str(&format!(
            "\n  parent: {parent} (generation {})",
            record.fork_generation
        ));
    }
    if let Some(tenant) = &record.tenant_id {
        out.push_str(&format!("\n  tenant: {tenant}"));
    }
    out.push_str(&format!("\n  vsock_cid: {}\n", record.vsock_cid));
    out
}

/// Machine-readable single-machine detail.
pub fn render_inspect_json(record: &MachineRecord) -> String {
    serde_json::to_string_pretty(record).unwrap_or_else(|_| "{}".to_string())
}

/// Human-readable create/fork outcome.
pub fn render_create_text(record: &MachineRecord) -> String {
    format!(
        "machine '{}' created ({}/{}).\n",
        record.name,
        backend_name(record.backend),
        profile_name(record.profile),
    )
}

/// Human-readable fork outcome.
pub fn render_fork_text(parent: &str, record: &MachineRecord) -> String {
    format!(
        "machine '{}' forked from '{parent}' (generation {}).\n",
        record.name, record.fork_generation,
    )
}

/// Human-readable control outcome.
pub fn render_control_text(name: &str, from: MachineState, to: MachineState) -> String {
    format!(
        "machine '{name}': {} -> {}.\n",
        format_state(from),
        format_state(to)
    )
}

/// Human-readable removal.
pub fn render_remove_text(name: &str) -> String {
    format!("removed machine '{name}'.\n")
}

/// Human-readable attach endpoints. Reports where the live
/// session lives (vsock CID, supervisor pid, workspace). Used for
/// `--endpoints`, the process backend, and non-TTY stdio; live
/// TTYs on Unix take the interactive shell path instead.
pub fn render_attach_text(name: &str, record: &MachineRecord, workspace: &Path) -> String {
    format!(
        "machine '{name}' endpoints ({}):\n  vsock_cid: {}\n  pid: {}\n  workspace: {}\n",
        backend_name(record.backend),
        record.vsock_cid,
        record.pid,
        workspace.display(),
    )
}

/// Control action from a CLI subcommand name (shared with MCP's
/// `machine_control` vocabulary minus the reads).
pub fn control_action_from_name(action: &str) -> Result<MachineControlAction, String> {
    parse_control_action(action)
}

/// True when `machine attach` prints endpoints instead of driving
/// an interactive shell: `--endpoints`, the process backend
/// (no backend PTY), or stdio that is not a live TTY without a
/// `--shell` override.
pub fn should_print_attach_endpoints(
    backend: MachineBackend,
    endpoints_flag: bool,
    shell_override: bool,
    stdin_tty: bool,
    stdout_tty: bool,
) -> bool {
    endpoints_flag
        || backend == MachineBackend::Process
        || ((!stdin_tty || !stdout_tty) && !shell_override)
}

/// Forward host `SIGWINCH` terminal resizes to a streaming
/// MicroVM attach: each signal re-reads the host winsize and
/// queues it for the PTY driver. Unix-only; the sender task
/// ends when the receiver drops (or signals are unavailable).
#[cfg(unix)]
pub fn spawn_winch_forwarder() -> tokio::sync::mpsc::UnboundedReceiver<(u16, u16)> {
    use tokio::signal::unix::{signal, SignalKind};
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut wins = match signal(SignalKind::window_change()) {
            Ok(wins) => wins,
            Err(_) => return,
        };
        while wins.recv().await.is_some() {
            let size = runner_sandbox::machine_runtime::host_winsize_pty_spec();
            if tx.send((size.cols, size.rows)).is_err() {
                break;
            }
        }
    });
    rx
}

/// Cancellable `AsyncRead` over a borrowed Unix fd (stdin for a
/// streaming MicroVM attach): a dedicated `"attach-stdin"` OS
/// thread polls the fd and forwards bytes through a bounded
/// channel, so dropping the reader always stops the thread
/// within one poll lap instead of pinning Tokio runtime
/// shutdown inside a blocking stdin read. Borrows `fd`; drop
/// never closes it.
#[cfg(unix)]
pub struct FdPollReader {
    rx: Option<tokio::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>>,
    pending: std::collections::VecDeque<u8>,
    eof: bool,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// `poll(2)` lap for the reader thread: bounds drop latency.
#[cfg(unix)]
const FD_POLL_LAP_MS: i32 = 50;

/// Channel depth for stdin chunks (64 × 4 KiB): deep enough
/// that a pasting user never blocks the reader thread.
#[cfg(unix)]
const FD_POLL_CHANNEL: usize = 64;

/// Chunk size per `read(2)`.
#[cfg(unix)]
const FD_POLL_CHUNK: usize = 4096;

#[cfg(unix)]
impl FdPollReader {
    /// Read from process stdin.
    pub fn stdin() -> Self {
        Self::from_borrowed_fd(libc::STDIN_FILENO)
    }

    /// Read from `fd` without taking ownership (never closed).
    pub fn from_borrowed_fd(fd: std::os::unix::io::RawFd) -> Self {
        use std::sync::atomic::AtomicBool;
        let (tx, rx) = tokio::sync::mpsc::channel(FD_POLL_CHANNEL);
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let worker_stop = std::sync::Arc::clone(&stop);
        // A dedicated OS thread, not `spawn_blocking`: the
        // thread must die on drop even mid-`poll`, without
        // consuming (or stalling on) the blocking pool.
        let thread = std::thread::Builder::new()
            .name("attach-stdin".into())
            .spawn(move || Self::pump(fd, tx, worker_stop))
            .expect("attach-stdin thread spawns");
        Self {
            rx: Some(rx),
            pending: std::collections::VecDeque::new(),
            eof: false,
            stop,
            thread: Some(thread),
        }
    }

    /// Poll `fd` until stop, EOF, or receiver loss: `read(2)`
    /// runs only when `poll` reports readability/`POLLHUP`/
    /// `POLLERR` (`EINTR` retries); bytes and read errors both
    /// travel the channel so the async side fails closed on
    /// real errors instead of hanging.
    fn pump(
        fd: std::os::unix::io::RawFd,
        tx: tokio::sync::mpsc::Sender<std::io::Result<Vec<u8>>>,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) {
        use std::sync::atomic::Ordering;
        let mut chunk = vec![0u8; FD_POLL_CHUNK];
        loop {
            if stop.load(Ordering::Acquire) {
                return;
            }
            let mut wire = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `wire` is a live stack struct; `poll`
            // touches exactly one entry for a bounded wait.
            let ready = loop {
                let rc = unsafe { libc::poll(&mut wire, 1, FD_POLL_LAP_MS) };
                if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break rc;
            };
            if ready <= 0 {
                continue;
            }
            if wire.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) == 0 {
                continue;
            }
            // SAFETY: `chunk` is live for `len` bytes; only the
            // `n` returned bytes are read back below.
            let n = loop {
                let n =
                    unsafe { libc::read(fd, chunk.as_mut_ptr() as *mut libc::c_void, chunk.len()) };
                if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break n;
            };
            if n == 0 {
                // EOF: forward once so the async side drains,
                // then exit (no busy spin on a dead fd).
                let _ = tx.blocking_send(Ok(Vec::new()));
                return;
            }
            let outcome: std::io::Result<Vec<u8>> = if n < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(chunk[..n as usize].to_vec())
            };
            if tx.blocking_send(outcome).is_err() {
                return;
            }
        }
    }
}

#[cfg(unix)]
impl tokio::io::AsyncRead for FdPollReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        while self.pending.is_empty() {
            if self.eof {
                return std::task::Poll::Ready(Ok(()));
            }
            let rx = match self.rx.as_mut() {
                Some(rx) => rx,
                None => {
                    self.eof = true;
                    return std::task::Poll::Ready(Ok(()));
                }
            };
            match rx.poll_recv(cx) {
                std::task::Poll::Ready(Some(Ok(bytes))) => {
                    if bytes.is_empty() {
                        self.eof = true;
                        return std::task::Poll::Ready(Ok(()));
                    }
                    self.pending.extend(bytes);
                }
                std::task::Poll::Ready(Some(Err(e))) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Ready(None) => {
                    self.eof = true;
                    return std::task::Poll::Ready(Ok(()));
                }
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
        let n = buf.remaining().min(self.pending.len());
        for slot in buf.initialize_unfilled_to(n).iter_mut() {
            *slot = self.pending.pop_front().expect("pending has bytes");
        }
        buf.advance(n);
        std::task::Poll::Ready(Ok(()))
    }
}

#[cfg(unix)]
impl Drop for FdPollReader {
    fn drop(&mut self) {
        // Take the receiver FIRST: a thread stalled in
        // `blocking_send` on a full channel unblocks (send
        // fails) instead of wedging the join below.
        drop(self.rx.take());
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        if let Some(thread) = self.thread.take() {
            // Bounded by one poll lap; a panicked pump must
            // never panic the drop path.
            let _ = thread.join();
        }
    }
}

/// Detach chord byte: `Ctrl-\` (`FS`, `0x1C`). A mux attach pump
/// strips it from host stdin and detaches instead of forwarding.
pub const DETACH_CHORD: u8 = 0x1C;

/// Pure `Ctrl-\` detach-chord scanner: feed host stdin bytes, take
/// the guest-bound run with chords stripped, and poll the latch.
/// Stateless across feeds except the latch (the chord is one byte,
/// so no partial match can straddle a boundary).
#[derive(Debug, Default)]
pub struct DetachChordScanner {
    detached: bool,
}

impl DetachChordScanner {
    /// Fresh scanner, latch clear.
    pub fn new() -> Self {
        DetachChordScanner::default()
    }

    /// Feed bytes; returns the guest-bound run with every chord
    /// stripped. Each chord latches (see [`take_detached`](Self::take_detached)).
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<u8> {
        if !bytes.contains(&DETACH_CHORD) {
            return bytes.to_vec();
        }
        let mut out = Vec::with_capacity(bytes.len());
        for &byte in bytes {
            if byte == DETACH_CHORD {
                self.detached = true;
            } else {
                out.push(byte);
            }
        }
        out
    }

    /// Take the detach latch (true once per chord, until the next).
    pub fn take_detached(&mut self) -> bool {
        std::mem::replace(&mut self.detached, false)
    }
}

/// `AsyncRead` adapter stripping detach chords: bytes flow until the
/// first chord, then EOF (the drive detaches; panes survive).
/// [`chord_seen`](Self::chord_seen) tells detach-by-chord apart from
/// a plain stdin EOF for the exit note.
#[cfg(unix)]
pub struct DetachChordReader<R> {
    inner: R,
    scanner: DetachChordScanner,
    pending: std::collections::VecDeque<u8>,
    eof: bool,
    chord_seen: bool,
}

#[cfg(unix)]
impl<R> DetachChordReader<R> {
    /// Wrap an `AsyncRead` stdin leg (chord strips + EOFs).
    pub fn new(inner: R) -> Self {
        DetachChordReader {
            inner,
            scanner: DetachChordScanner::new(),
            pending: std::collections::VecDeque::new(),
            eof: false,
            chord_seen: false,
        }
    }

    /// Whether any chord arrived (detach-by-chord vs plain EOF).
    pub fn chord_seen(&self) -> bool {
        self.chord_seen
    }
}

#[cfg(unix)]
impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for DetachChordReader<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // Staged bytes serve first.
        if !self.pending.is_empty() {
            let n = buf.remaining().min(self.pending.len());
            for slot in buf.initialize_unfilled_to(n).iter_mut() {
                *slot = self.pending.pop_front().expect("pending has bytes");
            }
            buf.advance(n);
            return std::task::Poll::Ready(Ok(()));
        }
        if self.eof {
            return std::task::Poll::Ready(Ok(()));
        }
        // Stage one inner read, strip chords, latch EOF past a chord.
        let mut scratch = [0u8; 4096];
        let mut scratch_buf = tokio::io::ReadBuf::new(&mut scratch);
        match std::pin::Pin::new(&mut self.inner).poll_read(cx, &mut scratch_buf) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
            std::task::Poll::Ready(Ok(())) => {
                let filled = scratch_buf.filled();
                if filled.is_empty() {
                    self.eof = true;
                    return std::task::Poll::Ready(Ok(()));
                }
                let stripped = self.scanner.feed(filled);
                if self.scanner.take_detached() {
                    self.eof = true;
                    self.chord_seen = true;
                }
                self.pending.extend(stripped);
                // A lone chord stages nothing: report EOF now (the
                // latch proves EOF is chordal, never a stall).
                if self.pending.is_empty() {
                    return std::task::Poll::Ready(Ok(()));
                }
                let n = buf.remaining().min(self.pending.len());
                for slot in buf.initialize_unfilled_to(n).iter_mut() {
                    *slot = self.pending.pop_front().expect("pending has bytes");
                }
                buf.advance(n);
                std::task::Poll::Ready(Ok(()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runner_core::config::SandboxMachinesConfig;
    use runner_core::fs::machine::{NewMachineSpec, RootMode};
    use runner_sandbox::profiles::AgentHarnessPreset;
    use std::collections::HashMap;

    fn machines_config() -> SandboxMachinesConfig {
        SandboxMachinesConfig::default()
    }

    fn opts<'a>(
        backend: &'a str,
        profile: &'a str,
        agent: Option<&'a str>,
    ) -> MachineCreateOptions<'a> {
        MachineCreateOptions {
            backend,
            profile,
            agent,
            root: "unprivileged",
            gpu_count: 0,
            gpu_sku: None,
            vcpus: 2,
            mem_mib: 2048,
            services: false,
        }
    }

    fn record(name: &str) -> MachineRecord {
        MachineRecord {
            name: name.to_string(),
            id: "mach-test".to_string(),
            parent_machine: None,
            fork_generation: 0,
            backend: MachineBackend::Process,
            profile: WorkloadProfile::AgentWorkspace,
            state: MachineState::Running,
            root_access: RootMode::Unprivileged,
            services_enabled: false,
            docker_enabled: false,
            gpu_sku: None,
            gpu_count: 0,
            vcpu_count: 2,
            mem_size_mib: 2048,
            vsock_cid: 10,
            pid: 1234,
            created_secs: 0,
            updated_secs: 0,
            snapshot_count: 0,
            env: HashMap::new(),
            tenant_id: None,
        }
    }

    #[test]
    fn port_forward_validation_table() {
        // Loopback binds pass through with the local port.
        for bind in ["127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1"] {
            let addr = validate_port_forward_request(bind, 8080, 80, false).unwrap();
            assert_eq!(addr.port(), 8080, "{bind}");
            assert!(addr.ip().is_loopback() || bind.contains("ffff"), "{bind}");
        }
        // Non-loopback binds refuse unless explicitly allowed.
        for bind in [
            "0.0.0.0",
            "::",
            "10.0.0.5",
            "172.16.0.5",
            "192.168.1.5",
            "8.8.8.8",
            "localhost",
            "example.com",
            "",
        ] {
            let err = validate_port_forward_request(bind, 8080, 80, false).unwrap_err();
            assert!(
                err.contains("loopback") || err.contains("IP literal"),
                "{bind}: {err}"
            );
            // Explicit opt-in admits literals (never hostnames).
            let open = validate_port_forward_request(bind, 8080, 80, true);
            if bind.parse::<std::net::IpAddr>().is_ok() {
                assert!(open.is_ok(), "{bind}");
            } else {
                assert!(open.is_err(), "{bind}");
            }
        }
        // Zero ports refuse on both legs.
        assert!(validate_port_forward_request("127.0.0.1", 8080, 0, false).is_err());
        assert!(validate_port_forward_request("127.0.0.1", 0, 80, false).is_err());
        let err = validate_port_forward_request("127.0.0.1", 8080, 0, false).unwrap_err();
        assert!(err.contains("guest port"), "{err}");
    }

    #[test]
    fn backend_profile_and_root_parse_strictly() {
        assert_eq!(parse_backend("auto"), Ok(None));
        assert_eq!(parse_backend("microvm"), Ok(Some(MachineBackend::Microvm)));
        assert!(parse_backend("kvm").is_err());
        assert_eq!(
            resolve_backend("auto", "process"),
            Ok(MachineBackend::Process)
        );
        assert_eq!(
            resolve_backend("container", "process"),
            Ok(MachineBackend::Container)
        );
        assert_eq!(resolve_backend("auto", "auto"), Ok(MachineBackend::Process));
        assert_eq!(
            resolve_backend("auto", "microvm"),
            Ok(MachineBackend::Microvm)
        );
        assert_eq!(parse_profile("cuda-dev"), Ok(WorkloadProfile::CudaDev));
        assert!(parse_profile("gpu").is_err());
        assert_eq!(parse_root_mode("guest-root"), Ok(RootMode::GuestRoot));
        assert!(parse_root_mode("root").is_err());
    }

    #[test]
    fn create_spec_carries_agent_env_and_validates_profile() {
        let spec = build_create_spec(
            "dev",
            &opts("process", "agent-workspace", Some("codex")),
            &machines_config(),
        )
        .unwrap();
        assert_eq!(spec.backend, MachineBackend::Process);
        assert_eq!(spec.env.get("RUNNER_AGENT_HARNESS").unwrap(), "codex");
        assert_eq!(spec.env.get("HOME").unwrap(), "/workspace/.agent-home");
        // GPU profile with zero devices fails closed.
        assert!(
            build_create_spec("g", &opts("microvm", "cuda-dev", None), &machines_config()).is_err()
        );
        // Bad names and zero resources fail closed.
        assert!(build_create_spec(
            "../x",
            &opts("process", "agent-workspace", None),
            &machines_config()
        )
        .is_err());
        let mut zero_cpu = opts("process", "agent-workspace", None);
        zero_cpu.vcpus = 0;
        assert!(build_create_spec("z", &zero_cpu, &machines_config()).is_err());
        assert!(AgentHarnessPreset::parse("nope").is_err());
        let _ = NewMachineSpec::named(
            "n",
            MachineBackend::Process,
            WorkloadProfile::AgentWorkspace,
        );
    }

    #[test]
    fn exec_cwd_confinement_rejects_escapes() {
        let workspace = Path::new("/machines/dev/workspace");
        assert_eq!(
            resolve_machine_cwd(workspace, None).unwrap(),
            workspace.to_path_buf()
        );
        assert_eq!(
            resolve_machine_cwd(workspace, Some("src/app")).unwrap(),
            workspace.join("src/app")
        );
        assert!(resolve_machine_cwd(workspace, Some("..")).is_err());
        assert!(resolve_machine_cwd(workspace, Some("a/../../..")).is_err());
        assert!(resolve_machine_cwd(workspace, Some("/etc")).is_err());
        assert!(resolve_machine_cwd(workspace, Some("  ")).is_err());
        assert!(validate_exec_request("dev", 30, &["echo".to_string()]).is_ok());
        assert!(validate_exec_request("../dev", 30, &["echo".to_string()]).is_err());
        assert!(validate_exec_request("dev", 0, &["echo".to_string()]).is_err());
    }

    #[test]
    fn renders_cover_list_inspect_control_and_attach() {
        assert_eq!(render_list_text(&[]), "no machines\n");
        let text = render_list_text(&[record("a"), record("b")]);
        assert!(text.contains("a process/agent-workspace running"), "{text}");
        let json: serde_json::Value =
            serde_json::from_str(&render_list_json(&[record("a")])).unwrap();
        assert_eq!(json[0]["name"], "a");
        let inspect = render_inspect_text(&record("a"));
        assert!(inspect.contains("machine 'a'"), "{inspect}");
        assert!(inspect.contains("vsock_cid: 10"), "{inspect}");
        let inspect_json: serde_json::Value =
            serde_json::from_str(&render_inspect_json(&record("a"))).unwrap();
        assert_eq!(inspect_json["vsock_cid"], 10);
        assert!(render_create_text(&record("a")).contains("'a' created"));
        assert!(render_fork_text("a", &record("b")).contains("forked from 'a'"));
        assert_eq!(
            render_control_text("a", MachineState::Created, MachineState::Running),
            "machine 'a': created -> running.\n"
        );
        assert_eq!(render_remove_text("a"), "removed machine 'a'.\n");
        let attach = render_attach_text("a", &record("a"), Path::new("/w"));
        assert!(attach.contains("vsock_cid: 10"), "{attach}");
        assert_eq!(
            control_action_from_name("pause"),
            Ok(MachineControlAction::Pause)
        );
    }

    #[test]
    fn attach_endpoints_gate_covers_backends_flags_and_ttys() {
        use runner_core::fs::machine::MachineBackend;
        // --endpoints always prints, even on a live TTY.
        for backend in [
            MachineBackend::Process,
            MachineBackend::Container,
            MachineBackend::Microvm,
        ] {
            assert!(should_print_attach_endpoints(
                backend, true, false, true, true
            ));
            assert!(should_print_attach_endpoints(
                backend, true, true, false, false
            ));
        }
        // Process backend always prints (no backend PTY).
        assert!(should_print_attach_endpoints(
            MachineBackend::Process,
            false,
            true,
            true,
            true
        ));
        // Non-TTY stdio prints unless --shell overrides.
        for backend in [MachineBackend::Container, MachineBackend::Microvm] {
            assert!(should_print_attach_endpoints(
                backend, false, false, false, true
            ));
            assert!(should_print_attach_endpoints(
                backend, false, false, true, false
            ));
            assert!(!should_print_attach_endpoints(
                backend, false, true, false, false
            ));
            // Live TTY on container/microvm goes interactive.
            assert!(!should_print_attach_endpoints(
                backend, false, false, true, true
            ));
        }
    }

    // `FdPollReader` over a `pipe(2)`: written bytes forward
    // through `AsyncRead`, and `drop` with the write end still
    // open (no EOF anywhere) returns promptly instead of
    // hanging on the pump thread.
    #[cfg(unix)]
    #[tokio::test]
    async fn fd_poll_reader_forwards_pipe_bytes_and_drops_promptly() {
        use tokio::io::AsyncReadExt;
        let mut wire = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(wire.as_mut_ptr()) }, 0);
        let (read_fd, write_fd) = (wire[0], wire[1]);
        let payload = b"hello-attach";
        let written = unsafe {
            libc::write(
                write_fd,
                payload.as_ptr() as *const libc::c_void,
                payload.len(),
            )
        };
        assert_eq!(written, payload.len() as isize);
        let mut reader = FdPollReader::from_borrowed_fd(read_fd);
        let mut got = vec![0u8; payload.len()];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            reader.read_exact(&mut got),
        )
        .await
        .expect("bytes arrive promptly")
        .unwrap();
        assert_eq!(got, payload);
        // Write end stays open: no EOF, yet drop must still
        // stop the pump thread within a small multiple of one
        // 50ms poll lap (generous bound — scheduling, not
        // timing, is under test).
        let started = std::time::Instant::now();
        drop(reader);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "drop hung: {:?}",
            started.elapsed()
        );
        unsafe {
            libc::close(write_fd);
            libc::close(read_fd);
        }
    }

    #[test]
    fn detach_chord_scanner_strips_and_latches() {
        assert_eq!(DETACH_CHORD, 0x1C);
        let mut scanner = DetachChordScanner::new();
        assert!(!scanner.take_detached());
        // Clean bytes pass through untouched, latch clear.
        assert_eq!(scanner.feed(b"echo hi\n"), b"echo hi\n");
        assert!(!scanner.take_detached());
        // Chords strip mid-run and latch exactly once each.
        assert_eq!(scanner.feed(b"a\x1cb\x1cc"), b"abc");
        assert!(scanner.take_detached());
        assert!(!scanner.take_detached());
        // A lone chord yields nothing but still latches.
        assert!(scanner.feed(&[DETACH_CHORD]).is_empty());
        assert!(scanner.take_detached());
        // Feeds stay independent (one-byte chord, no straddle).
        assert_eq!(scanner.feed(b"tail"), b"tail");
        assert!(!scanner.take_detached());
    }

    // The adapter forwards until the first chord, then EOFs with
    // the chord recorded (plain EOFs stay distinguishable).
    #[cfg(unix)]
    #[tokio::test]
    async fn detach_chord_reader_eofs_after_chord() {
        use tokio::io::AsyncReadExt;
        let inner = std::io::Cursor::new(b"ab\x1ccd".to_vec());
        let mut reader = DetachChordReader::new(tokio::io::BufReader::new(inner));
        assert!(!reader.chord_seen());
        let mut first = vec![0u8; 2];
        reader.read_exact(&mut first).await.unwrap();
        assert_eq!(first, b"ab");
        // The chord run strips the chord, forwards the rest,
        // then EOFs (chord recorded for the exit note).
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"cd");
        assert!(reader.chord_seen());
        // Plain EOF never trips the chord flag.
        let inner = std::io::Cursor::new(b"xy".to_vec());
        let mut plain = DetachChordReader::new(tokio::io::BufReader::new(inner));
        let mut out = Vec::new();
        plain.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"xy");
        assert!(!plain.chord_seen());
    }
}

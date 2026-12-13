//! Tier-1 guest agent: runs inside the Firecracker guest, executes one
//! command per connection, and streams output back to the host over vsock.
//!
//! Protocol (newline-delimited JSON, base64 stdio): host sends one
//! [`ExecRequest`]; the guest replies with [`ExecChunk`]s and a final
//! [`ExecResult`]. Both sides share these types, so the wire format can
//! never drift.
//!
//! The agent is blocking std (no async runtime) so the guest binary stays
//! tiny. vsock connect uses raw libc syscalls instead of a vsock crate.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::io::FromRawFd;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine;
use serde::{Deserialize, Serialize};

/// Well-known vsock port the guest dials. Firecracker's UDS-backed vsock
/// forwards guest connections to the host listener; the port is a
/// convention both sides agree on.
pub const GUEST_VSOCK_PORT: u32 = 5000;
/// Host context id (always 2 in vsock).
pub const HOST_CID: u32 = 2;
/// Exit code reported after killing an overrunning command.
pub const EXIT_TIMEOUT: i32 = 124;
/// argv the host sends before it pauses a VM for a golden snapshot.
/// The agent must not spawn this string and must not power off.
pub const SNAPSHOT_WARMUP_SENTINEL: &str = "__runner_snapshot_warmup__";

/// What one accepted session did. Warmup keeps PID 1 alive so it
/// can dial the vsock listener that appears after snapshot resume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentSession {
    /// Sentinel served. The caller dials again.
    Warmup,
    /// A real command finished.
    Executed,
}

/// Decode a seed and apply a hostname before a real guest command.
/// Snapshot warmup leaves both fields unset and does not call this.
pub fn prepare_guest_isolation(
    seed_b64: Option<&str>,
    hostname: Option<&str>,
) -> Result<(), String> {
    if let Some(seed_b64) = seed_b64.map(str::trim).filter(|value| !value.is_empty()) {
        let seed = base64::engine::general_purpose::STANDARD
            .decode(seed_b64)
            .map_err(|err| format!("entropy seed: {err}"))?;
        if seed.len() < 32 {
            return Err("entropy seed shorter than 32 bytes".to_string());
        }
        #[cfg(target_os = "linux")]
        credit_linux_entropy(&seed)?;
    }
    if let Some(hostname) = hostname {
        validate_hostname(hostname)?;
        #[cfg(unix)]
        apply_hostname(hostname)?;
    }
    Ok(())
}

fn validate_hostname(hostname: &str) -> Result<(), String> {
    if hostname.is_empty() || hostname.len() > 64 {
        return Err("instance hostname must be 1..=64 characters".to_string());
    }
    if !hostname.is_ascii()
        || hostname
            .chars()
            .any(|ch| ch.is_ascii_control() || ch == ' ')
    {
        return Err("instance hostname must be non-empty ASCII".to_string());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn credit_linux_entropy(seed: &[u8]) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/urandom")
        .map_err(|err| format!("urandom: {err}"))?;
    file.write_all(seed)
        .map_err(|err| format!("urandom write: {err}"))?;
    let bits = i32::try_from(seed.len().saturating_mul(8)).unwrap_or(i32::MAX);
    let len = i32::try_from(seed.len()).unwrap_or(i32::MAX);
    let mut words = Vec::<u32>::with_capacity(2 + seed.len().div_ceil(4));
    words.push(u32::from_ne_bytes(bits.to_ne_bytes()));
    words.push(u32::from_ne_bytes(len.to_ne_bytes()));
    let mut chunk = [0u8; 4];
    for (index, byte) in seed.iter().enumerate() {
        chunk[index % 4] = *byte;
        if index % 4 == 3 {
            words.push(u32::from_ne_bytes(chunk));
            chunk = [0u8; 4];
        }
    }
    if !seed.len().is_multiple_of(4) {
        words.push(u32::from_ne_bytes(chunk));
    }
    const RNDADDENTROPY: libc::Ioctl = 0x4008_5203;
    const RNDRESEEDCRNG: libc::Ioctl = 0x5207;
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), RNDADDENTROPY, words.as_ptr()) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EPERM) {
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), RNDRESEEDCRNG) };
        if rc != 0 {
            let fallback = std::io::Error::last_os_error();
            if fallback.raw_os_error() != Some(libc::EPERM) {
                eprintln!("runner: RNDRESEEDCRNG failed ({fallback}); urandom write stands");
            }
        }
        return Ok(());
    }
    eprintln!("runner: RNDADDENTROPY failed ({err}); urandom write stands");
    Ok(())
}

#[cfg(unix)]
fn apply_hostname(hostname: &str) -> Result<(), String> {
    let name = hostname.as_ptr() as *const libc::c_char;
    // Linux takes a `size_t` length. Other Unix (macOS) takes `c_int`.
    #[cfg(target_os = "linux")]
    let rc = unsafe { libc::sethostname(name, hostname.len()) };
    #[cfg(all(unix, not(target_os = "linux")))]
    let rc = unsafe {
        libc::sethostname(
            name,
            libc::c_int::try_from(hostname.len()).unwrap_or(libc::c_int::MAX),
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EPERM) {
        eprintln!("runner: sethostname refused ({err}); continuing unprivileged");
        return Ok(());
    }
    Err(format!("sethostname: {err}"))
}

/// `true` when `argv` is exactly the snapshot warmup sentinel.
pub fn is_snapshot_warmup(argv: &[String]) -> bool {
    argv.len() == 1 && argv[0] == SNAPSHOT_WARMUP_SENTINEL
}
/// Stdio read size per chunk (matches the daemon's 8 KiB capture chunks).
pub const CHUNK_READ_BYTES: usize = 8 * 1024;
/// [`ExecChunk::stream`] value for stdout.
pub const STREAM_STDOUT: u8 = 1;
/// [`ExecChunk::stream`] value for stderr.
pub const STREAM_STDERR: u8 = 2;

/// One command to run (host -> guest).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecRequest {
    pub argv: Vec<String>,
    pub cwd: String,
    pub env: Vec<(String, String)>,
    pub timeout_secs: u64,
    /// Fresh entropy for the guest CRNG. `None` on snapshot warmup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entropy_seed_b64: Option<String>,
    /// Guest hostname applied before the command. `None` keeps the image name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_hostname: Option<String>,
    /// Keep serving further commands on this stream after the
    /// result (`None`/`false` behaves exactly like [`run_agent`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_alive: Option<bool>,
    /// Guest service units to supervise for the session. Empty by
    /// default, so default requests stay byte-identical on the wire.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<GuestServiceUnit>,
}

/// One supervised guest service unit (host -> guest).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestServiceUnit {
    pub name: String,
    pub argv: Vec<String>,
    pub cwd: String,
    pub restart_on_exit: bool,
}

/// One stdio fragment (guest -> host, base64 so lines never break).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecChunk {
    pub stream: u8,
    pub data_b64: String,
}

/// Final exit status (guest -> host, exactly one per session).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecResult {
    pub exit_code: i32,
}

/// Serialize one protocol line, newline-terminated.
pub fn encode_line<T: Serialize>(value: &T) -> Result<String, String> {
    let mut line =
        serde_json::to_string(value).map_err(|e| format!("encode protocol line: {e}"))?;
    line.push('\n');
    Ok(line)
}

/// Parse one protocol line (trailing newline tolerated).
pub fn decode_line<T: serde::de::DeserializeOwned>(line: &str) -> Result<T, String> {
    serde_json::from_str(line.trim_end_matches('\n'))
        .map_err(|e| format!("decode protocol line: {e}"))
}

/// Connect to the host over vsock, returning the stream as a file.
///
/// Raw syscalls with the kernel `sockaddr_vm` layout (no vsock crate, so
/// the guest binary keeps zero non-workspace dependencies). The fd is
/// closed on every error path and owned by the returned `File` on success.
#[cfg(unix)]
pub fn connect_host(cid: u32, port: u32) -> std::io::Result<File> {
    #[repr(C)]
    struct SockAddrVm {
        family: u16,
        reserved1: u16,
        port: u32,
        cid: u32,
        flags: u8,
        zero: [u8; 3],
    }
    const AF_VSOCK: libc::c_int = 40;
    // SAFETY: single-purpose socket/connect/close sequence; the address
    // struct matches the kernel layout (16 bytes) and the fd never leaks.
    unsafe {
        let fd = libc::socket(AF_VSOCK, libc::SOCK_STREAM, 0);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let addr = SockAddrVm {
            family: AF_VSOCK as u16,
            reserved1: 0,
            port,
            cid,
            flags: 0,
            zero: [0; 3],
        };
        let rc = libc::connect(
            fd,
            &addr as *const SockAddrVm as *const libc::sockaddr,
            std::mem::size_of::<SockAddrVm>() as libc::socklen_t,
        );
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(err);
        }
        Ok(File::from_raw_fd(fd))
    }
}

/// Windows has no vsock; the guest agent cannot dial the host.
#[cfg(windows)]
pub fn connect_host(_cid: u32, _port: u32) -> std::io::Result<File> {
    eprintln!("[runner] unsupported on Windows: guest-agent (vsock)");
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "unsupported on Windows: guest-agent (vsock)",
    ))
}

fn pump_pipe<R: Read, W: Write>(
    mut reader: R,
    stream: u8,
    writer: &std::sync::Mutex<W>,
) -> Result<(), String> {
    let engine = base64::engine::general_purpose::STANDARD;
    let mut buf = vec![0u8; CHUNK_READ_BYTES];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("read guest stdio: {e}"))?;
        if n == 0 {
            break;
        }
        let line = encode_line(&ExecChunk {
            stream,
            data_b64: engine.encode(&buf[..n]),
        })?;
        writer
            .lock()
            .map_err(|_| "chunk writer lock poisoned".to_string())?
            .write_all(line.as_bytes())
            .map_err(|e| format!("send chunk: {e}"))?;
    }
    Ok(())
}

/// Orderly write-side shutdown for session streams: the vsock
/// `File` via libc (UnixStream has it natively). Draining the final
/// frame before close is what keeps Firecracker's host epoll loop
/// from losing the result under load.
pub trait ShutdownWrite {
    fn shutdown_write(&self) -> std::io::Result<()>;
}

#[cfg(unix)]
impl ShutdownWrite for std::fs::File {
    fn shutdown_write(&self) -> std::io::Result<()> {
        use std::os::unix::io::AsRawFd;
        // SAFETY: live fd from our own stream; SHUT_WR only.
        let rc = unsafe { libc::shutdown(self.as_raw_fd(), libc::SHUT_WR) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(unix)]
impl ShutdownWrite for std::os::unix::net::UnixStream {
    fn shutdown_write(&self) -> std::io::Result<()> {
        self.shutdown(std::net::Shutdown::Write)
    }
}

/// Serve one exec session on an established stream: read the request, run
/// it, stream chunks, send the result. Blocking; call on a thread.
pub fn run_agent<S: Read + Write + ShutdownWrite + Send + 'static>(
    mut stream: S,
) -> Result<AgentSession, String> {
    let mut reader = BufReader::new(&mut stream);
    let request = read_request(&mut reader)?
        .ok_or_else(|| "host closed the stream before sending a request".to_string())?;
    serve_request(reader.into_inner(), request, true)
}

/// Read one request frame through a caller-held buffered reader.
/// The reader MUST outlive a keep-alive session: pipelined requests
/// arrive in one fill, and a fresh buffer per read would swallow the
/// next request line and deadlock both sides. `Ok(None)` is a clean
/// host EOF (no partial line); any undecodable line is an error.
fn read_request<R: BufRead>(reader: &mut R) -> Result<Option<ExecRequest>, String> {
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| format!("read request: {e}"))?;
    if line.is_empty() {
        return Ok(None);
    }
    decode_line(&line).map(Some)
}

/// Serve one already-read request: warmup short-circuit or spawn,
/// stream chunks, and send the result. `shutdown_at_end` shuts the
/// write side (plus the drain pause) for single-shot sessions;
/// keep-alive sessions stay open for the next request. The pump
/// threads borrow the stream through a scope, so the bytes are
/// identical to the historical single-shot flow either way.
fn serve_request<S: Read + Write + ShutdownWrite + Send>(
    stream: &mut S,
    request: ExecRequest,
    shutdown_at_end: bool,
) -> Result<AgentSession, String> {
    if request.argv.is_empty() {
        return Err("empty argv in exec request".to_string());
    }
    if is_snapshot_warmup(&request.argv) {
        let line = encode_line(&ExecResult { exit_code: 0 })?;
        stream
            .write_all(line.as_bytes())
            .map_err(|e| format!("send warmup result: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("flush warmup result: {e}"))?;
        if shutdown_at_end {
            stream
                .shutdown_write()
                .map_err(|e| format!("shutdown warmup stream: {e}"))?;
        }
        return Ok(AgentSession::Warmup);
    }
    prepare_guest_isolation(
        request.entropy_seed_b64.as_deref(),
        request.instance_hostname.as_deref(),
    )?;
    let mut child = Command::new(&request.argv[0])
        .args(&request.argv[1..])
        .current_dir(&request.cwd)
        .envs(request.env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", request.argv[0]))?;

    let stdout = child.stdout.take().ok_or("stdout was not piped")?;
    let stderr = child.stderr.take().ok_or("stderr was not piped")?;
    let writer = std::sync::Mutex::new(&mut *stream);
    let exit_code = std::thread::scope(|scope| -> Result<i32, String> {
        let pump_out = scope.spawn(|| pump_pipe(stdout, STREAM_STDOUT, &writer));
        let pump_err = scope.spawn(|| pump_pipe(stderr, STREAM_STDERR, &writer));

        let deadline = Instant::now() + Duration::from_secs(request.timeout_secs.max(1));
        let exit_code = loop {
            if let Some(status) = child
                .try_wait()
                .map_err(|e| format!("wait for guest command: {e}"))?
            {
                break status.code().unwrap_or(1);
            }
            if Instant::now() >= deadline {
                child.kill().ok();
                let _ = child.wait();
                break EXIT_TIMEOUT;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        pump_out
            .join()
            .map_err(|_| "stdout pump panicked".to_string())??;
        pump_err
            .join()
            .map_err(|_| "stderr pump panicked".to_string())??;
        Ok(exit_code)
    })?;

    let line = encode_line(&ExecResult { exit_code })?;
    {
        let mut guard = writer
            .lock()
            .map_err(|_| "result writer lock poisoned".to_string())?;
        guard
            .write_all(line.as_bytes())
            .map_err(|e| format!("send result: {e}"))?;
        guard.flush().map_err(|e| format!("flush result: {e}"))?;
    }
    if shutdown_at_end {
        // Orderly shutdown plus a drain pause: the host epoll loop gets
        // CPU cycles to pull the final frame before we exit. Without
        // this, PID-1 exit can halt the virtio queues first and the
        // result frame never arrives (observed live under host load).
        stream
            .shutdown_write()
            .map_err(|e| format!("shutdown result stream: {e}"))?;
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(AgentSession::Executed)
}

/// Dial, serve, and on a warmup session dial again. Connect errors
/// back off from 1 ms to 10 ms and give up after 5 seconds so a
/// resume that never publishes a listener cannot spin. A real exec
/// returns; PID 1 poweroff stays the caller's job.
pub fn run_until_executed<F, S>(mut connect: F) -> Result<(), String>
where
    F: FnMut() -> std::io::Result<S>,
    S: Read + Write + ShutdownWrite + Send + 'static,
{
    let mut backoff = Duration::from_millis(1);
    let mut deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match connect() {
            Ok(stream) => {
                backoff = Duration::from_millis(1);
                match run_agent(stream)? {
                    AgentSession::Warmup => {
                        deadline = Instant::now() + Duration::from_secs(5);
                    }
                    AgentSession::Executed => return Ok(()),
                }
            }
            Err(err) => {
                if Instant::now() >= deadline {
                    return Err(format!("guest dial failed: {err}"));
                }
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(Duration::from_millis(10));
            }
        }
    }
}

/// Supervisor poll cadence for service exits.
const SUPERVISOR_POLL: Duration = Duration::from_millis(50);
/// First restart delay; doubles per consecutive failure.
const RESTART_BACKOFF_START: Duration = Duration::from_millis(100);
/// Restart delay ceiling (bounded backoff).
const RESTART_BACKOFF_MAX: Duration = Duration::from_secs(10);
/// Grace between SIGTERM and SIGKILL at shutdown.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

struct SupervisedService {
    spec: GuestServiceUnit,
    child: Option<std::process::Child>,
    backoff: Duration,
    restart_at: Option<Instant>,
}

fn spawn_service_unit(spec: &GuestServiceUnit) -> Result<std::process::Child, String> {
    if spec.argv.is_empty() {
        return Err(format!("service {:?} has empty argv", spec.name));
    }
    Command::new(&spec.argv[0])
        .args(&spec.argv[1..])
        .current_dir(&spec.cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn service {:?}: {e}", spec.name))
}

/// Blocking-std supervisor for declared guest service units: one
/// background thread polls exits and restarts only
/// `restart_on_exit` units with capped exponential backoff.
/// Shutdown is `SIGTERM -> grace -> SIGKILL` (Windows has no
/// SIGTERM: the grace still applies, then the process is killed).
/// Dropping shuts down synchronously.
pub struct ServiceSupervisor {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl ServiceSupervisor {
    /// Spawn every unit, failing closed (already-started units are
    /// killed) when any unit fails to spawn.
    pub fn start(units: &[GuestServiceUnit]) -> Result<Self, String> {
        let mut services = Vec::with_capacity(units.len());
        for unit in units {
            match spawn_service_unit(unit) {
                Ok(child) => services.push(SupervisedService {
                    spec: unit.clone(),
                    child: Some(child),
                    backoff: RESTART_BACKOFF_START,
                    restart_at: None,
                }),
                Err(err) => {
                    for service in &mut services {
                        if let Some(mut child) = service.child.take() {
                            child.kill().ok();
                            let _ = child.wait();
                        }
                    }
                    return Err(err);
                }
            }
        }
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker_stop = std::sync::Arc::clone(&stop);
        let worker = std::thread::spawn(move || supervise_loop(services, worker_stop));
        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }

    /// Signal stop and wait for graceful teardown to finish.
    pub fn shutdown(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for ServiceSupervisor {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn supervise_loop(
    mut services: Vec<SupervisedService>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    while !stop.load(std::sync::atomic::Ordering::SeqCst) {
        for service in &mut services {
            poll_service(service);
        }
        std::thread::sleep(SUPERVISOR_POLL);
    }
    shutdown_services(&mut services, SHUTDOWN_GRACE);
}

fn poll_service(service: &mut SupervisedService) {
    if let Some(child) = service.child.as_mut() {
        match child.try_wait() {
            Ok(Some(_)) => {
                service.child = None;
            }
            Ok(None) => return,
            // Reaped elsewhere (the PID-1 orphan sweep): treat as
            // exited so restart policy still applies.
            Err(_) => {
                service.child = None;
            }
        }
    }
    if !service.spec.restart_on_exit {
        return;
    }
    let now = Instant::now();
    match service.restart_at {
        None => {
            service.restart_at = Some(now + service.backoff);
        }
        Some(at) if now >= at => match spawn_service_unit(&service.spec) {
            Ok(child) => {
                service.child = Some(child);
                service.backoff = RESTART_BACKOFF_START;
                service.restart_at = None;
            }
            Err(_) => {
                service.backoff = (service.backoff * 2).min(RESTART_BACKOFF_MAX);
                service.restart_at = Some(now + service.backoff);
            }
        },
        Some(_) => {}
    }
}

fn shutdown_services(services: &mut [SupervisedService], grace: Duration) {
    for service in services.iter_mut() {
        if let Some(child) = service.child.as_mut() {
            terminate_child(child);
        }
    }
    let deadline = Instant::now() + grace;
    loop {
        let mut alive = false;
        for service in services.iter_mut() {
            if let Some(child) = service.child.as_mut() {
                match child.try_wait() {
                    Ok(Some(_)) | Err(_) => {
                        service.child = None;
                    }
                    Ok(None) => alive = true,
                }
            }
        }
        if !alive || Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    for service in services.iter_mut() {
        if let Some(mut child) = service.child.take() {
            child.kill().ok();
            let _ = child.wait();
        }
    }
}

#[cfg(unix)]
fn terminate_child(child: &mut std::process::Child) {
    // SAFETY: kill(2) on our own live child pid; result ignored
    // (already-exited children fall out in the grace poll).
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
}

/// Windows has no SIGTERM: cooperative exits still drain during the
/// grace window, then the survivor is killed.
#[cfg(windows)]
fn terminate_child(_child: &mut std::process::Child) {}

/// Reap zombie children (PID-1 duty): orphaned grandchildren
/// reparent to init and linger as zombies without this. Returns the
/// number reaped. Call only between commands, never while an exec
/// child is being waited on: `waitpid(-1)` cannot tell an orphan
/// from a live exec child.
#[cfg(unix)]
fn reap_orphaned_children() -> usize {
    let mut reaped = 0;
    loop {
        let mut status = 0;
        // SAFETY: waitpid(-1, WNOHANG) with a valid status slot.
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if pid <= 0 {
            break;
        }
        reaped += 1;
    }
    reaped
}

#[cfg(windows)]
fn reap_orphaned_children() -> usize {
    0
}

/// Serve sequential `keep_alive` command sessions on one stream
/// without powering off between calls: read, serve, repeat while
/// the served request set `keep_alive`, stopping at the first
/// non-keep-alive request or clean host EOF. Service units from
/// the first request that declares any are supervised for the
/// session (warmup requests never start services) and torn down
/// gracefully on stop. Blocking; call on a thread.
pub fn run_persistent_agent_loop<S: Read + Write + ShutdownWrite + Send>(
    mut stream: S,
) -> Result<(), String> {
    let mut supervisor: Option<ServiceSupervisor> = None;
    // One buffer for the whole session (see `read_request`): the
    // host pipelines requests, and only a persistent reader keeps
    // a request that arrived alongside its predecessor.
    let mut reader = BufReader::new(&mut stream);
    while let Some(request) = read_request(&mut reader)? {
        if request.argv.is_empty() {
            return Err("empty argv in exec request".to_string());
        }
        let keep_alive = request.keep_alive == Some(true);
        if !is_snapshot_warmup(&request.argv)
            && supervisor.is_none()
            && !request.services.is_empty()
        {
            supervisor = Some(ServiceSupervisor::start(&request.services)?);
        }
        serve_request(&mut **reader.get_mut(), request, false)?;
        reap_orphaned_children();
        if !keep_alive {
            break;
        }
    }
    drop(reader);
    drop(supervisor);
    stream
        .shutdown_write()
        .map_err(|e| format!("shutdown persistent stream: {e}"))?;
    std::thread::sleep(Duration::from_millis(50));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serializes every test that spawns or reaps children:
    /// `waitpid(-1)` in the orphan sweep cannot tell its own
    /// zombies from a sibling test's still-unwaited child, so the
    /// sweep must never run concurrently with another test's
    /// `try_wait` polling. (Separate test binaries are separate
    /// processes and immune.)
    #[cfg(unix)]
    static CHILD_TEST_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn sample_request() -> ExecRequest {
        ExecRequest {
            argv: vec!["sh".to_string(), "-c".to_string(), "echo hi".to_string()],
            cwd: "/".to_string(),
            env: vec![("A".to_string(), "b=c".to_string())],
            timeout_secs: 60,
            entropy_seed_b64: None,
            instance_hostname: None,
            keep_alive: None,
            services: Vec::new(),
        }
    }

    #[test]
    fn exec_request_round_trips_entropy_and_rejects_unknown_fields() {
        use base64::Engine;
        let seed = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let request = ExecRequest {
            entropy_seed_b64: Some(seed),
            instance_hostname: Some("runner-vm-abcd".to_string()),
            ..sample_request()
        };
        let line = encode_line(&request).unwrap();
        assert_eq!(decode_line::<ExecRequest>(&line).unwrap(), request);
        let unknown = "{\"argv\":[],\"cwd\":\"/\",\"env\":[],\"timeout_secs\":1,\"extra\":true}\n";
        assert!(decode_line::<ExecRequest>(unknown).is_err());
        let warmup = "{\"argv\":[\"__runner_snapshot_warmup__\"],\"cwd\":\"/\",\"env\":[],\"timeout_secs\":1}\n";
        let decoded = decode_line::<ExecRequest>(warmup).unwrap();
        assert!(decoded.entropy_seed_b64.is_none());
        assert!(decoded.instance_hostname.is_none());
    }

    #[test]
    fn entropy_seed_rejects_bad_base64_and_short_seeds() {
        use base64::Engine;
        let bad = prepare_guest_isolation(Some("@@@"), None).unwrap_err();
        assert!(bad.contains("entropy seed"), "{bad}");
        let short = base64::engine::general_purpose::STANDARD.encode([1u8; 16]);
        let short_err = prepare_guest_isolation(Some(&short), None).unwrap_err();
        assert!(short_err.contains("shorter than 32"), "{short_err}");
        assert!(prepare_guest_isolation(None, Some("")).is_err());
        assert!(prepare_guest_isolation(None, Some("has space")).is_err());
        assert!(prepare_guest_isolation(None, Some(&"a".repeat(65))).is_err());
        let seed = base64::engine::general_purpose::STANDARD.encode([9u8; 64]);
        prepare_guest_isolation(Some(&seed), Some("runner-vm-test")).unwrap();
    }

    #[test]
    fn protocol_round_trips() {
        let request = sample_request();
        let line = encode_line(&request).unwrap();
        assert!(line.ends_with('\n'));
        assert_eq!(decode_line::<ExecRequest>(&line).unwrap(), request);

        let chunk = ExecChunk {
            stream: STREAM_STDERR,
            data_b64: "aGk=".to_string(),
        };
        let line = encode_line(&chunk).unwrap();
        assert_eq!(decode_line::<ExecChunk>(&line).unwrap(), chunk);

        let result = ExecResult { exit_code: 7 };
        let line = encode_line(&result).unwrap();
        assert_eq!(decode_line::<ExecResult>(&line).unwrap(), result);
    }

    #[test]
    fn protocol_rejects_malformed_and_foreign_lines() {
        assert!(decode_line::<ExecRequest>("not json\n").is_err());
        assert!(decode_line::<ExecChunk>("{\"stream\":1}\n").is_err());
        // Unknown fields are rejected so wire drift fails loudly.
        assert!(decode_line::<ExecResult>("{\"exit_code\":0,\"extra\":1}\n").is_err());
        // Message kinds are unambiguous: a chunk never parses as a result.
        let chunk = encode_line(&ExecChunk {
            stream: STREAM_STDOUT,
            data_b64: "eA==".to_string(),
        })
        .unwrap();
        assert!(decode_line::<ExecResult>(&chunk).is_err());
    }

    // Full session over a socket pair: the result frame arrives with
    // the child's exit code, then an orderly EOF (no RST, no loss).
    // Pins the serve-chunks-then-result-then-shutdown mechanism; the
    // vsock race itself is proven by the live KVM harness.
    #[cfg(unix)]
    #[test]
    fn session_result_precedes_orderly_shutdown() {
        use std::os::unix::net::UnixStream;

        let _guard = CHILD_TEST_MUTEX.lock().unwrap();
        let (host, guest) = UnixStream::pair().unwrap();
        let agent = std::thread::spawn(move || run_agent(guest));
        let request = ExecRequest {
            argv: vec!["/bin/echo".to_string(), "hi".to_string()],
            cwd: "/".to_string(),
            env: Vec::new(),
            timeout_secs: 10,
            entropy_seed_b64: None,
            instance_hostname: None,
            keep_alive: None,
            services: Vec::new(),
        };
        let mut host_write = host.try_clone().unwrap();
        std::io::Write::write_all(&mut host_write, encode_line(&request).unwrap().as_bytes())
            .unwrap();
        let mut lines = std::io::BufReader::new(host).lines();
        let mut saw_chunk = false;
        let mut saw_result = false;
        for line in lines.by_ref() {
            let line = line.unwrap();
            if let Ok(result) = decode_line::<ExecResult>(&line) {
                assert_eq!(result.exit_code, 0);
                saw_result = true;
                break;
            }
            let chunk = decode_line::<ExecChunk>(&line).unwrap();
            assert_eq!(chunk.stream, STREAM_STDOUT);
            saw_chunk = true;
        }
        assert!(saw_chunk, "expected at least one stdout chunk");
        assert!(saw_result, "expected a final result frame");
        assert!(lines.next().is_none(), "expected EOF after result");
        assert_eq!(agent.join().unwrap().unwrap(), AgentSession::Executed);
    }

    /// Warmup answers exit 0 without spawning, then a second session
    /// runs a real command. This is the snapshot resume shape.
    #[cfg(unix)]
    #[test]
    fn warmup_then_exec_over_loopback() {
        use std::os::unix::net::{UnixListener, UnixStream};

        let _guard = CHILD_TEST_MUTEX.lock().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "runner-warmup-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agent.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let dial = path.clone();
        let agent = std::thread::spawn(move || run_until_executed(|| UnixStream::connect(&dial)));

        let (mut host, _addr) = listener.accept().unwrap();
        let warmup = ExecRequest {
            argv: vec![SNAPSHOT_WARMUP_SENTINEL.to_string()],
            cwd: "/".to_string(),
            env: Vec::new(),
            timeout_secs: 5,
            entropy_seed_b64: None,
            instance_hostname: None,
            keep_alive: None,
            services: Vec::new(),
        };
        std::io::Write::write_all(&mut host, encode_line(&warmup).unwrap().as_bytes()).unwrap();
        let mut lines = std::io::BufReader::new(host).lines();
        let result = decode_line::<ExecResult>(&lines.next().unwrap().unwrap()).unwrap();
        assert_eq!(result.exit_code, 0);
        assert!(lines.next().is_none(), "warmup must EOF without chunks");

        let (mut host, _addr) = listener.accept().unwrap();
        let request = ExecRequest {
            argv: vec!["/bin/echo".to_string(), "hi".to_string()],
            cwd: "/".to_string(),
            env: Vec::new(),
            timeout_secs: 10,
            entropy_seed_b64: None,
            instance_hostname: None,
            keep_alive: None,
            services: Vec::new(),
        };
        std::io::Write::write_all(&mut host, encode_line(&request).unwrap().as_bytes()).unwrap();
        let mut lines = std::io::BufReader::new(host).lines();
        let mut saw_result = false;
        for line in lines.by_ref() {
            let line = line.unwrap();
            if let Ok(result) = decode_line::<ExecResult>(&line) {
                assert_eq!(result.exit_code, 0);
                saw_result = true;
                break;
            }
        }
        assert!(saw_result);
        agent.join().unwrap().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_request_wire_bytes_have_no_new_fields() {
        let line = encode_line(&sample_request()).unwrap();
        assert!(!line.contains("keep_alive"), "{line}");
        assert!(!line.contains("services"), "{line}");
        // Old readers (deny_unknown_fields included) still parse it.
        let parsed = decode_line::<ExecRequest>(&line).unwrap();
        assert_eq!(parsed, sample_request());
        assert!(decode_line::<ExecRequest>(
            "{\"argv\":[\"x\"],\"cwd\":\"/\",\"env\":[],\"timeout_secs\":1,\"bogus\":1}"
        )
        .is_err());
    }

    #[test]
    fn keep_alive_and_services_round_trip() {
        let request = ExecRequest {
            keep_alive: Some(true),
            services: vec![GuestServiceUnit {
                name: "dockerd".to_string(),
                argv: vec!["dockerd".to_string()],
                cwd: "/".to_string(),
                restart_on_exit: true,
            }],
            ..sample_request()
        };
        let line = encode_line(&request).unwrap();
        assert!(line.contains("keep_alive"), "{line}");
        assert_eq!(decode_line::<ExecRequest>(&line).unwrap(), request);
    }

    /// Two sequential commands on one stream: the first keeps the
    /// session alive, the second closes it. No poweroff between
    /// calls — both results arrive on the same connection.
    #[cfg(unix)]
    #[test]
    fn persistent_loop_serves_sequential_keep_alive_commands() {
        use std::os::unix::net::UnixStream;

        let _guard = CHILD_TEST_MUTEX.lock().unwrap();
        let (host, guest) = UnixStream::pair().unwrap();
        let agent = std::thread::spawn(move || run_persistent_agent_loop(guest));
        let mut host_write = host.try_clone().unwrap();
        for (word, keep) in [("one", true), ("two", false)] {
            let request = ExecRequest {
                argv: vec!["/bin/echo".to_string(), word.to_string()],
                cwd: "/".to_string(),
                env: Vec::new(),
                timeout_secs: 10,
                entropy_seed_b64: None,
                instance_hostname: None,
                keep_alive: Some(keep),
                services: Vec::new(),
            };
            std::io::Write::write_all(&mut host_write, encode_line(&request).unwrap().as_bytes())
                .unwrap();
        }
        let mut lines = std::io::BufReader::new(host).lines();
        let mut results = 0;
        for line in lines.by_ref() {
            let line = line.unwrap();
            if decode_line::<ExecResult>(&line).is_ok() {
                results += 1;
                if results == 2 {
                    break;
                }
            }
        }
        assert_eq!(results, 2, "expected two result frames on one stream");
        assert!(lines.next().is_none(), "expected EOF after final result");
        agent.join().unwrap().unwrap();
    }

    /// A supervised unit that exits instantly with `restart_on_exit`
    /// is restarted (its start counter grows); shutdown then tears
    /// the supervisor down cleanly.
    #[cfg(unix)]
    #[test]
    fn supervisor_restarts_and_shuts_down_cleanly() {
        let _guard = CHILD_TEST_MUTEX.lock().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "runner-svc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let counter = dir.join("starts");
        let unit = GuestServiceUnit {
            name: "flapper".to_string(),
            argv: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                format!("echo x >> {}", counter.display()),
            ],
            cwd: "/".to_string(),
            restart_on_exit: true,
        };
        let mut supervisor = ServiceSupervisor::start(std::slice::from_ref(&unit)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let starts = std::fs::read_to_string(&counter)
                .map(|text| text.lines().count())
                .unwrap_or(0);
            if starts >= 3 {
                break;
            }
            assert!(Instant::now() < deadline, "service was never restarted");
            std::thread::sleep(Duration::from_millis(50));
        }
        supervisor.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// SIGTERM-able services exit during the grace window (fast
    /// shutdown); a SIGTERM-ignoring service survives to the grace
    /// deadline and is SIGKILLed (slow shutdown, still bounded).
    #[cfg(unix)]
    #[test]
    fn supervisor_shutdown_is_term_then_kill() {
        let _guard = CHILD_TEST_MUTEX.lock().unwrap();
        let quick = GuestServiceUnit {
            name: "sleeper".to_string(),
            argv: vec!["/bin/sleep".to_string(), "30".to_string()],
            cwd: "/".to_string(),
            restart_on_exit: false,
        };
        let mut supervisor = ServiceSupervisor::start(std::slice::from_ref(&quick)).unwrap();
        let started = Instant::now();
        supervisor.shutdown();
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "SIGTERM shutdown took {:?}",
            started.elapsed()
        );

        let stubborn = GuestServiceUnit {
            name: "stubborn".to_string(),
            argv: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "trap '' TERM; sleep 30".to_string(),
            ],
            cwd: "/".to_string(),
            restart_on_exit: false,
        };
        let mut supervisor = ServiceSupervisor::start(std::slice::from_ref(&stubborn)).unwrap();
        // Let the shell install its SIGTERM trap before signaling:
        // a SIGTERM that lands mid-exec kills even a stubborn
        // service (default disposition), which would prove nothing.
        std::thread::sleep(Duration::from_millis(500));
        let started = Instant::now();
        supervisor.shutdown();
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_secs(4),
            "SIGKILL fallback fired too early after {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(15),
            "shutdown was not bounded: {elapsed:?}"
        );
    }

    /// An un-waited zombie child is reaped by the PID-1 sweep.
    /// (In production the agent is PID 1, so orphaned
    /// grandchildren reparent to it and land in the same
    /// `waitpid(-1)` sweep; here a direct zombie proves the
    /// mechanics without `prctl` side effects on the test runner.)
    #[cfg(unix)]
    #[test]
    // Deliberate: the test proves `waitpid(-1)` reaps a child that
    // is never `wait()`ed through its handle.
    #[allow(clippy::zombie_processes)]
    fn orphan_sweep_reaps_zombie_children() {
        let _guard = CHILD_TEST_MUTEX.lock().unwrap();
        let _zombie = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("exit 3")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if reap_orphaned_children() >= 1 {
                break;
            }
            assert!(Instant::now() < deadline, "zombie was never reaped");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

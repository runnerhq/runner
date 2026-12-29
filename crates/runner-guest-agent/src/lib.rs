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

pub mod mux;
pub mod proxy_bridge;
pub mod vt;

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
/// Host listener port for the guest-dial secret proxy seam.
pub const SECRET_PROXY_VSOCK_PORT: u32 = 5001;
/// Host context id (always 2 in vsock).
pub const HOST_CID: u32 = 2;
/// Exit code reported after killing an overrunning command.
pub const EXIT_TIMEOUT: i32 = 124;
/// argv the host sends before it pauses a VM for a golden snapshot.
/// The agent must not spawn this string and must not power off.
pub const SNAPSHOT_WARMUP_SENTINEL: &str = "__runner_snapshot_warmup__";
/// argv querying supervised-service status inside a persistent
/// session. Served only by [`run_persistent_agent_loop`]:
/// single-shot sessions refuse it fail-closed, never spawning a
/// shell.
pub const SERVICE_STATUS_SENTINEL: &str = "__runner_service_status__";

/// What one accepted session did. Warmup keeps PID 1 alive so it
/// can dial the vsock listener that appears after snapshot resume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentSession {
    /// Sentinel served. The caller dials again.
    Warmup,
    /// A resume reseed was applied. The caller dials again for
    /// the first user command.
    Reseeded,
    /// A real command finished.
    Executed,
    /// A mux client detached. Panes survive in the process broker;
    /// the caller dials again for the next client.
    MuxDetached,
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

/// `true` when `argv` is exactly the service-status sentinel.
pub fn is_service_status_query(argv: &[String]) -> bool {
    argv.len() == 1 && argv[0] == SERVICE_STATUS_SENTINEL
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
    /// Run under a pseudo-terminal of this size (`None` keeps
    /// piped stdio). Unix guests only; Windows guests fail closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pty: Option<PtySpec>,
    /// Optional initial stdin payload (base64): injected before
    /// EOF on non-PTY commands, or written to the PTY master for
    /// interactive commands. `None` keeps stdin empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin_b64: Option<String>,
    /// Opt in to mid-session PTY input frames ([`PtyInput`]):
    /// only `Some(true)` spawns the guest stdin pump (which then
    /// waits for the end marker or EOF before the serve
    /// completes). `None`/`Some(false)` keeps the historical
    /// one-shot behavior — initial `stdin_b64`, output chunks,
    /// result — with no host-input wait. Skipped on the wire
    /// unless set, so default frames stay byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_stdin: Option<bool>,
    /// Optional in-guest localhost forwarder to the host secret proxy.
    /// Absent on the wire so default frames stay byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_proxy: Option<SecretProxySpec>,
}

/// Guest-side secret-proxy dial spec. The auth token is never logged.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretProxySpec {
    pub vsock_port: u32,
    pub proxy_auth_token: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_env_names: Vec<String>,
}

impl std::fmt::Debug for SecretProxySpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretProxySpec")
            .field("vsock_port", &self.vsock_port)
            .field("proxy_auth_token", &"<redacted>")
            .field("secret_env_names", &self.secret_env_names)
            .finish()
    }
}

impl SecretProxySpec {
    /// Reject unusable ports, tokens, and env names before any dial.
    pub fn validate(&self) -> Result<(), String> {
        if self.vsock_port == 0 {
            return Err("secret proxy vsock_port must be nonzero".to_string());
        }
        if self.proxy_auth_token.is_empty() {
            return Err("secret proxy auth token is empty".to_string());
        }
        if self.proxy_auth_token.bytes().any(|byte| {
            !byte.is_ascii_graphic()
                || byte == b'@'
                || byte == b':'
                || byte == b'\r'
                || byte == b'\n'
        }) {
            return Err("secret proxy auth token is invalid".to_string());
        }
        for name in &self.secret_env_names {
            if name.is_empty()
                || name.bytes().any(|byte| {
                    byte == b'=' || byte == 0 || byte.is_ascii_whitespace() || !byte.is_ascii()
                })
            {
                return Err("secret proxy env name is invalid".to_string());
            }
        }
        Ok(())
    }
}

/// Pseudo-terminal dimensions (columns × rows) for PTY execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtySpec {
    pub cols: u16,
    pub rows: u16,
}

/// Validate PTY dimensions: both axes in `1..=512`. Fail closed
/// (zero or absurd sizes never reach the `TIOCSWINSZ` ioctl).
pub fn validate_pty_spec(spec: &PtySpec) -> Result<(), String> {
    if spec.cols == 0 || spec.cols > 512 || spec.rows == 0 || spec.rows > 512 {
        return Err(format!(
            "pty size {}x{} out of range (each axis 1..=512)",
            spec.cols, spec.rows
        ));
    }
    Ok(())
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

/// Mid-session PTY input (host -> guest, interactive stdin and
/// terminal resizes). These frames flow only while a PTY exec is
/// running — after the guest read the [`ExecRequest`] and before
/// it wrote the [`ExecResult`] — so they never collide with
/// request/response framing, and [`ExecRequest`] stays
/// byte-identical on the wire. Host and guest ship in lockstep
/// (same release builds both), so no version gate is needed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtyInput {
    /// Keystrokes for the PTY master (base64). Written verbatim;
    /// the line discipline echoes and delivers them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin_b64: Option<String>,
    /// Terminal resize applied via `TIOCSWINSZ` (+ `SIGWINCH`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resize: Option<PtySpec>,
    /// End-of-input marker: the host sends exactly one, after
    /// reading the result frame, so the guest stdin reader exits
    /// before the next request line arrives on a reused stream.
    #[serde(default)]
    pub end: bool,
}

/// Largest decoded stdin payload accepted in one [`PtyInput`]
/// frame (256 KiB, mirroring the host's max protocol line).
pub const PTY_INPUT_MAX_BYTES: usize = 256 * 1024;

/// Session-line discriminator for snapshot-resume reseeds.
pub const POST_RESUME_KIND: &str = "post_resume";
/// Largest reseed line accepted off the wire (the payload is a
/// seed plus a clock plus an optional id; anything larger is a
/// runaway or hostile host).
pub const POST_RESUME_MAX: usize = 4096;

/// Snapshot-resume reseed (host -> guest): fresh guest entropy
/// plus the host resume clock, sent on its own session before
/// the first user command. The optional `vmgenid` is
/// host-side correlation metadata (validated for shape here,
/// recorded in the host's fork artifacts); the guest applies
/// the seed through [`prepare_guest_isolation`] and acks with an
/// [`ExecResult`] `0`, spawning nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostResume {
    pub kind: String,
    pub entropy_seed_b64: String,
    pub resumed_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vmgenid: Option<String>,
}

/// Whether a session line opens a reseed (checked BEFORE
/// [`ExecRequest`] decoding, mirroring [`mux::is_mux_hello`]):
/// valid JSON carrying `"kind":"post_resume"`. Legacy request
/// lines never match, so they decode exactly as before.
pub fn is_post_resume_hello(line: &str) -> bool {
    if line.len() > POST_RESUME_MAX || !line.contains(POST_RESUME_KIND) {
        return false;
    }
    match serde_json::from_str::<serde_json::Value>(line) {
        Ok(serde_json::Value::Object(map)) => {
            matches!(map.get("kind"), Some(serde_json::Value::String(kind)) if kind == POST_RESUME_KIND)
        }
        _ => false,
    }
}

/// VMGenID correlation shape: `1..=64` ASCII id characters
/// (UUIDs, hex tokens). Fail closed on anything else.
pub fn validate_vmgenid(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 64 {
        return Err("vmgenid must be 1..=64 characters".to_string());
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("vmgenid must be ASCII alphanumeric, '-' or '_'".to_string());
    }
    Ok(())
}

/// Decode and validate a reseed line (see
/// [`is_post_resume_hello`]): bounded length, exact kind, a
/// non-empty seed (byte length enforced at apply time by
/// [`prepare_guest_isolation`]), a nonzero resume clock, and a
/// well-formed optional `vmgenid`.
pub fn decode_post_resume(line: &str) -> Result<PostResume, String> {
    if line.len() > POST_RESUME_MAX {
        return Err(format!(
            "post_resume carries {} bytes (max {POST_RESUME_MAX})",
            line.len()
        ));
    }
    let resume: PostResume =
        serde_json::from_str(line).map_err(|e| format!("decode post_resume: {e}"))?;
    if resume.kind != POST_RESUME_KIND {
        return Err(format!(
            "post_resume kind {:?} is not {POST_RESUME_KIND:?}",
            resume.kind
        ));
    }
    if resume.entropy_seed_b64.trim().is_empty() {
        return Err("post_resume carries an empty entropy seed".to_string());
    }
    if resume.resumed_at_unix == 0 {
        return Err("post_resume carries a zero resume clock".to_string());
    }
    if let Some(id) = resume.vmgenid.as_deref() {
        validate_vmgenid(id)?;
    }
    Ok(resume)
}
/// Largest raw input line read off the wire (512 KiB: twice the
/// biggest legitimate base64 frame, bounding pre-decode
/// buffering against runaway guests).
#[cfg(unix)]
const PTY_INPUT_LINE_MAX: usize = 512 * 1024;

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

fn start_request_proxy(
    request: &ExecRequest,
    env: &mut Vec<(String, String)>,
) -> Result<Option<proxy_bridge::ProxyBridge>, String> {
    let Some(spec) = request.secret_proxy.as_ref() else {
        return Ok(None);
    };
    spec.validate()?;
    let bridge = proxy_bridge::ProxyBridge::start(spec)?;
    proxy_bridge::apply_proxy_env(env, spec, bridge.local_port());
    Ok(Some(bridge))
}

fn stop_proxy_bridge(bridge: &mut Option<proxy_bridge::ProxyBridge>) {
    if let Some(bridge) = bridge.as_mut() {
        bridge.shutdown();
    }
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

/// An independently readable clone of a session stream: the PTY
/// stdin thread reads [`PtyInput`] frames through one while the
/// pump threads write chunks through the original. Both clones
/// share the socket; only the read side is ever used here.
pub trait CloneStream: Sized {
    fn clone_stream(&self) -> std::io::Result<Self>;
}

impl CloneStream for std::fs::File {
    fn clone_stream(&self) -> std::io::Result<Self> {
        self.try_clone()
    }
}

#[cfg(unix)]
impl CloneStream for std::os::unix::net::UnixStream {
    fn clone_stream(&self) -> std::io::Result<Self> {
        self.try_clone()
    }
}

/// Serve one reseed frame: credit the seed to the guest CRNG
/// (hostname untouched), ack `0`, and shut the write side down
/// for single-shot sessions. Spawns nothing; any seed failure
/// fails closed before the ack.
fn serve_post_resume<S: Write + ShutdownWrite>(
    stream: &mut S,
    resume: &PostResume,
    shutdown_at_end: bool,
) -> Result<(), String> {
    prepare_guest_isolation(Some(resume.entropy_seed_b64.as_str()), None)?;
    write_result_frame(stream, 0)?;
    if shutdown_at_end {
        stream
            .shutdown_write()
            .map_err(|e| format!("shutdown reseed stream: {e}"))?;
    }
    Ok(())
}

/// Serve one exec session on an established stream: read the request, run
/// it, stream chunks, send the result. Blocking; call on a thread.
/// A mux hello on the first line takes over the stream instead,
/// and a reseed frame applies entropy and acks without spawning
/// (the exec path below stays byte-identical).
pub fn run_agent<S>(mut stream: S) -> Result<AgentSession, String>
where
    S: Read + Write + ShutdownWrite + CloneStream + Send + mux::ShutdownBoth + 'static,
{
    let mut reader = BufReader::new(&mut stream);
    let first = read_session_hello(&mut reader)?
        .ok_or_else(|| "host closed the stream before sending a request".to_string())?;
    match first {
        SessionHello::Mux(hello) => {
            let pending = drain_pty_pending(&mut reader, true);
            drop(reader);
            mux::serve_mux_session(stream, &hello, pending)?;
            Ok(AgentSession::MuxDetached)
        }
        SessionHello::PostResume(resume) => {
            drop(reader);
            serve_post_resume(&mut stream, &resume, true)?;
            Ok(AgentSession::Reseeded)
        }
        SessionHello::Exec(request) => {
            let pending = drain_pty_pending(&mut reader, request.stream_stdin == Some(true));
            serve_request(reader.into_inner(), request, true, pending)
        }
    }
}

/// Maximum host protocol line accepted by the guest agent,
/// enforced before buffering past it (a hostile or runaway host
/// must not OOM the guest through one request line).
pub const MAX_HOST_LINE_BYTES: usize = 1024 * 1024;

/// Read one raw line through a caller-held buffered reader.
/// The reader MUST outlive a keep-alive session: pipelined requests
/// arrive in one fill, and a fresh buffer per read would swallow the
/// next request line and deadlock both sides. `Ok(None)` is a clean
/// host EOF (no partial line). Lines past [`MAX_HOST_LINE_BYTES`]
/// and invalid UTF-8 fail closed; bytes past the newline stay
/// buffered for the next read.
fn read_raw_line<R: BufRead>(reader: &mut R) -> Result<Option<String>, String> {
    let mut line: Vec<u8> = Vec::new();
    loop {
        let (take, newline) = {
            let chunk = reader
                .fill_buf()
                .map_err(|e| format!("read request: {e}"))?;
            if chunk.is_empty() {
                if line.is_empty() {
                    return Ok(None);
                }
                break;
            }
            let (take, newline) = match chunk.iter().position(|&byte| byte == b'\n') {
                Some(index) => (index + 1, true),
                None => (chunk.len(), false),
            };
            if line.len() + take > MAX_HOST_LINE_BYTES {
                return Err("host sent an oversized protocol line".to_string());
            }
            line.extend_from_slice(&chunk[..take]);
            (take, newline)
        };
        reader.consume(take);
        if newline {
            break;
        }
    }
    String::from_utf8(line)
        .map(Some)
        .map_err(|_| "read request: host line is not valid UTF-8".to_string())
}

/// A session's first line: a legacy exec request, a mux hello
/// taking over the stream with the binary protocol, or a
/// snapshot-resume reseed.
enum SessionHello {
    Exec(ExecRequest),
    Mux(mux::MuxHello),
    PostResume(PostResume),
}

/// Read one session line, dispatching mux hellos and reseed
/// frames BEFORE [`ExecRequest`] decoding (either would fail
/// the request's `deny_unknown_fields`, so the checks must come
/// first). Legacy request lines never match
/// [`mux::is_mux_hello`] or [`is_post_resume_hello`], so they
/// decode exactly as before — byte-identical callers included.
fn read_session_hello<R: BufRead>(reader: &mut R) -> Result<Option<SessionHello>, String> {
    let Some(line) = read_raw_line(reader)? else {
        return Ok(None);
    };
    if mux::is_mux_hello(&line) {
        return mux::decode_mux_hello(&line).map(|hello| Some(SessionHello::Mux(hello)));
    }
    if is_post_resume_hello(&line) {
        return decode_post_resume(&line).map(|resume| Some(SessionHello::PostResume(resume)));
    }
    decode_line(&line).map(|request| Some(SessionHello::Exec(request)))
}

/// Drain bytes the request fill already pulled past a
/// streaming-PTY request line: pipelined input frames belong
/// to the PTY stdin thread, not the next `read_session_hello`
/// (dropping the buffer here would swallow them and deadlock
/// the session). Non-streaming requests leave the buffer
/// untouched — a pipelined request N+1 stays for the loop,
/// exactly as before.
fn drain_pty_pending<R: Read>(reader: &mut BufReader<R>, streaming: bool) -> Vec<u8> {
    if !streaming {
        return Vec::new();
    }
    let pending = reader.buffer().to_vec();
    let n = pending.len();
    reader.consume(n);
    pending
}

/// Serve one already-read request: warmup short-circuit or spawn,
/// stream chunks, and send the result. `shutdown_at_end` shuts the
/// write side (plus the drain pause) for single-shot sessions;
/// keep-alive sessions stay open for the next request. The pump
/// threads borrow the stream through a scope, so the bytes are
/// identical to the historical single-shot flow either way.
///
/// Write one [`ExecResult`] frame plus flush. Shared by the
/// piped, PTY, and status-query serve paths so result bytes
/// stay identical.
fn write_result_frame<S: Write>(stream: &mut S, exit_code: i32) -> Result<(), String> {
    let line = encode_line(&ExecResult { exit_code })?;
    stream
        .write_all(line.as_bytes())
        .map_err(|e| format!("send result: {e}"))?;
    stream.flush().map_err(|e| format!("flush result: {e}"))?;
    Ok(())
}

/// Raw-`libc` pseudo-terminal spawning (Unix guests only):
/// `posix_openpt` + `grantpt`/`unlockpt`, child side `setsid` +
/// `TIOCSCTTY` + `TIOCSWINSZ` via `pre_exec`, all fds `dup2`'d
/// onto the slave. PTY output (stdout and stderr merged, as on
/// every terminal) streams as `STREAM_STDOUT` chunks.
#[cfg(unix)]
mod pty {
    use base64::Engine;
    use std::ffi::{CStr, CString};
    use std::io::{Read, Write};
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};

    pub struct PtyChild {
        pub child: Child,
        pub master: std::fs::File,
    }

    /// Spawn `argv` under a PTY of `spec` size. `TERM` defaults
    /// to `xterm-256color` unless the request env sets it.
    /// Every `libc` call fails closed with its errno.
    pub fn spawn_pty(
        argv: &[String],
        cwd: &str,
        env: &[(String, String)],
        spec: &super::PtySpec,
        proxy: Option<&super::SecretProxySpec>,
    ) -> Result<PtyChild, String> {
        super::validate_pty_spec(spec)?;
        // SAFETY: `posix_openpt` returns a fresh fd or -1.
        let master_fd = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
        if master_fd < 0 {
            return Err(format!("posix_openpt: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: `master_fd` is ours until wrapped below; every
        // early return closes it, so no fd leaks.
        unsafe {
            if libc::grantpt(master_fd) != 0 {
                let err = std::io::Error::last_os_error();
                libc::close(master_fd);
                return Err(format!("grantpt: {err}"));
            }
            if libc::unlockpt(master_fd) != 0 {
                let err = std::io::Error::last_os_error();
                libc::close(master_fd);
                return Err(format!("unlockpt: {err}"));
            }
        }
        let slave: PathBuf = unsafe {
            let name = libc::ptsname(master_fd);
            if name.is_null() {
                let err = std::io::Error::last_os_error();
                libc::close(master_fd);
                return Err(format!("ptsname: {err}"));
            }
            // `ptsname` returns a static buffer: copy out now.
            PathBuf::from(std::ffi::OsStr::from_bytes(CStr::from_ptr(name).to_bytes()))
        };
        let slave_c = CString::new(slave.as_os_str().as_bytes())
            .map_err(|e| format!("slave pty path is not a c-string: {e}"))?;
        let cols = spec.cols;
        let rows = spec.rows;
        let mut command = Command::new(&argv[0]);
        command
            .args(&argv[1..])
            .current_dir(cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(proxy) = proxy {
            super::proxy_bridge::scrub_command_env(&mut command, proxy);
        }
        for (key, value) in env {
            command.env(key, value);
        }
        if !env.iter().any(|(key, _)| key == "TERM") {
            command.env("TERM", "xterm-256color");
        }
        // SAFETY: `pre_exec` runs after `fork` in the child; the
        // closure calls only async-signal-safe `libc` functions
        // and returns `Err` (which aborts the spawn) on failure.
        unsafe {
            command.pre_exec(move || {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // SAFETY: post-fork child; `master_fd` is a valid
                // inherited fd, closed here so the parent's EOF
                // accounting works.
                libc::close(master_fd);
                // SAFETY: `slave_c` outlives `spawn` via the move.
                let slave_fd = libc::open(slave_c.as_ptr(), libc::O_RDWR);
                if slave_fd < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::ioctl(slave_fd, libc::TIOCSCTTY as libc::c_ulong, 0) != 0 {
                    let err = std::io::Error::last_os_error();
                    libc::close(slave_fd);
                    return Err(err);
                }
                let size = libc::winsize {
                    ws_row: rows,
                    ws_col: cols,
                    ws_xpixel: 0,
                    ws_ypixel: 0,
                };
                if libc::ioctl(slave_fd, libc::TIOCSWINSZ, &size) != 0 {
                    let err = std::io::Error::last_os_error();
                    libc::close(slave_fd);
                    return Err(err);
                }
                if libc::dup2(slave_fd, 0) < 0
                    || libc::dup2(slave_fd, 1) < 0
                    || libc::dup2(slave_fd, 2) < 0
                {
                    let err = std::io::Error::last_os_error();
                    libc::close(slave_fd);
                    return Err(err);
                }
                if slave_fd > libc::STDERR_FILENO {
                    libc::close(slave_fd);
                }
                Ok(())
            });
        }
        let child = command
            .spawn()
            .map_err(|e| format!("spawn {}: {e}", argv[0]))?;
        // SAFETY: `master_fd` is ours and unwrapped exactly once.
        let master = unsafe { std::fs::File::from_raw_fd(master_fd) };
        Ok(PtyChild { child, master })
    }

    /// Apply one [`PtyInput`](super::PtyInput) frame: keystrokes go
    /// to the master, resizes via `TIOCSWINSZ` (+ best-effort
    /// `SIGWINCH`; the child may have exited, so notify failures
    /// never fail the exec). Returns `true` on the end marker.
    /// Bad base64, oversized payloads, invalid sizes, and failed
    /// writes/ioctls fail closed (a confused stdin thread must
    /// never feed garbage to the terminal).
    pub fn apply_pty_input(
        input: &super::PtyInput,
        master: &std::fs::File,
        child_pid: u32,
    ) -> Result<bool, String> {
        if let Some(payload) = input.stdin_b64.as_deref() {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(payload)
                .map_err(|e| format!("decode pty stdin: {e}"))?;
            if bytes.len() > super::PTY_INPUT_MAX_BYTES {
                return Err(format!(
                    "pty stdin frame carries {} bytes (max {})",
                    bytes.len(),
                    super::PTY_INPUT_MAX_BYTES
                ));
            }
            let mut sink = master;
            sink.write_all(&bytes)
                .map_err(|e| format!("write pty stdin: {e}"))?;
        }
        if let Some(size) = input.resize.as_ref() {
            super::validate_pty_spec(size)?;
            let winsize = libc::winsize {
                ws_row: size.rows,
                ws_col: size.cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            // SAFETY: live master fd; `TIOCSWINSZ` reads the
            // winsize struct only.
            let rc = unsafe {
                use std::os::unix::io::AsRawFd;
                libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &winsize)
            };
            if rc != 0 {
                return Err(format!(
                    "pty resize ioctl: {}",
                    std::io::Error::last_os_error()
                ));
            }
            // Best-effort notify; ignore when the child is gone.
            unsafe {
                libc::kill(child_pid as libc::pid_t, libc::SIGWINCH);
            }
        }
        Ok(input.end)
    }

    /// Read one `\n`-terminated frame without over-reading:
    /// byte-wise, so bytes past the end marker (request N+1 on a
    /// reused stream) stay on the wire for the main loop instead
    /// of dying in a dropped buffer. `Ok(None)` is clean EOF; a
    /// partial tail decodes (and fails closed) like `lines()` does.
    fn read_frame_line<R: std::io::Read>(reader: &mut R) -> Result<Option<String>, String> {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = reader
                .read(&mut byte)
                .map_err(|e| format!("read pty input: {e}"))?;
            if n == 0 {
                if line.is_empty() {
                    return Ok(None);
                }
                break;
            }
            line.push(byte[0]);
            if line.len() > super::PTY_INPUT_LINE_MAX {
                return Err(format!(
                    "pty input line exceeds {} bytes",
                    super::PTY_INPUT_LINE_MAX
                ));
            }
            if byte[0] == b'\n' {
                break;
            }
        }
        String::from_utf8(line)
            .map(Some)
            .map_err(|e| format!("pty input is not UTF-8: {e}"))
    }

    /// Pump [`PtyInput`](super::PtyInput) frames from the host into
    /// the PTY master until the end marker or host EOF. Runs on its
    /// own thread beside the output pump; the caller joins it only
    /// after the result frame is out (the host sends the marker
    /// after reading the result — joining earlier deadlocks).
    /// Frames arrive byte-wise (see [`read_frame_line`]), never
    /// swallowing the next request on a reused stream.
    pub fn pump_stdin_frames<R: std::io::Read>(
        mut input: R,
        master: std::fs::File,
        child_pid: u32,
    ) -> Result<(), String> {
        while let Some(line) = read_frame_line(&mut input)? {
            let frame: super::PtyInput =
                super::decode_line(&line).map_err(|e| format!("pty input error: {e}"))?;
            if apply_pty_input(&frame, &master, child_pid)? {
                break;
            }
        }
        Ok(())
    }

    /// Pump PTY master bytes as `STREAM_STDOUT` chunks until EOF.
    /// A dead child surfaces as `EIO` on the master (not EOF),
    /// so both end the pump cleanly; other errors fail the exec.
    pub fn pump_pty_master<W: std::io::Write>(
        mut master: std::fs::File,
        writer: &std::sync::Mutex<&mut W>,
    ) -> Result<(), String> {
        let mut buf = [0u8; 8192];
        loop {
            match master.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let line = super::encode_line(&super::ExecChunk {
                        stream: super::STREAM_STDOUT,
                        data_b64: base64::engine::general_purpose::STANDARD.encode(&buf[..n]),
                    })?;
                    let mut guard = writer
                        .lock()
                        .map_err(|_| "pty writer lock poisoned".to_string())?;
                    guard
                        .write_all(line.as_bytes())
                        .map_err(|e| format!("send pty chunk: {e}"))?;
                    guard.flush().map_err(|e| format!("flush pty chunk: {e}"))?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e)
                    if e.kind() == std::io::ErrorKind::UnexpectedEof
                        || e.raw_os_error() == Some(libc::EIO) =>
                {
                    break
                }
                Err(e) => return Err(format!("read pty master: {e}")),
            }
        }
        Ok(())
    }
}

fn serve_request<S: Read + Write + ShutdownWrite + CloneStream + Send>(
    stream: &mut S,
    request: ExecRequest,
    shutdown_at_end: bool,
    pending: Vec<u8>,
) -> Result<AgentSession, String> {
    if request.argv.is_empty() {
        return Err("empty argv in exec request".to_string());
    }
    // Sole dispatch point: streaming stdin without a PTY is a
    // contradiction (piped stdin arrives up front via
    // `stdin_b64`), so refuse before warmup, spawn, or serve.
    if request.stream_stdin == Some(true) && request.pty.is_none() {
        return Err("stream_stdin needs a pty spec".to_string());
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
    // The persistent loop intercepts status queries before
    // reaching here, so this arm fires only in single-shot
    // sessions: refuse without spawning anything.
    if is_service_status_query(&request.argv) {
        return Err("service status queries require a persistent session".to_string());
    }
    if request.pty.is_some() {
        return serve_pty_request(stream, request, shutdown_at_end, pending);
    }
    prepare_guest_isolation(
        request.entropy_seed_b64.as_deref(),
        request.instance_hostname.as_deref(),
    )?;
    // Decode before spawning: invalid base64 fails closed
    // without an orphan child.
    let stdin_payload: Option<Vec<u8>> = request
        .stdin_b64
        .as_deref()
        .map(|payload| {
            base64::engine::general_purpose::STANDARD
                .decode(payload)
                .map_err(|e| format!("decode stdin_b64: {e}"))
        })
        .transpose()?;
    let mut child_env = request.env.clone();
    let mut proxy_bridge = start_request_proxy(&request, &mut child_env)?;
    let mut command = Command::new(&request.argv[0]);
    command.args(&request.argv[1..]).current_dir(&request.cwd);
    if let Some(spec) = request.secret_proxy.as_ref() {
        proxy_bridge::scrub_command_env(&mut command, spec);
    }
    let mut child = match command
        .envs(child_env.iter().map(|(k, v)| (k, v)))
        .stdin(if stdin_payload.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            stop_proxy_bridge(&mut proxy_bridge);
            return Err(format!("spawn {}: {e}", request.argv[0]));
        }
    };

    let stdout = child.stdout.take().ok_or("stdout was not piped")?;
    let stderr = child.stderr.take().ok_or("stderr was not piped")?;
    let writer = std::sync::Mutex::new(&mut *stream);
    let exit_code = std::thread::scope(|scope| -> Result<i32, String> {
        let pump_out = scope.spawn(|| pump_pipe(stdout, STREAM_STDOUT, &writer));
        let pump_err = scope.spawn(|| pump_pipe(stderr, STREAM_STDERR, &writer));
        // Initial stdin, then EOF (dropping closes the pipe).
        if let (Some(payload), Some(mut stdin)) = (stdin_payload, child.stdin.take()) {
            scope.spawn(move || {
                let _ = stdin.write_all(&payload);
            });
        }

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
    stop_proxy_bridge(&mut proxy_bridge);

    {
        let mut guard = writer
            .lock()
            .map_err(|_| "result writer lock poisoned".to_string())?;
        write_result_frame(&mut *guard, exit_code)?;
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

/// Serve one PTY request: spawn under a pseudo-terminal, stream
/// merged output as `STREAM_STDOUT` chunks, enforce the timeout.
/// Unix guests only. `pending` carries input frames the request
/// fill already pulled off the wire (see [`drain_pty_pending`]).
#[cfg(unix)]
fn serve_pty_request<S: Read + Write + ShutdownWrite + CloneStream + Send>(
    stream: &mut S,
    request: ExecRequest,
    shutdown_at_end: bool,
    pending: Vec<u8>,
) -> Result<AgentSession, String> {
    let spec = request
        .pty
        .as_ref()
        .ok_or_else(|| "pty request without a pty spec".to_string())?;
    validate_pty_spec(spec)?;
    prepare_guest_isolation(
        request.entropy_seed_b64.as_deref(),
        request.instance_hostname.as_deref(),
    )?;
    let stdin_payload: Option<Vec<u8>> = request
        .stdin_b64
        .as_deref()
        .map(|payload| {
            base64::engine::general_purpose::STANDARD
                .decode(payload)
                .map_err(|e| format!("decode stdin_b64: {e}"))
        })
        .transpose()?;
    let mut child_env = request.env.clone();
    let mut proxy_bridge = start_request_proxy(&request, &mut child_env)?;
    let mut pty_child = match pty::spawn_pty(
        &request.argv,
        &request.cwd,
        &child_env,
        spec,
        request.secret_proxy.as_ref(),
    ) {
        Ok(child) => child,
        Err(err) => {
            stop_proxy_bridge(&mut proxy_bridge);
            return Err(err);
        }
    };
    // Interactive payload goes to the master; the master stays
    // open (closing it would SIGHUP the child).
    if let Some(payload) = stdin_payload {
        pty_child
            .master
            .write_all(&payload)
            .map_err(|e| format!("write pty stdin: {e}"))?;
    }
    let master = pty_child
        .master
        .try_clone()
        .map_err(|e| format!("clone pty master: {e}"))?;
    let mut child = pty_child.child;
    // Mid-session stdin frames ride the outer scope's thread, but
    // ONLY when the request opts in (`stream_stdin: Some(true)`):
    // the pump waits for the end marker, so spawning it for
    // one-shot callers would deadlock historical clients. Without
    // the opt-in there is no clone, no thread, and no join below.
    let streaming = request.stream_stdin == Some(true);
    let child_pid = child.id();
    let stdin_ends = if streaming {
        let master_in = pty_child
            .master
            .try_clone()
            .map_err(|e| format!("clone pty master: {e}"))?;
        let input_stream = stream
            .clone_stream()
            .map_err(|e| format!("clone pty input stream: {e}"))?;
        Some((master_in, input_stream))
    } else {
        None
    };
    let writer = std::sync::Mutex::new(&mut *stream);
    std::thread::scope(|outer| -> Result<(), String> {
        let stdin_handle = stdin_ends.map(|(master_in, input_stream)| {
            // Frames the request fill already swallowed ride ahead
            // of the live stream; the pump reads both byte-wise
            // (no over-read past the end marker).
            let chained = std::io::Cursor::new(pending).chain(input_stream);
            outer.spawn(|| pty::pump_stdin_frames(chained, master_in, child_pid))
        });
        let exit_code = std::thread::scope(|inner| -> Result<i32, String> {
            let pump = inner.spawn(|| pty::pump_pty_master(master, &writer));
            let deadline = Instant::now() + Duration::from_secs(request.timeout_secs.max(1));
            let exit_code = loop {
                if let Some(status) = child
                    .try_wait()
                    .map_err(|e| format!("wait for pty command: {e}"))?
                {
                    break status.code().unwrap_or(1);
                }
                if Instant::now() >= deadline {
                    // The child is a session/process-group leader
                    // (`spawn_pty` calls `setsid`), so reap the whole
                    // group: backgrounded grandchildren holding the
                    // slave open would otherwise keep the pump alive
                    // forever. The direct kill stays as a fallback.
                    unsafe {
                        libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL);
                    }
                    child.kill().ok();
                    let _ = child.wait();
                    break EXIT_TIMEOUT;
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            pump.join().map_err(|_| "pty pump panicked".to_string())??;
            Ok(exit_code)
        })?;
        {
            let mut guard = writer
                .lock()
                .map_err(|_| "result writer lock poisoned".to_string())?;
            write_result_frame(&mut *guard, exit_code)?;
        }
        // Join only now, and only when streaming: the host
        // answers the result with the end marker (or EOF on
        // teardown), which is what releases this thread. A garbage
        // frame errors here, after the result the host already
        // holds — fail-closed, no silent swallow.
        if let Some(stdin_handle) = stdin_handle {
            stdin_handle
                .join()
                .map_err(|_| "pty stdin pump panicked".to_string())??;
        }
        Ok(())
    })?;
    stop_proxy_bridge(&mut proxy_bridge);
    if shutdown_at_end {
        stream
            .shutdown_write()
            .map_err(|e| format!("shutdown result stream: {e}"))?;
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(AgentSession::Executed)
}

/// Windows guests have no PTY stack: refuse explicitly rather
/// than faking terminal semantics on pipes.
#[cfg(windows)]
fn serve_pty_request<S: Read + Write + ShutdownWrite + CloneStream + Send>(
    _stream: &mut S,
    _request: ExecRequest,
    _shutdown_at_end: bool,
    _pending: Vec<u8>,
) -> Result<AgentSession, String> {
    Err("PTY execution is unsupported on Windows guest targets".to_string())
}

/// Serve a service-status query: one `STREAM_STDOUT` chunk with
/// the JSON statuses plus a zero result. Spawns nothing.
fn serve_status_query<S: Write>(
    stream: &mut S,
    statuses: &[GuestServiceStatus],
) -> Result<(), String> {
    let json =
        serde_json::to_string(statuses).map_err(|e| format!("encode service statuses: {e}"))?;
    let line = encode_line(&ExecChunk {
        stream: STREAM_STDOUT,
        data_b64: base64::engine::general_purpose::STANDARD.encode(json.as_bytes()),
    })?;
    stream
        .write_all(line.as_bytes())
        .map_err(|e| format!("send status chunk: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("flush status chunk: {e}"))?;
    write_result_frame(stream, 0)?;
    Ok(())
}

/// Dial, serve, and on a warmup session dial again. Connect errors
/// back off from 1 ms to 10 ms and give up after 5 seconds so a
/// resume that never publishes a listener cannot spin. A real exec
/// returns; mux detaches dial again (panes survive); PID 1 poweroff
/// stays the caller's job.
pub fn run_until_executed<F, S>(mut connect: F) -> Result<(), String>
where
    F: FnMut() -> std::io::Result<S>,
    S: Read + Write + ShutdownWrite + CloneStream + Send + mux::ShutdownBoth + 'static,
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
                    // The host reseeds before the first user
                    // command: dial again for the real request.
                    AgentSession::Reseeded => {
                        deadline = Instant::now() + Duration::from_secs(5);
                    }
                    // Mux panes survive in the process broker: dial
                    // again for the next client, like warmup.
                    AgentSession::MuxDetached => {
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
    last_exit: Option<i32>,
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
    snapshot: std::sync::Arc<std::sync::Mutex<Vec<GuestServiceStatus>>>,
}

/// Point-in-time status of one supervised guest service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestServiceStatus {
    pub name: String,
    pub pid: u32,
    pub running: bool,
    pub exit_code: Option<i32>,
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
                    last_exit: None,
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
        let snapshot = std::sync::Arc::new(std::sync::Mutex::new(snapshot_services(&mut services)));
        let worker_stop = std::sync::Arc::clone(&stop);
        let worker_snapshot = std::sync::Arc::clone(&snapshot);
        let worker =
            std::thread::spawn(move || supervise_loop(services, worker_stop, worker_snapshot));
        Ok(Self {
            stop,
            worker: Some(worker),
            snapshot,
        })
    }

    /// Signal stop and wait for graceful teardown to finish.
    pub fn shutdown(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }

    /// Clone the latest published service statuses (at most one
    /// poll tick stale). Never blocks on children.
    pub fn statuses(&mut self) -> Vec<GuestServiceStatus> {
        self.snapshot
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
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
    snapshot: std::sync::Arc<std::sync::Mutex<Vec<GuestServiceStatus>>>,
) {
    while !stop.load(std::sync::atomic::Ordering::SeqCst) {
        for service in &mut services {
            poll_service(service);
        }
        if let Ok(mut guard) = snapshot.lock() {
            *guard = snapshot_services(&mut services);
        }
        std::thread::sleep(SUPERVISOR_POLL);
    }
    shutdown_services(&mut services, SHUTDOWN_GRACE);
    if let Ok(mut guard) = snapshot.lock() {
        *guard = snapshot_services(&mut services);
    }
}

/// Build one status per unit: live children report their pid and
/// `running`, reaped units report their last exit code. The Unix
/// liveness check confirms the kernel still owns the pid.
fn snapshot_services(services: &mut [SupervisedService]) -> Vec<GuestServiceStatus> {
    services
        .iter_mut()
        .map(|service| match service.child.as_mut() {
            Some(child) => {
                let running = child_is_running(child);
                GuestServiceStatus {
                    name: service.spec.name.clone(),
                    pid: child.id(),
                    running,
                    exit_code: None,
                }
            }
            None => GuestServiceStatus {
                name: service.spec.name.clone(),
                pid: 0,
                running: false,
                exit_code: service.last_exit,
            },
        })
        .collect()
}

/// Non-blocking liveness probe for a supervised child handle.
#[cfg(unix)]
fn child_is_running(child: &mut std::process::Child) -> bool {
    // `try_wait` is `waitpid(pid, WNOHANG)` underneath: `None`
    // means still alive, anything else means reaped or gone.
    match child.try_wait() {
        Ok(None) => {
            // Confirm the kernel still owns the pid (no stale
            // handle): `kill(pid, 0)` succeeds, or `EPERM`
            // proves a live pid we may not signal.
            let pid = child.id() as libc::pid_t;
            // SAFETY: signal 0 performs no delivery.
            let signaled = unsafe { libc::kill(pid, 0) == 0 };
            signaled || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }
        _ => false,
    }
}

/// Non-blocking liveness probe for a supervised child handle.
#[cfg(windows)]
fn child_is_running(child: &mut std::process::Child) -> bool {
    matches!(child.try_wait(), Ok(None))
}

fn poll_service(service: &mut SupervisedService) {
    if let Some(child) = service.child.as_mut() {
        match child.try_wait() {
            Ok(Some(status)) => {
                service.last_exit = status.code();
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
                    Ok(Some(status)) => {
                        service.last_exit = status.code();
                        service.child = None;
                    }
                    Err(_) => {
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

/// Reap reparented zombie grandchildren only when running as PID 1
/// (init inside a MicroVM): host/CI unit tests run with `pid != 1`,
/// where `waitpid(-1, WNOHANG)` cannot reap orphans and would
/// instead steal sibling test threads' child processes.
fn reap_orphaned_children_if_init() {
    if std::process::id() == 1 {
        reap_orphaned_children();
    }
}

/// Serve sequential `keep_alive` command sessions on one stream
/// without powering off between calls: read, serve, repeat while
/// the served request set `keep_alive`, stopping at the first
/// non-keep-alive request or clean host EOF. Service units from
/// the first request that declares any are supervised for the
/// session (warmup requests never start services) and torn down
/// gracefully on stop. A mux hello on any line takes over the
/// stream instead (the session ends when that client detaches;
/// panes survive in the process broker). Blocking; call on a
/// thread.
pub fn run_persistent_agent_loop<S>(mut stream: S) -> Result<(), String>
where
    S: Read + Write + ShutdownWrite + CloneStream + Send + mux::ShutdownBoth + 'static,
{
    let mut supervisor: Option<ServiceSupervisor> = None;
    // One buffer for the whole session (see `read_session_hello`): the
    // host pipelines requests, and only a persistent reader keeps
    // a request that arrived alongside its predecessor.
    let mut reader = BufReader::new(&mut stream);
    while let Some(hello) = read_session_hello(&mut reader)? {
        let request = match hello {
            SessionHello::Mux(mux_hello) => {
                // Binary frames take over the stream: drain any
                // over-buffered bytes, tear down exec-session
                // state, and serve until the client detaches. The
                // stream is consumed; there is no next request.
                let pending = drain_pty_pending(&mut reader, true);
                drop(reader);
                drop(supervisor);
                mux::serve_mux_session(stream, &mux_hello, pending)?;
                reap_orphaned_children_if_init();
                return Ok(());
            }
            SessionHello::PostResume(resume) => {
                // A reseed mid-session applies entropy, acks, and
                // serves the next line: it never ends the session
                // and never touches `keep_alive`.
                serve_post_resume(&mut **reader.get_mut(), &resume, false)?;
                reap_orphaned_children_if_init();
                continue;
            }
            SessionHello::Exec(request) => request,
        };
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
        // Status queries short-circuit here (no subprocess, no
        // services started for the query itself); sessions without
        // a supervisor report zero services.
        if is_service_status_query(&request.argv) {
            let statuses = supervisor
                .as_mut()
                .map(|s| s.statuses())
                .unwrap_or_default();
            serve_status_query(&mut **reader.get_mut(), &statuses)?;
            reap_orphaned_children_if_init();
            if !keep_alive {
                break;
            }
            continue;
        }
        let pending = drain_pty_pending(&mut reader, request.stream_stdin == Some(true));
        serve_request(&mut **reader.get_mut(), request, false, pending)?;
        reap_orphaned_children_if_init();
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
            pty: None,
            stdin_b64: None,
            argv: vec!["sh".to_string(), "-c".to_string(), "echo hi".to_string()],
            cwd: "/".to_string(),
            env: vec![("A".to_string(), "b=c".to_string())],
            timeout_secs: 60,
            entropy_seed_b64: None,
            instance_hostname: None,
            keep_alive: None,
            services: Vec::new(),
            stream_stdin: None,
            secret_proxy: None,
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
            pty: None,
            stdin_b64: None,
            argv: vec!["/bin/echo".to_string(), "hi".to_string()],
            cwd: "/".to_string(),
            env: Vec::new(),
            timeout_secs: 10,
            entropy_seed_b64: None,
            instance_hostname: None,
            keep_alive: None,
            services: Vec::new(),
            stream_stdin: None,
            secret_proxy: None,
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
            pty: None,
            stdin_b64: None,
            argv: vec![SNAPSHOT_WARMUP_SENTINEL.to_string()],
            cwd: "/".to_string(),
            env: Vec::new(),
            timeout_secs: 5,
            entropy_seed_b64: None,
            instance_hostname: None,
            keep_alive: None,
            services: Vec::new(),
            stream_stdin: None,
            secret_proxy: None,
        };
        std::io::Write::write_all(&mut host, encode_line(&warmup).unwrap().as_bytes()).unwrap();
        let mut lines = std::io::BufReader::new(host).lines();
        let result = decode_line::<ExecResult>(&lines.next().unwrap().unwrap()).unwrap();
        assert_eq!(result.exit_code, 0);
        assert!(lines.next().is_none(), "warmup must EOF without chunks");

        let (mut host, _addr) = listener.accept().unwrap();
        let request = ExecRequest {
            pty: None,
            stdin_b64: None,
            argv: vec!["/bin/echo".to_string(), "hi".to_string()],
            cwd: "/".to_string(),
            env: Vec::new(),
            timeout_secs: 10,
            entropy_seed_b64: None,
            instance_hostname: None,
            keep_alive: None,
            services: Vec::new(),
            stream_stdin: None,
            secret_proxy: None,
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

    fn sample_resume() -> PostResume {
        PostResume {
            kind: POST_RESUME_KIND.to_string(),
            entropy_seed_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
            resumed_at_unix: 1_700_000_000,
            vmgenid: Some("01234567-89ab-cdef-0123-456789abcdef".to_string()),
        }
    }

    #[test]
    fn post_resume_hello_detected_before_exec_decode() {
        let line = encode_line(&sample_resume()).unwrap();
        assert!(is_post_resume_hello(&line));
        // A legacy request mentioning the kind in argv still
        // decodes as an exec: no `kind` field, no reseed.
        let mut request = sample_request();
        request.argv.push("post_resume".to_string());
        let exec_line = encode_line(&request).unwrap();
        assert!(!is_post_resume_hello(&exec_line));
        assert!(!is_post_resume_hello("{\"kind\":\"exec\"}"));
        assert!(!is_post_resume_hello("not json"));
        assert!(!is_post_resume_hello(&"x".repeat(POST_RESUME_MAX + 1)));
    }

    #[test]
    fn post_resume_decode_validates_seed_clock_and_vmgenid() {
        let line = encode_line(&sample_resume()).unwrap();
        assert_eq!(decode_post_resume(&line).unwrap(), sample_resume());
        let bad_kind = serde_json::json!({
            "kind": "resume",
            "entropy_seed_b64": sample_resume().entropy_seed_b64,
            "resumed_at_unix": 1u64,
        });
        assert!(decode_post_resume(&bad_kind.to_string()).is_err());
        let empty_seed = serde_json::json!({
            "kind": POST_RESUME_KIND,
            "entropy_seed_b64": "  ",
            "resumed_at_unix": 1u64,
        });
        let err = decode_post_resume(&empty_seed.to_string()).unwrap_err();
        assert!(err.contains("seed"), "{err}");
        let zero_clock = serde_json::json!({
            "kind": POST_RESUME_KIND,
            "entropy_seed_b64": sample_resume().entropy_seed_b64,
            "resumed_at_unix": 0u64,
        });
        let err = decode_post_resume(&zero_clock.to_string()).unwrap_err();
        assert!(err.contains("clock"), "{err}");
        let bad_id = serde_json::json!({
            "kind": POST_RESUME_KIND,
            "entropy_seed_b64": sample_resume().entropy_seed_b64,
            "resumed_at_unix": 1u64,
            "vmgenid": "not an id!",
        });
        let err = decode_post_resume(&bad_id.to_string()).unwrap_err();
        assert!(err.contains("vmgenid"), "{err}");
        assert!(validate_vmgenid("01234567-89ab-cdef-0123-456789abcdef").is_ok());
        assert!(validate_vmgenid("").is_err());
        assert!(validate_vmgenid(&"a".repeat(65)).is_err());
        let oversize = format!(
            "{{\"kind\":{POST_RESUME_KIND:?},\"entropy_seed_b64\":{:?},\"resumed_at_unix\":1}}",
            "A".repeat(POST_RESUME_MAX)
        );
        assert!(!is_post_resume_hello(&oversize));
        assert!(decode_post_resume(&oversize).is_err());
    }

    /// Reseed acks `0` with no chunks, then the redialed session
    /// runs a real command. This is the snapshot resume shape:
    /// reseed before the first user command.
    #[cfg(unix)]
    #[test]
    fn reseed_then_exec_over_loopback() {
        use std::os::unix::net::{UnixListener, UnixStream};

        let _guard = CHILD_TEST_MUTEX.lock().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "runner-reseed-{}-{}",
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
        std::io::Write::write_all(&mut host, encode_line(&sample_resume()).unwrap().as_bytes())
            .unwrap();
        let mut lines = std::io::BufReader::new(host).lines();
        let result = decode_line::<ExecResult>(&lines.next().unwrap().unwrap()).unwrap();
        assert_eq!(result.exit_code, 0);
        assert!(lines.next().is_none(), "reseed must EOF without chunks");

        let (mut host, _addr) = listener.accept().unwrap();
        let mut request = sample_request();
        request.argv = vec!["/bin/echo".to_string(), "hi".to_string()];
        request.env = Vec::new();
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

    /// A reseed inside a persistent session applies, acks, and
    /// keeps serving: the next line still runs.
    #[cfg(unix)]
    #[test]
    fn persistent_loop_serves_reseed_then_exec() {
        use std::os::unix::net::UnixStream;

        let _guard = CHILD_TEST_MUTEX.lock().unwrap();
        let (host, guest) = UnixStream::pair().unwrap();
        let agent = std::thread::spawn(move || run_persistent_agent_loop(guest));
        let mut host_write = host.try_clone().unwrap();
        std::io::Write::write_all(
            &mut host_write,
            encode_line(&sample_resume()).unwrap().as_bytes(),
        )
        .unwrap();
        let mut lines = std::io::BufReader::new(host);
        let mut ack = String::new();
        std::io::BufRead::read_line(&mut lines, &mut ack).unwrap();
        let result = decode_line::<ExecResult>(&ack).unwrap();
        assert_eq!(result.exit_code, 0);
        let mut request = sample_request();
        request.argv = vec!["/bin/echo".to_string(), "hi".to_string()];
        request.env = Vec::new();
        std::io::Write::write_all(&mut host_write, encode_line(&request).unwrap().as_bytes())
            .unwrap();
        let mut saw_result = false;
        for line in lines.by_ref().lines() {
            let line = line.unwrap();
            if let Ok(result) = decode_line::<ExecResult>(&line) {
                assert_eq!(result.exit_code, 0);
                saw_result = true;
                break;
            }
        }
        assert!(saw_result);
        agent.join().unwrap().unwrap();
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
                pty: None,
                stdin_b64: None,
                argv: vec!["/bin/echo".to_string(), word.to_string()],
                cwd: "/".to_string(),
                env: Vec::new(),
                timeout_secs: 10,
                entropy_seed_b64: None,
                instance_hostname: None,
                keep_alive: Some(keep),
                services: Vec::new(),
                stream_stdin: None,
                secret_proxy: None,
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

    // Outside PID 1 the gated sweep is a no-op: a finished child
    // stays waitable through its own handle (never stolen via
    // `waitpid(-1)`), which is what keeps sibling test threads'
    // `try_wait`/`wait` accounting intact.
    #[cfg(unix)]
    #[test]
    fn gated_sweep_leaves_sibling_children_waitable() {
        if std::process::id() == 1 {
            return;
        }
        let _guard = CHILD_TEST_MUTEX.lock().unwrap();
        let mut child = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("exit 0")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            assert!(Instant::now() < deadline, "child never exited");
            std::thread::sleep(Duration::from_millis(20));
        }
        reap_orphaned_children_if_init();
        let status = child.wait().unwrap();
        assert!(status.success(), "child wait failed: {status:?}");
    }

    // PTY dims are bounded 1..=512 on both axes; zero and oversize
    // values fail closed before any pty is allocated.
    #[test]
    fn validate_pty_spec_enforces_bounds() {
        for (cols, rows) in [(0, 24), (80, 0), (513, 24), (80, 513), (0, 0)] {
            assert!(
                validate_pty_spec(&PtySpec { cols, rows }).is_err(),
                "dims {cols}x{rows} must be refused"
            );
        }
        for (cols, rows) in [(1, 1), (80, 24), (512, 512)] {
            assert!(
                validate_pty_spec(&PtySpec { cols, rows }).is_ok(),
                "dims {cols}x{rows} must be accepted"
            );
        }
    }

    // Wire compat: legacy requests without pty/stdin_b64 decode to
    // None; pty-carrying requests round-trip; PtySpec still rejects
    // unknown keys.
    #[test]
    fn exec_request_pty_fields_round_trip() {
        let request = ExecRequest {
            pty: Some(PtySpec {
                cols: 100,
                rows: 30,
            }),
            stdin_b64: Some("aGk=".to_string()),
            ..sample_request()
        };
        let line = encode_line(&request).unwrap();
        assert_eq!(decode_line::<ExecRequest>(&line).unwrap(), request);
        let legacy = "{\"argv\":[\"sh\"],\"cwd\":\"/\",\"env\":[],\"timeout_secs\":1}\n";
        let decoded = decode_line::<ExecRequest>(legacy).unwrap();
        assert!(decoded.pty.is_none());
        assert!(decoded.stdin_b64.is_none());
        let unknown = "{\"cols\":80,\"rows\":24,\"extra\":true}\n";
        assert!(decode_line::<PtySpec>(unknown).is_err());
    }

    // End-to-end PTY exec over a socket pair: output streams as
    // stdout chunks and the result carries the child exit code.
    #[cfg(unix)]
    #[test]
    fn pty_exec_streams_output_and_exit_code() {
        use std::os::unix::net::UnixStream;

        let _guard = CHILD_TEST_MUTEX.lock().unwrap();
        let (host, guest) = UnixStream::pair().unwrap();
        let agent = std::thread::spawn(move || run_agent(guest));
        let request = ExecRequest {
            pty: Some(PtySpec { cols: 80, rows: 24 }),
            argv: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "echo pty-ok".to_string(),
            ],
            timeout_secs: 10,
            ..sample_request()
        };
        let mut host_write = host.try_clone().unwrap();
        std::io::Write::write_all(&mut host_write, encode_line(&request).unwrap().as_bytes())
            .unwrap();
        let mut lines = std::io::BufReader::new(host).lines();
        let mut saw_output = false;
        let mut exit_code = None;
        for line in lines.by_ref() {
            let line = line.unwrap();
            if let Ok(result) = decode_line::<ExecResult>(&line) {
                exit_code = Some(result.exit_code);
                break;
            }
            let chunk = decode_line::<ExecChunk>(&line).unwrap();
            assert_eq!(chunk.stream, STREAM_STDOUT);
            use base64::Engine as _;
            let raw = base64::engine::general_purpose::STANDARD
                .decode(&chunk.data_b64)
                .unwrap();
            let text = String::from_utf8_lossy(&raw);
            if text.contains("pty-ok") {
                saw_output = true;
            }
        }
        assert!(saw_output, "expected pty output chunk");
        assert_eq!(exit_code, Some(0));
        // Non-streaming PTY completes with a plain drop: no stdin
        // pump exists to wait on, so shutdown EOF arrives with no
        // end marker (backward-compatible one-shot behavior).
        drop(host_write);
        assert!(lines.next().is_none(), "expected EOF after result");
        assert_eq!(agent.join().unwrap().unwrap(), AgentSession::Executed);
    }

    /// Test driver for the input-end marker (mirrors what
    /// `VsockSession` sends after a streaming PTY result).
    #[cfg(unix)]
    fn send_pty_end(host_write: &mut std::os::unix::net::UnixStream) {
        let end = PtyInput {
            stdin_b64: None,
            resize: None,
            end: true,
        };
        std::io::Write::write_all(host_write, encode_line(&end).unwrap().as_bytes()).unwrap();
    }

    // Invalid dims and undecodable stdin payloads fail closed
    // without spawning, before output frames exist. A pty request
    // carrying a *valid* stdin payload is legitimate (the payload
    // lands on the PTY master — see the roundtrip test below).
    #[cfg(unix)]
    #[test]
    fn pty_exec_rejects_bad_dims_and_stdin_mix() {
        use std::os::unix::net::UnixStream;

        for request in [
            ExecRequest {
                pty: Some(PtySpec { cols: 0, rows: 24 }),
                ..sample_request()
            },
            ExecRequest {
                pty: Some(PtySpec { cols: 80, rows: 24 }),
                stdin_b64: Some("@@@not-base64@@@".to_string()),
                ..sample_request()
            },
            ExecRequest {
                stdin_b64: Some("@@@not-base64@@@".to_string()),
                ..sample_request()
            },
        ] {
            let _guard = CHILD_TEST_MUTEX.lock().unwrap();
            let (host, guest) = UnixStream::pair().unwrap();
            let agent = std::thread::spawn(move || run_agent(guest));
            let mut host_write = host.try_clone().unwrap();
            std::io::Write::write_all(&mut host_write, encode_line(&request).unwrap().as_bytes())
                .unwrap();
            drop(host_write);
            drop(host);
            let outcome = agent.join().unwrap();
            assert!(outcome.is_err(), "bad pty request must fail: {outcome:?}");
        }
    }

    // Kept-open pty + stdin roundtrip: the payload reaches the
    // shell through the master and its output streams back.
    #[cfg(unix)]
    #[test]
    fn pty_exec_accepts_stdin_payload_roundtrip() {
        use std::os::unix::net::UnixStream;

        let _guard = CHILD_TEST_MUTEX.lock().unwrap();
        let (host, guest) = UnixStream::pair().unwrap();
        let agent = std::thread::spawn(move || run_agent(guest));
        use base64::Engine as _;
        let request = ExecRequest {
            pty: Some(PtySpec { cols: 80, rows: 24 }),
            stdin_b64: Some(
                base64::engine::general_purpose::STANDARD.encode("echo roundtrip-ok\nexit\n"),
            ),
            argv: vec!["/bin/sh".to_string()],
            timeout_secs: 10,
            ..sample_request()
        };
        let mut host_write = host.try_clone().unwrap();
        std::io::Write::write_all(&mut host_write, encode_line(&request).unwrap().as_bytes())
            .unwrap();
        let mut lines = std::io::BufReader::new(host).lines();
        let mut saw_output = false;
        let mut exit_code = None;
        for line in lines.by_ref() {
            let line = line.unwrap();
            if let Ok(result) = decode_line::<ExecResult>(&line) {
                exit_code = Some(result.exit_code);
                break;
            }
            let chunk = decode_line::<ExecChunk>(&line).unwrap();
            assert_eq!(chunk.stream, STREAM_STDOUT);
            let raw = base64::engine::general_purpose::STANDARD
                .decode(&chunk.data_b64)
                .unwrap();
            if String::from_utf8_lossy(&raw).contains("roundtrip-ok") {
                saw_output = true;
            }
        }
        assert!(saw_output, "expected pty roundtrip output");
        assert_eq!(exit_code, Some(0));
        // Plain drop suffices: non-streaming PTY spawns no stdin
        // pump, so no end marker is needed for shutdown EOF.
        drop(host_write);
        assert!(lines.next().is_none(), "expected EOF after result");
        assert_eq!(agent.join().unwrap().unwrap(), AgentSession::Executed);
    }

    // Mid-session stdin frames reach a live shell and its reply
    // streams back; a resize frame applies cleanly mid-exec.
    #[cfg(unix)]
    #[test]
    fn pty_exec_supports_mid_session_stdin_resize_and_end() {
        use std::os::unix::net::UnixStream;

        let _guard = CHILD_TEST_MUTEX.lock().unwrap();
        let (host, guest) = UnixStream::pair().unwrap();
        let agent = std::thread::spawn(move || run_agent(guest));
        use base64::Engine as _;
        let engine = base64::engine::general_purpose::STANDARD;
        let request = ExecRequest {
            pty: Some(PtySpec { cols: 80, rows: 24 }),
            argv: vec!["/bin/sh".to_string()],
            timeout_secs: 10,
            stream_stdin: Some(true),
            secret_proxy: None,
            ..sample_request()
        };
        let mut host_write = host.try_clone().unwrap();
        std::io::Write::write_all(&mut host_write, encode_line(&request).unwrap().as_bytes())
            .unwrap();
        let send = |host_write: &mut UnixStream, input: &PtyInput| {
            std::io::Write::write_all(host_write, encode_line(input).unwrap().as_bytes()).unwrap();
        };
        // Keystrokes after spawn: the shell echoes and runs them.
        send(
            &mut host_write,
            &PtyInput {
                stdin_b64: Some(engine.encode("echo mid-ok\n")),
                resize: None,
                end: false,
            },
        );
        // A resize mid-exec applies (ioctl + SIGWINCH) silently.
        send(
            &mut host_write,
            &PtyInput {
                stdin_b64: None,
                resize: Some(PtySpec {
                    cols: 100,
                    rows: 30,
                }),
                end: false,
            },
        );
        let mut lines = std::io::BufReader::new(host).lines();
        let mut saw_output = false;
        for line in lines.by_ref() {
            let line = line.unwrap();
            if decode_line::<ExecResult>(&line).is_ok() {
                panic!("result arrived before the shell exited");
            }
            let chunk = decode_line::<ExecChunk>(&line).unwrap();
            let raw = engine.decode(&chunk.data_b64).unwrap();
            if String::from_utf8_lossy(&raw).contains("mid-ok") {
                saw_output = true;
                break;
            }
        }
        assert!(saw_output, "expected mid-session stdin echo");
        send(
            &mut host_write,
            &PtyInput {
                stdin_b64: Some(engine.encode("exit\n")),
                resize: None,
                end: false,
            },
        );
        let mut exit_code = None;
        for line in lines.by_ref() {
            let line = line.unwrap();
            if let Ok(result) = decode_line::<ExecResult>(&line) {
                exit_code = Some(result.exit_code);
                break;
            }
        }
        assert_eq!(exit_code, Some(0));
        send_pty_end(&mut host_write);
        drop(host_write);
        assert!(lines.next().is_none(), "expected EOF after result");
        assert_eq!(agent.join().unwrap().unwrap(), AgentSession::Executed);
    }

    // Streaming stdin without a PTY is a contradiction: refuse
    // before spawning anything (piped stdin arrives up front via
    // `stdin_b64`, so no pump could ever consume frames).
    #[cfg(unix)]
    #[test]
    fn stream_stdin_without_pty_fails_closed() {
        use std::os::unix::net::UnixStream;

        let _guard = CHILD_TEST_MUTEX.lock().unwrap();
        let (host, guest) = UnixStream::pair().unwrap();
        let agent = std::thread::spawn(move || run_agent(guest));
        let request = ExecRequest {
            stream_stdin: Some(true),
            secret_proxy: None,
            ..sample_request()
        };
        assert!(request.pty.is_none());
        let mut host_write = host.try_clone().unwrap();
        std::io::Write::write_all(&mut host_write, encode_line(&request).unwrap().as_bytes())
            .unwrap();
        drop(host_write);
        drop(host);
        let err = agent.join().unwrap().unwrap_err();
        assert!(err.contains("stream_stdin"), "{err}");
    }

    #[test]
    fn pty_input_frame_roundtrips() {
        let full = PtyInput {
            stdin_b64: Some("aGk=".to_string()),
            resize: Some(PtySpec {
                cols: 100,
                rows: 30,
            }),
            end: false,
        };
        let line = encode_line(&full).unwrap();
        assert_eq!(decode_line::<PtyInput>(&line).unwrap(), full);
        // Bare `{}` defaults to a no-op frame (never an error).
        let noop = decode_line::<PtyInput>("{}\n").unwrap();
        assert_eq!(
            noop,
            PtyInput {
                stdin_b64: None,
                resize: None,
                end: false,
            }
        );
        let end = decode_line::<PtyInput>("{\"end\":true}\n").unwrap();
        assert!(end.end);
        // Unknown fields fail closed like every protocol frame.
        assert!(decode_line::<PtyInput>("{\"stdin_b64\":\"eA==\",\"bogus\":1}\n").is_err());
    }

    // `apply_pty_input` against a null master: stdin writes land,
    // bad/oversized payloads refuse, resize ioctls on a non-tty
    // fail closed, and the end marker reports done.
    #[cfg(unix)]
    #[test]
    fn apply_pty_input_writes_resizes_and_ends() {
        use base64::Engine as _;

        let engine = base64::engine::general_purpose::STANDARD;
        let null = std::fs::File::create("/dev/null").unwrap();
        let me = std::process::id();
        let stdin = PtyInput {
            stdin_b64: Some(engine.encode("hello")),
            resize: None,
            end: false,
        };
        assert!(!pty::apply_pty_input(&stdin, &null, me).unwrap());
        let bad = PtyInput {
            stdin_b64: Some("@@@not-base64@@@".to_string()),
            resize: None,
            end: false,
        };
        assert!(pty::apply_pty_input(&bad, &null, me).is_err());
        let huge = PtyInput {
            stdin_b64: Some(engine.encode(vec![0u8; PTY_INPUT_MAX_BYTES + 1])),
            resize: None,
            end: false,
        };
        let err = pty::apply_pty_input(&huge, &null, me).unwrap_err();
        assert!(err.contains("max"), "{err}");
        // A resize on a non-terminal fails the ioctl (ENOTTY),
        // proving the ioctl runs (success rides a live PTY).
        let resize = PtyInput {
            stdin_b64: None,
            resize: Some(PtySpec { cols: 80, rows: 24 }),
            end: false,
        };
        let err = pty::apply_pty_input(&resize, &null, me).unwrap_err();
        assert!(err.contains("ioctl"), "{err}");
        // Invalid dims refuse before any ioctl.
        let bad_size = PtyInput {
            stdin_b64: None,
            resize: Some(PtySpec { cols: 0, rows: 24 }),
            end: false,
        };
        assert!(pty::apply_pty_input(&bad_size, &null, me).is_err());
        let end = PtyInput {
            stdin_b64: None,
            resize: None,
            end: true,
        };
        assert!(pty::apply_pty_input(&end, &null, me).unwrap());
    }

    // Timeout with a backgrounded grandchild (`sleep 30 & wait`):
    // the whole process group dies, the slave closes, the pump
    // joins, and the result carries the timeout code instead of
    // hanging. The host read timeout bounds the test itself, so a
    // regression fails instead of hanging the suite.
    #[cfg(unix)]
    #[test]
    fn pty_exec_timeout_kills_process_group() {
        use std::os::unix::net::UnixStream;

        let _guard = CHILD_TEST_MUTEX.lock().unwrap();
        let (host, guest) = UnixStream::pair().unwrap();
        host.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let agent = std::thread::spawn(move || run_agent(guest));
        let request = ExecRequest {
            pty: Some(PtySpec { cols: 80, rows: 24 }),
            argv: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "sleep 30 & wait".to_string(),
            ],
            timeout_secs: 2,
            ..sample_request()
        };
        let mut host_write = host.try_clone().unwrap();
        std::io::Write::write_all(&mut host_write, encode_line(&request).unwrap().as_bytes())
            .unwrap();
        let mut lines = std::io::BufReader::new(host).lines();
        let mut exit_code = None;
        for line in lines.by_ref() {
            let line = line.unwrap();
            if let Ok(result) = decode_line::<ExecResult>(&line) {
                exit_code = Some(result.exit_code);
                break;
            }
            // Chunks (if any) drain; only the result matters.
            let _ = decode_line::<ExecChunk>(&line).unwrap();
        }
        assert_eq!(exit_code, Some(EXIT_TIMEOUT));
        // Plain drop suffices: non-streaming PTY spawns no stdin
        // pump, so no end marker is needed for shutdown EOF.
        drop(host_write);
        assert!(lines.next().is_none(), "expected EOF after result");
        assert_eq!(agent.join().unwrap().unwrap(), AgentSession::Executed);
    }

    // statuses() tracks the lifecycle: a live sleeper reports
    // running, a quick unit reports its exit code, and shutdown
    // publishes a final not-running snapshot.
    #[cfg(unix)]
    #[test]
    fn supervisor_statuses_track_lifecycle() {
        let _guard = CHILD_TEST_MUTEX.lock().unwrap();
        let units = vec![
            GuestServiceUnit {
                name: "sleeper".to_string(),
                argv: vec!["/bin/sleep".to_string(), "30".to_string()],
                cwd: "/".to_string(),
                restart_on_exit: false,
            },
            GuestServiceUnit {
                name: "quitter".to_string(),
                argv: vec!["/bin/true".to_string()],
                cwd: "/".to_string(),
                restart_on_exit: false,
            },
        ];
        let mut supervisor = ServiceSupervisor::start(&units).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let statuses = supervisor.statuses();
            let quitter = statuses.iter().find(|status| status.name == "quitter");
            if matches!(quitter, Some(status) if !status.running && status.exit_code == Some(0)) {
                break;
            }
            assert!(Instant::now() < deadline, "quitter never exited");
            std::thread::sleep(Duration::from_millis(50));
        }
        let sleeper = supervisor
            .statuses()
            .into_iter()
            .find(|status| status.name == "sleeper")
            .unwrap();
        assert!(sleeper.running, "sleeper must report running");
        assert!(sleeper.exit_code.is_none());
        supervisor.shutdown();
        let statuses = supervisor.statuses();
        assert_eq!(statuses.len(), 2);
        assert!(statuses.iter().all(|status| !status.running));
    }

    // Sentinel over the persistent loop: query argv never spawns a
    // shell; the chunk payload is the JSON status vector.
    #[cfg(unix)]
    #[test]
    fn service_status_sentinel_served_in_persistent_loop() {
        use std::os::unix::net::UnixStream;

        let _guard = CHILD_TEST_MUTEX.lock().unwrap();
        let (host, guest) = UnixStream::pair().unwrap();
        let agent = std::thread::spawn(move || run_persistent_agent_loop(guest));
        let units = vec![GuestServiceUnit {
            name: "sleeper".to_string(),
            argv: vec!["/bin/sleep".to_string(), "30".to_string()],
            cwd: "/".to_string(),
            restart_on_exit: false,
        }];
        let mut host_write = host.try_clone().unwrap();
        let first = ExecRequest {
            argv: vec!["/bin/true".to_string()],
            keep_alive: Some(true),
            services: units,
            ..sample_request()
        };
        std::io::Write::write_all(&mut host_write, encode_line(&first).unwrap().as_bytes())
            .unwrap();
        let query = ExecRequest {
            argv: vec![SERVICE_STATUS_SENTINEL.to_string()],
            ..sample_request()
        };
        std::io::Write::write_all(&mut host_write, encode_line(&query).unwrap().as_bytes())
            .unwrap();
        drop(host_write);
        let mut lines = std::io::BufReader::new(host).lines();
        let mut results = 0;
        let mut statuses: Option<Vec<GuestServiceStatus>> = None;
        for line in lines.by_ref() {
            let line = line.unwrap();
            if decode_line::<ExecResult>(&line).is_ok() {
                results += 1;
                if results == 2 {
                    break;
                }
                continue;
            }
            let chunk = decode_line::<ExecChunk>(&line).unwrap();
            if results == 1 && statuses.is_none() {
                use base64::Engine as _;
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(&chunk.data_b64)
                    .unwrap();
                statuses = Some(serde_json::from_slice(&raw).unwrap());
            }
        }
        assert_eq!(results, 2, "expected both result frames");
        let statuses = statuses.expect("expected a sentinel status chunk");
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].name, "sleeper");
        assert!(statuses[0].running);
        assert!(lines.next().is_none(), "expected EOF after final result");
        agent.join().unwrap().unwrap();
    }

    // Single-shot serve_request refuses the sentinel without
    // spawning: status queries need a persistent session.
    #[cfg(unix)]
    #[test]
    fn service_status_sentinel_refused_single_shot() {
        use std::os::unix::net::UnixStream;

        let _guard = CHILD_TEST_MUTEX.lock().unwrap();
        let (host, guest) = UnixStream::pair().unwrap();
        let agent = std::thread::spawn(move || run_agent(guest));
        let query = ExecRequest {
            argv: vec![SERVICE_STATUS_SENTINEL.to_string()],
            ..sample_request()
        };
        let mut host_write = host.try_clone().unwrap();
        std::io::Write::write_all(&mut host_write, encode_line(&query).unwrap().as_bytes())
            .unwrap();
        drop(host_write);
        drop(host);
        let outcome = agent.join().unwrap();
        assert!(
            matches!(outcome, Err(ref error) if error.contains("persistent")),
            "sentinel must be refused single-shot: {outcome:?}"
        );
    }

    // A mux hello on a keep-alive stream takes over the wire: the
    // client detaches, panes survive, and the loop ends cleanly.
    #[cfg(unix)]
    #[test]
    fn persistent_loop_serves_mux_hello_then_ends() {
        use std::os::unix::net::UnixStream;

        let _guard = CHILD_TEST_MUTEX.lock().unwrap();
        mux::test_reset_mux_state();
        let (host, guest) = UnixStream::pair().unwrap();
        let agent = std::thread::spawn(move || run_persistent_agent_loop(guest));
        let mut host_write = host.try_clone().unwrap();
        host.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let line = serde_json::to_string(&mux::ControlMsg::Hello {
            mux_protocol: mux::MUX_PROTOCOL.to_string(),
            client_id: "persist-mux".to_string(),
            read_only: false,
            cols: 80,
            rows: 24,
            pane: None,
            last_gen: 0,
            last_seq: 0,
        })
        .unwrap()
            + "\n";
        std::io::Write::write_all(&mut host_write, line.as_bytes()).unwrap();
        // Welcome arrives as the first binary frame.
        let mut header = [0u8; mux::MUX_HEADER_LEN];
        std::io::Read::read_exact(&mut (&host), &mut header).unwrap();
        let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let mut rest = vec![0u8; len - mux::MUX_HEADER_LEN];
        std::io::Read::read_exact(&mut (&host), &mut rest).unwrap();
        let mut bytes = header.to_vec();
        bytes.extend_from_slice(&rest);
        let (welcome, _) = mux::MuxFrame::decode(&bytes).unwrap();
        assert!(matches!(
            mux::ControlMsg::decode(&welcome.payload).unwrap(),
            mux::ControlMsg::Welcome { .. }
        ));
        // Detach ends the mux session and the persistent loop.
        let detach = mux::ControlMsg::Detach {};
        let frame = detach.frame(0, 0).unwrap().encode();
        std::io::Write::write_all(&mut host_write, &frame).unwrap();
        drop(host_write);
        agent.join().unwrap().unwrap();
        mux::test_reset_mux_state();
    }

    // Full PTY round trip through the process broker: hello,
    // spawn, streamed output, verified exit, detach, rejoin.
    #[cfg(unix)]
    #[test]
    fn mux_session_echo_detach_rejoin_over_unix_pair() {
        use std::os::unix::net::UnixStream;

        fn read_frame(host: &UnixStream) -> mux::MuxFrame {
            let mut header = [0u8; mux::MUX_HEADER_LEN];
            std::io::Read::read_exact(&mut &*host, &mut header).unwrap();
            let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
            let mut rest = vec![0u8; len - mux::MUX_HEADER_LEN];
            std::io::Read::read_exact(&mut &*host, &mut rest).unwrap();
            let mut bytes = header.to_vec();
            bytes.extend_from_slice(&rest);
            mux::MuxFrame::decode(&bytes).unwrap().0
        }

        fn send(host: &mut UnixStream, msg: &mux::ControlMsg, pane: u16) {
            let frame = msg.frame(pane, 0).unwrap().encode();
            std::io::Write::write_all(host, &frame).unwrap();
            host.flush().unwrap();
        }

        let _guard = CHILD_TEST_MUTEX.lock().unwrap();
        mux::test_reset_mux_state();
        let (host, guest) = UnixStream::pair().unwrap();
        host.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let hello = mux::decode_mux_hello(
            &serde_json::to_string(&mux::ControlMsg::Hello {
                mux_protocol: mux::MUX_PROTOCOL.to_string(),
                client_id: "e2e".to_string(),
                read_only: false,
                cols: 80,
                rows: 24,
                pane: None,
                last_gen: 0,
                last_seq: 0,
            })
            .unwrap(),
        )
        .unwrap();
        let server = std::thread::spawn(move || mux::serve_mux_session(guest, &hello, Vec::new()));
        let first = read_frame(&host);
        assert!(matches!(
            mux::ControlMsg::decode(&first.payload).unwrap(),
            mux::ControlMsg::Welcome { .. }
        ));
        let mut host_write = host.try_clone().unwrap();
        send(
            &mut host_write,
            &mux::ControlMsg::CreatePane {
                cols: 80,
                rows: 24,
                argv: vec![
                    "sh".to_string(),
                    "-c".to_string(),
                    "printf hi; exit 3".to_string(),
                ],
                cwd: "/".to_string(),
                env: Vec::new(),
            },
            0,
        );
        // Collect until the streamed bytes and the verified exit land.
        let mut saw_hi = false;
        let mut saw_errored = false;
        for _ in 0..1000 {
            if saw_hi && saw_errored {
                break;
            }
            let frame = read_frame(&host);
            if frame.kind == mux::FrameKind::Data {
                if frame.payload.windows(2).any(|window| window == b"hi") {
                    saw_hi = true;
                }
                continue;
            }
            if let mux::ControlMsg::ActivityUpdate { state, detail, .. } =
                mux::ControlMsg::decode(&frame.payload).unwrap()
            {
                if detail == "exit 3" {
                    assert_eq!(state, mux::ActivityState::Errored);
                    saw_errored = true;
                }
            }
        }
        assert!(saw_hi, "expected streamed pane output");
        assert!(saw_errored, "expected verified exit broadcast");
        // Detach ends the session; the pane survives for rejoiners.
        send(&mut host_write, &mux::ControlMsg::Detach {}, 0);
        drop(host_write);
        server.join().unwrap().unwrap();
        // Rejoin: the Welcome lists the surviving pane.
        let (host2, guest2) = UnixStream::pair().unwrap();
        host2
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let hello2 = mux::decode_mux_hello(
            &serde_json::to_string(&mux::ControlMsg::Hello {
                mux_protocol: mux::MUX_PROTOCOL.to_string(),
                client_id: "e2e-rejoin".to_string(),
                read_only: true,
                cols: 80,
                rows: 24,
                pane: None,
                last_gen: 0,
                last_seq: 0,
            })
            .unwrap(),
        )
        .unwrap();
        let server2 =
            std::thread::spawn(move || mux::serve_mux_session(guest2, &hello2, Vec::new()));
        let welcome = read_frame(&host2);
        let mux::ControlMsg::Welcome { panes, .. } =
            mux::ControlMsg::decode(&welcome.payload).unwrap()
        else {
            panic!("want Welcome on rejoin");
        };
        assert_eq!(panes.len(), 1);
        let mut host2_write = host2.try_clone().unwrap();
        send(&mut host2_write, &mux::ControlMsg::Detach {}, 0);
        drop(host2_write);
        server2.join().unwrap().unwrap();
        mux::test_reset_mux_state();
    }

    #[test]
    fn raw_line_rejects_newline_free_flood_at_the_cap() {
        use std::io::{BufReader, Cursor};
        // No newline anywhere: the reader must fail at the cap
        // instead of buffering the whole flood.
        let flood = vec![b'a'; MAX_HOST_LINE_BYTES + 1024];
        let mut reader = BufReader::new(Cursor::new(flood));
        let err = read_raw_line(&mut reader).unwrap_err();
        assert_eq!(err, "host sent an oversized protocol line");
        // A line of exactly the cap still reads.
        let mut exact = vec![b'a'; MAX_HOST_LINE_BYTES - 1];
        exact.push(b'\n');
        let mut reader = BufReader::new(Cursor::new(exact));
        let line = read_raw_line(&mut reader).unwrap().unwrap();
        assert_eq!(line.len(), MAX_HOST_LINE_BYTES);
    }

    #[test]
    fn raw_line_rejects_invalid_utf8_fail_closed() {
        use std::io::{BufReader, Cursor};
        let mut reader = BufReader::new(Cursor::new(b"\xff\xfe\n".to_vec()));
        let err = read_raw_line(&mut reader).unwrap_err();
        assert!(err.contains("not valid UTF-8"), "{err}");
    }

    #[test]
    fn raw_line_preserves_pipelined_bytes_past_the_newline() {
        use std::io::{BufReader, Cursor};
        let mut reader = BufReader::new(Cursor::new(b"line1\nREST".to_vec()));
        assert_eq!(
            read_raw_line(&mut reader).unwrap(),
            Some("line1\n".to_string())
        );
        // Unread pipelined bytes stay buffered for drain_pty_pending
        // and the next read, exactly as with read_line.
        assert_eq!(reader.buffer(), b"REST");
        assert_eq!(
            read_raw_line(&mut reader).unwrap(),
            Some("REST".to_string())
        );
        assert_eq!(read_raw_line(&mut reader).unwrap(), None);
    }

    fn sample_proxy_spec() -> SecretProxySpec {
        SecretProxySpec {
            vsock_port: SECRET_PROXY_VSOCK_PORT,
            proxy_auth_token: "tok_abc".to_string(),
            secret_env_names: vec!["API_TOKEN".to_string()],
        }
    }

    #[test]
    fn secret_proxy_none_omits_field_on_the_wire() {
        let line = encode_line(&sample_request()).unwrap();
        assert!(!line.contains("secret_proxy"), "{line}");
        let legacy = "{\"argv\":[\"sh\"],\"cwd\":\"/\",\"env\":[],\"timeout_secs\":1}\n";
        let decoded = decode_line::<ExecRequest>(legacy).unwrap();
        assert!(decoded.secret_proxy.is_none());
    }

    #[test]
    fn secret_proxy_debug_redacts_token_and_validate_rejects_bad_specs() {
        let spec = sample_proxy_spec();
        let debug = format!("{spec:?}");
        assert!(debug.contains("<redacted>"), "{debug}");
        assert!(!debug.contains("tok_abc"), "{debug}");
        assert!(spec.validate().is_ok());

        let mut bad = spec.clone();
        bad.vsock_port = 0;
        assert!(bad.validate().is_err());
        for token in ["", "has space", "tok@x", "tok:x", "tok\nx", "tok\rx"] {
            let mut bad = spec.clone();
            bad.proxy_auth_token = token.to_string();
            assert!(bad.validate().is_err(), "{token:?}");
        }
        for name in ["", "BAD=NAME", "BAD NAME", "BAD\0NAME"] {
            let mut bad = spec.clone();
            bad.secret_env_names = vec![name.to_string()];
            assert!(bad.validate().is_err(), "{name:?}");
        }
    }

    #[test]
    fn secret_proxy_env_scrub_is_case_insensitive() {
        let spec = sample_proxy_spec();
        let mut env = vec![
            ("NO_PROXY".to_string(), "localhost".to_string()),
            ("No_Proxy".to_string(), "localhost".to_string()),
            ("api_token".to_string(), "real-secret".to_string()),
            ("KEEP".to_string(), "1".to_string()),
        ];
        crate::proxy_bridge::apply_proxy_env(&mut env, &spec, 34567);
        assert!(env.iter().all(|(key, _)| {
            !key.eq_ignore_ascii_case("NO_PROXY") && !key.eq_ignore_ascii_case("API_TOKEN")
        }));
        assert!(env.iter().any(|(key, value)| key == "KEEP" && value == "1"));
        for key in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            let value = env
                .iter()
                .find(|(existing, _)| existing == key)
                .map(|(_, value)| value.as_str())
                .unwrap_or("");
            assert_eq!(value, "http://runner:tok_abc@127.0.0.1:34567");
        }
    }
}
